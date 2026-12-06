// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/cordanaLLM/praetor/internal/util"
)

const queueDirectoryTimeout = 2 * time.Second

// queueDirectoryReader owns the single process-wide cwd worker.
var queueDirectoryReader = newQueueDirectoryWorker()

// queueDirectoryWorker holds its slot until the read returns, even if the caller leaves.
type queueDirectoryWorker struct {
	slot chan struct{}
}

// queueDirectoryResult carries the cwd and the kernel read error together.
type queueDirectoryResult struct {
	dir string
	err error
}

// localQueueClock reads the same Linux monotonic clock that drives Go's wait deadlines.
func localQueueClock() (time.Duration, error) {
	const clockMonotonic = 1 // Linux UAPI CLOCK_MONOTONIC
	var tick syscall.Timespec
	// #nosec G103 -- Linux clock_gettime writes one kernel timespec into the live Go value.
	// SAFETY: tick has the kernel timespec layout and the syscall uses its address only during the call.
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockMonotonic, uintptr(unsafe.Pointer(&tick)), 0)
	if errno != 0 {
		return 0, fmt.Errorf("local admission queue: monotonic clock: %w", errno)
	}
	return time.Duration(tick.Nano()), nil
}

// queueWorkingDirectory reads the kernel cwd within the caller's wait budget.
func queueWorkingDirectory(ctx context.Context, read func() (string, error)) (string, error) {
	return queueDirectoryReader.workingDirectory(ctx, read)
}

// newQueueDirectoryWorker limits cwd reads to one in-flight kernel call.
func newQueueDirectoryWorker() *queueDirectoryWorker {
	return &queueDirectoryWorker{slot: make(chan struct{}, 1)}
}

// workingDirectory waits for the worker and its reply within one deadline.
func (worker *queueDirectoryWorker) workingDirectory(ctx context.Context, read func() (string, error)) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, queueDirectoryTimeout)
	defer cancel()
	select {
	case worker.slot <- struct{}{}:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		<-worker.slot
		return "", err
	}
	return waitQueueDirectory(ctx, worker.start(read))
}

// start runs one read and returns its private reply channel. The worker releases the acquired slot.
func (worker *queueDirectoryWorker) start(read func() (string, error)) <-chan queueDirectoryResult {
	reply := make(chan queueDirectoryResult, 1)
	go func() {
		defer func() { <-worker.slot }()
		dir, err := read()
		reply <- queueDirectoryResult{dir: dir, err: err}
	}()
	return reply
}

// waitQueueDirectory preserves a read error already available when the deadline ends.
func waitQueueDirectory(ctx context.Context, reply <-chan queueDirectoryResult) (string, error) {
	select {
	case result := <-reply:
		if err := ctx.Err(); err != nil {
			return "", errors.Join(result.err, err)
		}
		return result.dir, result.err
	case <-ctx.Done():
		select {
		case result := <-reply:
			return "", errors.Join(result.err, ctx.Err())
		default:
			return "", ctx.Err()
		}
	}
}

// localQueueBootID identifies the kernel clock that produced the queue's timestamps.
func localQueueBootID(ctx context.Context) (string, error) {
	const bootIDBytes = 36
	if err := ctx.Err(); err != nil {
		return "", err
	}
	data, err := util.ReadFileLimited("/proc/sys/kernel/random/boot_id", bootIDBytes+1)
	if err := errors.Join(err, ctx.Err()); err != nil {
		return "", fmt.Errorf("local admission queue: kernel boot ID: %w", err)
	}
	id := strings.TrimSpace(string(data))
	if len(id) != bootIDBytes {
		return "", fmt.Errorf("local admission queue: invalid kernel boot ID")
	}
	return id, nil
}
