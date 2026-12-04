// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/cordanaLLM/praetor/internal/util"
)

const queueDirectoryTimeout = 2 * time.Second

var errQueueDirectoryBusy = errors.New("working directory reader busy")

// queueDirectoryReader owns the single process-wide cwd worker.
var queueDirectoryReader = newQueueDirectoryWorker()

// queueDirectoryWorker holds its slot until the read returns, even if the caller leaves.
type queueDirectoryWorker struct {
	requests  chan func() (string, error)
	replies   chan queueDirectoryResult
	mu        sync.Mutex
	busy      bool
	abandoned bool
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

// newQueueDirectoryWorker starts one worker with room for its single accepted request.
func newQueueDirectoryWorker() *queueDirectoryWorker {
	worker := &queueDirectoryWorker{
		requests: make(chan func() (string, error), 1),
		replies:  make(chan queueDirectoryResult, 1),
	}
	go worker.serve()
	return worker
}

// serve publishes a result for the current caller or frees the slot if that caller left.
func (worker *queueDirectoryWorker) serve() {
	for read := range worker.requests {
		dir, err := read()
		worker.mu.Lock()
		if worker.abandoned {
			worker.busy, worker.abandoned = false, false
		} else {
			worker.replies <- queueDirectoryResult{dir: dir, err: err}
		}
		worker.mu.Unlock()
	}
}

// workingDirectory refuses immediately while the worker has an outstanding read.
func (worker *queueDirectoryWorker) workingDirectory(ctx context.Context, read func() (string, error)) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, queueDirectoryTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !worker.start(read) {
		return "", errors.Join(errQueueDirectoryBusy, ctx.Err())
	}
	return worker.wait(ctx)
}

// start takes the single slot and submits a request without waiting for the worker.
func (worker *queueDirectoryWorker) start(read func() (string, error)) bool {
	worker.mu.Lock()
	defer worker.mu.Unlock()
	if worker.busy {
		return false
	}
	worker.busy = true
	worker.requests <- read
	return true
}

// wait releases the slot on reply or returns when the caller's context ends.
func (worker *queueDirectoryWorker) wait(ctx context.Context) (string, error) {
	select {
	case result := <-worker.replies:
		worker.mu.Lock()
		worker.busy = false
		worker.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return "", errors.Join(result.err, err)
		}
		return result.dir, result.err
	case <-ctx.Done():
		return "", worker.leave(ctx.Err())
	}
}

// leave consumes an available read error or lets the worker free the slot when the read ends.
func (worker *queueDirectoryWorker) leave(ctxErr error) error {
	worker.mu.Lock()
	defer worker.mu.Unlock()
	select {
	case result := <-worker.replies:
		worker.busy = false
		return errors.Join(result.err, ctxErr)
	default:
		worker.abandoned = true
		return ctxErr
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
