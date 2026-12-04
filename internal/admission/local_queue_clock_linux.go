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

// queueWorkingDirectory reads the kernel cwd and preserves errors alongside an elapsed deadline.
func queueWorkingDirectory(ctx context.Context, read func() (string, error)) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, queueDirectoryTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	dir, err := read()
	if deadlineErr := ctx.Err(); deadlineErr != nil {
		return "", errors.Join(err, deadlineErr)
	}
	return dir, err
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
