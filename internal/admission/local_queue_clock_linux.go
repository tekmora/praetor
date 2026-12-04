// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"fmt"
	"syscall"
	"time"
	"unsafe"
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

// queueWorkingDirectory bounds the caller's wait even if getcwd stalls in the filesystem.
func queueWorkingDirectory(ctx context.Context, read func() (string, error)) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, queueDirectoryTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	type result struct {
		dir string
		err error
	}
	done := make(chan result, 1)
	go func() {
		dir, err := read()
		done <- result{dir, err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case got := <-done:
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return got.dir, got.err
	}
}
