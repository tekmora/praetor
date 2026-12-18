// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// SameFileFunc reports whether two paths reach one file or directory. SameFile is the one
// implementation; a caller takes the type as a parameter so a test can state the identities a
// host cannot produce (a bind mount, a case-folding folder) without that host.
type SameFileFunc func(ctx context.Context, first, second string) (bool, error)

// statResult is what one stat answered, passed from the goroutine that asked.
type statResult struct {
	info fs.FileInfo
	err  error
}

// StatContext is os.Stat bounded by ctx: a path on a hung mount stops holding its caller when
// ctx ends. The stat itself finishes on its own goroutine, one per call, and its answer is
// dropped. A nil or ended context refuses before any stat.
func StatContext(ctx context.Context, path string) (fs.FileInfo, error) {
	return statWithin(ctx, path, os.Stat)
}

// statWithin is StatContext over the given stat, so a test can hold the stat past the deadline.
func statWithin(ctx context.Context, path string, stat func(string) (fs.FileInfo, error)) (fs.FileInfo, error) {
	if ctx == nil {
		return nil, errors.New("stat requires a context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	done := make(chan statResult, 1)
	go func() {
		info, err := stat(path)
		done <- statResult{info: info, err: err}
	}()
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("stat %q did not answer in time: %w", path, ctx.Err())
	case result := <-done:
		return result.info, result.err
	}
}

// SameFile reports whether first and second reach one file or directory by what the file
// system says (os.SameFile over a stat bounded by ctx), never by spelling: a hard link, a
// symlink alias or a bind mount is one, two folders whose names differ only in case are one
// where the file system folds case and two where it does not. A path that does not exist
// returns an error wrapping fs.ErrNotExist, so a caller can tell an absent path from a
// failed stat; any error is false, so a failed comparison never reads as a match.
//
// This is the one stat-and-compare implementation (HISS-19): SameDirectory and the caller
// that guards a controller checkout use it.
func SameFile(ctx context.Context, first, second string) (bool, error) {
	return sameFileBy(first, second, func(path string) (fs.FileInfo, error) { return StatContext(ctx, path) })
}

// sameFileBy is SameFile over the given stat.
func sameFileBy(first, second string, stat func(string) (fs.FileInfo, error)) (bool, error) {
	firstInfo, err := stat(first)
	if err != nil {
		return false, fmt.Errorf("compare files: first: %w", err)
	}
	secondInfo, err := stat(second)
	if err != nil {
		return false, fmt.Errorf("compare files: second: %w", err)
	}
	return os.SameFile(firstInfo, secondInfo), nil
}
