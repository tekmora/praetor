// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// DirectoryAbsent reports whether err, returned while reading the directory dir, means that
// dir genuinely does not exist -- the case a caller may treat as "nothing to read".
//
// errors.Is(err, fs.ErrNotExist) alone does not answer that on Windows. Reading a directory
// whose path names a regular file, or runs through one ("brain.txt" or "brain.txt\logs"),
// fails there with ERROR_PATH_NOT_FOUND, which Go maps to fs.ErrNotExist. POSIX reports the
// same mistake as ENOTDIR, which it does not map, so a caller that returned early on
// fs.ErrNotExist refused a misconfigured path on Linux and macOS and silently read it as
// empty on Windows. DirectoryAbsent keeps the POSIX answer on every host: it walks up to the
// nearest ancestor that exists and reports absence only when that ancestor is a directory
// other than dir itself.
//
// A walk that exhausts its bound, or meets any error other than fs.ErrNotExist, reports
// false, so the caller surfaces the original error instead of assuming there was nothing.
// If a stat blocks past the deadline, the walk stops when that stat returns.
func DirectoryAbsent(dir string, err error) bool {
	ctx, cancel := context.WithTimeout(context.Background(), MaxIODuration)
	defer cancel()
	absent, inspectErr := DirectoryAbsentContext(ctx, dir, err)
	return inspectErr == nil && absent
}

// DirectoryAbsentContext bounds the entire ancestor walk, including when the
// caller has no deadline. Cancellation and a failed inspection accompany any
// original read error. A successful read with a live context returns false, nil.
func DirectoryAbsentContext(ctx context.Context, dir string, err error) (bool, error) {
	return directoryAbsentContext(ctx, dir, err, os.Stat)
}

// directoryAbsentContext takes each observation under the same walk deadline.
func directoryAbsentContext(ctx context.Context, dir string, openErr error, stat func(string) (os.FileInfo, error)) (bool, error) {
	if ctx == nil {
		return false, errors.Join(openErr, os.ErrInvalid)
	}
	if canceled := ctx.Err(); canceled != nil {
		return false, errors.Join(openErr, canceled)
	}
	if dir == "" || !SoleNotExist(openErr) {
		return false, openErr
	}
	ctx, cancel := context.WithTimeout(ctx, MaxIODuration)
	defer cancel()
	path := filepath.Clean(dir)
	walk, err := walkToExistingAncestor(path, func(current string) (os.FileInfo, error) {
		return CheckedIO(ctx, func() (os.FileInfo, error) { return stat(current) })
	})
	if err != nil {
		return false, errors.Join(openErr, err)
	}
	if walk.existing == path || !walk.info.IsDir() {
		return false, openErr
	}
	return true, nil
}

// ReadOptionalDir returns directory entries sorted by name, like os.ReadDir.
// A genuinely absent directory returns nil, nil if the context remains live.
// Only an open failure can establish absence; errors from an opened directory
// are always reported. While the deadline is still live, the initial open is
// attempted even after cancellation so its error can accompany cancellation.
func ReadOptionalDir(ctx context.Context, dir string) ([]os.DirEntry, error) {
	return readOptionalDir(ctx, dir, nil, nil)
}

func readOptionalDir(ctx context.Context, dir string, open func(string) (fs.ReadDirFile, error), stat func(string) (os.FileInfo, error)) ([]os.DirEntry, error) {
	if ctx == nil {
		return nil, os.ErrInvalid
	}
	// Share one deadline across open, enumeration, cleanup, and any absence
	// inspection. Synchronous calls can only observe a deadline once they return.
	ctx, cancel := context.WithTimeout(ctx, MaxIODuration)
	defer cancel()

	// The first open must still observe a missing path after explicit
	// cancellation, but it must not start after the shared deadline expires.
	deadline, _ := ctx.Deadline()
	openCtx, cancelOpen := context.WithDeadline(context.WithoutCancel(ctx), deadline)
	defer cancelOpen()
	file, err := openOptionalDir(openCtx, dir, open)
	cancelOpen()
	if file == nil {
		return nil, optionalDirOpenError(ctx, dir, err, stat)
	}

	var entries []os.DirEntry
	if err == nil {
		entries, err = CheckedIO(ctx, func() ([]os.DirEntry, error) { return file.ReadDir(-1) })
	}
	// Cleanup must run even if open or enumeration returned after cancellation.
	err = closeOptionalDir(file, err)
	if err == nil && ctx.Err() == nil {
		slices.SortFunc(entries, func(a, b os.DirEntry) int {
			return strings.Compare(a.Name(), b.Name())
		})
	}
	if canceled := ctx.Err(); canceled != nil {
		if err == nil {
			return nil, canceled
		}
		if !errors.Is(err, canceled) {
			err = errors.Join(err, canceled)
		}
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// openOptionalDir runs the supplied or native opener inside CheckedIO.
// A nil *os.File from os.Open is returned as a nil fs.ReadDirFile interface.
func openOptionalDir(ctx context.Context, dir string, open func(string) (fs.ReadDirFile, error)) (fs.ReadDirFile, error) {
	if open == nil {
		return CheckedIO(ctx, func() (fs.ReadDirFile, error) {
			f, err := os.Open(dir)
			if f == nil {
				return nil, err
			}
			return f, err
		})
	}
	return CheckedIO(ctx, func() (fs.ReadDirFile, error) { return open(dir) })
}

// closeOptionalDir closes file exactly once and joins any close error with the
// prior error. If only one error is non-nil, it returns that error unchanged.
func closeOptionalDir(file fs.ReadDirFile, err error) error {
	closeErr := file.Close()
	if err == nil {
		return closeErr
	}
	if closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return err
}

// optionalDirOpenError checks for genuine absence when open returned no file.
// It preserves the open error if cancellation arrives after absence was confirmed.
func optionalDirOpenError(ctx context.Context, dir string, openErr error, stat func(string) (os.FileInfo, error)) error {
	if canceled := ctx.Err(); canceled != nil && errors.Is(openErr, canceled) {
		return openErr
	}
	var inspectErr error
	if stat == nil {
		_, inspectErr = DirectoryAbsentContext(ctx, dir, openErr)
	} else {
		_, inspectErr = directoryAbsentContext(ctx, dir, openErr, stat)
	}
	if canceled := ctx.Err(); canceled != nil && !errors.Is(inspectErr, canceled) {
		if inspectErr == nil {
			inspectErr = openErr
		}
		return errors.Join(inspectErr, canceled)
	}
	return inspectErr
}

// SoleNotExist reports one missing-file cause through ordinary wrappers and singleton
// joins. A second cause (for example, closing the parent) must survive verification.
func SoleNotExist(err error) bool {
	return errors.Is(SoleCause(err), fs.ErrNotExist)
}

// SoleCause returns the single leaf through wrappers and singleton joins.
// Multiple causes or a chain exceeding the inspection bound yield nil.
func SoleCause(err error) error {
	const maxWrappers = 64
	for depth := 0; err != nil && depth < maxWrappers; depth++ {
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			causes := joined.Unwrap()
			if len(causes) != 1 {
				return nil
			}
			err = causes[0]
			continue
		}
		if single, ok := err.(interface{ Unwrap() error }); ok {
			err = single.Unwrap()
			continue
		}
		return err
	}
	return nil
}
