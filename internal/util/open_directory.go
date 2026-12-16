// SPDX-License-Identifier: EUPL-1.2

package util

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

// OpenDirectoryFile acquires a directory for enumeration. A nil parent selects
// a filesystem path. A pinned parent keeps the lookup inside that root.
func OpenDirectoryFile(ctx context.Context, parent *os.Root, path string, noFollow bool) (*os.File, error) {
	if ctx == nil {
		return nil, os.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, MaxIODuration)
	defer cancel()
	file, _, err := acquireDirectory(ctx.Err, parent, path, noFollow)
	return file, err
}

// ErrNotDirectoryComponent identifies a non-directory in a strict walk.
var ErrNotDirectoryComponent = errors.New("path component must be a directory, never a symlink")

// Root.OpenFile may resolve an in-root link even with O_NOFOLLOW. Compare
// its descriptor with the no-follow observation of the original component.
func observeDirectory(check func() error, parent *os.Root, path string) (os.FileInfo, error) {
	info, err := checkedCall(check, func() (os.FileInfo, error) { return parent.Lstat(path) })
	if err == nil && !info.IsDir() {
		return nil, ErrNotDirectoryComponent
	}
	return info, err
}

// acquireDirectory checks the type on the handle that the caller will retain.
func acquireDirectory(check func() error, parent *os.Root, path string, noFollow bool) (*os.File, os.FileInfo, error) {
	var expected os.FileInfo
	if parent != nil && noFollow && path != "." {
		var err error
		expected, err = observeDirectory(check, parent, path)
		if err != nil {
			return nil, nil, err
		}
	}
	file, err := openDirectoryHandle(check, parent, path, directoryFlags(noFollow))
	if file == nil {
		return nil, nil, err
	}
	var info os.FileInfo
	if err == nil {
		info, err = inspectDirectory(check, file, expected)
	}
	if err != nil {
		return nil, nil, AfterOpen(errors.Join(err, file.Close(), check()))
	}
	return file, info, nil
}

func openDirectoryHandle(check func() error, parent *os.Root, path string, flags int) (*os.File, error) {
	if parent == nil {
		// #nosec G304 -- path is the caller's chosen directory boundary. Confined lookups use parent below.
		return checkedCall(check, func() (*os.File, error) { return os.OpenFile(path, flags, 0) })
	}
	return checkedCall(check, func() (*os.File, error) { return parent.OpenFile(path, flags, 0) })
}

func inspectDirectory(check func() error, file *os.File, expected os.FileInfo) (os.FileInfo, error) {
	info, err := checkedCall(check, file.Stat)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, ErrNotDirectoryComponent
	}
	if expected != nil && !os.SameFile(expected, info) {
		return nil, fmt.Errorf("directory changed while opening %q", file.Name())
	}
	return info, check()
}

// OpenDirectoryRoot keeps the checked handle live until the confined root
// is open and known to refer to the same directory.
func OpenDirectoryRoot(ctx context.Context, parent *os.Root, path string, noFollow bool) (*os.Root, error) {
	if ctx == nil {
		return nil, os.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, MaxIODuration)
	defer cancel()
	return directoryRoot(ctx.Err, parent, path, noFollow)
}

// directoryDeadline bounds legacy operations that have no caller context.
func directoryDeadline() func() error {
	end := time.Now().Add(MaxIODuration)
	return func() error {
		if !time.Now().Before(end) {
			return context.DeadlineExceeded
		}
		return nil
	}
}

func directoryRoot(check func() error, parent *os.Root, path string, noFollow bool) (*os.Root, error) {
	file, before, err := acquireDirectory(check, parent, path, noFollow)
	if err != nil {
		return nil, err
	}
	root, err := openNamedRoot(check, parent, path)
	if err == nil {
		var after os.FileInfo
		after, err = checkedCall(check, func() (os.FileInfo, error) { return root.Stat(".") })
		if err == nil && !os.SameFile(before, after) {
			err = fmt.Errorf("directory changed while opening %q", path)
		}
	}
	if err = errors.Join(err, file.Close(), check()); err != nil {
		if root != nil {
			err = errors.Join(err, root.Close(), check())
		}
		return nil, AfterOpen(err)
	}
	return root, nil
}

func openNamedRoot(check func() error, parent *os.Root, path string) (*os.Root, error) {
	if parent == nil {
		return checkedCall(check, func() (*os.Root, error) { return os.OpenRoot(path) })
	}
	return checkedCall(check, func() (*os.Root, error) { return parent.OpenRoot(path) })
}

// AfterOpen keeps a missing descriptor or failed close distinct from a missing
// path. Preserve the native cause for callers that inspect the original failure.
func AfterOpen(err error) error {
	if SoleNotExist(err) {
		return errors.Join(errors.New("failure after acquisition"), err)
	}
	return err
}
