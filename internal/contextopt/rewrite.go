// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package contextopt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

// RewriteSnapshotIn writes data into the existing file rel below root while it still holds options.Expected, for a directory that
// takes no new entry, and where a new file would not keep who has access (ErrAccessWouldChange). rel is confined as
// ReplaceSnapshotIn confines it, and the file keeps its identity, its access list and its permission bits up to options.Mode, the
// bits a staged replacement with KeepAccess would give it. The directory is locked as ReplaceSnapshotIn locks it, except on Windows
// (lockRewrite). It is not atomic: an interrupted run can leave a partial file, so a caller takes it only where
// ReplaceSnapshotIn cannot serve, and says so.
func RewriteSnapshotIn(ctx context.Context, root, rel string, data []byte, options ReplaceOptions) (err error) {
	if err := validateReplacement(ctx, data, options); err != nil {
		return err
	}
	if !options.Exists {
		return errors.New("a rewrite in place needs the file and its observed content")
	}
	ctx, cancel := context.WithTimeout(ctx, MaxDuration)
	defer cancel()
	dir, err := OpenDirectoryIn(ctx, root, filepath.Dir(rel))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	unlock, err := lockRewrite(ctx, dir, runtime.GOOS)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unlock()) }()
	return rewriteLocked(ctx, dir, filepath.Base(rel), data, options)
}

// lockRewrite takes the directory lock a rewrite in place holds. On Windows that lock is a claim file created beside the target,
// which a directory that takes no new entry refuses, so none is taken there: the comparison through the one descriptor is then the
// only guard against another writer.
func lockRewrite(ctx context.Context, dir *os.Root, goos string) (func() error, error) {
	if goos == "windows" {
		return func() error { return nil }, ctx.Err()
	}
	return LockDirectory(ctx, dir)
}

// rewriteLocked opens name, compares the open file with options.Expected and writes data through that one descriptor.
func rewriteLocked(ctx context.Context, dir *os.Root, name string, data []byte, options ReplaceOptions) (err error) {
	before, err := dir.Lstat(name)
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() {
		return fmt.Errorf("rewrite target must be a regular file: %s", name)
	}
	file, err := openRewrite(dir, name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	opened, err := file.Stat()
	if err != nil {
		return err
	}
	current, err := io.ReadAll(io.LimitReader(file, replacementReadLimit(options)+1))
	if err != nil {
		return err
	}
	if !os.SameFile(before, opened) || !bytes.Equal(current, options.Expected) {
		return fmt.Errorf("snapshot changed before replacement: %s", name)
	}
	if err := prepareRewrite(ctx, file, opened.Mode().Perm(), options.Mode); err != nil {
		return err
	}
	return writeThrough(file, data)
}

// ErrPartialRewrite marks a rewrite in place that failed after it had begun.
var ErrPartialRewrite = errors.New("the file may hold only a part of the new text")

// writeThrough writes data over the text of file and ends the file behind it.
func writeThrough(file interface {
	io.WriterAt
	Truncate(size int64) error
	Sync() error
}, data []byte) error {
	_, err := file.WriteAt(data, 0)
	if err == nil {
		err = errors.Join(file.Truncate(int64(len(data))), file.Sync())
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrPartialRewrite, err)
	}
	return nil
}

// prepareRewrite is the last step before the write: the deadline, and the permission bits have capped by ceiling, so that a
// refused change leaves the content as it was.
func prepareRewrite(ctx context.Context, file *os.File, have, ceiling os.FileMode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if have&^ceiling == 0 {
		return nil
	}
	return file.Chmod(have & ceiling)
}
