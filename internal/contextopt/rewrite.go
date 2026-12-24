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
)

// RewriteSnapshotIn writes data into the existing file rel below root while it still holds options.Expected, for a directory that
// takes no new entry and so no staged replacement. rel is confined and locked as ReplaceSnapshotIn confines and locks it, and the
// file keeps its identity and its permission bits up to options.Mode, the bits a staged replacement with KeepMode would give it.
// It is not atomic: an interrupted run can leave a partial file, so a caller takes it only where ReplaceSnapshotIn was refused,
// and says so.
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
	unlock, err := LockDirectory(ctx, dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unlock()) }()
	return rewriteLocked(ctx, dir, filepath.Base(rel), data, options)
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
	if _, err := file.WriteAt(data, 0); err != nil {
		return err
	}
	return errors.Join(file.Truncate(int64(len(data))), file.Sync())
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
