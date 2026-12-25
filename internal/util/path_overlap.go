// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
	"syscall"
)

// OverlapsOnDisk reports whether first and second are one location or one holds the other,
// judged by what exists on disk rather than by spelling. Each path is split at its deepest
// existing directory (splitAtExistingDir). Two such directories that same calls one are one
// place, however each path spells it (a bind mount, a case-folding folder, a macOS alias that
// is no symlink); the paths overlap when the names below them, which do not exist yet, begin
// alike, so a settings file that is still absent and an output directory spelled through
// another mount of its folder are caught. When one directory lies inside the other, the
// outer path holds the inner one only when it is that directory itself.
//
// Names below the existing part are compared without regard to case: where the file system
// folds case (Windows, the default macOS volume) a name that differs only in case is the same
// name and the file system cannot be asked before the name exists, and where it does not,
// refusing such a pair is the safe error. The existing part is never compared by spelling.
//
// A relative path cannot be related and is disjoint, as contextopt.Overlaps reads it. A
// different volume name is no proof of separation: a drive made by SUBST or a mapped network
// drive, and the extended-length spelling \\?\C: of the volume C:, name a folder under another
// volume name, so the identity of the existing directories decides across volumes as it does
// within one. A volume that does not exist has no existing ancestor and is an error, never a
// disjoint pair. Callers resolve symlinks first and test the spellings with
// contextopt.Overlaps; this is the pass that needs the file system. Every stat is bound by ctx
// and every climb by maxPathAncestorWalk (HISS-02); a failed stat is an error, never a
// disjoint pair.
func OverlapsOnDisk(ctx context.Context, first, second string, same SameFileFunc) (bool, error) {
	if same == nil {
		return false, errors.New("overlap check requires a file identity function")
	}
	if !filepath.IsAbs(first) || !filepath.IsAbs(second) {
		return false, nil
	}
	left, err := splitBounded(ctx, first)
	if err != nil {
		return false, err
	}
	right, err := splitBounded(ctx, second)
	if err != nil {
		return false, err
	}
	return splitsOverlap(ctx, left, right, same)
}

// splitBounded is SplitAtExistingDir with each stat bound by ctx.
func splitBounded(ctx context.Context, path string) (DirSplit, error) {
	return splitAtExistingDir(path, func(candidate string) (fs.FileInfo, error) {
		info, err := StatContext(ctx, candidate)
		if errors.Is(err, syscall.ENOTDIR) {
			return nil, &fs.PathError{Op: "stat", Path: candidate, Err: fs.ErrNotExist}
		}
		return info, err
	})
}

// splitsOverlap judges two split paths: the same existing directory compares the names below
// it, a directory that lies inside the other's makes the outer path the holder only when it
// ends there.
func splitsOverlap(ctx context.Context, left, right DirSplit, same SameFileFunc) (bool, error) {
	level, err := climbToSame(ctx, left.Dir, right.Dir, same)
	if err != nil {
		return false, err
	}
	switch {
	case level == 0:
		return namesOverlap(left.Rest, right.Rest), nil
	case level > 0:
		return right.Rest == "", nil
	}
	level, err = climbToSame(ctx, right.Dir, left.Dir, same)
	return level > 0 && left.Rest == "", err
}

// climbToSame returns how many levels above from the folder is that same calls to: 0 for from
// itself, -1 when no ancestor up to the root is. A folder that no longer exists is not it.
func climbToSame(ctx context.Context, from, to string, same SameFileFunc) (int, error) {
	current := from
	for level := 0; level < maxPathAncestorWalk; level++ {
		identical, err := same(ctx, current, to)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return -1, err
		}
		if err == nil && identical {
			return level, nil
		}
		parent := filepath.Dir(current)
		if parent == current {
			return -1, nil
		}
		current = parent
	}
	return -1, fmt.Errorf("util: %q exceeds the %d level ancestor walk bound", from, maxPathAncestorWalk)
}

// namesOverlap reports whether one run of names begins with the other, each name compared
// without regard to case; an empty run, the directory itself, begins every run.
func namesOverlap(first, second string) bool {
	left, right := nameRun(first), nameRun(second)
	for i := 0; i < len(left) && i < len(right); i++ {
		if !strings.EqualFold(left[i], right[i]) {
			return false
		}
	}
	return true
}

// nameRun splits the names below an existing directory; "" is no names.
func nameRun(rest string) []string {
	if rest == "" {
		return nil
	}
	return strings.Split(rest, string(filepath.Separator))
}
