//go:build (linux && !android) || (darwin && !ios) || windows

// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package contextopt

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestListedDirectoryKind reuses a native listing record across three relative lookups.
// The stable directory is skippable. Its removal and replacement must retain the name and error.
func TestListedDirectoryKind(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), MaxDuration)
	defer cancel()
	dir, child, path := listedChildDirectory(t, ctx)
	if entry := dir.resolveEntry(ctx, child); entry.Name() != "child" || !entry.IsDir() {
		t.Fatalf("stable directory: %v", entry)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	missing := dir.resolveEntry(ctx, child)
	if _, err := missing.Info(); missing.Name() != "child" || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing directory: name=%q err=%v", missing.Name(), err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	replaced := dir.resolveEntry(ctx, child)
	if _, err := replaced.Info(); replaced.Name() != "child" || replaced.IsDir() || err == nil {
		t.Errorf("directory replaced by regular file: name=%q err=%v", replaced.Name(), err)
	}
}

func TestOptionalChildReportsInspectionFailure(t *testing.T) {
	dir, _, _ := listedChildDirectory(t, t.Context())
	var inspected *os.File
	inspectionErr := &os.PathError{Op: "stat", Path: "child", Err: os.ErrNotExist}
	inspect := func(_ context.Context, file *os.File) (os.FileInfo, error) {
		inspected = file
		return nil, inspectionErr
	}
	if child, err := openChildDirectory(t.Context(), dir, "absent", true, inspect); child != nil || err != nil || inspected != nil {
		t.Fatalf("absent child: handle=%v err=%v inspected=%v", child, err, inspected)
	}
	child, err := openChildDirectory(t.Context(), dir, "child", true, inspect)
	if child != nil || !errors.Is(err, inspectionErr) || inspected == nil || MissingSnapshotComponent(err) {
		t.Fatalf("opened child: handle=%v err=%v inspected=%v, want inspection error", child, err, inspected)
	}
	requireFileClosed(t, inspected)
}

func requireFileClosed(t *testing.T, file *os.File) {
	t.Helper()
	if err := file.Close(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("expected an already closed handle, got %v", err)
	}
}

func TestComponentWalkRetainsCancellationAndClosesHandles(t *testing.T) {
	t.Run("opened child", func(t *testing.T) { checkCanceledComponentWalk(t, nil) })
	t.Run("missing child", func(t *testing.T) { checkCanceledComponentWalk(t, os.ErrNotExist) })
}

func checkCanceledComponentWalk(t *testing.T, openErr error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	root := t.TempDir()
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(filepath.Join(root, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	parent, err := OpenSnapshotDirectoryIn(ctx, root, ".")
	if err != nil {
		t.Fatal(err)
	}
	var opened *SnapshotDirectory
	got, err := walkComponents(ctx, parent, []string{"child"}, func(ctx context.Context, dir *SnapshotDirectory, name string) (*SnapshotDirectory, error) {
		defer cancel()
		if openErr != nil {
			return nil, openErr
		}
		var err error
		opened, err = OpenChildDirectory(ctx, dir, name)
		return opened, err
	})
	if got != nil || !errors.Is(err, context.Canceled) || openErr != nil && !errors.Is(err, openErr) {
		t.Errorf("open=%v: handle=%v err=%v, want cancellation and observed error", openErr, got, err)
	}
	requireFileClosed(t, parent.File)
	if openErr == nil {
		if opened == nil {
			t.Fatalf("expected the child to open: %v", err)
		}
		requireFileClosed(t, opened.File)
	}
}

// listedChildDirectory returns a pinned cursor and its native observation of a single directory.
func listedChildDirectory(t *testing.T, ctx context.Context) (*SnapshotDirectory, listedName, string) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "child")
	if err := EnsureDirectory(ctx, path, 0o700); err != nil {
		t.Fatal(err)
	}
	dir, err := OpenSnapshotDirectoryIn(ctx, root, ".")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	})
	names, err := dir.readNames(ctx, 1)
	if err != nil || len(names) != 1 {
		t.Fatalf("list child directory: %v, %v", names, err)
	}
	return dir, names[0], path
}

func TestMissingSnapshotComponent(t *testing.T) {
	dir, _, _ := listedChildDirectory(t, t.Context())
	_, missing := OpenChildDirectory(t.Context(), dir, "absent")
	if !MissingSnapshotComponent(missing) || !errors.Is(missing, os.ErrNotExist) {
		t.Fatalf("missing child: %v", missing)
	}
	for _, err := range []error{os.ErrNotExist, errors.Join(missing, os.ErrPermission), errors.Join(missing, context.Canceled)} {
		if MissingSnapshotComponent(err) {
			t.Errorf("accepted unmarked or compound failure: %v", err)
		}
	}
}
