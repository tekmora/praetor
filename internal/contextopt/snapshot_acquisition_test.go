//go:build (linux && !android) || (darwin && !ios) || windows

// SPDX-License-Identifier: EUPL-1.2

package contextopt

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSnapshotDirectoryAcquisition(t *testing.T) {
	ctx := context.Background()
	parent := t.TempDir()
	root := filepath.Join(parent, "fixtures")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	const name = "fixture.txt"
	const content = "fixture\n"
	if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	var ids []DirectoryIdentity
	for _, tt := range []struct{ label, root, rel string }{
		{"named root", root, "."},
		{"relative child", parent, "fixtures"},
	} {
		t.Run(tt.label, func(t *testing.T) {
			checkSnapshotDirectoryAcquisition(t, ctx, tt.root, tt.rel, name, content, &ids)
		})
	}
	if len(ids) == 2 && ids[0] != ids[1] {
		t.Fatalf("same directory opened two ways returned different identities: %v", ids)
	}
}

// checkSnapshotDirectoryAcquisition records the acquired directory's identity
// before checking its listing and reading the fixture through the listed entry.
func checkSnapshotDirectoryAcquisition(t *testing.T, ctx context.Context, root, rel, name, content string, ids *[]DirectoryIdentity) {
	t.Helper()
	dir, err := OpenSnapshotDirectoryIn(ctx, root, rel)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	})
	id, err := dir.Identity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	*ids = append(*ids, id)
	entries, err := dir.ReadEntries(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != name {
		t.Fatalf("unexpected listing: %v", entries)
	}
	info, err := entries[0].Info()
	if err != nil {
		t.Fatal(err)
	}
	data, err := dir.ReadListedSnapshot(ctx, name, info)
	if err != nil || string(data) != content {
		t.Fatalf("ReadListedSnapshot = %q, %v; want %q", data, err, content)
	}
}

func TestSnapshotDirectoryFilesystemRoot(t *testing.T) {
	root := filepath.VolumeName(t.TempDir()) + string(filepath.Separator)
	dir, err := OpenSnapshotDirectoryIn(context.Background(), root, ".")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	}()
	info, err := dir.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() {
		t.Fatalf("%q did not open as a directory", root)
	}
}

func TestSnapshotDirectoryAcquisitionFailures(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	file := filepath.Join(root, "regular.txt")
	if err := os.WriteFile(file, []byte("regular\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for _, tt := range []struct {
		label, root, rel string
		ctx              context.Context
		cause            error
	}{
		{"regular root", file, ".", ctx, nil},
		{"regular child", root, "regular.txt", ctx, nil},
		{"missing root", filepath.Join(root, "missing"), ".", ctx, os.ErrNotExist},
		{"missing child", root, "missing", ctx, os.ErrNotExist},
		{"canceled", root, ".", canceled, context.Canceled},
		{"empty relative path", root, "", ctx, nil},
	} {
		t.Run(tt.label, func(t *testing.T) {
			dir, err := OpenSnapshotDirectoryIn(tt.ctx, tt.root, tt.rel)
			if dir != nil {
				t.Fatalf("failed acquisition returned a directory: open error %v; close error %v", err, dir.Close())
			}
			if err == nil || (tt.cause != nil && !errors.Is(err, tt.cause)) {
				t.Fatalf("open error = %v; want a failure (required cause: %v)", err, tt.cause)
			}
			if tt.cause == nil && errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid directory request was classified as missing: %v", err)
			}
		})
	}
}
