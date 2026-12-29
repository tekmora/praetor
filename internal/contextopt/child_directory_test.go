// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package contextopt

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// openPinnedDirectory pins dir as a confinement root and closes it during test cleanup.
func openPinnedDirectory(t *testing.T, dir string) *os.Root {
	t.Helper()
	parent, err := OpenDirectory(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := parent.Close(); closeErr != nil {
			t.Errorf("close pinned directory: %v", closeErr)
		}
	})
	return parent
}

// TestOpenChildDirectory_Positive_ValidChildKeepsParentOpen verifies that OpenChildDirectory
// pins a direct subdirectory, reads files inside it, and leaves the parent handle open.
func TestOpenChildDirectory_Positive_ValidChildKeepsParentOpen(t *testing.T) {
	dir := t.TempDir()
	childPath := filepath.Join(dir, "child")
	if err := EnsureDirectory(t.Context(), childPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(childPath, "note.txt"), []byte("pinned\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	parent := openPinnedDirectory(t, dir)
	child, err := OpenChildDirectory(t.Context(), parent, "child")
	if err != nil {
		t.Fatalf("OpenChildDirectory: %v", err)
	}
	data, err := ReadRootSnapshot(t.Context(), child, "note.txt")
	if err != nil || string(data) != "pinned\n" {
		t.Fatalf("ReadRootSnapshot = %q, %v", data, err)
	}
	if err := child.Close(); err != nil {
		t.Fatal(err)
	}
	if info, err := parent.Stat("child"); err != nil || !info.IsDir() {
		t.Fatalf("parent closed or lost child after child.Close: %v, %v", info, err)
	}
}

// TestOpenChildDirectory_Negative_RefusesSymlinkAndInvalidInputs verifies that intra-root and
// escaping symlink children, regular files, absent entries, nil arguments and cancelled contexts fail.
func TestOpenChildDirectory_Negative_RefusesSymlinkAndInvalidInputs(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	if err := EnsureDirectory(t.Context(), filepath.Join(dir, "real"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file.txt"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(dir, "intra-link")); err != nil {
		t.Skipf("symlinks unavailable on this host: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "outside-link")); err != nil {
		t.Fatal(err)
	}
	parent := openPinnedDirectory(t, dir)
	assertRefusedSymlinkAndFileChildren(t, parent)
	assertRefusedChildGuards(t, parent)
}

// assertRefusedSymlinkAndFileChildren checks symlink, regular-file and absent child names.
func assertRefusedSymlinkAndFileChildren(t *testing.T, parent *os.Root) {
	t.Helper()
	for _, link := range []string{"intra-link", "outside-link"} {
		child, err := OpenChildDirectory(t.Context(), parent, link)
		if err == nil || child != nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("symlink %s: got child=%v err=%v, want symlink refusal", link, child, err)
		}
	}
	if child, err := OpenChildDirectory(t.Context(), parent, "file.txt"); err == nil || child != nil {
		t.Fatalf("regular file accepted as child directory: %v", child)
	}
	if child, err := OpenChildDirectory(t.Context(), parent, "missing"); !errors.Is(err, os.ErrNotExist) || child != nil {
		t.Fatalf("missing child = %v, %v, want os.ErrNotExist", child, err)
	}
}

// assertRefusedChildGuards checks nil context, nil parent and pre-cancelled context handling.
func assertRefusedChildGuards(t *testing.T, parent *os.Root) {
	t.Helper()
	var nilCtx context.Context
	if child, err := OpenChildDirectory(nilCtx, parent, "real"); err == nil || child != nil {
		t.Fatalf("nil context accepted: %v", child)
	}
	if child, err := OpenChildDirectory(t.Context(), nil, "real"); err == nil || child != nil {
		t.Fatalf("nil parent accepted: %v", child)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if child, err := OpenChildDirectory(cancelled, parent, "real"); !errors.Is(err, context.Canceled) || child != nil {
		t.Fatalf("cancelled context = %v, %v, want context.Canceled", child, err)
	}
}

// TestOpenChildDirectory_Boundary_RejectsNonFlatNames checks empty, dot, parent and separator-bearing names.
func TestOpenChildDirectory_Boundary_RejectsNonFlatNames(t *testing.T) {
	dir := t.TempDir()
	if err := EnsureDirectory(t.Context(), filepath.Join(dir, "a", "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	parent := openPinnedDirectory(t, dir)
	names := []string{
		"",
		".",
		"..",
		"a/b",
		"a" + string(filepath.Separator) + "b",
		"a/",
		"/a",
	}
	for i := 0; i < len(names); i++ {
		child, openErr := OpenChildDirectory(t.Context(), parent, names[i])
		if openErr == nil || child != nil {
			t.Fatalf("boundary name %q accepted: child=%v", names[i], child)
		}
	}
}
