// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package contextopt

import (
	"os"
	"path/filepath"
	"testing"
)

// TestEnsureRootChildDirectoryRejectsTraversal checks that child-directory creation accepts only a single local name.
func TestEnsureRootChildDirectoryRejectsTraversal(t *testing.T) {
	root := openTestRoot(t)
	if child, err := EnsureRootChildDirectory(t.Context(), root, "../outside", 0o700); err == nil {
		t.Errorf("traversal opened a directory: %v", child.Close())
	}
	if _, err := os.Lstat(filepath.Join(root.Name(), "..", "outside")); !os.IsNotExist(err) {
		t.Fatalf("traversal created an outside path: %v", err)
	}
}

// TestReadDirectoryInBoundsAndContainsInventory checks directory entry limits and confinement when reading a ledger inventory.
func TestReadDirectoryInBoundsAndContainsInventory(t *testing.T) {
	root := t.TempDir()
	subdir := filepath.Join(root, "archive")
	if err := os.Mkdir(subdir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"z.md", "a.md"} {
		if err := os.WriteFile(filepath.Join(subdir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := ReadDirectoryIn(t.Context(), root, "archive", 1)
	if err != nil || len(entries) != 2 || entries[0].Name() != "a.md" || entries[1].Name() != "z.md" {
		t.Fatalf("inventory = %v, %v; want two sorted entries including the overflow sentinel", entries, err)
	}
	if _, err := ReadDirectoryIn(t.Context(), root, "../archive", 1); err == nil {
		t.Fatal("inventory accepted traversal")
	}
}
