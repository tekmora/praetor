// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package facilitytest

import (
	"os"
	"path/filepath"
	"testing"
)

const (
	boundaryID        = "0123456789abcdef0123456789abcdef"
	boundaryMeta      = "covmeta." + boundaryID
	boundaryCounters  = "covcounters." + boundaryID + ".1.2"
	boundaryOtherMeta = "covmeta.fedcba9876543210fedcba9876543210"
)

// writeBoundaryShard writes the given files into dir, failing the test on a write error.
func writeBoundaryShard(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, contents := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCheckShardBoundary asserts checkShard accepts only a shard with matching non-empty
// metadata and counters files.
func TestCheckShardBoundary(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
	}{
		{"valid", map[string]string{boundaryMeta: "meta", boundaryCounters: "counts"}},
		{"missing metadata", map[string]string{boundaryCounters: "counts"}},
		{"missing counters", map[string]string{boundaryMeta: "meta"}},
		{"unrelated metadata ID", map[string]string{boundaryOtherMeta: "meta", boundaryCounters: "counts"}},
		{"empty metadata", map[string]string{boundaryMeta: "", boundaryCounters: "counts"}},
		{"empty counters", map[string]string{boundaryMeta: "meta", boundaryCounters: ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeBoundaryShard(t, dir, tc.files)
			err := checkShard(dir)
			if (err == nil) != (tc.name == "valid") {
				t.Fatalf("checkShard (%s) = %v", tc.name, err)
			}
		})
	}
}

// TestCheckShardRejectsSymlink asserts checkShard rejects a shard whose metadata file is a
// symlink.
func TestCheckShardRejectsSymlink(t *testing.T) {
	dir, target := t.TempDir(), t.TempDir()
	writeBoundaryShard(t, dir, map[string]string{boundaryCounters: "counts"})
	writeBoundaryShard(t, target, map[string]string{boundaryMeta: "meta"})
	if err := os.Symlink(filepath.Join(target, boundaryMeta), filepath.Join(dir, boundaryMeta)); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	if err := checkShard(dir); err == nil {
		t.Fatal("checkShard accepted symlink metadata")
	}
}

// TestCheckMatchingBuildBoundary asserts checkMatchingBuild accepts identical metadata and
// rejects same-named metadata with different bytes.
func TestCheckMatchingBuildBoundary(t *testing.T) {
	left, right := t.TempDir(), t.TempDir()
	for _, dir := range []string{left, right} {
		writeBoundaryShard(t, dir, map[string]string{boundaryMeta: "build A", boundaryCounters: "counts"})
	}
	if err := checkMatchingBuild(left, right); err != nil {
		t.Fatalf("identical metadata rejected: %v", err)
	}
	writeBoundaryShard(t, right, map[string]string{boundaryMeta: "build B"})
	if err := checkMatchingBuild(left, right); err == nil {
		t.Fatal("same metadata filename with unequal bytes accepted")
	}
}
