// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package contextopt

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// rewritePlanted runs RewriteSnapshotIn over a file holding onDisk, as a caller that observed observed.
func rewritePlanted(t *testing.T, onDisk, observed, data string) (string, os.FileInfo, error) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "script")
	if err := os.WriteFile(path, []byte(onDisk), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	options := ReplaceOptions{Expected: []byte(observed), Exists: true, Mode: 0o644}
	return path, before, RewriteSnapshotIn(t.Context(), root, "script", []byte(data), options)
}

// The rewrite keeps the file and its mode, and a shorter text leaves nothing of the longer one behind.
func TestRewriteSnapshotIn_Positive_SameFileShorterText(t *testing.T) {
	path, before, err := rewritePlanted(t, "a long earlier text\n", "a long earlier text\n", "short\n")
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "short\n" || !os.SameFile(before, after) || after.Mode() != before.Mode() {
		t.Errorf("got %q, same file %v, mode %v", data, os.SameFile(before, after), after.Mode())
	}
}

// A file that no longer holds the observed text, and a target that is absent or a link, are refused and left as they are.
func TestRewriteSnapshotIn_Negative_ChangedAbsentOrLinked(t *testing.T) {
	path, _, err := rewritePlanted(t, "edited\n", "earlier\n", "new\n")
	if err == nil {
		t.Error("rewrite over changed bytes reported no error")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "edited\n" {
		t.Errorf("edit lost: %q %v", data, err)
	}
	root := filepath.Dir(path)
	options := ReplaceOptions{Expected: []byte("edited\n"), Exists: true, Mode: 0o644}
	if err := RewriteSnapshotIn(t.Context(), root, "absent", []byte("new\n"), options); err == nil {
		t.Error("an absent file was rewritten")
	}
	if err := RewriteSnapshotIn(t.Context(), root, "script", []byte("new\n"), ReplaceOptions{Mode: 0o644}); err == nil {
		t.Error("a rewrite without an observed file was taken")
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Symlink("script", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := RewriteSnapshotIn(t.Context(), root, "link", []byte("new\n"), options); err == nil {
		t.Error("a symlink was written through")
	}
}

// The rewrite removes the bits above the ceiling, as a staged replacement does, and keeps the ones below it.
func TestRewriteSnapshotIn_Boundary_ModeCapped(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no permission bits to cap")
	}
	for have, want := range map[os.FileMode]os.FileMode{0o775: 0o755, 0o700: 0o700, 0o777: 0o755} {
		root := t.TempDir()
		path := filepath.Join(root, "script")
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, have); err != nil {
			t.Fatal(err)
		}
		options := ReplaceOptions{Expected: []byte("#!/bin/sh\n"), Exists: true, Mode: 0o755, VerifiedExecutable: true, KeepAccess: true}
		if err := RewriteSnapshotIn(t.Context(), root, "script", []byte("#!/bin/sh\n:\n"), options); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != want {
			t.Errorf("over %v: mode %v, want %v", have, info.Mode().Perm(), want)
		}
	}
}

// KeepAccess publishes a verified script with the bits the replaced file had, capped by Mode; without it the script gets Mode. It is
// refused where the engine cannot read who has access.
func TestReplaceSnapshotIn_Boundary_KeepAccess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no permission bits to keep")
	}
	for _, tc := range []struct {
		keep       bool
		have, want os.FileMode
	}{{true, 0o700, 0o700}, {true, 0o777, 0o755}, {false, 0o700, 0o755}} {
		root := t.TempDir()
		path := filepath.Join(root, "script")
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, tc.have); err != nil {
			t.Fatal(err)
		}
		options := ReplaceOptions{Expected: []byte("#!/bin/sh\n"), Exists: true, Mode: 0o755, VerifiedExecutable: true, KeepAccess: tc.keep}
		err := ReplaceSnapshotIn(t.Context(), root, "script", []byte("#!/bin/sh\n:\n"), options)
		if tc.keep && !comparesAccess {
			if !errors.Is(err, ErrAccessWouldChange) {
				t.Errorf("keep over %v: %v", tc.have, err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		wantMode(t, path, tc.want)
	}
}

// wantMode checks the permission bits of path.
func wantMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != want {
		t.Errorf("mode %v, want %v", info.Mode().Perm(), want)
	}
}

// The directory lock on Windows is a new file beside the target, which a rewrite must not need, so it takes none there; elsewhere the
// lock is on the directory itself and is taken.
func TestLockRewrite_Boundary_NoDirectoryLockOnWindows(t *testing.T) {
	root, _ := pinnedDirectory(t)
	release := mustLock(t, t.Context(), root)
	defer func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	}()
	unlock, err := lockRewrite(budgetContext(t, 0), root, "windows")
	if err != nil {
		t.Fatalf("a rewrite on windows waits for a directory lock: %v", err)
	}
	if err := unlock(); err != nil {
		t.Error(err)
	}
	if _, err := lockRewrite(budgetContext(t, 0), root, "linux"); err == nil {
		t.Error("a rewrite on linux passed a held directory lock")
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := lockRewrite(ended, root, "windows"); !errors.Is(err, context.Canceled) {
		t.Errorf("an ended context: %v", err)
	}
}

// cutFile fails at the step it names, as a full disk or a size limit does.
type cutFile struct{ step string }

func (f cutFile) at(step string) error {
	if f.step == step {
		return errors.New("no space at " + step)
	}
	return nil
}

func (f cutFile) WriteAt(p []byte, _ int64) (int, error) { return 0, f.at("write") }
func (f cutFile) Truncate(int64) error                   { return f.at("truncate") }
func (f cutFile) Sync() error                            { return f.at("sync") }

// A write that fails once it has begun says that the file may hold a part of the text, and still names the cause.
func TestWriteThrough_Negative_CutOffIsNamed(t *testing.T) {
	for _, step := range []string{"write", "truncate", "sync"} {
		if err := writeThrough(cutFile{step}, []byte("x")); !errors.Is(err, ErrPartialRewrite) || !strings.Contains(err.Error(), "no space at "+step) {
			t.Errorf("%s: %v", step, err)
		}
	}
	if err := writeThrough(cutFile{}, []byte("x")); err != nil {
		t.Errorf("a whole write: %v", err)
	}
}
