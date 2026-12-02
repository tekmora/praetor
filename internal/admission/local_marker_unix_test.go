// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package admission

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// writeProcStat plants a procfs stat record for pid whose parent field is parent (20 fields after the name).
func writeProcStat(t *testing.T, root string, pid int, record string) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(pid))
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
}

// statWithParent renders a well-formed stat record naming parent.
func statWithParent(pid, parent int) string {
	return fmt.Sprintf("%d (fixture) S %d %s\n", pid, parent, strings.TrimSpace(strings.Repeat("0 ", 18)))
}

// useProcFixture points the ancestry walk at root for one test; a parent of 1 ends every walk early, so skip there.
func useProcFixture(t *testing.T) (string, int) {
	t.Helper()
	ppid := os.Getppid()
	if ppid <= 1 {
		t.Skip("the test process has no parent other than init, so the walk ends before it reads procfs")
	}
	root := t.TempDir()
	prev := localProcRoot
	localProcRoot = root
	t.Cleanup(func() { localProcRoot = prev })
	return root, ppid
}

// TestLocalAncestor_VanishedIntermediate: an ancestor that exited mid-walk means the owner is no longer above this process.
func TestLocalAncestor_VanishedIntermediate(t *testing.T) {
	root, ppid := useProcFixture(t)
	writeProcStat(t, root, ppid, statWithParent(ppid, 999999990)) // 999999990 has no procfs entry: it exited
	ok, err := localAncestor(context.Background(), 999999991)
	if ok || err != nil {
		t.Fatalf("vanished ancestor: got (%v, %v), want (false, nil)", ok, err)
	}
}

// TestLocalAncestor_FoundThroughFixture: the walk follows parent fields to the owner (positive case).
func TestLocalAncestor_FoundThroughFixture(t *testing.T) {
	root, ppid := useProcFixture(t)
	writeProcStat(t, root, ppid, statWithParent(ppid, 999999992))
	ok, err := localAncestor(context.Background(), 999999992)
	if !ok || err != nil {
		t.Fatalf("owner two hops up: got (%v, %v), want (true, nil)", ok, err)
	}
}

// TestLocalAncestor_MalformedStatStaysError: a procfs record that exists but cannot be parsed is an error, not "absent".
func TestLocalAncestor_MalformedStatStaysError(t *testing.T) {
	root, ppid := useProcFixture(t)
	writeProcStat(t, root, ppid, "garbage without a name field\n")
	if ok, err := localAncestor(context.Background(), 999999993); ok || err == nil {
		t.Fatalf("malformed stat: got (%v, %v), want an error", ok, err)
	}
}

// TestPrivateRunUserDir_Qualifies: the caller's own 0700 directory qualifies (positive case).
func TestPrivateRunUserDir_Qualifies(t *testing.T) {
	uid := os.Getuid()
	root := t.TempDir()
	dir := filepath.Join(root, strconv.Itoa(uid))
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if got, ok := privateRunUserDir(root, uid); !ok || got != dir {
		t.Fatalf("private run-user directory: got (%q, %v)", got, ok)
	}
}

// plantPrivateDir creates root/<uid> as the caller's 0700 directory and fails unless it qualifies on its own.
func plantPrivateDir(t *testing.T, root string, uid int) string {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(uid))
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, ok := privateRunUserDir(root, uid); !ok {
		t.Fatal("positive control: a private run-user directory did not qualify")
	}
	return dir
}

// TestPrivateRunUserDir_Refusals: a missing entry, a 0755 directory, a regular file and a symlink to a directory that
// qualifies on its own each fall back to /tmp; each case changes one property of an otherwise private directory.
func TestPrivateRunUserDir_Refusals(t *testing.T) {
	uid := os.Getuid()
	name := strconv.Itoa(uid)
	cases := map[string]func(t *testing.T, root string) error{
		"missing": func(*testing.T, string) error { return nil },
		"mode 0755": func(t *testing.T, root string) error {
			dir := plantPrivateDir(t, root, uid)
			// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission, go_file-permissions_rule-fileperm -- planted wrong mode: the run-user directory must be refused
			return os.Chmod(dir, 0o755) // #nosec G302 -- planted wrong mode for the refusal case
		},
		"regular file": func(_ *testing.T, root string) error {
			return os.WriteFile(filepath.Join(root, name), nil, 0o600)
		},
		"symlink to a private directory": func(t *testing.T, root string) error {
			return os.Symlink(plantPrivateDir(t, t.TempDir(), uid), filepath.Join(root, name))
		},
	}
	for label, plant := range cases {
		t.Run(label, func(t *testing.T) {
			root := t.TempDir()
			if err := plant(t, root); err != nil {
				t.Fatal(err)
			}
			if got, ok := privateRunUserDir(root, uid); ok {
				t.Fatalf("%s qualified as %q", label, got)
			}
		})
	}
}

// TestExecutorRuntimeDir_PrefersRunUser: with a private run-user directory the local root lives there, so a directory
// another user planted at /tmp/praetor-admit-<uid> cannot block local admission.
func TestExecutorRuntimeDir_PrefersRunUser(t *testing.T) {
	uid := os.Getuid()
	root := t.TempDir()
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(filepath.Join(root, strconv.Itoa(uid)), 0o700); err != nil {
		t.Fatal(err)
	}
	prev := localRunUserRoot
	localRunUserRoot = root
	t.Cleanup(func() { localRunUserRoot = prev })
	got, err := executorRuntimeDir(context.Background(), localExecutor)
	want := filepath.Join(root, strconv.Itoa(uid), "praetor-admit")
	if err != nil || got != want {
		t.Fatalf("local root: got (%q, %v), want %q", got, err, want)
	}
	if info, err := os.Stat(want); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("local root not created private: %v %v", info, err)
	}
}
