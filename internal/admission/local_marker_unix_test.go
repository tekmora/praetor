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
	"runtime"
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

// TestRunUserDir_PresentOrAbsent: the caller's own 0700 directory is a root and an absent entry is none (positive and
// boundary cases).
func TestRunUserDir_PresentOrAbsent(t *testing.T) {
	uid := os.Getuid()
	root := t.TempDir()
	if _, present, err := runUserDir(root, uid); present || err != nil {
		t.Fatalf("absent run-user directory: got (%v, %v), want no root and no error", present, err)
	}
	dir := plantPrivateDir(t, root, uid)
	if got, present, err := runUserDir(root, uid); !present || err != nil || got != dir {
		t.Fatalf("private run-user directory: got (%q, %v, %v)", got, present, err)
	}
}

// plantPrivateDir creates root/<uid> as the caller's 0700 directory and fails unless it is a root on its own.
func plantPrivateDir(t *testing.T, root string, uid int) string {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(uid))
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, present, err := runUserDir(root, uid); !present || err != nil {
		t.Fatalf("positive control: a private run-user directory is no root: %v", err)
	}
	return dir
}

// TestRunUserDir_FailsClosed: a 0755 directory, a regular file, a link to a private directory and an unreadable parent
// each refuse instead of dropping the root, since only root can create the entry and it may hold live leases.
func TestRunUserDir_FailsClosed(t *testing.T) {
	uid := os.Getuid()
	name := strconv.Itoa(uid)
	cases := map[string]func(t *testing.T, root string) error{
		"mode 0755": func(t *testing.T, root string) error {
			dir := plantPrivateDir(t, root, uid)
			// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission, go_file-permissions_rule-fileperm -- planted wrong mode: the run-user directory must be refused
			return os.Chmod(dir, 0o755) // #nosec G302 -- planted wrong mode for the refusal case
		},
		"regular file": func(_ *testing.T, root string) error {
			return os.WriteFile(filepath.Join(root, name), nil, 0o600)
		},
		"link to a private directory": func(t *testing.T, root string) error {
			return os.Symlink(plantPrivateDir(t, t.TempDir(), uid), filepath.Join(root, name))
		},
		"unreadable parent": func(t *testing.T, root string) error {
			plantPrivateDir(t, root, uid)
			t.Cleanup(func() {
				// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission, go_file-permissions_rule-fileperm -- restore the fixture parent so the test cleanup can remove it
				if err := os.Chmod(root, 0o700); err != nil { // #nosec G302 -- restores the fixture directory mode
					t.Error(err)
				}
			})
			// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission, go_file-permissions_rule-fileperm -- planted unreadable parent: the lookup must refuse, not report the root absent
			return os.Chmod(root, 0) // #nosec G302 -- planted unreadable parent for the refusal case
		},
	}
	for label, plant := range cases {
		t.Run(label, func(t *testing.T) {
			if label == "unreadable parent" && os.Geteuid() == 0 {
				t.Skip("root reads a 0000 directory")
			}
			root := t.TempDir()
			if err := plant(t, root); err != nil {
				t.Fatal(err)
			}
			if got, present, err := runUserDir(root, uid); err == nil {
				t.Fatalf("%s: got (%q, %v), want a refusal", label, got, present)
			}
		})
	}
}

// TestInheritedLocalLease_OwnerExited: a marker naming a process that has exited is no inherited lease, not an error.
func TestInheritedLocalLease_OwnerExited(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local admission requires Linux")
	}
	if live, err := InheritedLocalLease(context.Background(), "999999990"); live || err != nil {
		t.Fatalf("exited owner: got (%v, %v), want (false, nil)", live, err)
	}
}
