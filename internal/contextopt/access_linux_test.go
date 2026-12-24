// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package contextopt

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const keepAccessBefore, keepAccessAfter = "#!/bin/sh\n", "#!/bin/sh\n:\n"

// accessList is a POSIX access list as Linux stores it: the owner, the user with id 65534 with read and execute, the group, the
// mask and others.
var accessList = []byte("\x02\x00\x00\x00" +
	"\x01\x00\x07\x00\xff\xff\xff\xff" + "\x02\x00\x05\x00\xfe\xff\x00\x00" + "\x04\x00\x00\x00\xff\xff\xff\xff" +
	"\x10\x00\x05\x00\xff\xff\xff\xff" + "\x20\x00\x00\x00\xff\xff\xff\xff")

// changeMode sets the permission bits of path.
func changeMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// replaceKeepingAccess publishes over a script with mode 0700 that prepare changed, and returns the directory with the error.
func replaceKeepingAccess(t *testing.T, prepare func(path string)) (string, error) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "script")
	if err := os.WriteFile(path, []byte(keepAccessBefore), 0o600); err != nil {
		t.Fatal(err)
	}
	changeMode(t, path, 0o700)
	prepare(path)
	options := ReplaceOptions{Expected: []byte(keepAccessBefore), Exists: true, Mode: 0o755, VerifiedExecutable: true, KeepAccess: true}
	return root, ReplaceSnapshotIn(t.Context(), root, "script", []byte(keepAccessAfter), options)
}

// otherGroup returns a group of this process that is not its own, or skips.
func otherGroup(t *testing.T) int {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range groups {
		if group != os.Getegid() {
			return group
		}
	}
	t.Skip("this user has one group")
	return 0
}

// wantUntouched checks that the script still holds its first text and that no pending file stands beside it.
func wantUntouched(t *testing.T, root string) {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("want the script alone, got %v", entries)
	}
	if data, err := os.ReadFile(filepath.Join(root, "script")); err != nil || string(data) != keepAccessBefore {
		t.Errorf("the script changed: %q %v", data, err)
	}
}

// A new file with another group or without the old access list would take the script away from somebody. It is given up, and nothing
// is left behind.
func TestReplaceSnapshotIn_Negative_AccessWouldChange(t *testing.T) {
	for name, prepare := range map[string]func(t *testing.T, path string){
		"group": func(t *testing.T, path string) {
			if err := os.Chown(path, -1, otherGroup(t)); err != nil {
				t.Skipf("the group cannot be changed here: %v", err)
			}
		},
		"access list": func(t *testing.T, path string) {
			if err := syscall.Setxattr(path, "system.posix_acl_access", accessList, 0); err != nil {
				t.Skipf("no access lists here: %v", err)
			}
		},
		"access list the folder would give": func(t *testing.T, path string) {
			other := bytes.Replace(accessList, []byte("\xfe\xff\x00\x00"), []byte("\xfd\xff\x00\x00"), 1)
			if err := errors.Join(syscall.Setxattr(path, "system.posix_acl_access", accessList, 0),
				syscall.Setxattr(filepath.Dir(path), "system.posix_acl_default", other, 0)); err != nil {
				t.Skipf("no access lists here: %v", err)
			}
		},
		"hard link": func(t *testing.T, path string) {
			if err := os.Link(path, filepath.Join(t.TempDir(), "other name")); err != nil {
				t.Skipf("no hard links here: %v", err)
			}
		},
		"attribute": func(t *testing.T, path string) {
			if err := syscall.Setxattr(path, "user.praetor", []byte("x"), 0); err != nil {
				t.Skipf("no attributes here: %v", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			root, err := replaceKeepingAccess(t, func(path string) { prepare(t, path) })
			if !errors.Is(err, ErrAccessWouldChange) {
				t.Fatalf("got %v", err)
			}
			wantUntouched(t, root)
		})
	}
}

// Where the new file is as reachable as the old one it takes its place.
func TestReplaceSnapshotIn_Positive_SameAccess(t *testing.T) {
	root, err := replaceKeepingAccess(t, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(root, "script")); err != nil || string(data) != keepAccessAfter {
		t.Errorf("got %q %v", data, err)
	}
}

// A directory that takes no new file is named by ErrStageRefused, and one that refuses later is not: that publish leaves a pending
// file, which its error names.
func TestReplaceSnapshotIn_Boundary_StageRefusedOnlyBeforeStaging(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root passes permission bits")
	}
	open := func(path string) {
		t.Cleanup(func() {
			changeMode(t, filepath.Dir(path), 0o700)
		})
	}
	root, err := replaceKeepingAccess(t, func(path string) {
		open(path)
		changeMode(t, filepath.Dir(path), 0o500)
	})
	if !errors.Is(err, ErrStageRefused) || !strings.Contains(err.Error(), root) {
		t.Errorf("no new file, with the folder named: %v", err)
	}
	wantUntouched(t, root)

	root = t.TempDir()
	path := filepath.Join(root, "script")
	if err := os.WriteFile(path, []byte(keepAccessBefore), 0o600); err != nil {
		t.Fatal(err)
	}
	changeMode(t, path, 0o700)
	open(path)
	options := ReplaceOptions{Expected: []byte(keepAccessBefore), Exists: true, Mode: 0o755, VerifiedExecutable: true, KeepAccess: true}
	ctx := context.WithValue(t.Context(), (*ReplaceOptions)(nil), func(string) {
		changeMode(t, root, 0o500)
	})
	err = ReplaceSnapshotIn(ctx, root, "script", []byte(keepAccessAfter), options)
	if !errors.Is(err, os.ErrPermission) || errors.Is(err, ErrStageRefused) || errors.Is(err, ErrAccessWouldChange) || !strings.Contains(err.Error(), "inspect ") {
		t.Errorf("a rename that was refused: %v", err)
	}
}
