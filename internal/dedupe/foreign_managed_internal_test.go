// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package dedupe

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// TestManagedTexts_3D: a file below the root is judged by its text. A path that leaves the root, by name or through a link, is never read as
// the engine's, even when the check would accept what is there.
func TestManagedTexts_3D(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	for _, path := range []string{filepath.Join(root, "inside.py"), filepath.Join(outside, "outside.py")} {
		if err := os.WriteFile(path, []byte("text\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	everything := newManagedTexts(root, false, func(string, []byte) (bool, string, error) { return true, "", nil })
	cases := map[string]bool{"inside.py": true, filepath.ToSlash(filepath.Join(outside, "outside.py")): false, "../outside.py": false}
	if err := os.Symlink(filepath.Join(outside, "outside.py"), filepath.Join(root, "linked.py")); err == nil {
		cases["linked.py"] = false
	}
	for rel, want := range cases {
		got, err := everything.holds(DuplicateGroup{Locations: []FileLocation{{Path: rel}}})
		if err != nil || got != want {
			t.Errorf("%s: managed=%v err=%v, want %v", rel, got, err, want)
		}
	}
	if _, err := everything.holds(DuplicateGroup{Locations: []FileLocation{{Path: "absent.py"}}}); err == nil {
		t.Error("an unreadable file inside the repository must end the check")
	}
}

// TestManagedTexts_Negative_EveryLocation: each location of a group is judged, and by its whole path. A third place of the repository's own
// keeps the group, and a file that shares only its base name with a managed one is not managed.
func TestManagedTexts_Negative_EveryLocation(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{"a/gate.py", "b/gate.py", "own/gate.py"} {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), util.SecureDirPerm); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("text\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	managed := newManagedTexts(root, false, func(rel string, _ []byte) (bool, string, error) { return rel != "own/gate.py", "", nil })
	for _, tc := range []struct {
		paths []string
		want  bool
	}{
		{[]string{"a/gate.py", "b/gate.py"}, true},
		{[]string{"a/gate.py", "b/gate.py", "own/gate.py"}, false},
		{[]string{"own/gate.py", "a/gate.py"}, false},
	} {
		var group DuplicateGroup
		for _, rel := range tc.paths {
			group.Locations = append(group.Locations, FileLocation{Path: rel})
		}
		if got, err := managed.holds(group); err != nil || got != tc.want {
			t.Errorf("%v: managed=%v err=%v, want %v", tc.paths, got, err, tc.want)
		}
	}
}

// TestManagedTexts_Negative_AnyOrder: one file of the repository keeps a group a finding wherever it stands, also when it carries a note and
// an engine text follows it.
func TestManagedTexts_Negative_AnyOrder(t *testing.T) {
	root := t.TempDir()
	files := []string{"a.mjs", "m.mjs", "z.mjs"}
	for _, rel := range files {
		if err := os.WriteFile(filepath.Join(root, rel), []byte("text\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, group := range [][]string{{"a.mjs", "z.mjs"}, files} {
		for _, own := range group {
			assertOwnFileKeepsGroup(t, root, group, own)
		}
	}
}

// assertOwnFileKeepsGroup holds a group of the files group to stay a finding when own, which carries a note, is the repository's.
func assertOwnFileKeepsGroup(t *testing.T, root string, group []string, own string) {
	t.Helper()
	managed := newManagedTexts(root, false, func(rel string, _ []byte) (bool, string, error) {
		if rel == own {
			return false, "planted remedy", nil
		}
		return true, "", nil
	})
	var locations []FileLocation
	for _, rel := range group {
		locations = append(locations, FileLocation{Path: rel})
	}
	if got, err := managed.holds(DuplicateGroup{Locations: locations}); err != nil || got {
		t.Errorf("%v with %s of the repository: managed=%v err=%v", group, own, got, err)
	}
}
