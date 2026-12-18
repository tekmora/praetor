// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mountedAs is a file identity for folders a host cannot alias on demand: each key of mounts
// is a path whose folder is, for the file system, the folder at its value (a bind mount), so
// the key and everything below it are read as the value and below it. Every other path is
// compared by SameFile.
func mountedAs(mounts map[string]string) SameFileFunc {
	canonical := func(path string) string {
		for from, to := range mounts {
			if path == from || strings.HasPrefix(path, from+string(filepath.Separator)) {
				return to + strings.TrimPrefix(path, from)
			}
		}
		return path
	}
	return func(ctx context.Context, first, second string) (bool, error) {
		return SameFile(ctx, canonical(first), canonical(second))
	}
}

// overlapTree makes root/home/.claude and root/mount/.claude, two real folders, and returns the
// root and the settings file that is absent in the first.
func overlapTree(t *testing.T) (root, settings string) {
	t.Helper()
	root = t.TempDir()
	for _, dir := range [...]string{"home/.claude", "mount/.claude"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(dir)), SecureDirPerm); err != nil {
			t.Fatal(err)
		}
	}
	return root, filepath.Join(root, "home", ".claude", "settings.json")
}

// Positive: the overlaps a spelling compare cannot see. A folder reached through a bind mount
// is the folder, so an absent settings file named through the mount, the folder that holds the
// settings folder named through the mount, and a case-variant of the absent settings name are
// all one location or one holding the other, in either argument order.
func TestOverlapsOnDisk_Positive_OneLocationUnderAnotherSpelling(t *testing.T) {
	root, settings := overlapTree(t)
	same := mountedAs(map[string]string{filepath.Join(root, "mount"): filepath.Join(root, "home")})
	claude := filepath.Join(root, "home", ".claude")
	for name, tc := range map[string]struct {
		first, second string
		same          SameFileFunc
	}{
		"absent settings file through a mount": {settings, filepath.Join(root, "mount", ".claude", "settings.json"), same},
		"path below the absent settings file":  {settings, filepath.Join(root, "mount", ".claude", "settings.json", "plan"), same},
		"the settings folder through a mount":  {settings, filepath.Join(root, "mount", ".claude"), same},
		"the home through a mount":             {settings, filepath.Join(root, "mount"), same},
		"case variant of the absent leaf":      {settings, filepath.Join(claude, "SETTINGS.JSON"), SameFile},
		"case variant folder below the leaf":   {settings, filepath.Join(claude, "Settings.Json", "plan"), SameFile},
		"the settings file itself":             {settings, settings, SameFile},
		"the settings folder":                  {settings, claude, SameFile},
	} {
		for _, pair := range [...][2]string{{tc.first, tc.second}, {tc.second, tc.first}} {
			if got, err := OverlapsOnDisk(t.Context(), pair[0], pair[1], tc.same); err != nil || !got {
				t.Errorf("%s: OverlapsOnDisk(%q, %q) = %v, %v; want true", name, pair[0], pair[1], got, err)
			}
		}
	}
}

// Negative: locations that only look related are disjoint. A new folder beside the settings
// file, below it in the same folder, through a mount or not, a sibling folder, and a mounted
// folder next to the settings folder hold nothing of each other.
func TestOverlapsOnDisk_Negative_NearbyLocationsAreDisjoint(t *testing.T) {
	root, settings := overlapTree(t)
	same := mountedAs(map[string]string{filepath.Join(root, "mount"): filepath.Join(root, "home")})
	for name, other := range map[string]string{
		"new folder beside the settings file":      filepath.Join(root, "home", ".claude", "plan"),
		"new folder through a mount":               filepath.Join(root, "mount", ".claude", "plan"),
		"new folder below the home":                filepath.Join(root, "home", "plan", "run"),
		"sibling folder of the home":               filepath.Join(root, "elsewhere", "plan"),
		"name that only starts like the leaf":      filepath.Join(root, "home", ".claude", "settings.json.d"),
		"mounted name that only starts like it":    filepath.Join(root, "mount", ".claude", "settings.jsonx", "plan"),
		"the other folder of the same mount point": filepath.Join(root, "mount", "other"),
	} {
		if got, err := OverlapsOnDisk(t.Context(), settings, other, same); err != nil || got {
			t.Errorf("%s: OverlapsOnDisk = %v, %v; want false", name, got, err)
		}
	}
}

// Boundary: paths that cannot be related are disjoint, as contextopt.Overlaps reads them; a
// missing identity function, an ended context and an identity failure other than a missing
// path are errors, never a disjoint answer.
func TestOverlapsOnDisk_Boundary_UnrelatablePathsAndFailures(t *testing.T) {
	_, settings := overlapTree(t)
	if got, err := OverlapsOnDisk(t.Context(), settings, "relative/plan", SameFile); err != nil || got {
		t.Errorf("relative path: OverlapsOnDisk = %v, %v; want false, nil", got, err)
	}
	if got, err := OverlapsOnDisk(t.Context(), settings, settings, nil); err == nil || got {
		t.Errorf("nil identity: OverlapsOnDisk = %v, %v; want an error", got, err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := OverlapsOnDisk(ended, settings, settings, SameFile); err == nil || got {
		t.Errorf("ended context: OverlapsOnDisk = %v, %v; want an error", got, err)
	}
	failed := func(context.Context, string, string) (bool, error) { return false, errors.New("permission denied") }
	other := filepath.Join(filepath.Dir(filepath.Dir(settings)), "plan")
	if got, err := OverlapsOnDisk(t.Context(), settings, other, failed); err == nil || got {
		t.Errorf("failed identity: OverlapsOnDisk = %v, %v; want an error", got, err)
	}
}
