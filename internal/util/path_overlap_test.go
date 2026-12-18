// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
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

// extendedLengthSpelling is the Windows spelling of a folder under another volume name:
// \\?\C:\x names the folder C:\x, and filepath.VolumeName reads `\\?\C:` and `C:` as two
// volumes. A UNC path \\server\share\x (a TEMP on a network share) is spelled
// \\?\UNC\server\share\x, never \\?\\\server\share\x, which names no folder. A path that is
// already extended is returned as it is. A SUBST drive or a mapped network drive is the same
// case, but needs a host that can make one; this spelling needs only the folder, and is a pure
// string function, so every host can run it.
func extendedLengthSpelling(path string) string {
	switch {
	case strings.HasPrefix(path, `\\?\`):
		return path
	case strings.HasPrefix(path, `\\`):
		return `\\?\UNC\` + strings.TrimPrefix(path, `\\`)
	default:
		return `\\?\` + path
	}
}

// Boundary: the extended-length spelling of a drive path, a UNC path and a path already in that
// spelling, each as a string on any host: the drive path takes the prefix, the UNC path keeps
// its server and share under \\?\UNC\ (not a doubled backslash after the prefix), and an
// extended path, drive or UNC, is returned unchanged, so spelling twice is spelling once.
func TestExtendedLengthSpelling_Boundary_DriveUncAndExtendedPaths(t *testing.T) {
	for name, tc := range map[string]struct{ path, want string }{
		"drive path":          {`C:\Users\user\Temp\run`, `\\?\C:\Users\user\Temp\run`},
		"drive root":          {`C:\`, `\\?\C:\`},
		"UNC path":            {`\\server\share\Temp\run`, `\\?\UNC\server\share\Temp\run`},
		"UNC share only":      {`\\server\share`, `\\?\UNC\server\share`},
		"extended drive path": {`\\?\C:\Users\user\Temp\run`, `\\?\C:\Users\user\Temp\run`},
		"extended UNC path":   {`\\?\UNC\server\share\Temp\run`, `\\?\UNC\server\share\Temp\run`},
	} {
		if got := extendedLengthSpelling(tc.path); got != tc.want {
			t.Errorf("%s: extendedLengthSpelling(%q) = %q; want %q", name, tc.path, got, tc.want)
		}
		if again := extendedLengthSpelling(extendedLengthSpelling(tc.path)); again != tc.want {
			t.Errorf("%s: spelling twice gave %q; want %q", name, again, tc.want)
		}
	}
}

// volumeAware wraps same and counts the questions it was asked about two paths whose volume
// names differ: the proof that the file system's identity, and not the volume name, decided.
func volumeAware(same SameFileFunc, crossVolume *int) SameFileFunc {
	return func(ctx context.Context, first, second string) (bool, error) {
		if !strings.EqualFold(filepath.VolumeName(first), filepath.VolumeName(second)) {
			*crossVolume++
		}
		return same(ctx, first, second)
	}
}

// Positive (Windows): a different volume name is no proof of separation. The absent settings
// file, its folder and the paths below it, named through the extended-length spelling of the
// same volume, overlap the settings file in either argument order, and the file system's
// identity was asked across the two volume names. A new folder beside the settings file stays
// disjoint through the same spelling, so the volume name does not turn into an answer of its
// own. Other hosts have no volume names, so the case is skipped with that reason.
func TestOverlapsOnDisk_Positive_AnotherVolumeNameIsNoProofOfSeparation(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skipf("volume names exist on Windows only (host %s): the extended-length spelling of a folder is its hermetic second volume name", runtime.GOOS)
	}
	root, settings := overlapTree(t)
	claude := filepath.Join(root, "home", ".claude")
	if filepath.VolumeName(extendedLengthSpelling(settings)) == filepath.VolumeName(settings) {
		t.Fatalf("%q and its extended-length spelling share a volume name; the case needs two", settings)
	}
	crossVolume := 0
	same := volumeAware(SameFile, &crossVolume)
	for name, tc := range map[string]struct {
		other string
		want  bool
	}{
		"the absent settings file":         {extendedLengthSpelling(settings), true},
		"a path below the settings file":   {extendedLengthSpelling(filepath.Join(settings, "plan")), true},
		"the settings folder":              {extendedLengthSpelling(claude), true},
		"a new folder beside the settings": {extendedLengthSpelling(filepath.Join(claude, "plan")), false},
	} {
		for _, pair := range [...][2]string{{settings, tc.other}, {tc.other, settings}} {
			if got, err := OverlapsOnDisk(t.Context(), pair[0], pair[1], same); err != nil || got != tc.want {
				t.Errorf("%s: OverlapsOnDisk(%q, %q) = %v, %v; want %v", name, pair[0], pair[1], got, err, tc.want)
			}
		}
	}
	if crossVolume == 0 {
		t.Error("the file identity was never asked across the two volume names")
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
