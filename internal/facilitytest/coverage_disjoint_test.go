// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package facilitytest

import (
	"os"
	"path/filepath"
	"testing"
)

// TestStitchProfiles checks that stitching keeps zero-count ordinary blocks and succeeds
// without an ordinary profile, and that overlap or a missing sandbox fails and leaves the
// old output unchanged.
func TestStitchProfiles(t *testing.T) {
	const h = "mode: atomic\n"
	const root = "github.com/cordanaLLM/praetor/internal/"
	const repair = root + "repairrun/run.go:1.2,3.4 1 2\n"
	const sandbox = root + "sandbox/run.go:1.2,3.4 1 1\n"
	const zero = root + "notests/file.go:1.2,3.4 1 0\n"
	for _, tc := range []struct {
		name, target, ordinary, want string
		fail                         bool
	}{
		{"retains zero", h + repair + sandbox, h + zero, h + repair + sandbox + zero, false},
		{"overlap", h + repair + sandbox, h + repair, "old\n", true},
		{"missing sandbox", h + repair, "", "old\n", true},
		{"header only", h + repair + sandbox, h, h + repair + sandbox, false},
		{"no ordinary path", h + repair + sandbox, "", h + repair + sandbox, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runStitchProfilesCase(t, tc.target, tc.ordinary, tc.want, tc.fail)
		})
	}
}

// writeStitchProfileFile writes text to a file named name in dir and returns its path,
// failing the test on error.
func writeStitchProfileFile(t *testing.T, dir, name, text string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

// runStitchProfilesCase runs stitchProfiles on temporary profiles and checks whether it
// errored as expected and that the output file holds the wanted content.
func runStitchProfilesCase(t *testing.T, target, ordinaryText, want string, fail bool) {
	t.Helper()
	dir := t.TempDir()
	out, targetPath := writeStitchProfileFile(t, dir, "out", "old\n"), writeStitchProfileFile(t, dir, "target", target)
	var ordinary string
	if ordinaryText != "" {
		ordinary = writeStitchProfileFile(t, dir, "ordinary", ordinaryText)
	}
	if err := stitchProfiles(out, targetPath, ordinary); (err != nil) != fail {
		t.Fatalf("unexpected error result: %v", err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
