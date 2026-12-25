// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package facilitytest

import (
	"os"
	"path/filepath"
	"testing"
)

// Positive: the counts of one block are summed and every block of every input is kept. Negative:
// a missing input, one without blocks, one of another mode and no input at all leave no output.
// Boundary: a single profile comes out with the same blocks.
func TestMergeProfiles(t *testing.T) {
	const one = "mode: atomic\nm/p/a.go:1.1,2.2 1 3\nm/p/a.go:3.1,4.2 2 0\n"
	const two = "mode: atomic\nm/p/a.go:1.1,2.2 1 4\nm/q/b.go:1.1,2.2 5 1\n"
	for _, tc := range []struct {
		name   string
		inputs []string
		want   string
	}{
		{"positive shared and own blocks", []string{one, two},
			"mode: atomic\nm/p/a.go:1.1,2.2 1 7\nm/p/a.go:3.1,4.2 2 0\nm/q/b.go:1.1,2.2 5 1\n"},
		{"boundary one profile", []string{one}, one},
		{"negative no input", nil, ""},
		{"negative missing input", []string{one, "absent"}, ""},
		{"negative no blocks", []string{one, "mode: atomic\n"}, ""},
		{"negative set mode", []string{one, "mode: set\nm/p/a.go:1.1,2.2 1 1\n"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			out := filepath.Join(dir, "merged.out")
			err := MergeProfiles(out, writeProfiles(t, dir, tc.inputs))
			requireMerge(t, out, tc.want, err)
		})
	}
}

// writeProfiles writes each body as a profile in dir and returns the paths; the body "absent"
// names a path without a file.
func writeProfiles(t *testing.T, dir string, bodies []string) []string {
	t.Helper()
	paths := make([]string, len(bodies))
	for i, body := range bodies {
		paths[i] = filepath.Join(dir, string(rune('a'+i))+".out")
		if body == "absent" {
			continue
		}
		if err := os.WriteFile(paths[i], []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return paths
}

// requireMerge fails unless the merge wrote want to out, or, with an empty want, refused and wrote
// nothing.
func requireMerge(t *testing.T, out, want string, err error) {
	t.Helper()
	got, readErr := os.ReadFile(out)
	if want == "" {
		if err == nil || readErr == nil {
			t.Fatalf("MergeProfiles = %v with output %q; want a refusal and no output", err, got)
		}
		return
	}
	if err != nil || string(got) != want {
		t.Fatalf("MergeProfiles = %v, %q; want %q", err, got, want)
	}
}
