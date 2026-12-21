// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mergecheck

import (
	"errors"
	"strings"
	"testing"
)

// faePR42Blobs is the smallest form of the four blobs (merge, first parent, second parent, merge base) of
// tests/test_required_triggers.py in a correct main merge into lusoris/fae PR 42, reduced line by line while the
// myers replay still refused it and the histogram replay still passed (order engine-merge-check-histogram-20261205).
func faePR42Blobs(t *testing.T, dir string) *commitBlobs {
	t.Helper()
	m := writeTestBlob(t, dir, "\"\"\"\n\"\"\"\n\n")
	p1 := writeTestBlob(t, dir, "\"\"\"\n    return None\n\n")
	p2 := writeTestBlob(t, dir, "\"\"\"\n\n\"\"\"\n\nclass RequiredTriggerTest(unittest.TestCase):\n")
	base := writeTestBlob(t, dir, "\n\"\"\"\n\n")
	return buildTestCommitBlobs(dir, "tests/test_required_triggers.py", m, p1, p2, base)
}

// Positive: the histogram replay accepts the correct fae PR 42 merge (no finding).
func TestMergeCheck_HistogramReplay_FaePR42Clean(t *testing.T) {
	dir := initTestRepo(t)
	tf := trackedSinglePath("tests/test_required_triggers.py", true, false)
	hunks, err := checkFileHunks(t.Context(), tf, faePR42Blobs(t, dir))
	if err != nil {
		t.Fatalf("checkFileHunks: %v", err)
	}
	if len(hunks) != 0 {
		t.Fatalf("histogram replay: got findings %+v, want none for the correct fae PR 42 merge", hunks)
	}
}

// Mutant: restoring the myers diff turns the same correct merge into a false dropped-hunk finding, so the positive
// case above fails without the fix.
func TestMergeCheck_HistogramReplay_MyersMutantRefuses(t *testing.T) {
	dir := initTestRepo(t)
	saved := mergeFileDiffAlgorithm
	mergeFileDiffAlgorithm = "myers"
	t.Cleanup(func() { mergeFileDiffAlgorithm = saved })
	tf := trackedSinglePath("tests/test_required_triggers.py", true, false)
	hunks, err := checkFileHunks(t.Context(), tf, faePR42Blobs(t, dir))
	if err != nil {
		t.Fatalf("checkFileHunks: %v", err)
	}
	if len(hunks) == 0 {
		t.Fatal("myers mutant: got no finding, want the false dropped-hunk finding the histogram fix removes")
	}
}

// mergeFileFailure: a git older than 2.44 fails by name (positive); another failure keeps git's message and is not
// read as binary (negative); a binary refusal reads as binary and an unknown option other than --diff-algorithm is
// a plain failure (boundary).
func TestMergeCheck_MergeFileFailure_3D(t *testing.T) {
	runErr := errors.New("exit status 129")
	old := []byte("error: unknown option `diff-algorithm=histogram'\nusage: git merge-file [<options>] [-L <name1> [-L <orig> [-L <name2>]]] <file1> <orig-file> <file2>\n")
	cases := []struct {
		name    string
		stderr  []byte
		wantBin bool
		wantErr string
	}{
		{name: "git older than 2.44", stderr: old, wantErr: "merge-check needs git 2.44 or later"},
		{name: "other failure", stderr: []byte("fatal: could not open 'base'"), wantErr: "git merge-file: exit status 129"},
		{name: "binary refusal", stderr: []byte("error: Cannot merge binary files: current (base vs other)"), wantBin: true},
		{name: "other unknown option", stderr: []byte("error: unknown option `zdiff4'"), wantErr: "git merge-file: exit status 129"},
	}
	for _, tc := range cases {
		merged, isBin, err := mergeFileFailure(runErr, tc.stderr)
		if merged != nil || isBin != tc.wantBin {
			t.Fatalf("%s: merged %q, binary %v, want nil and %v", tc.name, merged, isBin, tc.wantBin)
		}
		if tc.wantErr == "" {
			if err != nil {
				t.Fatalf("%s: unexpected error %v", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !errors.Is(err, runErr) {
			t.Fatalf("%s: error %v, want it to contain %q and wrap the run error", tc.name, err, tc.wantErr)
		}
	}
}
