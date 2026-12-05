// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mergecheck

import "testing"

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
	hunk, err := checkFileHunk(t.Context(), "tests/test_required_triggers.py", faePR42Blobs(t, dir))
	if err != nil {
		t.Fatalf("checkFileHunk: %v", err)
	}
	if hunk != nil {
		t.Fatalf("histogram replay: got finding %+v, want none for the correct fae PR 42 merge", hunk)
	}
}

// Mutant: restoring the myers diff turns the same correct merge into a false dropped-hunk finding, so the positive
// case above fails without the fix.
func TestMergeCheck_HistogramReplay_MyersMutantRefuses(t *testing.T) {
	dir := initTestRepo(t)
	saved := mergeFileDiffAlgorithm
	mergeFileDiffAlgorithm = "myers"
	t.Cleanup(func() { mergeFileDiffAlgorithm = saved })
	hunk, err := checkFileHunk(t.Context(), "tests/test_required_triggers.py", faePR42Blobs(t, dir))
	if err != nil {
		t.Fatalf("checkFileHunk: %v", err)
	}
	if hunk == nil {
		t.Fatal("myers mutant: got no finding, want the false dropped-hunk finding the histogram fix removes")
	}
}
