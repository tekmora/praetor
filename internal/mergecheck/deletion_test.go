// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mergecheck

import (
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// Negative: file modified on X, deleted in merge M while present on X -> finding.
// Order: engine-dropped-hunk-gate-20261027.
func TestMergeCheck_P1ModifiedAndMergeDeletes_Finding(t *testing.T) {
	dir := initTestRepo(t)

	writeFile(t, dir, "file_x.txt", "base file x\n")
	testsupport.RunFixtureGit(t, dir,
		[]string{"add", "file_x.txt"},
		[]string{"commit", "-m", "chore: base"},
		[]string{"branch", "-M", "main"},
	)

	// Branch X modifies file_x.txt
	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-x"})
	writeFile(t, dir, "file_x.txt", "file x modified by X\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "file_x.txt"}, []string{"commit", "-m", "feat: X modifies file_x"})

	// Branch Y changes something else
	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-y", "main"})
	writeFile(t, dir, "other.txt", "other file\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "other.txt"}, []string{"commit", "-m", "feat: Y other"})

	// Merge Y into X and delete file_x.txt
	testsupport.RunFixtureGit(t, dir, []string{"checkout", "branch-x"})
	testsupport.RunFixtureGit(t, dir, []string{"merge", "--no-commit", "branch-y"})
	testsupport.RunFixtureGit(t, dir,
		[]string{"rm", "file_x.txt"},
		[]string{"commit", "-m", "merge: deleted file_x"},
	)

	res, err := Check(t.Context(), Options{RepoDir: dir, Range: "main..HEAD"})
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if f.FilePath != "file_x.txt" || !f.Deleted {
		t.Errorf("expected deleted finding for file_x.txt, got %+v", f)
	}
	formatted := FormatFinding(f)
	if !strings.Contains(formatted, "deleted in merge") || !strings.Contains(formatted, "file_x.txt") {
		t.Errorf("unexpected formatted output: %s", formatted)
	}
}

// Positive: both parents deleted the file -> merge passes.
// Order: engine-review-threads-first-20261101.
func TestMergeCheck_BothParentsDeleted_Passes(t *testing.T) {
	dir := initTestRepo(t)

	writeFile(t, dir, "both_gone.txt", "base content\n")
	testsupport.RunFixtureGit(t, dir,
		[]string{"add", "both_gone.txt"},
		[]string{"commit", "-m", "chore: base"},
		[]string{"branch", "-M", "main"},
	)

	testsupport.RunFixtureGit(t, dir,
		[]string{"checkout", "-b", "branch-x"},
		[]string{"rm", "both_gone.txt"},
		[]string{"commit", "-m", "feat: X deletes both_gone"},
		[]string{"checkout", "-b", "branch-y", "main"},
		[]string{"rm", "both_gone.txt"},
		[]string{"commit", "-m", "feat: Y deletes both_gone"},
		[]string{"checkout", "branch-x"},
		[]string{"merge", "--no-edit", "branch-y"},
	)

	res, err := Check(t.Context(), Options{RepoDir: dir, Range: "main..HEAD"})
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if res.MergesCount != 1 {
		t.Fatalf("expected 1 merge, got %d", res.MergesCount)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings when both parents deleted file, got %d: %+v", len(res.Findings), res.Findings)
	}
}

// Negative: only one parent deleted the file and the merge drops the other's content -> refused.
// Order: engine-review-threads-first-20261101.
func TestMergeCheck_OneParentDeletedAndMergeDropsOtherContent_Refused(t *testing.T) {
	dir := initTestRepo(t)

	writeFile(t, dir, "p1_del.txt", "base p1_del\n")
	writeFile(t, dir, "p2_del.txt", "base p2_del\n")
	testsupport.RunFixtureGit(t, dir,
		[]string{"add", "p1_del.txt", "p2_del.txt"},
		[]string{"commit", "-m", "chore: base"},
		[]string{"branch", "-M", "main"},
	)

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-x"})
	testsupport.RunFixtureGit(t, dir, []string{"rm", "p1_del.txt"})
	writeFile(t, dir, "p2_del.txt", "modified by X\n")
	testsupport.RunFixtureGit(t, dir,
		[]string{"add", "p2_del.txt"},
		[]string{"commit", "-m", "feat: X deletes p1_del and modifies p2_del"},
	)

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-y", "main"})
	writeFile(t, dir, "p1_del.txt", "modified by Y\n")
	testsupport.RunFixtureGit(t, dir,
		[]string{"add", "p1_del.txt"},
		[]string{"rm", "p2_del.txt"},
		[]string{"commit", "-m", "feat: Y modifies p1_del and deletes p2_del"},
	)

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "branch-x"})
	runGitAllowConflict(t, dir, "merge", "--no-commit", "branch-y")
	testsupport.RunFixtureGit(t, dir,
		[]string{"rm", "-f", "p1_del.txt", "p2_del.txt"},
		[]string{"commit", "-m", "merge: delete both files dropping modified content"},
	)

	res, err := Check(t.Context(), Options{RepoDir: dir, Range: "main..HEAD"})
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("expected 2 findings (both one-parent deletions dropping content), got %d: %+v", len(res.Findings), res.Findings)
	}
	if !res.Findings[0].Deleted || !res.Findings[1].Deleted {
		t.Fatalf("expected deleted findings, got %+v", res.Findings)
	}
	assertDroppedParentFinding(t, res.Findings, "p1_del.txt", "dropped second-parent changes (deleted in merge;")
	assertDroppedParentFinding(t, res.Findings, "p2_del.txt", "dropped first-parent changes (deleted in merge;")
}

// assertDroppedParentFinding asserts that findings contain a finding for path with expected text.
func assertDroppedParentFinding(t *testing.T, findings []Finding, path, expected string) {
	t.Helper()
	for _, f := range findings {
		if f.FilePath == path {
			msg := FormatFinding(f)
			if !strings.Contains(msg, expected) {
				t.Errorf("expected %s to contain %q, got %q", path, expected, msg)
			}
			return
		}
	}
	t.Fatalf("missing finding for %s", path)
}

// setupOneParentDeleteKeepRepo builds an uncommitted merge where deleteParent deleted keep.txt from base and the merge keeps it.
func setupOneParentDeleteKeepRepo(t *testing.T, deleteParent int, modifyOther bool) (string, string, string) {
	t.Helper()
	dir := initTestRepo(t)
	writeFile(t, dir, "keep.txt", "base keep\n")
	writeFile(t, dir, "p1_note.txt", "base p1\n")
	writeFile(t, dir, "p2_note.txt", "base p2\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "."}, []string{"commit", "-m", "chore: base"}, []string{"branch", "-M", "main"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-x"})
	applyBranchDeleteOrModify(t, dir, deleteParent == 1, modifyOther, "p1_note.txt", "p1 modified keep\n")
	p1SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-y", "main"})
	applyBranchDeleteOrModify(t, dir, deleteParent == 2, modifyOther, "p2_note.txt", "p2 modified keep\n")
	p2SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "branch-x"})
	runGitAllowConflict(t, dir, "merge", "--no-commit", "branch-y")
	keepRef := p1SHA
	if deleteParent == 1 {
		keepRef = p2SHA
	}
	testsupport.RunFixtureGit(t, dir, []string{"checkout", keepRef, "--", "keep.txt"}, []string{"add", "keep.txt"})
	return dir, p1SHA, p2SHA
}

// applyBranchDeleteOrModify either deletes keep.txt or edits keep.txt / noteFile and commits the branch change.
func applyBranchDeleteOrModify(t *testing.T, dir string, deleteKeep, modifyKeep bool, noteFile, keepBody string) {
	t.Helper()
	if deleteKeep {
		writeFile(t, dir, noteFile, "updated "+noteFile+"\n")
		testsupport.RunFixtureGit(t, dir, []string{"rm", "keep.txt"}, []string{"add", noteFile}, []string{"commit", "-m", "feat: delete keep"})
		return
	}
	if modifyKeep {
		writeFile(t, dir, "keep.txt", keepBody)
		testsupport.RunFixtureGit(t, dir, []string{"add", "keep.txt"}, []string{"commit", "-m", "feat: modify keep"})
		return
	}
	writeFile(t, dir, noteFile, "updated "+noteFile+"\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", noteFile}, []string{"commit", "-m", "feat: touch note"})
}

// assertKeptDeletedParentFinding verifies staged and range modes report a non-Deleted finding for a kept deleted base file.
func assertKeptDeletedParentFinding(t *testing.T, dir, path, p1SHA, p2SHA string, wantParent int, wantText string) {
	t.Helper()
	stagedRes, err := Check(t.Context(), Options{RepoDir: dir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check failed: %v", err)
	}
	assertSingleParentFinding(t, stagedRes, path, p1SHA, p2SHA, wantParent, wantText)
	if stagedRes.Findings[0].Deleted || strings.Contains(FormatFinding(stagedRes.Findings[0]), "deleted in merge") {
		t.Fatalf("kept file finding must not report deleted in merge: %+v", stagedRes.Findings[0])
	}

	testsupport.RunFixtureGit(t, dir, []string{"commit", "-m", "merge: keep base file deleted by parent"})
	mergeSHA := gitRevParse(t, dir, "HEAD")
	rangeRes, err := Check(t.Context(), Options{RepoDir: dir, Range: "main..HEAD"})
	if err != nil {
		t.Fatalf("range Check failed: %v", err)
	}
	assertSingleParentFinding(t, rangeRes, path, p1SHA, p2SHA, wantParent, wantText)
	assertFindingMatch(t, rangeRes.Findings[0], path, mergeSHA, p1SHA, p2SHA)
	if rangeRes.Findings[0].Deleted {
		t.Fatalf("range kept file finding must have Deleted=false: %+v", rangeRes.Findings[0])
	}
}

// Negative: second parent deletes a base file while merge keeps first-parent or base version -> DroppedParent 2.
func TestMergeCheck_SecondParentDeletesBaseFile_MergeKeeps_DroppedParent2(t *testing.T) {
	for _, tc := range []struct {
		name        string
		modifyOther bool
	}{
		{name: "merge-keeps-modified-p1", modifyOther: true},
		{name: "merge-keeps-untouched-base", modifyOther: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, p1, p2 := setupOneParentDeleteKeepRepo(t, 2, tc.modifyOther)
			assertKeptDeletedParentFinding(t, dir, "keep.txt", p1, p2, 2, "dropped second-parent changes")
		})
	}
}

// Negative: first parent deletes a base file while merge keeps second-parent or base version -> DroppedParent 1.
func TestMergeCheck_FirstParentDeletesBaseFile_MergeKeeps_DroppedParent1(t *testing.T) {
	for _, tc := range []struct {
		name        string
		modifyOther bool
	}{
		{name: "merge-keeps-modified-p2", modifyOther: true},
		{name: "merge-keeps-untouched-base", modifyOther: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, p1, p2 := setupOneParentDeleteKeepRepo(t, 1, tc.modifyOther)
			assertKeptDeletedParentFinding(t, dir, "keep.txt", p1, p2, 1, "dropped first-parent changes")
		})
	}
}

// Negative and Boundary: both parents delete a base file while merge resurrects and keeps it -> reports both parents.
func TestMergeCheck_BothParentsDeleteBaseFile_MergeKeeps_ReportsBothParents(t *testing.T) {
	dir := initTestRepo(t)
	writeFile(t, dir, "both_del.txt", "base content\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "both_del.txt"}, []string{"commit", "-m", "chore: base"}, []string{"branch", "-M", "main"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-x"}, []string{"rm", "both_del.txt"})
	writeFile(t, dir, "x.txt", "x\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "x.txt"}, []string{"commit", "-m", "feat: X deletes both_del"})
	p1SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-y", "main"}, []string{"rm", "both_del.txt"})
	writeFile(t, dir, "y.txt", "y\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "y.txt"}, []string{"commit", "-m", "feat: Y deletes both_del"})
	p2SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir,
		[]string{"checkout", "branch-x"},
		[]string{"merge", "--no-commit", "branch-y"},
		[]string{"checkout", "main", "--", "both_del.txt"},
		[]string{"add", "both_del.txt"},
	)
	stagedTreeSHA := strings.TrimSpace(testsupport.RunFixtureGit(t, dir, []string{"write-tree"}))
	stagedRes, err := Check(t.Context(), Options{RepoDir: dir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check failed: %v", err)
	}
	assertBothParentsKeptFindings(t, stagedRes, "both_del.txt", stagedTreeSHA, p1SHA, p2SHA)
	if fault := bothParentsKeptFindingsFault(stagedRes, "both_del.txt", p1SHA, p1SHA, p2SHA); fault == "" {
		t.Fatal("planted wrong MergeSHA unexpectedly passed bothParentsKeptFindingsFault")
	}

	testsupport.RunFixtureGit(t, dir, []string{"commit", "-m", "merge: resurrect both_del"})
	mergeSHA := gitRevParse(t, dir, "HEAD")
	rangeRes, err := Check(t.Context(), Options{RepoDir: dir, Range: "main..HEAD"})
	if err != nil {
		t.Fatalf("range Check failed: %v", err)
	}
	assertBothParentsKeptFindings(t, rangeRes, "both_del.txt", mergeSHA, p1SHA, p2SHA)
}

// assertBothParentsKeptFindings verifies two non-Deleted findings naming wantMergeSHA, DroppedParent 1, and DroppedParent 2.
func assertBothParentsKeptFindings(t *testing.T, res *Result, path, wantMergeSHA, p1SHA, p2SHA string) {
	t.Helper()
	if fault := bothParentsKeptFindingsFault(res, path, wantMergeSHA, p1SHA, p2SHA); fault != "" {
		t.Fatal(fault)
	}
}

// bothParentsKeptFindingsFault returns an empty string when res holds both parents' kept-file findings for wantMergeSHA, or a diagnostic fault.
func bothParentsKeptFindingsFault(res *Result, path, wantMergeSHA, p1SHA, p2SHA string) string {
	if res.MergesCount != 1 || len(res.Findings) != 2 {
		return "expected 1 merge and 2 findings naming both parents"
	}
	for i, wantParent := range []int{1, 2} {
		f := res.Findings[i]
		want := Finding{MergeSHA: wantMergeSHA, FilePath: path, Parent1: p1SHA, Parent2: p2SHA, DroppedParent: wantParent}
		if f != want {
			return "finding mismatch: got " + FormatFinding(f) + ", want merge " + shortSHA(wantMergeSHA)
		}
	}
	if !strings.Contains(FormatFinding(res.Findings[0]), "dropped first-parent changes") ||
		!strings.Contains(FormatFinding(res.Findings[1]), "dropped second-parent changes") {
		return "unexpected formatted findings"
	}
	return ""
}

// Positive: files absent from base and added by only one parent produce no finding when kept in merge.
func TestMergeCheck_OneParentAddsFile_NoFinding(t *testing.T) {
	dir := initTestRepo(t)
	writeFile(t, dir, "shared.txt", "base\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "shared.txt"}, []string{"commit", "-m", "chore: base"}, []string{"branch", "-M", "main"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-x"})
	writeFile(t, dir, "added_by_p1.txt", "new in p1\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "added_by_p1.txt"}, []string{"commit", "-m", "feat: P1 add"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-y", "main"})
	writeFile(t, dir, "added_by_p2.txt", "new in p2\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "added_by_p2.txt"}, []string{"commit", "-m", "feat: P2 add"})

	testsupport.RunFixtureGit(t, dir,
		[]string{"checkout", "branch-x"},
		[]string{"merge", "--no-commit", "branch-y"},
	)
	assertCleanStagedAndCommittedMerge(t, dir)
}

// Boundary: okM=false (deleted in merge) verdicts remain unchanged across modified, added, and clean-delete cases.
func TestMergeCheck_DeletedInMerge_VerdictsUnchanged(t *testing.T) {
	dir := initTestRepo(t)
	blobBase := writeTestBlob(t, dir, "base\n")
	blobP1 := writeTestBlob(t, dir, "p1\n")
	blobP2 := writeTestBlob(t, dir, "p2\n")
	tf := trackedSinglePath("gone.txt", true, true)

	for _, tc := range []struct {
		name       string
		p1, p2, b  string
		wantFound  bool
		wantParent int
		wantText   string
	}{
		{"both-modified-deleted-in-merge", blobP1, blobP2, blobBase, true, 0, "dropped either-parent changes (deleted in merge;"},
		{"p1-added-deleted-in-merge", blobP1, "", "", true, 1, "dropped first-parent changes (deleted in merge;"},
		{"p2-added-deleted-in-merge", "", blobP2, "", true, 2, "dropped second-parent changes (deleted in merge;"},
		{"p2-deleted-p1-untouched", blobBase, "", blobBase, false, 0, ""},
		{"both-deleted-absent-in-merge", "", "", blobBase, false, 0, ""},
	} {
		blobs := buildTestCommitBlobs(dir, "gone.txt", "", tc.p1, tc.p2, tc.b)
		got, err := checkFileHunks(t.Context(), tf, blobs)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		assertDeletedInMergeCase(t, tc.name, got, tc.wantFound, tc.wantParent, tc.wantText)
	}
}

// assertDeletedInMergeCase checks one okM=false verdict against expected presence, parent, and message text.
func assertDeletedInMergeCase(t *testing.T, name string, got []Finding, wantFound bool, wantParent int, wantText string) {
	t.Helper()
	if !wantFound {
		if len(got) != 0 {
			t.Fatalf("%s: expected 0 findings, got %+v", name, got)
		}
		return
	}
	if len(got) != 1 || !got[0].Deleted || got[0].DroppedParent != wantParent || !strings.Contains(FormatFinding(got[0]), wantText) {
		t.Fatalf("%s: got %+v (%q), want Deleted=true DroppedParent=%d %q", name, got, FormatFinding(got[0]), wantParent, wantText)
	}
}
