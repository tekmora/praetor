// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mergecheck

import (
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// conflictFixture records commit hashes of a two-branch conflict fixture.
type conflictFixture struct {
	dir   string
	p1SHA string
	p2SHA string
}

// setupTwoSidedConflict creates main with alpha.txt, branch-x modifying lines 2 and 6,
// and branch-y modifying lines 2 and 10, then starts an uncommitted merge of branch-y into branch-x.
func setupTwoSidedConflict(t *testing.T, gitattributes string) conflictFixture {
	t.Helper()
	dir := initTestRepo(t)
	writeFile(t, dir, "alpha.txt", "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n")
	if gitattributes != "" {
		writeFile(t, dir, ".gitattributes", gitattributes)
	}
	testsupport.RunFixtureGit(t, dir,
		[]string{"add", "."},
		[]string{"commit", "-m", "chore: base"},
		[]string{"branch", "-M", "main"},
	)

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-x"})
	writeFile(t, dir, "alpha.txt", "1\n2 P1\n3\n4\n5\n6 P1\n7\n8\n9\n10\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "alpha.txt"}, []string{"commit", "-m", "feat: P1 edits 2 and 6"})
	p1SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-y", "main"})
	writeFile(t, dir, "alpha.txt", "1\n2 P2\n3\n4\n5\n6\n7\n8\n9\n10 P2\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "alpha.txt"}, []string{"commit", "-m", "feat: P2 edits 2 and 10"})
	p2SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "branch-x"})
	runGitAllowConflict(t, dir, "merge", "--no-commit", "branch-y")
	return conflictFixture{dir: dir, p1SHA: p1SHA, p2SHA: p2SHA}
}

// Negative: conflict merge resolved by checkout --theirs on the whole file fails both staged
// and range modes as first-parent.
func TestMergeCheck_WholeFileTheirs_FailsStagedAndRangeAsFirstParent(t *testing.T) {
	fx := setupTwoSidedConflict(t, "")
	testsupport.RunFixtureGit(t, fx.dir,
		[]string{"checkout", "--theirs", "--", "alpha.txt"},
		[]string{"add", "alpha.txt"},
	)

	stagedRes, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check failed: %v", err)
	}
	assertSingleParentFinding(t, stagedRes, "alpha.txt", fx.p1SHA, fx.p2SHA, 1, "dropped first-parent changes")

	testsupport.RunFixtureGit(t, fx.dir, []string{"commit", "-m", "merge: checkout theirs"})
	mergeSHA := gitRevParse(t, fx.dir, "HEAD")
	rangeRes, err := Check(t.Context(), Options{RepoDir: fx.dir, Range: "main..HEAD"})
	if err != nil {
		t.Fatalf("range Check failed: %v", err)
	}
	assertSingleParentFinding(t, rangeRes, "alpha.txt", fx.p1SHA, fx.p2SHA, 1, "dropped first-parent changes")
	assertFindingMatch(t, rangeRes.Findings[0], "alpha.txt", mergeSHA, fx.p1SHA, fx.p2SHA)
}

// Negative: conflict merge resolved by checkout --ours on the whole file fails both staged
// and range modes as second-parent.
func TestMergeCheck_WholeFileOurs_FailsStagedAndRangeAsSecondParent(t *testing.T) {
	fx := setupTwoSidedConflict(t, "")
	testsupport.RunFixtureGit(t, fx.dir,
		[]string{"checkout", "--ours", "--", "alpha.txt"},
		[]string{"add", "alpha.txt"},
	)

	stagedRes, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check failed: %v", err)
	}
	assertSingleParentFinding(t, stagedRes, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")

	testsupport.RunFixtureGit(t, fx.dir, []string{"commit", "-m", "merge: checkout ours"})
	mergeSHA := gitRevParse(t, fx.dir, "HEAD")
	rangeRes, err := Check(t.Context(), Options{RepoDir: fx.dir, Range: "main..HEAD"})
	if err != nil {
		t.Fatalf("range Check failed: %v", err)
	}
	assertSingleParentFinding(t, rangeRes, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")
	assertFindingMatch(t, rangeRes.Findings[0], "alpha.txt", mergeSHA, fx.p1SHA, fx.p2SHA)
}

// Negative: reverting a file modified only by the second parent back to HEAD (--ours) fails
// both staged and range modes as second-parent.
func TestMergeCheck_OnlySecondParentChanged_RevertedToOurs_Fails(t *testing.T) {
	dir := initTestRepo(t)
	writeFile(t, dir, "conflict.txt", "base\n")
	writeFile(t, dir, "readme.md", "intro\n")
	testsupport.RunFixtureGit(t, dir,
		[]string{"add", "."},
		[]string{"commit", "-m", "chore: base"},
		[]string{"branch", "-M", "main"},
	)

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-x"})
	writeFile(t, dir, "conflict.txt", "x\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "conflict.txt"}, []string{"commit", "-m", "feat: x"})
	p1SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-y", "main"})
	writeFile(t, dir, "conflict.txt", "y\n")
	writeFile(t, dir, "readme.md", "intro\n67 incoming lines\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "."}, []string{"commit", "-m", "feat: y"})
	p2SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "branch-x"})
	runGitAllowConflict(t, dir, "merge", "--no-commit", "branch-y")
	writeFile(t, dir, "conflict.txt", "x and y\n")
	testsupport.RunFixtureGit(t, dir,
		[]string{"checkout", "branch-x", "--", "readme.md"},
		[]string{"add", "conflict.txt", "readme.md"},
	)

	stagedRes, err := Check(t.Context(), Options{RepoDir: dir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check failed: %v", err)
	}
	assertSingleParentFinding(t, stagedRes, "readme.md", p1SHA, p2SHA, 2, "dropped second-parent changes")

	testsupport.RunFixtureGit(t, dir, []string{"commit", "-m", "merge: drop incoming readme"})
	rangeRes, err := Check(t.Context(), Options{RepoDir: dir, Range: "main..HEAD"})
	if err != nil {
		t.Fatalf("range Check failed: %v", err)
	}
	assertSingleParentFinding(t, rangeRes, "readme.md", p1SHA, p2SHA, 2, "dropped second-parent changes")
}

// Positive: marker-only resolution keeping both sides' lines and non-conflict hunks passes
// staged and range modes.
func TestMergeCheck_MarkerOnlyKeepingBothSides_PassesStagedAndRange(t *testing.T) {
	fx := setupTwoSidedConflict(t, "")
	writeFile(t, fx.dir, "alpha.txt", "1\n2 P1\n2 P2\n3\n4\n5\n6 P1\n7\n8\n9\n10 P2\n")
	testsupport.RunFixtureGit(t, fx.dir, []string{"add", "alpha.txt"})
	assertCleanStagedAndCommittedMerge(t, fx.dir)
}

// Positive: resolving the conflict block to either single side inside markers while preserving
// non-conflicting hunks from both parents passes staged and range modes.
func TestMergeCheck_ConflictResolvedOneSideInsideMarkers_NonConflictKept_Passes(t *testing.T) {
	for name, chosenLine2 := range map[string]string{
		"conflict-to-p1": "2 P1",
		"conflict-to-p2": "2 P2",
	} {
		t.Run(name, func(t *testing.T) {
			fx := setupTwoSidedConflict(t, "")
			writeFile(t, fx.dir, "alpha.txt", "1\n"+chosenLine2+"\n3\n4\n5\n6 P1\n7\n8\n9\n10 P2\n")
			testsupport.RunFixtureGit(t, fx.dir, []string{"add", "alpha.txt"})
			assertCleanStagedAndCommittedMerge(t, fx.dir)
		})
	}
}

// Positive and Negative: whole-side take on linguist-generated (set or true) passes staged and
// range modes in both directions; unset/false attributes and unstaged .gitattributes do not excuse drops.
func TestMergeCheck_LinguistGenerated_SkippedAtMergeResult(t *testing.T) {
	for name, flag := range map[string]string{
		"set-ours":    "alpha.txt linguist-generated\n",
		"true-theirs": "alpha.txt linguist-generated=true\n",
	} {
		t.Run(name, func(t *testing.T) {
			fx := setupTwoSidedConflict(t, flag)
			side := "--ours"
			if strings.HasSuffix(name, "theirs") {
				side = "--theirs"
			}
			testsupport.RunFixtureGit(t, fx.dir, []string{"checkout", side, "--", "alpha.txt"}, []string{"add", "alpha.txt"})
			assertCleanStagedAndCommittedMerge(t, fx.dir)
		})
	}
}

// Negative and Boundary: unstaged working-tree .gitattributes does not excuse a staged drop,
// and a later commit adding linguist-generated does not excuse an earlier merge commit in range mode.
func TestMergeCheck_LinguistGenerated_SourceIsolationAndFalseValue(t *testing.T) {
	fx := setupTwoSidedConflict(t, "alpha.txt linguist-generated=false\n")
	testsupport.RunFixtureGit(t, fx.dir,
		[]string{"checkout", "--ours", "--", "alpha.txt"},
		[]string{"add", "alpha.txt"},
	)
	// Write unstaged .gitattributes claiming linguist-generated; staged mode must read the index (--cached).
	writeFile(t, fx.dir, ".gitattributes", "alpha.txt linguist-generated=true\n")

	stagedRes, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check failed: %v", err)
	}
	assertSingleParentFinding(t, stagedRes, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")

	// Restore clean working tree, commit the bad merge, then add linguist-generated in a follow-up commit.
	testsupport.RunFixtureGit(t, fx.dir,
		[]string{"checkout", "--", ".gitattributes"},
		[]string{"commit", "-m", "merge: bad ours take"},
	)
	writeFile(t, fx.dir, ".gitattributes", "alpha.txt linguist-generated\n")
	testsupport.RunFixtureGit(t, fx.dir,
		[]string{"add", ".gitattributes"},
		[]string{"commit", "-m", "chore: mark generated later"},
	)
	rangeRes, err := Check(t.Context(), Options{RepoDir: fx.dir, Range: "main..HEAD"})
	if err != nil {
		t.Fatalf("range Check failed: %v", err)
	}
	assertSingleParentFinding(t, rangeRes, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")
}

// Negative: binary file modified only by second parent and reverted to first parent's base copy
// fails naming second-parent binary comparison.
func TestMergeCheck_BinaryFile_RevertedSecondParentChange_Finding(t *testing.T) {
	dir := initTestRepo(t)
	writeFile(t, dir, "bin.dat", "start\x00base_binary_content\n")
	writeFile(t, dir, "other.txt", "base\n")
	testsupport.RunFixtureGit(t, dir,
		[]string{"add", "bin.dat", "other.txt"},
		[]string{"commit", "-m", "chore: base"},
		[]string{"branch", "-M", "main"},
	)

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-x"})
	writeFile(t, dir, "other.txt", "p1\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "other.txt"}, []string{"commit", "-m", "feat: P1 text"})
	p1SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-y", "main"})
	writeFile(t, dir, "bin.dat", "start\x00p2_binary_content\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "bin.dat"}, []string{"commit", "-m", "feat: P2 bin"})
	p2SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "branch-x"})
	runGitAllowConflict(t, dir, "merge", "--no-commit", "branch-y")
	testsupport.RunFixtureGit(t, dir,
		[]string{"checkout", "branch-x", "--", "bin.dat"},
		[]string{"add", "bin.dat"},
	)
	stagedRes, err := Check(t.Context(), Options{RepoDir: dir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check failed: %v", err)
	}
	assertSingleParentFinding(t, stagedRes, "bin.dat", p1SHA, p2SHA, 2, "dropped second-parent changes (binary comparison;")

	testsupport.RunFixtureGit(t, dir, []string{"commit", "-m", "merge: revert P2 binary"})
	rangeRes, err := Check(t.Context(), Options{RepoDir: dir, Range: "main..HEAD"})
	if err != nil {
		t.Fatalf("range Check failed: %v", err)
	}
	assertSingleParentFinding(t, rangeRes, "bin.dat", p1SHA, p2SHA, 2, "dropped second-parent changes (binary comparison;")
}

// assertSingleParentFinding verifies one finding matching path, parents, droppedParent, and formatted substring.
func assertSingleParentFinding(t *testing.T, res *Result, path, p1, p2 string, droppedParent int, wantText string) {
	t.Helper()
	if res.MergesCount != 1 {
		t.Fatalf("expected MergesCount 1, got %d", res.MergesCount)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if f.FilePath != path || f.Parent1 != p1 || f.Parent2 != p2 || f.DroppedParent != droppedParent {
		t.Fatalf("unexpected finding %+v, want path=%s p1=%s p2=%s droppedParent=%d", f, path, p1, p2, droppedParent)
	}
	if formatted := FormatFinding(f); !strings.Contains(formatted, wantText) {
		t.Fatalf("FormatFinding(%+v) = %q, want substring %q", f, formatted, wantText)
	}
}

// assertCleanStagedAndCommittedMerge asserts zero findings in staged mode and after committing in range mode.
func assertCleanStagedAndCommittedMerge(t *testing.T, dir string) {
	t.Helper()
	stagedRes, err := Check(t.Context(), Options{RepoDir: dir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check failed: %v", err)
	}
	if stagedRes.MergesCount != 1 || len(stagedRes.Findings) != 0 {
		t.Fatalf("expected 1 clean staged merge, got count=%d findings=%+v", stagedRes.MergesCount, stagedRes.Findings)
	}
	testsupport.RunFixtureGit(t, dir, []string{"commit", "-m", "merge: resolved cleanly"})
	rangeRes, err := Check(t.Context(), Options{RepoDir: dir, Range: "main..HEAD"})
	if err != nil {
		t.Fatalf("range Check failed: %v", err)
	}
	if rangeRes.MergesCount != 1 || len(rangeRes.Findings) != 0 {
		t.Fatalf("expected 1 clean committed merge, got count=%d findings=%+v", rangeRes.MergesCount, rangeRes.Findings)
	}
}
