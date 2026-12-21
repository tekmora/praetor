// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mergecheck

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// Positive (Minor F): staged mode with no MERGE_HEAD passes silently with MergesCount 0 and no notice.
func TestMergeCheck_Staged_NoMergeInProgress_PassesSilently(t *testing.T) {
	dir := initTestRepo(t)
	writeFile(t, dir, "a.txt", "one\n")
	testsupport.RunFixtureGit(t, dir,
		[]string{"add", "a.txt"},
		[]string{"commit", "-m", "chore: base"},
		[]string{"branch", "-M", "main"},
	)

	res, err := Check(t.Context(), Options{RepoDir: dir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check without merge failed: %v", err)
	}
	if res.MergesCount != 0 || len(res.Findings) != 0 || len(res.Notices) != 0 {
		t.Fatalf("expected 0 merges, 0 findings, and 0 notices, got %+v", res)
	}
}

// Positive: clean automatic merge (including non-overlapping edits and clean one-sided deletion)
// passes both staged and range modes.
func TestMergeCheck_Staged_CleanAutomaticMerge_Passes(t *testing.T) {
	dir := initTestRepo(t)
	writeFile(t, dir, "shared.txt", "line 1\nline 2\nline 3\nline 4\nline 5\n")
	writeFile(t, dir, "obsolete.txt", "remove on y\n")
	testsupport.RunFixtureGit(t, dir,
		[]string{"add", "."},
		[]string{"commit", "-m", "chore: base"},
		[]string{"branch", "-M", "main"},
	)

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-x"})
	writeFile(t, dir, "shared.txt", "line 1\nline 2 P1\nline 3\nline 4\nline 5\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "shared.txt"}, []string{"commit", "-m", "feat: P1"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-y", "main"})
	writeFile(t, dir, "shared.txt", "line 1\nline 2\nline 3\nline 4\nline 5 P2\n")
	testsupport.RunFixtureGit(t, dir,
		[]string{"add", "shared.txt"},
		[]string{"rm", "obsolete.txt"},
		[]string{"commit", "-m", "feat: P2 edits shared and deletes obsolete"},
	)

	testsupport.RunFixtureGit(t, dir,
		[]string{"checkout", "branch-x"},
		[]string{"merge", "--no-commit", "branch-y"},
	)
	assertCleanStagedAndCommittedMerge(t, dir)
}

// Negative: unmerged index entries fail closed in staged mode via git write-tree refusal.
func TestMergeCheck_Staged_UnmergedIndex_FailsClosed(t *testing.T) {
	fx := setupTwoSidedConflict(t, "")
	if _, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true}); err == nil {
		t.Fatal("expected staged Check to fail closed on unmerged index, got nil")
	}
}

// Negative: unreadable, non-regular, empty, or malformed MERGE_HEAD and non-repo directory fail closed.
func TestMergeCheck_Staged_FailClosedOnBadMergeHeadAndGitError(t *testing.T) {
	if _, err := Check(t.Context(), Options{RepoDir: t.TempDir(), Staged: true}); err == nil {
		t.Fatal("expected staged Check on non-git directory to fail closed, got nil")
	}
	if _, err := Check(t.Context(), Options{RepoDir: ".", Staged: true, Range: "HEAD~1..HEAD"}); err == nil {
		t.Fatal("expected error when combining Staged and Range, got nil")
	}

	dir := initTestRepo(t)
	writeFile(t, dir, "a.txt", "one\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "a.txt"}, []string{"commit", "-m", "chore: base"})
	mergeHead := filepath.Join(dir, ".git", "MERGE_HEAD")

	for name, content := range map[string]string{
		"empty":       "\n",
		"not-oid":     "not-a-valid-oid\n",
		"missing-oid": strings.Repeat("a", 40) + "\n",
	} {
		if err := os.WriteFile(mergeHead, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Check(t.Context(), Options{RepoDir: dir, Staged: true}); err == nil {
			t.Fatalf("%s MERGE_HEAD: expected fail-closed error, got nil", name)
		}
	}

	if err := os.Remove(mergeHead); err != nil {
		t.Fatal(err)
	}
	// A directory at MERGE_HEAD is non-regular/unreadable on every platform (POSIX and Windows).
	if err := os.Mkdir(mergeHead, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Check(t.Context(), Options{RepoDir: dir, Staged: true}); err == nil {
		t.Fatal("directory at MERGE_HEAD: expected fail-closed error, got nil")
	}
}

// Boundary and Negative: staged mode in a linked worktree resolves MERGE_HEAD via git-path,
// supports subdirectory RepoDir with linguist-generated, and enforces maxParents on MERGE_HEAD.
func TestMergeCheck_Staged_LinkedWorktreeSubdirAndOctopusBound(t *testing.T) {
	fx := setupTwoSidedConflict(t, "gen/file.txt linguist-generated\n")
	worktreeDir := filepath.Join(t.TempDir(), "linked-wt")
	testsupport.RunFixtureGit(t, fx.dir,
		[]string{"merge", "--abort"},
		[]string{"worktree", "add", "-b", "wt-branch", worktreeDir, "branch-x"},
	)

	runGitAllowConflict(t, worktreeDir, "merge", "--no-commit", "branch-y")
	testsupport.RunFixtureGit(t, worktreeDir,
		[]string{"checkout", "--ours", "--", "alpha.txt"},
		[]string{"add", "alpha.txt"},
	)
	subDir := filepath.Join(worktreeDir, "sub")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a directory needs the owner search bit to hold entries
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	res, err := Check(t.Context(), Options{RepoDir: subDir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check in linked worktree subdir failed: %v", err)
	}
	assertSingleParentFinding(t, res, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")

	// Exceed maxParents in linked worktree MERGE_HEAD -> fail closed.
	wtMergeHead := strings.TrimSpace(testsupport.RunFixtureGit(t, worktreeDir, []string{"rev-parse", "--git-path", "MERGE_HEAD"}))
	if !filepath.IsAbs(wtMergeHead) {
		wtMergeHead = filepath.Join(worktreeDir, wtMergeHead)
	}
	lines := strings.Repeat(fx.p2SHA+"\n", maxParents)
	if err := os.WriteFile(wtMergeHead, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Check(t.Context(), Options{RepoDir: worktreeDir, Staged: true}); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("exceeds limit %d", maxParents)) {
		t.Fatalf("expected maxParents refusal in staged mode, got: %v", err)
	}
}

// Negative and Boundary: FormatFinding escapes terminal control characters in FilePath while
// keeping printable paths verbatim, and staged octopus merges inspect every MERGE_HEAD parent.
func TestMergeCheck_TerminalSafetyAndStagedOctopus(t *testing.T) {
	escaped := FormatFinding(Finding{
		MergeSHA:      "1111111111111111",
		FilePath:      "bad\x1b[31m\nname.txt",
		Parent1:       "2222222222222222",
		Parent2:       "3333333333333333",
		DroppedParent: 2,
	})
	if strings.ContainsAny(escaped, "\x1b\n") || !strings.Contains(escaped, "dropped second-parent changes") {
		t.Fatalf("FormatFinding left raw control bytes or wrong parent: %q", escaped)
	}

	dir := initTestRepo(t)
	writeFile(t, dir, "f1.txt", "1\n2\n3\n4\n5\n")
	writeFile(t, dir, "f2.txt", "base2\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "."}, []string{"commit", "-m", "base"}, []string{"branch", "-M", "main"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "b1"})
	writeFile(t, dir, "f1.txt", "1\n2 B1\n3\n4\n5\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "f1.txt"}, []string{"commit", "-m", "b1"})
	p1 := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "b2", "main"})
	writeFile(t, dir, "f2.txt", "b2\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "f2.txt"}, []string{"commit", "-m", "b2"})
	p2 := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "b3", "main"})
	writeFile(t, dir, "f1.txt", "1\n2\n3\n4\n5 B3\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "f1.txt"}, []string{"commit", "-m", "b3"})
	p3 := gitRevParse(t, dir, "HEAD")

	// Stage b1's index (dropping b3's hunk on f1.txt) with MERGE_HEAD naming b2 and b3.
	testsupport.RunFixtureGit(t, dir, []string{"checkout", "b1"})
	writeFile(t, dir, "f2.txt", "b2\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "f2.txt"})
	if err := os.WriteFile(filepath.Join(dir, ".git", "MERGE_HEAD"), []byte(p2+"\n"+p3+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Check(t.Context(), Options{RepoDir: dir, Staged: true})
	if err != nil {
		t.Fatalf("staged octopus Check failed: %v", err)
	}
	assertSingleParentFinding(t, res, "f1.txt", p1, p3, 2, "dropped second-parent changes")
}

// Negative and Positive (a): a hook in repo A with relative GIT_DIR=.git calling merge-check --staged
// on repo B ignores repo A's GIT_INDEX_FILE (both absolute and relative) and judges repo B's index.
func TestMergeCheck_Staged_RelativeForeignGitDirDoesNotHijackTargetRepo(t *testing.T) {
	fxA := setupTwoSidedConflict(t, "")
	fxB := setupTwoSidedConflict(t, "")
	cleanBody := "1\n2 P1\n3\n4\n5\n6 P1\n7\n8\n9\n10 P2\n"
	droppedOurs := "1\n2 P1\n3\n4\n5\n6 P1\n7\n8\n9\n10\n"

	stageDefaultIndex(t, fxB.dir, "", cleanBody)
	repoALock := filepath.Join(fxA.dir, ".git", "index.lock")
	writeFile(t, fxA.dir, "only-in-a.txt", "foreign blob absent from repo B\n")
	testsupport.RunFixtureGit(t, fxA.dir, []string{"checkout", "--ours", "--", "alpha.txt"}, []string{"add", "alpha.txt", "only-in-a.txt"})
	stageIntoAlternateIndex(t, fxA.dir, repoALock, "", droppedOurs)

	t.Chdir(fxA.dir)
	t.Setenv("GIT_DIR", ".git")

	for _, tc := range []struct{ name, indexEnv string }{
		{"absolute-foreign-index", repoALock},
		{"relative-foreign-index", filepath.Join(".git", "index.lock")},
	} {
		t.Setenv("GIT_INDEX_FILE", tc.indexEnv)
		res, err := Check(t.Context(), Options{RepoDir: fxB.dir, Staged: true})
		if err != nil || res.MergesCount != 1 || len(res.Findings) != 0 {
			t.Fatalf("%s with clean repo B: want 0 findings, got res=%+v err=%v", tc.name, res, err)
		}
	}

	stageDefaultIndex(t, fxB.dir, "", droppedOurs)
	t.Setenv("GIT_INDEX_FILE", filepath.Join(".git", "index.lock"))
	res, err := Check(t.Context(), Options{RepoDir: fxB.dir, Staged: true})
	if err != nil {
		t.Fatalf("dirty repo B under foreign relative GIT_DIR failed: %v", err)
	}
	assertSingleParentFinding(t, res, "alpha.txt", fxB.p1SHA, fxB.p2SHA, 2, "dropped second-parent changes")
}

// Positive, Negative, and Boundary (b): relative GIT_INDEX_FILE resolves against the process working
// directory (including from a repo subdirectory) for both write-tree and --cached attributes.
func TestMergeCheck_Staged_RelativeGitIndexFileResolvesAgainstWorkingDir(t *testing.T) {
	fx := setupTwoSidedConflict(t, "alpha.txt linguist-generated\n")
	subDir := filepath.Join(fx.dir, "nested", "sub")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a directory needs the owner search bit to hold entries
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cleanBody := "1\n2 P1\n3\n4\n5\n6 P1\n7\n8\n9\n10 P2\n"
	droppedOurs := "1\n2 P1\n3\n4\n5\n6 P1\n7\n8\n9\n10\n"
	droppedTheirs := "1\n2 P2\n3\n4\n5\n6\n7\n8\n9\n10 P2\n"

	// Decoy at top level and default index carry a dropped hunk; subDir/sub.index is clean.
	stageDefaultIndex(t, fx.dir, "alpha.txt linguist-generated=false\n", droppedOurs)
	stageIntoAlternateIndex(t, fx.dir, filepath.Join(fx.dir, "sub.index"), "alpha.txt linguist-generated=false\n", droppedOurs)
	stageIntoAlternateIndex(t, fx.dir, filepath.Join(subDir, "sub.index"), "alpha.txt linguist-generated=false\n", cleanBody)
	stageIntoAlternateIndex(t, fx.dir, filepath.Join(fx.dir, ".git", "index.lock"), "alpha.txt linguist-generated=false\n", droppedTheirs)

	t.Chdir(subDir)
	t.Setenv("GIT_INDEX_FILE", "sub.index")
	res, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true})
	if err != nil || res.MergesCount != 1 || len(res.Findings) != 0 {
		t.Fatalf("subdir relative sub.index must pass, got res=%+v err=%v", res, err)
	}

	verifySubdirDotDotAndCachedAttr(t, fx, subDir, droppedOurs)
}

// verifySubdirDotDotAndCachedAttr checks ../../.git/index.lock and --cached attributes from a subdirectory.
func verifySubdirDotDotAndCachedAttr(t *testing.T, fx conflictFixture, subDir, droppedOurs string) {
	t.Helper()
	t.Setenv("GIT_INDEX_FILE", filepath.Join("..", "..", ".git", "index.lock"))
	res, err := Check(t.Context(), Options{RepoDir: ".", Staged: true})
	if err != nil {
		t.Fatalf("subdir ../../.git/index.lock failed: %v", err)
	}
	assertSingleParentFinding(t, res, "alpha.txt", fx.p1SHA, fx.p2SHA, 1, "dropped first-parent changes")

	// Flip subDir/sub.index to keep pre-existing linguist-generated=true while top-level decoy has false.
	stageIntoAlternateIndex(t, fx.dir, filepath.Join(subDir, "sub.index"), "alpha.txt linguist-generated=true\n", droppedOurs)
	t.Setenv("GIT_INDEX_FILE", "sub.index")
	res, err = Check(t.Context(), Options{RepoDir: ".", Staged: true})
	if err != nil || res.MergesCount != 1 || len(res.Findings) != 0 {
		t.Fatalf("subdir relative sub.index with cached linguist-generated must pass, got res=%+v err=%v", res, err)
	}
}

// Positive and Negative (c): an empty GIT_INDEX_FILE owned by an unrelated GIT_DIR falls back to
// repoDir's default index, while an empty GIT_INDEX_FILE owned by repoDir still fails closed.
func TestMergeCheck_Staged_EmptyGitIndexFileCheckedAfterRepoOwnership(t *testing.T) {
	repoA := initTestRepo(t)
	fxB := setupTwoSidedConflict(t, "")
	cleanBody := "1\n2 P1\n3\n4\n5\n6 P1\n7\n8\n9\n10 P2\n"
	stageDefaultIndex(t, fxB.dir, "", cleanBody)

	t.Chdir(repoA)
	t.Setenv("GIT_INDEX_FILE", "")
	for _, tc := range []struct{ name, gitDir string }{
		{"mismatched-absolute", filepath.Join(repoA, ".git")},
		{"mismatched-relative", ".git"},
	} {
		t.Setenv("GIT_DIR", tc.gitDir)
		res, err := Check(t.Context(), Options{RepoDir: fxB.dir, Staged: true})
		if err != nil || res.MergesCount != 1 || len(res.Findings) != 0 {
			t.Fatalf("%s with empty GIT_INDEX_FILE: want clean fallback to repo B index, got res=%+v err=%v", tc.name, res, err)
		}
	}

	t.Setenv("GIT_DIR", filepath.Join(fxB.dir, ".git"))
	if _, err := Check(t.Context(), Options{RepoDir: fxB.dir, Staged: true}); err == nil || !strings.Contains(err.Error(), "GIT_INDEX_FILE must not be empty") {
		t.Fatalf("matching GIT_DIR with empty GIT_INDEX_FILE: want fail-closed error, got %v", err)
	}
}

// Positive, Negative, and Boundary (d): exercises matching/mismatched x relative/absolute GIT_DIR
// (including from a subdirectory) and fail-closed unresolvable GIT_DIR / GIT_INDEX_FILE values.
func TestMergeCheck_Staged_GitDirMatrixAndFailClosedPaths(t *testing.T) {
	otherRepo := initTestRepo(t)
	fx := setupTwoSidedConflict(t, "")
	subDir := filepath.Join(fx.dir, "sub")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a directory needs the owner search bit to hold entries
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cleanBody := "1\n2 P1\n3\n4\n5\n6 P1\n7\n8\n9\n10 P2\n"
	droppedOurs := "1\n2 P1\n3\n4\n5\n6 P1\n7\n8\n9\n10\n"

	// Default index is clean; subDir/sub.index drops P2.
	stageDefaultIndex(t, fx.dir, "", cleanBody)
	subIndex := filepath.Join(subDir, "sub.index")
	stageIntoAlternateIndex(t, fx.dir, subIndex, "", droppedOurs)

	// Matching relative GIT_DIR="../.git" from subDir must select sub.index and report the drop.
	t.Chdir(subDir)
	t.Setenv("GIT_DIR", filepath.Join("..", ".git"))
	t.Setenv("GIT_INDEX_FILE", "sub.index")
	res, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true})
	if err != nil {
		t.Fatalf("matching relative GIT_DIR from subdir failed: %v", err)
	}
	assertSingleParentFinding(t, res, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")

	verifyGitDirAbsoluteAndInvalidBoundaries(t, fx, otherRepo, subIndex)
}

// verifyGitDirAbsoluteAndInvalidBoundaries checks matching/mismatched absolute GIT_DIR and fail-closed inputs.
func verifyGitDirAbsoluteAndInvalidBoundaries(t *testing.T, fx conflictFixture, otherRepo, subIndex string) {
	t.Helper()
	t.Chdir(otherRepo)

	// Matching absolute GIT_DIR from another working directory forwards subIndex.
	t.Setenv("GIT_DIR", filepath.Join(fx.dir, ".git"))
	t.Setenv("GIT_INDEX_FILE", subIndex)
	res, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true})
	if err != nil {
		t.Fatalf("matching absolute GIT_DIR failed: %v", err)
	}
	assertSingleParentFinding(t, res, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")

	// Mismatched absolute GIT_DIR ignores subIndex and uses fx.dir's clean default index.
	t.Setenv("GIT_DIR", filepath.Join(otherRepo, ".git"))
	res, err = Check(t.Context(), Options{RepoDir: fx.dir, Staged: true})
	if err != nil || res.MergesCount != 1 || len(res.Findings) != 0 {
		t.Fatalf("mismatched absolute GIT_DIR: want 0 findings from default index, got res=%+v err=%v", res, err)
	}

	// Empty GIT_DIR, directory GIT_INDEX_FILE, missing GIT_INDEX_FILE, and NUL/empty resolveWorkingDirPath fail closed.
	for _, bad := range []string{"", "bad\x00path"} {
		if _, err := resolveWorkingDirPath(bad); err == nil {
			t.Fatalf("resolveWorkingDirPath(%q): expected fail-closed error, got nil", bad)
		}
	}
	for _, tc := range []struct{ name, gitDir, indexFile string }{
		{"empty-git-dir", "", subIndex},
		{"dir-as-git-index", filepath.Join(fx.dir, ".git"), t.TempDir()},
		{"missing-git-index", filepath.Join(fx.dir, ".git"), filepath.Join(t.TempDir(), "absent.index")},
	} {
		t.Setenv("GIT_DIR", tc.gitDir)
		t.Setenv("GIT_INDEX_FILE", tc.indexFile)
		if _, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true}); err == nil {
			t.Fatalf("%s: expected fail-closed error, got nil", tc.name)
		}
	}

	// Matching relative GIT_DIR=".git" from repo top-level forwards a relative index file.
	t.Chdir(fx.dir)
	t.Setenv("GIT_DIR", ".git")
	t.Setenv("GIT_INDEX_FILE", filepath.Join("sub", "sub.index"))
	res, err = Check(t.Context(), Options{RepoDir: ".", Staged: true})
	if err != nil {
		t.Fatalf("matching relative GIT_DIR at top-level failed: %v", err)
	}
	assertSingleParentFinding(t, res, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")
}

// Negative and Positive: repository config diff.relative=true does not hide parent changes outside
// a subdirectory in staged or range checks, while behaviour without diff.relative stays unchanged.
func TestMergeCheck_Staged_DiffRelativeSubdirectory_DetectsOutsideDrops(t *testing.T) {
	fx := setupTwoSidedConflict(t, "")
	subDir := filepath.Join(fx.dir, "nested", "sub")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a directory needs the owner search bit to hold entries
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	testsupport.RunFixtureGit(t, fx.dir,
		[]string{"checkout", "--ours", "--", "alpha.txt"},
		[]string{"add", "alpha.txt"},
	)

	// Without diff.relative configured: subdirectory staged check detects dropped hunk on root alpha.txt.
	resNoCfg, err := Check(t.Context(), Options{RepoDir: subDir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check without diff.relative failed: %v", err)
	}
	assertSingleParentFinding(t, resNoCfg, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")

	// With diff.relative=true in repository config: both explicit RepoDir=subDir and cwd=subDir must detect alpha.txt.
	testsupport.RunFixtureGit(t, fx.dir, []string{"config", "diff.relative", "true"})
	resWithCfg, err := Check(t.Context(), Options{RepoDir: subDir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check with diff.relative=true failed: %v", err)
	}
	assertSingleParentFinding(t, resWithCfg, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")

	t.Chdir(subDir)
	resDot, err := Check(t.Context(), Options{RepoDir: ".", Staged: true})
	if err != nil {
		t.Fatalf("staged Check from cwd=subDir with diff.relative=true failed: %v", err)
	}
	assertSingleParentFinding(t, resDot, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")

	testsupport.RunFixtureGit(t, fx.dir, []string{"commit", "-m", "merge: ours under diff.relative"})
	resRange, err := Check(t.Context(), Options{RepoDir: subDir, Range: "main..HEAD"})
	if err != nil {
		t.Fatalf("range Check with diff.relative=true failed: %v", err)
	}
	assertSingleParentFinding(t, resRange, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")

	verifyDiffRelativeCleanSubdirectoryPasses(t)
}

// verifyDiffRelativeCleanSubdirectoryPasses checks clean and in-subdirectory dropped resolutions with diff.relative=true.
func verifyDiffRelativeCleanSubdirectoryPasses(t *testing.T) {
	t.Helper()
	dir := initTestRepo(t)
	inner := filepath.Join("nested", "sub", "inner.txt")
	writeFile(t, dir, inner, "1\n2\n3\n4\n5\n6\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "."}, []string{"commit", "-m", "base"}, []string{"branch", "-M", "main"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-x"})
	writeFile(t, dir, inner, "1 P1\n2\n3\n4\n5\n6\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "."}, []string{"commit", "-m", "P1"})
	p1SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-y", "main"})
	writeFile(t, dir, inner, "1 P2\n2\n3\n4\n5\n6 P2\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "."}, []string{"commit", "-m", "P2"})
	p2SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "branch-x"}, []string{"config", "diff.relative", "true"})
	runGitAllowConflict(t, dir, "merge", "--no-commit", "branch-y")
	subDir := filepath.Join(dir, "nested", "sub")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "--ours", "--", inner}, []string{"add", inner})
	dropRes, err := Check(t.Context(), Options{RepoDir: subDir, Staged: true})
	if err != nil {
		t.Fatalf("in-subdir drop Check failed: %v", err)
	}
	assertSingleParentFinding(t, dropRes, "nested/sub/inner.txt", p1SHA, p2SHA, 2, "dropped second-parent changes")

	writeFile(t, dir, inner, "1 P1\n2\n3\n4\n5\n6 P2\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", inner})
	cleanRes, err := Check(t.Context(), Options{RepoDir: subDir, Staged: true})
	if err != nil || cleanRes.MergesCount != 1 || len(cleanRes.Findings) != 0 {
		t.Fatalf("clean staged merge under diff.relative=true failed: res=%+v err=%v", cleanRes, err)
	}
}
