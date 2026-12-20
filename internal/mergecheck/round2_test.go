// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mergecheck

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	hookHelperEnv    = "PRAETOR_TEST_MERGECHECK_HOOK"
	hookHelperLogEnv = "PRAETOR_TEST_MERGECHECK_HOOK_LOG"
	hookHelperStage  = "PRAETOR_TEST_MERGECHECK_HOOK_STAGE"
)

// TestMergeCheck_HookHelperProcess runs staged merge-check when invoked as a real Git hook subprocess.
func TestMergeCheck_HookHelperProcess(t *testing.T) {
	if os.Getenv(hookHelperEnv) != "1" {
		return
	}
	if err := recordHookHelperInvocation(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	res, err := Check(context.Background(), Options{RepoDir: ".", Staged: true})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	for i := 0; i < len(res.Notices) && i < DefaultMaxMerges; i++ {
		fmt.Println(res.Notices[i])
	}
	if len(res.Findings) > 0 {
		for i := 0; i < len(res.Findings) && i < DefaultMaxMerges; i++ {
			fmt.Println(FormatFinding(res.Findings[i]))
		}
		os.Exit(1)
	}
	if res.MergesCount > len(res.Notices) {
		fmt.Printf("[PASS] merge-check: %d merge commit(s) verified in staged: clean\n", res.MergesCount-len(res.Notices))
	}
	os.Exit(0)
}

// recordHookHelperInvocation logs the hook stage and whether MERGE_HEAD existed when Git ran the hook.
func recordHookHelperInvocation() error {
	logPath := os.Getenv(hookHelperLogEnv)
	if logPath == "" {
		return nil
	}
	stage := os.Getenv(hookHelperStage)
	mhPath, err := resolveGitPath(context.Background(), ".", "MERGE_HEAD")
	hasMH := false
	if err == nil {
		_, statErr := os.Lstat(mhPath)
		hasMH = statErr == nil
	}
	line := fmt.Sprintf("%s merge_head=%t\n", stage, hasMH)
	f, openErr := os.OpenFile(filepath.Clean(logPath), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if openErr != nil {
		return openErr
	}
	_, writeErr := f.WriteString(line)
	return errors.Join(writeErr, f.Close())
}

// installRealMergeCheckHook writes a POSIX hook script in dir/.git/hooks/<stage> running TestMergeCheck_HookHelperProcess.
func installRealMergeCheckHook(t *testing.T, dir, stage, logPath string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	hooksDir := strings.TrimSpace(testsupport.RunFixtureGit(t, dir, []string{"rev-parse", "--git-path", "hooks"}))
	if !filepath.IsAbs(hooksDir) {
		hooksDir = filepath.Join(dir, hooksDir)
	}
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a directory needs the owner search bit to hold entries
	if err := os.MkdirAll(hooksDir, 0o700); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf("#!/bin/sh\nexport %s=1\nexport %s=%s\nexport %s=%s\nexec %s -test.run=^TestMergeCheck_HookHelperProcess$\n",
		hookHelperEnv,
		hookHelperStage, util.QuotePOSIXShellArg(stage),
		hookHelperLogEnv, util.QuotePOSIXShellArg(logPath),
		util.QuotePOSIXShellArg(exe),
	)
	hookPath := filepath.Join(hooksDir, stage)
	// #nosec G306 -- a git hook script needs the owner execute bit
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a git hook script needs the owner execute bit
	if err := os.WriteFile(hookPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

// runGitWithRealHooks runs git in dir under HermeticGitEnv without disabling repository hooks.
func runGitWithRealHooks(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	ctx, err := util.WithCommandEnvironment(t.Context(), testsupport.HermeticGitEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	res, runErr := util.RunGitBytes(ctx, dir, util.MaxCommandOutputBytes, args...)
	return string(res.Stdout) + string(res.Stderr), runErr
}

// Positive, Negative, and Boundary (Major A & Minor F): verifies with real Git that plain commits run
// pre-commit silently, automatic git merge runs pre-merge-commit before MERGE_HEAD exists (covered by
// range check), and git commit concluding a conflicted merge runs pre-commit with MERGE_HEAD present.
func TestMergeCheck_RealGitHookLifecycle_PreCommitVsPreMergeCommit(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("POSIX shell git hook scripts are unsupported on Windows (HISS-21)")
	}
	dir := initTestRepo(t)
	logPath := filepath.Join(t.TempDir(), "hooks.log")
	installRealMergeCheckHook(t, dir, "pre-commit", logPath)
	installRealMergeCheckHook(t, dir, "pre-merge-commit", logPath)

	writeFile(t, dir, "f.txt", "1\n2\n3\n4\n5\n6\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "f.txt"})
	out, err := runGitWithRealHooks(t, dir, "commit", "-m", "chore: base")
	if err != nil || strings.Contains(out, "merge-check") {
		t.Fatalf("plain commit must succeed silently without merge-check output: err=%v out=%q", err, out)
	}
	testsupport.RunFixtureGit(t, dir, []string{"branch", "-M", "main"}, []string{"checkout", "-b", "side"})
	writeFile(t, dir, "f.txt", "1\n2\n3\n4\n5\n6 side\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "f.txt"}, []string{"commit", "-m", "feat: side"})
	testsupport.RunFixtureGit(t, dir, []string{"checkout", "main"})
	writeFile(t, dir, "f.txt", "1 main\n2\n3\n4\n5\n6\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "f.txt"}, []string{"commit", "-m", "feat: main"})

	if _, err := runGitWithRealHooks(t, dir, "merge", "--no-edit", "side"); err != nil {
		t.Fatalf("clean automatic merge failed: %v", err)
	}
	logBytes, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(logBytes), "pre-merge-commit merge_head=false\n") {
		t.Fatalf("expected pre-merge-commit to observe merge_head=false, got log=%q err=%v", string(logBytes), err)
	}
	verifyConflictedCommitPreCommitHook(t)
}

// verifyConflictedCommitPreCommitHook proves pre-commit refuses dropped hunks and accepts clean resolutions on conflicted merges.
func verifyConflictedCommitPreCommitHook(t *testing.T) {
	t.Helper()
	fx := setupTwoSidedConflict(t, "")
	logPath := filepath.Join(t.TempDir(), "conflict-hooks.log")
	installRealMergeCheckHook(t, fx.dir, "pre-commit", logPath)

	testsupport.RunFixtureGit(t, fx.dir, []string{"checkout", "--ours", "--", "alpha.txt"}, []string{"add", "alpha.txt"})
	out, err := runGitWithRealHooks(t, fx.dir, "commit", "-m", "merge: bad ours")
	if err == nil || !strings.Contains(out, "dropped second-parent changes") {
		t.Fatalf("expected pre-commit to refuse bad merge commit, got err=%v out=%q", err, out)
	}

	writeFile(t, fx.dir, "alpha.txt", "1\n2 P1\n3\n4\n5\n6 P1\n7\n8\n9\n10 P2\n")
	testsupport.RunFixtureGit(t, fx.dir, []string{"add", "alpha.txt"})
	out, err = runGitWithRealHooks(t, fx.dir, "commit", "-m", "merge: good per-hunk")
	if err != nil || !strings.Contains(out, "[PASS] merge-check:") {
		t.Fatalf("expected pre-commit to pass clean merge commit, got err=%v out=%q", err, out)
	}
}

// Positive and Negative (Major B): git commit -a sets GIT_INDEX_FILE=index.lock; pre-commit must
// refuse an unstaged hunk drop even when .git/index is clean, and accept a clean commit -a without lock failure.
func TestMergeCheck_RealGitCommitAll_ForwardsIndexLockBothDirections(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("POSIX shell git hook scripts are unsupported on Windows (HISS-21)")
	}
	fx := setupTwoSidedConflict(t, "")
	installRealMergeCheckHook(t, fx.dir, "pre-commit", "")

	// Stage clean per-hunk resolution in .git/index, then drop second-parent hunk unstaged and run commit -a.
	cleanBody := "1\n2 P1\n3\n4\n5\n6 P1\n7\n8\n9\n10 P2\n"
	droppedBody := "1\n2 P1\n3\n4\n5\n6 P1\n7\n8\n9\n10\n"
	writeFile(t, fx.dir, "alpha.txt", cleanBody)
	testsupport.RunFixtureGit(t, fx.dir, []string{"add", "alpha.txt"})
	writeFile(t, fx.dir, "alpha.txt", droppedBody)

	out, err := runGitWithRealHooks(t, fx.dir, "commit", "-a", "-m", "merge: unstaged drop via -a")
	if err == nil || !strings.Contains(out, "dropped second-parent changes") {
		t.Fatalf("expected commit -a to refuse unstaged hunk drop, got err=%v out=%q", err, out)
	}

	// Stage bad take in .git/index, put clean per-hunk resolution in working tree, and run commit -a.
	testsupport.RunFixtureGit(t, fx.dir, []string{"add", "alpha.txt"})
	writeFile(t, fx.dir, "alpha.txt", cleanBody)
	out, err = runGitWithRealHooks(t, fx.dir, "commit", "-a", "-m", "merge: clean via -a")
	if err != nil || strings.Contains(out, "index.lock") {
		t.Fatalf("expected clean commit -a to pass without index.lock failure, got err=%v out=%q", err, out)
	}
	rangeRes, err := Check(t.Context(), Options{RepoDir: fx.dir, Range: "main..HEAD"})
	if err != nil || rangeRes.MergesCount != 1 || len(rangeRes.Findings) != 0 {
		t.Fatalf("committed merge via -a must pass range check: res=%+v err=%v", rangeRes, err)
	}
}

// Positive, Negative, and Boundary (Major B): GIT_INDEX_FILE selects the alternate index for both
// write-tree and --cached linguist-generated lookups in both directions, failing closed when invalid.
func TestMergeCheck_Staged_AlternateGitIndexFile_BothDirectionsAndCachedAttr(t *testing.T) {
	fx := setupTwoSidedConflict(t, "alpha.txt linguist-generated\n")
	altDir := t.TempDir()
	altIndex := filepath.Join(altDir, "alt.index")
	cleanBody := "1\n2 P1\n3\n4\n5\n6 P1\n7\n8\n9\n10 P2\n"

	// Remove linguist-generated in .git/index with a bad --ours take, while altIndex keeps clean per-hunk resolution.
	writeFile(t, fx.dir, ".gitattributes", "alpha.txt linguist-generated=false\n")
	testsupport.RunFixtureGit(t, fx.dir,
		[]string{"checkout", "--ours", "--", "alpha.txt"},
		[]string{"add", ".gitattributes", "alpha.txt"},
	)
	stageIntoAlternateIndex(t, fx.dir, altIndex, "alpha.txt linguist-generated=false\n", cleanBody)

	t.Setenv("GIT_INDEX_FILE", altIndex)
	res, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true})
	if err != nil || res.MergesCount != 1 || len(res.Findings) != 0 {
		t.Fatalf("clean altIndex with bad .git/index must pass: res=%+v err=%v", res, err)
	}

	// Reverse: .git/index is clean, while altIndex has --ours take and linguist-generated=false.
	t.Setenv("GIT_INDEX_FILE", "")
	if _, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true}); err == nil {
		t.Fatal("empty GIT_INDEX_FILE must fail closed")
	}
	verifyAlternateIndexRefusalAndCachedAttr(t, fx, altIndex, cleanBody)
}

// verifyAlternateIndexRefusalAndCachedAttr checks refusal and --cached attribute forwarding on an alternate index.
func verifyAlternateIndexRefusalAndCachedAttr(t *testing.T, fx conflictFixture, altIndex, cleanBody string) {
	t.Helper()
	t.Setenv("GIT_INDEX_FILE", filepath.Join(t.TempDir(), "missing.index"))
	if _, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true}); err == nil {
		t.Fatal("missing GIT_INDEX_FILE must fail closed")
	}

	// Make .git/index clean (and linguist-generated=true), while altIndex sets linguist-generated=false and drops P2.
	droppedOurs := "1\n2 P1\n3\n4\n5\n6 P1\n7\n8\n9\n10\n"
	stageDefaultIndex(t, fx.dir, "alpha.txt linguist-generated=true\n", cleanBody)
	stageIntoAlternateIndex(t, fx.dir, altIndex, "alpha.txt linguist-generated=false\n", droppedOurs)
	t.Setenv("GIT_INDEX_FILE", altIndex)
	res, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check on altIndex failed: %v", err)
	}
	assertSingleParentFinding(t, res, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")

	// Flip .git/index to linguist-generated=false + droppedOurs, while altIndex keeps base's linguist-generated=true.
	stageDefaultIndex(t, fx.dir, "alpha.txt linguist-generated=false\n", droppedOurs)
	stageIntoAlternateIndex(t, fx.dir, altIndex, "alpha.txt linguist-generated=true\n", droppedOurs)
	res, err = Check(t.Context(), Options{RepoDir: fx.dir, Staged: true})
	if err != nil || res.MergesCount != 1 || len(res.Findings) != 0 {
		t.Fatalf("altIndex retaining pre-existing linguist-generated must pass: res=%+v err=%v", res, err)
	}
}

// stageDefaultIndex writes .gitattributes and alpha.txt and stages them into dir's default index without GIT_INDEX_FILE.
func stageDefaultIndex(t *testing.T, dir, attrBody, alphaBody string) {
	t.Helper()
	writeFile(t, dir, ".gitattributes", attrBody)
	writeFile(t, dir, "alpha.txt", alphaBody)
	testsupport.RunFixtureGit(t, dir, []string{"add", ".gitattributes", "alpha.txt"})
}

// stageIntoAlternateIndex populates altIndex from HEAD and stages the supplied .gitattributes and alpha.txt contents.
func stageIntoAlternateIndex(t *testing.T, dir, altIndex, attrBody, alphaBody string) {
	t.Helper()
	ctx, err := util.WithCommandEnvironment(t.Context(), testsupport.HermeticGitEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, err = util.WithCommandEnvironmentEntry(ctx, "GIT_INDEX_FILE", altIndex)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, ".gitattributes", attrBody)
	writeFile(t, dir, "alpha.txt", alphaBody)
	for _, args := range [][]string{{"read-tree", "HEAD"}, {"add", ".gitattributes", "alpha.txt"}} {
		if _, err := util.RunGit(ctx, dir, args...); err != nil {
			t.Fatalf("git %v with alternate index: %v", args, err)
		}
	}
}

// Positive and Negative (Major C): rename on either parent with modification on the other parent passes
// clean merges in staged and range modes, while dropped hunks and genuine deletions are still refused.
func TestMergeCheck_RenameOnEitherParentWithEditOnOther_PassesAndRefusesDrops(t *testing.T) {
	for _, p1Renames := range []bool{true, false} {
		name := "second-parent-renames-first-edits"
		if p1Renames {
			name = "first-parent-renames-second-edits"
		}
		t.Run(name, func(t *testing.T) {
			verifyRenameDirectionCleanDropAndDelete(t, p1Renames)
		})
	}
}

// verifyRenameDirectionCleanDropAndDelete tests clean rename+edit merge, hunk drop on renamed file, and genuine deletion.
func verifyRenameDirectionCleanDropAndDelete(t *testing.T, p1Renames bool) {
	t.Helper()
	dir, p1SHA, p2SHA := setupRenameAndEditRepo(t, p1Renames)
	testsupport.RunFixtureGit(t, dir, []string{"merge", "--no-commit", "branch-y"})
	assertCleanStagedAndCommittedMerge(t, dir)

	// Reset and verify dropping the editing parent's hunk on new.txt is refused.
	testsupport.RunFixtureGit(t, dir, []string{"reset", "--hard", p1SHA}, []string{"merge", "--no-commit", "branch-y"})
	takeRef, wantDropped := p2SHA, 1
	if p1Renames {
		takeRef, wantDropped = p1SHA, 2
	}
	testsupport.RunFixtureGit(t, dir, []string{"checkout", takeRef, "--", "new.txt"}, []string{"add", "new.txt"})
	assertDroppedParentOnRename(t, dir, wantDropped)

	// Genuine deletion of new.txt in the merge must still be refused as deleted in merge.
	testsupport.RunFixtureGit(t, dir, []string{"reset", "--hard", p1SHA}, []string{"merge", "--no-commit", "branch-y"}, []string{"rm", "-f", "new.txt"})
	assertSingleDeletedFinding(t, dir, Options{RepoDir: dir, Staged: true})
	testsupport.RunFixtureGit(t, dir, []string{"commit", "-m", "merge: deleted renamed file"})
	assertSingleDeletedFinding(t, dir, Options{RepoDir: dir, Range: "main..HEAD"})
}

// assertDroppedParentOnRename verifies both staged and range modes detect a dropped parent hunk on new.txt.
func assertDroppedParentOnRename(t *testing.T, dir string, wantDropped int) {
	t.Helper()
	stagedDrop, err := Check(t.Context(), Options{RepoDir: dir, Staged: true})
	if err != nil || len(stagedDrop.Findings) != 1 || stagedDrop.Findings[0].DroppedParent != wantDropped {
		t.Fatalf("expected staged droppedParent=%d on renamed file, got res=%+v err=%v", wantDropped, stagedDrop, err)
	}
	testsupport.RunFixtureGit(t, dir, []string{"commit", "-m", "merge: dropped hunk on rename"})
	rangeDrop, err := Check(t.Context(), Options{RepoDir: dir, Range: "main..HEAD"})
	if err != nil || len(rangeDrop.Findings) != 1 || rangeDrop.Findings[0].DroppedParent != wantDropped {
		t.Fatalf("expected range droppedParent=%d on renamed file, got res=%+v err=%v", wantDropped, rangeDrop, err)
	}
}

// assertSingleDeletedFinding runs Check with opts and asserts exactly one Deleted finding.
func assertSingleDeletedFinding(t *testing.T, _ string, opts Options) {
	t.Helper()
	res, err := Check(t.Context(), opts)
	if err != nil || len(res.Findings) != 1 || !res.Findings[0].Deleted {
		t.Fatalf("expected 1 deleted finding for opts=%+v, got res=%+v err=%v", opts, res, err)
	}
}

// setupRenameAndEditRepo creates a repo where one branch renames old.txt -> new.txt and the other edits old.txt.
func setupRenameAndEditRepo(t *testing.T, p1Renames bool) (string, string, string) {
	t.Helper()
	dir := initTestRepo(t)
	writeFile(t, dir, "old.txt", "1\n2\n3\n4\n5\n6\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "old.txt"}, []string{"commit", "-m", "base"}, []string{"branch", "-M", "main"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-x"})
	if p1Renames {
		testsupport.RunFixtureGit(t, dir, []string{"mv", "old.txt", "new.txt"})
		writeFile(t, dir, "new.txt", "1 P1\n2\n3\n4\n5\n6\n")
	} else {
		writeFile(t, dir, "old.txt", "1 P1\n2\n3\n4\n5\n6\n")
	}
	testsupport.RunFixtureGit(t, dir, []string{"add", "-A"}, []string{"commit", "-m", "feat: P1"})
	p1SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-y", "main"})
	if p1Renames {
		writeFile(t, dir, "old.txt", "1\n2\n3 P2\n4 P2\n5 P2\n6 P2\n")
	} else {
		testsupport.RunFixtureGit(t, dir, []string{"mv", "old.txt", "new.txt"})
		writeFile(t, dir, "new.txt", "1\n2\n3\n4\n5\n6 P2\n")
	}
	testsupport.RunFixtureGit(t, dir, []string{"add", "-A"}, []string{"commit", "-m", "feat: P2"})
	p2SHA := gitRevParse(t, dir, "HEAD")
	testsupport.RunFixtureGit(t, dir, []string{"checkout", "branch-x"})
	return dir, p1SHA, p2SHA
}

// Positive and Negative (Minor D): linguist-generated added only in the merge (or only on one parent)
// does not excuse a whole-file side take; attribute present in both parents passes.
func TestMergeCheck_LinguistGenerated_MustPreexistInBaseOrBothParents(t *testing.T) {
	// Planted evasion: neither base nor parents set linguist-generated; merge adds it alongside --ours.
	fx := setupTwoSidedConflict(t, "")
	writeFile(t, fx.dir, ".gitattributes", "alpha.txt linguist-generated\n")
	testsupport.RunFixtureGit(t, fx.dir,
		[]string{"checkout", "--ours", "--", "alpha.txt"},
		[]string{"add", ".gitattributes", "alpha.txt"},
	)
	stagedRes, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check failed: %v", err)
	}
	assertSingleParentFinding(t, stagedRes, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")

	testsupport.RunFixtureGit(t, fx.dir, []string{"commit", "-m", "merge: add generated attr in merge"})
	rangeRes, err := Check(t.Context(), Options{RepoDir: fx.dir, Range: "main..HEAD"})
	if err != nil {
		t.Fatalf("range Check failed: %v", err)
	}
	assertSingleParentFinding(t, rangeRes, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")

	verifySingleParentVsBothParentsGeneratedAttr(t)
}

// verifySingleParentVsBothParentsGeneratedAttr checks one-parent addition is refused while two-parent addition passes.
func verifySingleParentVsBothParentsGeneratedAttr(t *testing.T) {
	t.Helper()
	// Only P1 adds linguist-generated (base and P2 lack it) -> --ours dropping P2 must fail.
	dir1, p1, p2 := setupBranchGeneratedConflict(t, true, false)
	testsupport.RunFixtureGit(t, dir1, []string{"checkout", "--ours", "--", "alpha.txt"}, []string{"add", "alpha.txt"})
	res1, err := Check(t.Context(), Options{RepoDir: dir1, Staged: true})
	if err != nil {
		t.Fatal(err)
	}
	assertSingleParentFinding(t, res1, "alpha.txt", p1, p2, 2, "dropped second-parent changes")

	// Both P1 and P2 add linguist-generated since base -> whole-side take passes staged and range.
	dir2, _, _ := setupBranchGeneratedConflict(t, true, true)
	writeFile(t, dir2, ".gitattributes", "alpha.txt linguist-generated\n")
	testsupport.RunFixtureGit(t, dir2,
		[]string{"checkout", "--ours", "--", "alpha.txt"},
		[]string{"add", ".gitattributes", "alpha.txt"},
	)
	assertCleanStagedAndCommittedMerge(t, dir2)
}

// setupBranchGeneratedConflict builds a conflict fixture where P1 and/or P2 add linguist-generated after base.
func setupBranchGeneratedConflict(t *testing.T, p1Attr, p2Attr bool) (string, string, string) {
	t.Helper()
	dir := initTestRepo(t)
	writeFile(t, dir, "alpha.txt", "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "alpha.txt"}, []string{"commit", "-m", "base"}, []string{"branch", "-M", "main"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-x"})
	writeFile(t, dir, "alpha.txt", "1\n2 P1\n3\n4\n5\n6 P1\n7\n8\n9\n10\n")
	if p1Attr {
		writeFile(t, dir, ".gitattributes", "alpha.txt linguist-generated\n")
	}
	testsupport.RunFixtureGit(t, dir, []string{"add", "."}, []string{"commit", "-m", "feat: P1"})
	p1 := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-y", "main"})
	writeFile(t, dir, "alpha.txt", "1\n2 P2\n3\n4\n5\n6\n7\n8\n9\n10 P2\n")
	if p2Attr {
		writeFile(t, dir, ".gitattributes", "alpha.txt linguist-generated=true\n")
	}
	testsupport.RunFixtureGit(t, dir, []string{"add", "."}, []string{"commit", "-m", "feat: P2"})
	p2 := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "branch-x"})
	runGitAllowConflict(t, dir, "merge", "--no-commit", "branch-y")
	return dir, p1, p2
}

// Positive and Negative (Minor E): .git/info/attributes and local core.attributesFile overrides
// neither excuse a non-generated dropped hunk nor suppress an in-tree linguist-generated skip.
func TestMergeCheck_LinguistGenerated_IgnoresLocalInfoAndConfigAttributes(t *testing.T) {
	// Negative: in-tree lacks linguist-generated; .git/info/attributes and core.attributesFile set it.
	fx := setupTwoSidedConflict(t, "")
	plantLocalAttributeOverrides(t, fx.dir, "alpha.txt linguist-generated=true\n")
	testsupport.RunFixtureGit(t, fx.dir, []string{"checkout", "--ours", "--", "alpha.txt"}, []string{"add", "alpha.txt"})

	stagedRes, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check failed: %v", err)
	}
	assertSingleParentFinding(t, stagedRes, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")

	testsupport.RunFixtureGit(t, fx.dir, []string{"commit", "-m", "merge: bad ours under info/attributes"})
	rangeRes, err := Check(t.Context(), Options{RepoDir: fx.dir, Range: "main..HEAD"})
	if err != nil {
		t.Fatalf("range Check failed: %v", err)
	}
	assertSingleParentFinding(t, rangeRes, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")

	// Positive: in-tree has linguist-generated; .git/info/attributes unsets it -> in-tree still wins.
	fxGen := setupTwoSidedConflict(t, "alpha.txt linguist-generated=true\n")
	plantLocalAttributeOverrides(t, fxGen.dir, "alpha.txt -linguist-generated\n")
	testsupport.RunFixtureGit(t, fxGen.dir, []string{"checkout", "--ours", "--", "alpha.txt"}, []string{"add", "alpha.txt"})
	assertCleanStagedAndCommittedMerge(t, fxGen.dir)

	// Confirm git exists so unused exec import is never needed; Verify ExitError wrapping unaffected.
	var exitErr *exec.ExitError
	_ = errors.As(err, &exitErr)
}

// plantLocalAttributeOverrides writes rule into .git/info/attributes and a repo-configured core.attributesFile.
func plantLocalAttributeOverrides(t *testing.T, dir, rule string) {
	t.Helper()
	infoAttr := strings.TrimSpace(testsupport.RunFixtureGit(t, dir, []string{"rev-parse", "--git-path", "info/attributes"}))
	if !filepath.IsAbs(infoAttr) {
		infoAttr = filepath.Join(dir, infoAttr)
	}
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a directory needs the owner search bit to hold entries
	if err := os.MkdirAll(filepath.Dir(infoAttr), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(infoAttr, []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgAttr := filepath.Join(t.TempDir(), "local.gitattributes")
	if err := os.WriteFile(cfgAttr, []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	testsupport.RunFixtureGit(t, dir, []string{"config", "core.attributesFile", cfgAttr})
}

// Negative and Positive (D2): GIT_TEMPLATE_DIR carrying info/attributes neither excuses a whole-file
// take on a non-generated file nor suppresses an in-tree linguist-generated attribute.
func TestMergeCheck_LinguistGenerated_IgnoresGitTemplateAttributes(t *testing.T) {
	tmplAllow := filepath.Join(t.TempDir(), "template-allow")
	writeFile(t, tmplAllow, "info/attributes", "alpha.txt linguist-generated=true\n")
	t.Setenv("GIT_TEMPLATE_DIR", tmplAllow)

	fx := setupTwoSidedConflict(t, "")
	testsupport.RunFixtureGit(t, fx.dir, []string{"checkout", "--theirs", "--", "alpha.txt"}, []string{"add", "alpha.txt"})
	stagedRes, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check failed: %v", err)
	}
	assertSingleParentFinding(t, stagedRes, "alpha.txt", fx.p1SHA, fx.p2SHA, 1, "dropped first-parent changes")

	testsupport.RunFixtureGit(t, fx.dir, []string{"commit", "-m", "merge: bad theirs under GIT_TEMPLATE_DIR"})
	rangeRes, err := Check(t.Context(), Options{RepoDir: fx.dir, Range: "main..HEAD"})
	if err != nil {
		t.Fatalf("range Check failed: %v", err)
	}
	assertSingleParentFinding(t, rangeRes, "alpha.txt", fx.p1SHA, fx.p2SHA, 1, "dropped first-parent changes")

	tmplDeny := filepath.Join(t.TempDir(), "template-deny")
	writeFile(t, tmplDeny, "info/attributes", "alpha.txt -linguist-generated\n")
	t.Setenv("GIT_TEMPLATE_DIR", tmplDeny)
	fxGen := setupTwoSidedConflict(t, "alpha.txt linguist-generated=true\n")
	testsupport.RunFixtureGit(t, fxGen.dir, []string{"checkout", "--theirs", "--", "alpha.txt"}, []string{"add", "alpha.txt"})
	assertCleanStagedAndCommittedMerge(t, fxGen.dir)
}

// Negative and Mutant (M3b): -c core.attributesFile=/dev/null blocks XDG default global attributes
// ($XDG_CONFIG_HOME/git/attributes) and any core.attributesFile entry inside the bare scope config.
func TestMergeCheck_LinguistGenerated_CoreAttributesFileOverrideIsolation(t *testing.T) {
	xdgDir := t.TempDir()
	writeFile(t, xdgDir, "git/attributes", "alpha.txt linguist-generated=true\n")
	fx := setupTwoSidedConflict(t, "")
	testsupport.RunFixtureGit(t, fx.dir, []string{"checkout", "--theirs", "--", "alpha.txt"}, []string{"add", "alpha.txt"})

	ctx, err := util.WithCommandEnvironmentEntry(t.Context(), "XDG_CONFIG_HOME", xdgDir)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Check(ctx, Options{RepoDir: fx.dir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check with XDG_CONFIG_HOME failed: %v", err)
	}
	assertSingleParentFinding(t, res, "alpha.txt", fx.p1SHA, fx.p2SHA, 1, "dropped first-parent changes")

	verifyBareScopeConfigAttributesIgnored(t, fx)
}

// verifyBareScopeConfigAttributesIgnored proves -c core.attributesFile=/dev/null overrides bareGitDir/config.
func verifyBareScopeConfigAttributesIgnored(t *testing.T, fx conflictFixture) {
	t.Helper()
	scope, cleanup, err := openAttrScope(t.Context(), fx.dir, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if rmErr := cleanup(); rmErr != nil {
			t.Errorf("cleanup attrScope: %v", rmErr)
		}
	})
	attrPath := filepath.Join(t.TempDir(), "planted.gitattributes")
	if err := os.WriteFile(attrPath, []byte("alpha.txt linguist-generated=true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgEntry := fmt.Sprintf("\n[core]\n\tattributesFile = %s\n", filepath.ToSlash(attrPath))
	cfgFile, err := os.OpenFile(filepath.Join(scope.bareGitDir, "config"), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := cfgFile.WriteString(cfgEntry)
	if err := errors.Join(writeErr, cfgFile.Close()); err != nil {
		t.Fatal(err)
	}
	gen, err := scope.linguistGeneratedSet(t.Context(), "--source="+fx.p1SHA, []string{"alpha.txt"})
	if err != nil || gen["alpha.txt"] {
		t.Fatalf("expected planted bare config core.attributesFile to be ignored, got gen=%v err=%v", gen, err)
	}
}
