// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mergecheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
)

const stageFixedGoLefthook = `pre-commit:
  parallel: false
  commands:
    gofmt:
      glob: "*.go"
      priority: 1
      run: gofmt -w {staged_files}
      stage_fixed: true
`

// Positive and Negative (A1): StageFixed overlays working-tree outputs of pre-commit stage_fixed
// jobs onto a temporary shadow index (including subdirectory *.go matches) without mutating .git/index.
func TestMergeCheck_StageFixed_OverlaysFormattedStagedFilesInShadowIndex(t *testing.T) {
	dir := initTestRepo(t)
	relGo := filepath.Join("pkg", "sub", "alpha.go")
	baseGo := "package sub\n\nvar a = 1\n\n// sep 1\n// sep 2\n// sep 3\n\nvar b = 1\n"
	writeFile(t, dir, relGo, baseGo)
	writeFile(t, dir, "lefthook.yml", stageFixedGoLefthook)
	testsupport.RunFixtureGit(t, dir, []string{"add", "."}, []string{"commit", "-m", "base"}, []string{"branch", "-M", "main"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "p1"})
	writeFile(t, dir, relGo, strings.Replace(baseGo, "var a = 1", "var a = 2", 1))
	testsupport.RunFixtureGit(t, dir, []string{"add", relGo}, []string{"commit", "-m", "p1"})
	p1SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "p2", "main"})
	writeFile(t, dir, relGo, strings.Replace(baseGo, "var b = 1", "var  b  =  1", 1))
	testsupport.RunFixtureGit(t, dir, []string{"add", relGo}, []string{"commit", "-m", "p2"})
	p2SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "p1"}, []string{"merge", "--no-commit", "p2"})
	// Simulate gofmt -w having rewritten the working tree before Lefthook runs git add at hook exit.
	formattedDrop := strings.Replace(baseGo, "var a = 1", "var a = 2", 1)
	writeFile(t, dir, relGo, formattedDrop)
	indexBefore := strings.TrimSpace(testsupport.RunFixtureGit(t, dir, []string{"write-tree"}))

	resFixed, err := Check(t.Context(), Options{RepoDir: dir, Staged: true, StageFixed: true})
	if err != nil {
		t.Fatalf("StageFixed Check failed: %v", err)
	}
	assertSingleParentFinding(t, resFixed, "pkg/sub/alpha.go", p1SHA, p2SHA, 2, "dropped second-parent changes")

	// Verify real .git/index was not mutated by the shadow-index overlay.
	indexAfter := strings.TrimSpace(testsupport.RunFixtureGit(t, dir, []string{"write-tree"}))
	if indexAfter != indexBefore {
		t.Fatalf("StageFixed mutated .git/index tree from %s to %s", indexBefore, indexAfter)
	}

	verifyStageFixedCleanResolutionAndGroupedJobs(t)
}

// verifyStageFixedCleanResolutionAndGroupedJobs checks clean post-gofmt resolution and jobs/group doublestar globs.
func verifyStageFixedCleanResolutionAndGroupedJobs(t *testing.T) {
	t.Helper()
	dir := initTestRepo(t)
	baseGo := "package p\n\nvar a = 1\n\n// sep 1\n// sep 2\n// sep 3\n\nvar b = 1\n"
	writeFile(t, dir, "alpha.go", baseGo)
	writeFile(t, dir, "skip.go", baseGo)
	groupedLefthook := "glob_matcher: doublestar\npre-commit:\n  jobs:\n    - name: formatters\n      group:\n        jobs:\n          - name: gofmt\n            glob: \"**/*.go\"\n            exclude: \"skip.go\"\n            run: gofmt -w {staged_files}\n            stage_fixed: true\n"
	writeFile(t, dir, "lefthook.yml", groupedLefthook)
	testsupport.RunFixtureGit(t, dir, []string{"add", "."}, []string{"commit", "-m", "base"}, []string{"branch", "-M", "main"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "p1"})
	writeFile(t, dir, "alpha.go", strings.Replace(baseGo, "var a = 1", "var a = 2", 1))
	writeFile(t, dir, "skip.go", strings.Replace(baseGo, "var a = 1", "var a = 2", 1))
	testsupport.RunFixtureGit(t, dir, []string{"add", "."}, []string{"commit", "-m", "p1"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "p2", "main"})
	writeFile(t, dir, "alpha.go", strings.Replace(baseGo, "var b = 1", "var b = 2", 1))
	writeFile(t, dir, "skip.go", strings.Replace(baseGo, "var b = 1", "var b = 2", 1))
	testsupport.RunFixtureGit(t, dir, []string{"add", "."}, []string{"commit", "-m", "p2"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "p1"}, []string{"merge", "--no-commit", "p2"})
	// Stage unformatted alpha.go; stage clean skip.go; break skip.go unstaged (excluded from stage_fixed).
	writeFile(t, dir, "alpha.go", strings.Replace(strings.Replace(baseGo, "var a = 1", "var a = 2", 1), "var b = 1", "var  b  =  2", 1))
	testsupport.RunFixtureGit(t, dir, []string{"add", "alpha.go"})
	writeFile(t, dir, "alpha.go", strings.Replace(strings.Replace(baseGo, "var a = 1", "var a = 2", 1), "var b = 1", "var b = 2", 1))
	writeFile(t, dir, "skip.go", strings.Replace(baseGo, "var a = 1", "var a = 2", 1))

	res, err := Check(t.Context(), Options{RepoDir: dir, Staged: true, StageFixed: true})
	if err != nil || res.MergesCount != 1 || len(res.Findings) != 0 {
		t.Fatalf("clean post-gofmt alpha.go with excluded skip.go must pass: res=%+v err=%v", res, err)
	}
}

// Negative and Boundary: StageFixed requires Staged, fails closed on unmerged index or malformed
// lefthook.yml, ignores unstaged-only and deleted .go files, and no-ops without stage_fixed jobs.
func TestMergeCheck_StageFixed_NegativeAndBoundary(t *testing.T) {
	if _, err := Check(t.Context(), Options{RepoDir: ".", StageFixed: true}); err == nil || !strings.Contains(err.Error(), "--stage-fixed requires --staged") {
		t.Fatalf("StageFixed without Staged: want error, got %v", err)
	}

	// Unmerged index still fails closed when StageFixed is true.
	fx := setupTwoSidedConflict(t, "")
	writeFile(t, fx.dir, "lefthook.yml", stageFixedGoLefthook)
	if _, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true, StageFixed: true}); err == nil {
		t.Fatal("expected unmerged index to fail closed with StageFixed: true")
	}

	// Absent lefthook.yml is a clean no-op; malformed lefthook.yml fails closed.
	cleanBody := "1\n2 P1\n3\n4\n5\n6 P1\n7\n8\n9\n10 P2\n"
	if err := os.Remove(filepath.Join(fx.dir, "lefthook.yml")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, fx.dir, "alpha.txt", cleanBody)
	testsupport.RunFixtureGit(t, fx.dir, []string{"add", "alpha.txt"})
	resNoCfg, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true, StageFixed: true})
	if err != nil || resNoCfg.MergesCount != 1 || len(resNoCfg.Findings) != 0 {
		t.Fatalf("absent lefthook.yml must no-op cleanly: res=%+v err=%v", resNoCfg, err)
	}

	writeFile(t, fx.dir, "lefthook.yml", "pre-commit: [unterminated\n")
	if _, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true, StageFixed: true}); err == nil {
		t.Fatal("malformed lefthook.yml must fail closed under StageFixed: true")
	}

	verifyStageFixedIgnoresUnstagedOnlyAndDeletedGoFiles(t)
}

// verifyStageFixedIgnoresUnstagedOnlyAndDeletedGoFiles checks unstaged-only edits and staged deletions stay untouched.
func verifyStageFixedIgnoresUnstagedOnlyAndDeletedGoFiles(t *testing.T) {
	t.Helper()
	dir := initTestRepo(t)
	baseGo := "package p\n\nvar keep = 1\n"
	writeFile(t, dir, "untouched.go", baseGo)
	writeFile(t, dir, "obsolete.go", baseGo)
	writeFile(t, dir, "shared.txt", "1\n2\n3\n4\n5\n")
	writeFile(t, dir, "lefthook.yml", stageFixedGoLefthook)
	testsupport.RunFixtureGit(t, dir, []string{"add", "."}, []string{"commit", "-m", "base"}, []string{"branch", "-M", "main"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "p1"})
	writeFile(t, dir, "shared.txt", "1 P1\n2\n3\n4\n5\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "shared.txt"}, []string{"commit", "-m", "p1"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "p2", "main"})
	writeFile(t, dir, "shared.txt", "1\n2\n3\n4\n5 P2\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "shared.txt"}, []string{"rm", "obsolete.go"}, []string{"commit", "-m", "p2"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "p1"}, []string{"merge", "--no-commit", "p2"})
	// Unstaged edit to untouched.go (not staged) and untracked recreation of deleted obsolete.go (dropping P2 deletion if staged!).
	writeFile(t, dir, "untouched.go", "package p\n\nvar keep = 999\n")
	writeFile(t, dir, "obsolete.go", baseGo)

	res, err := Check(t.Context(), Options{RepoDir: dir, Staged: true, StageFixed: true})
	if err != nil || res.MergesCount != 1 || len(res.Findings) != 0 {
		t.Fatalf("unstaged untouched.go and deleted obsolete.go must not be staged into shadow index: res=%+v err=%v", res, err)
	}
}
