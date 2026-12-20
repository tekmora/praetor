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
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// liveMergeCheckManifest renders a valid .standards.yaml declaring a live merge-check exception for path.
func liveMergeCheckManifest(path string) string {
	today := config.ExceptionDay(time.Now())
	return fmt.Sprintf("version: 1\nexceptions:\n  - rule: %q\n    path: %q\n    category: B\n    entered: %q\n    expires: %q\n    reason: \"deliberate modify/delete resolution\"\n",
		config.ExceptionRuleMergeCheck,
		path,
		today.Format(config.ExceptionDateLayout),
		today.AddDate(0, 0, 2).Format(config.ExceptionDateLayout),
	)
}

// expiredMergeCheckManifest renders a valid .standards.yaml declaring an expired merge-check exception for path.
func expiredMergeCheckManifest(path, entered, expires string) string {
	return fmt.Sprintf("version: 1\nexceptions:\n  - rule: %q\n    path: %q\n    category: B\n    entered: %q\n    expires: %q\n    reason: \"expired modify/delete resolution\"\n",
		config.ExceptionRuleMergeCheck, path, entered, expires)
}

// setupModifyDeleteConflictRepo prepares an uncommitted modify/delete merge on keep.txt where deleteParent deleted it.
func setupModifyDeleteConflictRepo(t *testing.T, deleteParent int, resolveKeep bool, manifest string) (string, string, string) {
	t.Helper()
	dir, p1SHA, p2SHA := setupOneParentDeleteKeepRepo(t, deleteParent, true)
	if !resolveKeep {
		testsupport.RunFixtureGit(t, dir, []string{"rm", "-f", "keep.txt"})
	}
	if manifest != "" {
		writeFile(t, dir, config.ManifestFileName, manifest)
		testsupport.RunFixtureGit(t, dir, []string{"add", config.ManifestFileName})
	}
	return dir, p1SHA, p2SHA
}

// assertBothModesFinding checks that both staged mode and committed range mode report one finding matching wantSubs.
func assertBothModesFinding(t *testing.T, dir, path, p1SHA, p2SHA string, wantParent int, wantDeleted bool, wantSubs ...string) {
	t.Helper()
	stagedRes, err := Check(t.Context(), Options{RepoDir: dir, Staged: true})
	if err != nil {
		t.Fatalf("staged Check failed: %v", err)
	}
	assertMatchingModifyDeleteFinding(t, "staged", stagedRes, path, p1SHA, p2SHA, wantParent, wantDeleted, wantSubs...)

	testsupport.RunFixtureGit(t, dir, []string{"commit", "-m", "merge: conclude modify/delete fixture"})
	rangeRes, err := Check(t.Context(), Options{RepoDir: dir, Range: "main..HEAD"})
	if err != nil {
		t.Fatalf("range Check failed: %v", err)
	}
	assertMatchingModifyDeleteFinding(t, "range", rangeRes, path, p1SHA, p2SHA, wantParent, wantDeleted, wantSubs...)
}

// assertMatchingModifyDeleteFinding verifies one finding in res against path, parents, deletion flag, and substrings.
func assertMatchingModifyDeleteFinding(t *testing.T, mode string, res *Result, path, p1, p2 string, wantParent int, wantDeleted bool, wantSubs ...string) {
	t.Helper()
	if res.MergesCount != 1 || len(res.Findings) != 1 {
		t.Fatalf("%s: want 1 merge and 1 finding, got count=%d findings=%+v", mode, res.MergesCount, res.Findings)
	}
	f := res.Findings[0]
	if f.FilePath != path || f.Parent1 != p1 || f.Parent2 != p2 || f.DroppedParent != wantParent || f.Deleted != wantDeleted {
		t.Fatalf("%s: unexpected finding %+v", mode, f)
	}
	formatted := FormatFinding(f)
	for i := 0; i < len(wantSubs) && i < 8; i++ {
		if !strings.Contains(formatted, wantSubs[i]) {
			t.Fatalf("%s: formatted finding %q lacks %q", mode, formatted, wantSubs[i])
		}
	}
}

// Positive: keeping the file in a modify/delete conflict passes staged and range modes when a live merge-check exception names the path.
func TestMergeCheck_Exception_KeepResolutionValidPasses(t *testing.T) {
	for _, deleteParent := range []int{1, 2} {
		dir, _, _ := setupModifyDeleteConflictRepo(t, deleteParent, true, liveMergeCheckManifest("keep.txt"))
		assertCleanStagedAndCommittedMerge(t, dir)
	}
}

// Positive: deleting the file in a modify/delete conflict passes staged and range modes when a live merge-check exception names the path.
func TestMergeCheck_Exception_DeleteResolutionValidPasses(t *testing.T) {
	for _, deleteParent := range []int{1, 2} {
		dir, _, _ := setupModifyDeleteConflictRepo(t, deleteParent, false, liveMergeCheckManifest("keep.txt"))
		assertCleanStagedAndCommittedMerge(t, dir)
	}
}

// Negative: an expired merge-check exception is refused naming its expiry date in both staged and range modes.
func TestMergeCheck_Exception_ExpiredRefusedNamingExpiry(t *testing.T) {
	expiredYAML := expiredMergeCheckManifest("keep.txt", "2026-01-10", "2026-01-13")

	keepDir, kp1, kp2 := setupModifyDeleteConflictRepo(t, 2, true, expiredYAML)
	assertBothModesFinding(t, keepDir, "keep.txt", kp1, kp2, 2, false,
		"dropped second-parent changes", "its merge-check exception expired on 2026-01-13")

	delDir, dp1, dp2 := setupModifyDeleteConflictRepo(t, 2, false, expiredYAML)
	assertBothModesFinding(t, delDir, "keep.txt", dp1, dp2, 1, true,
		"deleted in merge", "its merge-check exception expired on 2026-01-13")
}

// Negative: a live merge-check exception naming another path does not excuse keep or delete modify/delete resolutions.
func TestMergeCheck_Exception_OtherPathRefused(t *testing.T) {
	otherYAML := liveMergeCheckManifest("other.txt")

	keepDir, kp1, kp2 := setupModifyDeleteConflictRepo(t, 2, true, otherYAML)
	assertBothModesFinding(t, keepDir, "keep.txt", kp1, kp2, 2, false, "dropped second-parent changes")

	delDir, dp1, dp2 := setupModifyDeleteConflictRepo(t, 2, false, otherYAML)
	assertBothModesFinding(t, delDir, "keep.txt", dp1, dp2, 1, true, "deleted in merge")
}

// Negative: a live merge-check exception never excuses dropped hunks, whether in a two-parent edit or a modify/delete keep resolution.
func TestMergeCheck_Exception_HunkDropInExceptedPathRefused(t *testing.T) {
	fx := setupTwoSidedConflict(t, "")
	testsupport.RunFixtureGit(t, fx.dir, []string{"checkout", "--ours", "--", "alpha.txt"}, []string{"add", "alpha.txt"})
	writeFile(t, fx.dir, config.ManifestFileName, liveMergeCheckManifest("alpha.txt"))
	testsupport.RunFixtureGit(t, fx.dir, []string{"add", config.ManifestFileName})
	assertBothModesFinding(t, fx.dir, "alpha.txt", fx.p1SHA, fx.p2SHA, 2, false, "dropped second-parent changes")

	verifyModifyDeleteKeepDroppingModifyingParentHunkRefused(t)
}

// verifyModifyDeleteKeepDroppingModifyingParentHunkRefused checks that keeping an excepted modify/delete path still refuses dropping the modifying parent's hunk.
func verifyModifyDeleteKeepDroppingModifyingParentHunkRefused(t *testing.T) {
	t.Helper()
	dir := initTestRepo(t)
	baseBody := "1\n2\n3\n4\n5\n6\n7\n8\n"
	writeFile(t, dir, "keep.txt", baseBody)
	testsupport.RunFixtureGit(t, dir, []string{"add", "keep.txt"}, []string{"commit", "-m", "base"}, []string{"branch", "-M", "main"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-x"})
	writeFile(t, dir, "keep.txt", "1 P1\n2\n3\n4\n5\n6\n7\n8 P1\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "keep.txt"}, []string{"commit", "-m", "p1 modifies two hunks"})
	p1SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-y", "main"})
	writeFile(t, dir, "y.txt", "y\n")
	testsupport.RunFixtureGit(t, dir, []string{"rm", "keep.txt"}, []string{"add", "y.txt"}, []string{"commit", "-m", "p2 deletes keep"})
	p2SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "branch-x"})
	runGitAllowConflict(t, dir, "merge", "--no-commit", "branch-y")
	// Keep keep.txt with a live exception, but drop P1's second hunk ("8 P1" reverted to "8").
	writeFile(t, dir, "keep.txt", "1 P1\n2\n3\n4\n5\n6\n7\n8\n")
	writeFile(t, dir, config.ManifestFileName, liveMergeCheckManifest("keep.txt"))
	testsupport.RunFixtureGit(t, dir, []string{"add", "keep.txt", config.ManifestFileName})
	assertBothModesFinding(t, dir, "keep.txt", p1SHA, p2SHA, 1, false, "dropped first-parent changes")
}

// Negative and Boundary: missing, unstaged, malformed, non-regular, or oversized manifests keep the modify/delete refusal in staged and range modes.
func TestMergeCheck_Exception_NoOrUnreadableManifestKeepsRefusal(t *testing.T) {
	// 1. No manifest in index/commit tree (even when an unstaged working-tree .standards.yaml exists).
	noManifestDir, p1, p2 := setupModifyDeleteConflictRepo(t, 2, true, "")
	writeFile(t, noManifestDir, config.ManifestFileName, liveMergeCheckManifest("keep.txt"))
	assertBothModesFinding(t, noManifestDir, "keep.txt", p1, p2, 2, false, "dropped second-parent changes")

	// 2. Malformed YAML and malformed exception entry.
	for _, badYAML := range []string{
		"exceptions: [unterminated\n",
		"version: 1\nexceptions:\n  - rule: merge-check\n    glob: \"*.txt\"\n    category: B\n    expires: \"2099-01-01\"\n    reason: \"glob\"\n",
	} {
		dir, bp1, bp2 := setupModifyDeleteConflictRepo(t, 2, false, badYAML)
		assertBothModesFinding(t, dir, "keep.txt", bp1, bp2, 1, true, "deleted in merge")
	}

	verifyDirectoryAndOversizedManifestKeepRefusal(t)
}

// verifyDirectoryAndOversizedManifestKeepRefusal checks non-blob (.standards.yaml directory) and >MaxSourceBytes manifests keep refusal.
func verifyDirectoryAndOversizedManifestKeepRefusal(t *testing.T) {
	t.Helper()
	dirTreeManifest, dp1, dp2 := setupModifyDeleteConflictRepo(t, 2, true, "")
	if err := os.RemoveAll(filepath.Join(dirTreeManifest, config.ManifestFileName)); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dirTreeManifest, config.ManifestFileName+"/nested.yaml", liveMergeCheckManifest("keep.txt"))
	testsupport.RunFixtureGit(t, dirTreeManifest, []string{"add", config.ManifestFileName + "/nested.yaml"})
	assertBothModesFinding(t, dirTreeManifest, "keep.txt", dp1, dp2, 2, false, "dropped second-parent changes")

	oversizedBody := liveMergeCheckManifest("keep.txt") + "# " + strings.Repeat("x", contextopt.MaxSourceBytes) + "\n"
	overDir, op1, op2 := setupModifyDeleteConflictRepo(t, 2, true, oversizedBody)
	assertBothModesFinding(t, overDir, "keep.txt", op1, op2, 2, false, "dropped second-parent changes")
}
