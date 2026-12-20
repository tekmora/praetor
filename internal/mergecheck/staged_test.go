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

// Positive: staged mode with no MERGE_HEAD passes with MergesCount 0 and a stated notice.
func TestMergeCheck_Staged_NoMergeInProgress_PassesWithNotice(t *testing.T) {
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
	if res.MergesCount != 0 || len(res.Findings) != 0 {
		t.Fatalf("expected 0 merges and 0 findings, got count=%d findings=%+v", res.MergesCount, res.Findings)
	}
	if len(res.Notices) != 1 || !strings.Contains(res.Notices[0], "no merge in progress") {
		t.Fatalf("expected notice naming 'no merge in progress', got %+v", res.Notices)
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
