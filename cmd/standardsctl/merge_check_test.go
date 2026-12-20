// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// Order: engine-dropped-hunk-gate-20261027.
func TestMergeCheckCommand_NoMerges(t *testing.T) {
	dir := t.TempDir()
	testsupport.InitGitRepoWithOrigin(t, dir, "")
	testsupport.RunFixtureGit(t, dir,
		[]string{"config", "user.name", "Test"},
		[]string{"config", "user.email", "test@example.com"},
		[]string{"config", "init.defaultBranch", "main"},
		[]string{"config", "commit.gpgsign", "false"},
	)
	writeMergeFile(t, dir, "a.txt", "one\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "a.txt"}, []string{"commit", "-m", "chore: one"}, []string{"branch", "-M", "main"})

	writeMergeFile(t, dir, "a.txt", "two\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "a.txt"}, []string{"commit", "-m", "feat: two"})

	stdout, err := captureStdout(t, func() error {
		return dispatchCommandFrom(context.Background(), "merge-check", []string{"--dir=" + dir, "--range=main~1..main"})
	})
	if err != nil {
		t.Fatalf("expected nil error on clean range without merges, got: %v", err)
	}
	if !strings.Contains(stdout, "no merge commits in range") {
		t.Errorf("expected 'no merge commits in range', got %q", stdout)
	}
}

// Order: engine-dropped-hunk-gate-20261027.
func TestMergeCheckCommand_DroppedHunkFails(t *testing.T) {
	dir := t.TempDir()
	testsupport.InitGitRepoWithOrigin(t, dir, "")
	testsupport.RunFixtureGit(t, dir,
		[]string{"config", "user.name", "Test"},
		[]string{"config", "user.email", "test@example.com"},
		[]string{"config", "init.defaultBranch", "main"},
		[]string{"config", "commit.gpgsign", "false"},
	)
	writeMergeFile(t, dir, "alpha.txt", "line 1\nline 2\nline 3\nline 4\nline 5\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "alpha.txt"}, []string{"commit", "-m", "base"}, []string{"branch", "-M", "main"})

	// Branch X
	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-x"})
	writeMergeFile(t, dir, "alpha.txt", "line 1\nline 2 modified by X\nline 3\nline 4\nline 5\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "alpha.txt"}, []string{"commit", "-m", "feat: X"})

	// Branch Y
	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-y", "main"})
	writeMergeFile(t, dir, "alpha.txt", "line 1\nline 2\nline 3\nline 4\nline 5 modified by Y\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "alpha.txt"}, []string{"commit", "-m", "feat: Y"})

	// Merge taking Y whole file
	testsupport.RunFixtureGit(t, dir, []string{"checkout", "branch-x"})
	testsupport.RunFixtureGit(t, dir, []string{"merge", "--no-commit", "branch-y"})
	testsupport.RunFixtureGit(t, dir,
		[]string{"checkout", "branch-y", "--", "alpha.txt"},
		[]string{"add", "alpha.txt"},
		[]string{"commit", "-m", "merge: bad resolution"},
	)

	stdout, err := captureStdout(t, func() error {
		return dispatchCommandFrom(context.Background(), "merge-check", []string{"--dir=" + dir, "--range=main..HEAD"})
	})
	if err == nil {
		t.Fatalf("expected error from merge-check with dropped hunk, got nil")
	}
	if !strings.Contains(stdout, "alpha.txt") {
		t.Errorf("output missing alpha.txt: %s", stdout)
	}
	if !strings.Contains(stdout, "[FAIL] merge") {
		t.Errorf("output missing [FAIL] merge: %s", stdout)
	}
}

// Boundary: unrelated histories -> stated line, exit 0.
// Order: engine-dropped-hunk-gate-20261027.
func TestMergeCheckCommand_UnrelatedHistories_StatedLine(t *testing.T) {
	dir := t.TempDir()
	testsupport.InitGitRepoWithOrigin(t, dir, "")
	testsupport.RunFixtureGit(t, dir,
		[]string{"config", "user.name", "Test"},
		[]string{"config", "user.email", "test@example.com"},
		[]string{"config", "init.defaultBranch", "main"},
		[]string{"config", "commit.gpgsign", "false"},
	)
	writeMergeFile(t, dir, "a.txt", "one\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "a.txt"}, []string{"commit", "-m", "chore: one"}, []string{"branch", "-M", "main"})

	// Orphan branch with unrelated history
	testsupport.RunFixtureGit(t, dir, []string{"checkout", "--orphan", "other"})
	testsupport.RunFixtureGit(t, dir, []string{"rm", "-f", "a.txt"})
	writeMergeFile(t, dir, "b.txt", "two\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "b.txt"}, []string{"commit", "-m", "chore: two"})

	// Merge into main with --allow-unrelated-histories
	testsupport.RunFixtureGit(t, dir, []string{"checkout", "main"})
	testsupport.RunFixtureGit(t, dir, []string{"merge", "--allow-unrelated-histories", "--no-edit", "other"})

	stdout, err := captureStdout(t, func() error {
		return dispatchCommandFrom(context.Background(), "merge-check", []string{"--dir=" + dir, "--range=main~1..main"})
	})
	if err != nil {
		t.Fatalf("expected nil error on unrelated histories, got: %v", err)
	}
	if !strings.Contains(stdout, "no merge base, not judged") {
		t.Errorf("expected 'no merge base, not judged', got %q", stdout)
	}
	if strings.Contains(stdout, "[FAIL]") {
		t.Errorf("unexpected [FAIL] in output: %s", stdout)
	}
}

// writeMergeFile writes file content to a relative path in dir during merge-check tests.
func writeMergeFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Negative: surplus positional range arguments without --range are rejected instead of silently
// ignoring the second range. Positive: a single positional range is accepted. Boundary: --range
// combined with a positional range is rejected.
func TestMergeCheckCommand_SurplusPositionalRangesRejected(t *testing.T) {
	dir := t.TempDir()
	testsupport.InitGitRepoWithOrigin(t, dir, "")
	testsupport.RunFixtureGit(t, dir,
		[]string{"config", "user.name", "Test"},
		[]string{"config", "user.email", "test@example.com"},
		[]string{"config", "init.defaultBranch", "main"},
		[]string{"config", "commit.gpgsign", "false"},
	)
	writeMergeFile(t, dir, "a.txt", "one\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "a.txt"}, []string{"commit", "-m", "chore: one"}, []string{"branch", "-M", "main"})
	writeMergeFile(t, dir, "a.txt", "two\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "a.txt"}, []string{"commit", "-m", "feat: two"})

	if _, err := captureStdout(t, func() error {
		return dispatchCommandFrom(context.Background(), "merge-check", []string{"--dir=" + dir, "main~1..main"})
	}); err != nil {
		t.Fatalf("expected single positional range to succeed, got: %v", err)
	}

	_, err := captureStdout(t, func() error {
		return dispatchCommandFrom(context.Background(), "merge-check", []string{"--dir=" + dir, "main~1..main", "main..HEAD"})
	})
	if err == nil || !strings.Contains(err.Error(), "merge-check accepts at most one range argument") {
		t.Fatalf("expected surplus positional ranges error, got: %v", err)
	}

	_, err = captureStdout(t, func() error {
		return dispatchCommandFrom(context.Background(), "merge-check", []string{"--dir=" + dir, "--range=main~1..main", "main..HEAD"})
	})
	if err == nil || !strings.Contains(err.Error(), "merge-check accepts at most one range argument") {
		t.Fatalf("expected flag+positional range error, got: %v", err)
	}
}

// makefilePassesMergeCheckRange reports whether the Makefile defines MERGE_CHECK_RANGE logic for CI.
func makefilePassesMergeCheckRange(makefile string) bool {
	return strings.Contains(makefile, "MERGE_CHECK_RANGE ?=") &&
		strings.Contains(makefile, "GITHUB_EVENT_BEFORE") &&
		strings.Contains(makefile, "0000000000000000000000000000000000000000") &&
		strings.Contains(makefile, "\tgo run ./cmd/standardsctl merge-check $(if $(MERGE_CHECK_RANGE),--range=\"$(MERGE_CHECK_RANGE)\")\n")
}

// Positive: Makefile and ci.yml pass a range based on the push's previous SHA while keeping the
// default for local use. Negative: the prior plain recipe without MERGE_CHECK_RANGE is refused.
// Boundary: the all-zero SHA on branch creation is filtered out.
func TestMergeCheckCommand_MakefilePassesPushedRangeInCI(t *testing.T) {
	root, err := os.OpenRoot(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("open repository root: %v", err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Errorf("close repository root: %v", err)
		}
	}()
	makefileBytes, err := root.ReadFile("Makefile")
	if err != nil {
		t.Fatal(err)
	}
	makefile := strings.ReplaceAll(string(makefileBytes), "\r\n", "\n")
	if !makefilePassesMergeCheckRange(makefile) {
		t.Fatalf("Makefile merge-check recipe does not pass --range from MERGE_CHECK_RANGE / GITHUB_EVENT_BEFORE")
	}
	if makefilePassesMergeCheckRange("merge-check:\n\tgo run ./cmd/standardsctl merge-check\n") {
		t.Fatalf("prior plain Makefile recipe without MERGE_CHECK_RANGE passed")
	}
	workflowBytes, err := root.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	workflow := strings.ReplaceAll(string(workflowBytes), "\r\n", "\n")
	if !strings.Contains(workflow, "GITHUB_EVENT_BEFORE:") {
		t.Fatalf("ci.yml does not pass GITHUB_EVENT_BEFORE to verify-all")
	}
}

// initMergeCheckCLIRepo initializes a temporary repository with main, branch-x, and branch-y ready to merge.
func initMergeCheckCLIRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	testsupport.InitGitRepoWithOrigin(t, dir, "")
	testsupport.RunFixtureGit(t, dir,
		[]string{"config", "user.name", "Test"},
		[]string{"config", "user.email", "test@example.com"},
		[]string{"config", "init.defaultBranch", "main"},
		[]string{"config", "commit.gpgsign", "false"},
	)
	writeMergeFile(t, dir, "alpha.txt", "line 1\nline 2\nline 3\nline 4\nline 5\nline 6\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "alpha.txt"}, []string{"commit", "-m", "base"}, []string{"branch", "-M", "main"})
	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-x"})
	writeMergeFile(t, dir, "alpha.txt", "line 1 X\nline 2\nline 3\nline 4\nline 5\nline 6\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "alpha.txt"}, []string{"commit", "-m", "feat: X"})
	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "branch-y", "main"})
	writeMergeFile(t, dir, "alpha.txt", "line 1\nline 2\nline 3\nline 4\nline 5\nline 6 Y\n")
	testsupport.RunFixtureGit(t, dir, []string{"add", "alpha.txt"}, []string{"commit", "-m", "feat: Y"})
	testsupport.RunFixtureGit(t, dir, []string{"checkout", "branch-x"})
	return dir
}

// assertMergeCheckCLI runs merge-check with args and asserts error presence and output substring.
func assertMergeCheckCLI(t *testing.T, args []string, wantErr bool, wantText string) {
	t.Helper()
	out, err := captureStdout(t, func() error {
		return dispatchCommandFrom(context.Background(), "merge-check", args)
	})
	if wantErr {
		if err == nil {
			t.Fatalf("merge-check %v: expected error containing %q, got nil (out=%q)", args, wantText, out)
		}
		if !strings.Contains(out+err.Error(), wantText) {
			t.Fatalf("merge-check %v: expected %q in output/error, got err=%v out=%q", args, wantText, err, out)
		}
		return
	}
	if err != nil || !strings.Contains(out, wantText) {
		t.Fatalf("merge-check %v: want nil err and %q, got err=%v out=%q", args, wantText, err, out)
	}
}

// Positive, Negative, and Boundary: --staged (with and without --stage-fixed) passes silently outside a merge,
// passes on a clean staged merge, fails on --ours/--theirs side takes, and rejects invalid flag combinations.
func TestMergeCheckCommand_StagedMode_3D(t *testing.T) {
	dir := initMergeCheckCLIRepo(t)

	assertMergeCheckCLI(t, []string{"--dir=" + dir, "--stage-fixed"}, true, "--stage-fixed requires --staged")
	assertMergeCheckCLI(t, []string{"--dir=" + dir, "--staged", "--range=main..HEAD"}, true, "--staged cannot be combined with --range")
	quietOut, quietErr := captureStdout(t, func() error {
		return dispatchCommandFrom(context.Background(), "merge-check", []string{"--dir=" + dir, "--staged", "--stage-fixed"})
	})
	if quietErr != nil || quietOut != "" {
		t.Fatalf("expected silent pass outside merge, got err=%v out=%q", quietErr, quietOut)
	}

	testsupport.RunFixtureGit(t, dir, []string{"merge", "--no-commit", "branch-y"})
	assertMergeCheckCLI(t, []string{"--dir=" + dir, "--staged", "--stage-fixed"}, false, "[PASS] merge-check:")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "HEAD", "--", "alpha.txt"}, []string{"add", "alpha.txt"})
	assertMergeCheckCLI(t, []string{"--dir=" + dir, "--staged"}, true, "dropped second-parent changes")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "branch-y", "--", "alpha.txt"}, []string{"add", "alpha.txt"})
	assertMergeCheckCLI(t, []string{"--dir=" + dir, "--staged"}, true, "dropped first-parent changes")
}
