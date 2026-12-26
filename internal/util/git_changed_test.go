// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// commitAll commits every tracked change of the repository at root.
func commitAll(t *testing.T, root, message string) {
	t.Helper()
	statusGit(t, root, "add", ".")
	statusGit(t, root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--no-gpg-sign", "-m", message)
}

// writeChanged writes content to each of the slash-separated names below root.
func writeChanged(t *testing.T, root, content string, names ...string) {
	t.Helper()
	for _, name := range names {
		full := filepath.Join(root, filepath.FromSlash(name))
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// changedRepo is a repository with one commit that holds sub/a, sub/ü b and c.
func changedRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	statusGit(t, root, "init", "-q")
	writeChanged(t, root, "1\n", "sub/a", "sub/ü b", "c")
	commitAll(t, root, "one")
	return root
}

// indexNames commits count files below bulk/ that the index alone holds, so that no test writes them to disk.
func indexNames(t *testing.T, root string, count int) {
	t.Helper()
	blob, err := RunGit(t.Context(), root, "rev-parse", "HEAD:c")
	if err != nil {
		t.Fatal(err)
	}
	var records strings.Builder
	for i := range count {
		fmt.Fprintf(&records, "100644 %s\tbulk/%05d\n", strings.TrimSpace(blob), i)
	}
	ctx, err := WithCommandStdin(t.Context(), []byte(records.String()))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := RunGit(ctx, root, "update-index", "--index-info"); err != nil {
		t.Fatalf("git update-index: %v\n%s", err, out)
	}
	statusGit(t, root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--no-gpg-sign", "-m", "bulk")
}

// A set at the bound is listed whole. One file more refuses it, naming both numbers: it is never cut to the bound.
func TestGitChangeSet_Boundary_Bound(t *testing.T) {
	root := changedRepo(t)
	indexNames(t, root, MaxChangedFiles)
	if got, err := GitChangeSet(t.Context(), root, "HEAD~1"); err != nil || len(got) != MaxChangedFiles {
		t.Errorf("at the bound: %d files, %v", len(got), err)
	}
	writeChanged(t, root, "2\n", "c")
	got, err := GitChangeSet(t.Context(), root, "HEAD~1")
	want := fmt.Sprintf("holds %d files, more than the bound of %d", MaxChangedFiles+1, MaxChangedFiles)
	if err == nil || got != nil || !strings.Contains(err.Error(), want) {
		t.Errorf("past the bound: %d files, %v", len(got), err)
	}
}

// The change set holds the uncommitted changes relative to the root asked about, and with a base what was committed since.
func TestGitChangeSet_Positive_RelativeToRoot(t *testing.T) {
	for _, relative := range []string{"false", "true"} { // diff.relative would name the files from the folder asked about
		root := changedRepo(t)
		statusGit(t, root, "config", "diff.relative", relative)
		writeChanged(t, root, "2\n", "sub/ü b", "c")
		got, err := GitChangeSet(t.Context(), filepath.Join(root, "sub"), "")
		if err != nil || !slices.Equal(got, []string{"ü b"}) {
			t.Errorf("diff.relative=%s, below sub: %q %v", relative, got, err)
		}
		commitAll(t, root, "two")
		got, err = GitChangeSet(t.Context(), root, "HEAD~1")
		if err != nil || !slices.Equal(got, []string{"c", filepath.Join("sub", "ü b")}) {
			t.Errorf("diff.relative=%s, since base: %q %v", relative, got, err)
		}
		got, err = GitChangeSet(t.Context(), filepath.Join(root, "sub"), "HEAD~1")
		if err != nil || !slices.Equal(got, []string{"ü b"}) {
			t.Errorf("diff.relative=%s, since base below sub: %q %v", relative, got, err)
		}
	}
}

// A base that names no commit, and a base asked of a folder without a repository, fail; a cut-off read fails too.
func TestGitChangeSet_Negative_Unanswered(t *testing.T) {
	if _, err := GitChangeSet(t.Context(), changedRepo(t), "nosuch"); err == nil {
		t.Error("unknown base accepted")
	}
	if _, err := GitChangeSet(t.Context(), t.TempDir(), "HEAD"); err == nil {
		t.Error("base accepted outside a repository")
	}
	root := changedRepo(t)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := GitChangeSet(canceled, root, ""); err == nil {
		t.Error("a cut-off read gave a change set")
	}
}

// Outside a repository, on a branch without a commit and on a clean tree the change set is empty.
func TestGitChangeSet_Boundary_Empty(t *testing.T) {
	unborn := t.TempDir()
	statusGit(t, unborn, "init", "-q")
	for name, root := range map[string]string{"no repository": t.TempDir(), "unborn": unborn, "clean": changedRepo(t)} {
		if got, err := GitChangeSet(t.Context(), root, ""); err != nil || len(got) != 0 {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	if GitHasCommits(t.Context(), unborn) {
		t.Error("an unborn branch has no commit")
	}
}

// damageRepo breaks one part of the repository at root that git reads before it can name a change.
func damageRepo(t *testing.T, root, part string) {
	t.Helper()
	gitDir := filepath.Join(root, ".git")
	switch part {
	case "config":
		writeChanged(t, gitDir, "[\n", "config")
	case "branch ref":
		ref, err := RunGit(t.Context(), root, "symbolic-ref", "HEAD")
		if err != nil {
			t.Fatal(err)
		}
		writeChanged(t, gitDir, "junk\n", ref)
	case "empty HEAD":
		writeChanged(t, gitDir, "", "HEAD")
	case "gitdir gone":
		if err := os.Rename(gitDir, filepath.Join(t.TempDir(), "moved")); err != nil {
			t.Fatal(err)
		}
		writeChanged(t, root, "gitdir: "+filepath.ToSlash(filepath.Join(t.TempDir(), "gone"))+"\n", ".git")
	default:
		t.Fatalf("unknown damage %q", part)
	}
}

// A repository git cannot read is an error with its cause: an empty change set would pass every rule that judges touched files.
func TestGitChangeSet_Negative_DamagedRepository(t *testing.T) {
	for _, part := range []string{"config", "branch ref", "empty HEAD", "gitdir gone"} {
		root := changedRepo(t)
		writeChanged(t, root, "2\n", "c")
		damageRepo(t, root, part)
		got, err := GitChangeSet(t.Context(), filepath.Join(root, "sub"), "")
		resolved, resolveErr := ResolveAbsolutePath(root)
		if resolveErr != nil {
			t.Fatal(resolveErr)
		}
		// The failure names git's reason and, where git names no root, the .git that claims the directory. A branch ref git
		// cannot read leaves the root found.
		named := part == "branch ref" || (err != nil && strings.Contains(err.Error(), filepath.Join(resolved, ".git")+" holds a repository"))
		if err == nil || got != nil || !strings.Contains(err.Error(), "git ") || !named {
			t.Errorf("%s: change set %q, %v", part, got, err)
		}
	}
}

// A root reached through a symbolic link is the directory git reads, so its damage is found there.
func TestGitChangeSet_Negative_DamagedRepositoryThroughLink(t *testing.T) {
	root := changedRepo(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Join(root, "sub"), link); err != nil {
		t.Skipf("this host creates no symbolic link: %v", err)
	}
	damageRepo(t, root, "config")
	if got, err := GitChangeSet(t.Context(), link, ""); err == nil {
		t.Errorf("a damaged repository behind a link gave the change set %q", got)
	}
}

// Without a git that starts, a repository is an error and a directory in none still has no change: an adopter without git is
// refused nothing new.
func TestGitChangeSet_Boundary_NoGitProgram(t *testing.T) {
	root, plain := changedRepo(t), t.TempDir()
	t.Setenv("PATH", t.TempDir())
	if got, err := GitChangeSet(t.Context(), root, ""); err == nil {
		t.Errorf("a repository without git gave the change set %q", got)
	}
	if got, err := GitChangeSet(t.Context(), plain, ""); err != nil || len(got) != 0 {
		t.Errorf("no repository and no git: %q %v", got, err)
	}
}

// An orphan branch is unborn and a .git directory that holds nothing is no repository: both change sets are empty, not errors.
func TestGitChangeSet_Boundary_OrphanAndPlaceholder(t *testing.T) {
	orphan := changedRepo(t)
	statusGit(t, orphan, "checkout", "-q", "--orphan", "fresh")
	placeholder := t.TempDir()
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(filepath.Join(placeholder, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, root := range map[string]string{"orphan branch": orphan, "empty .git directory": placeholder} {
		if got, err := GitChangeSet(t.Context(), root, ""); err != nil || len(got) != 0 {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
}

// A checkout whose name ends in a blank keeps it: a trimmed root names nothing, or the sibling without the blank.
func TestGitChangeSet_Boundary_RootEndsInBlank(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows drops the trailing blank of a file name")
	}
	for _, sibling := range []bool{false, true} {
		parent := t.TempDir()
		root := filepath.Join(parent, "repo ")
		writeChanged(t, root, "1\n", "c")
		statusGit(t, root, "init", "-q")
		commitAll(t, root, "one")
		writeChanged(t, root, "2\n", "c")
		if sibling {
			writeChanged(t, parent, "1\n", "repo/c")
		}
		want, err := ResolveAbsolutePath(root)
		if err != nil {
			t.Fatal(err)
		}
		if top, err := GitTopLevel(t.Context(), root); err != nil || top != want {
			t.Errorf("sibling=%v: root %q, want %q (%v)", sibling, top, want, err)
		}
		if got, err := GitChangeSet(t.Context(), root, ""); err != nil || !slices.Equal(got, []string{"c"}) {
			t.Errorf("sibling=%v: change set %q, %v", sibling, got, err)
		}
	}
}

// A repository is found with its root, a directory in none is confirmed as that, and one git cannot read is neither.
func TestGitRepositoryRoot_3D(t *testing.T) {
	root := changedRepo(t)
	want, err := ResolveAbsolutePath(root)
	if err != nil {
		t.Fatal(err)
	}
	if top, found, err := GitRepositoryRoot(t.Context(), filepath.Join(root, "sub")); err != nil || !found || top != want {
		t.Errorf("repository: %q %v %v, want %q", top, found, err, want)
	}
	if top, found, err := GitRepositoryRoot(t.Context(), t.TempDir()); err != nil || found || top != "" {
		t.Errorf("no repository: %q %v %v", top, found, err)
	}
	damageRepo(t, root, "config")
	if top, found, err := GitRepositoryRoot(t.Context(), root); err == nil || found || top != "" {
		t.Errorf("damaged repository: %q %v %v", top, found, err)
	}
}

// HEAD is committed, detached too; only an unborn branch answers "no commit", and no answer is an error.
func TestGitHeadCommitted_3D(t *testing.T) {
	root := changedRepo(t)
	statusGit(t, root, "checkout", "-q", "--detach")
	if committed, err := GitHeadCommitted(t.Context(), root); err != nil || !committed {
		t.Errorf("detached commit: %v %v", committed, err)
	}
	statusGit(t, root, "checkout", "-q", "--orphan", "fresh")
	if committed, err := GitHeadCommitted(t.Context(), root); err != nil || committed {
		t.Errorf("unborn branch: %v %v", committed, err)
	}
	if committed, err := GitHeadCommitted(t.Context(), t.TempDir()); err == nil || committed {
		t.Errorf("outside a repository: %v %v", committed, err)
	}
}
