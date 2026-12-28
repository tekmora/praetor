// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/internal/worktree"
)

// stepWorkspace is a repository as identityRepo makes it, left as admission leaves the workspace of a remote step. Then
// commands run in it.
func stepWorkspace(t *testing.T, declared string, commands ...[]string) string {
	t.Helper()
	repo := identityRepo(t, "kit", "", forgeManifest(declared))
	testsupport.MakeRemoteWorkspace(t, repo, RemoteWorkspaceKey)
	testsupport.RunFixtureGit(t, repo, commands...)
	return repo
}

// workspaceContext runs git without the settings of the user, and with the variables planted on top.
func workspaceContext(t *testing.T, planted ...string) context.Context {
	t.Helper()
	ctx, err := util.WithCommandEnvironment(t.Context(), append(testsupport.HermeticGitEnv(t), planted...))
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// gitRefusing returns a function that puts a git on the PATH of the test which refuses every command holding a word, and passes
// any other to the installed git.
func gitRefusing(t *testing.T) func(word string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in for git is a shell script")
	}
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	path := os.Getenv("PATH")
	return func(word string) {
		t.Helper()
		bin := t.TempDir()
		stub := writePolicyFile(t, bin, "git", "#!/bin/sh\ncase \" $* \" in *\" "+word+" \"*) echo planted refusal >&2; exit 129 ;; esac\nexec '"+git+"' \"$@\"\n")
		// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a stub run through PATH needs the owner execute bit
		if err := os.Chmod(stub, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+path)
	}
}

// Positive: the workspace answers yes, also after a commit of the step, beside a remote on this host and in a linked worktree on
// no branch.
func TestRemoteWorkspace_Positive(t *testing.T) {
	linked := filepath.Join(t.TempDir(), "linked")
	repo := stepWorkspace(t, "", []string{"commit", "-q", "--allow-empty", "-m", "of the step"}, []string{"remote", "add", "copy", "/srv/acme/kit.git"},
		[]string{"worktree", "add", "-q", "--detach", linked})
	for _, dir := range []string{repo, linked, filepath.Join(repo, ".git", "..")} {
		if got, _, err := RemoteWorkspace(workspaceContext(t), dir); err != nil || !got {
			t.Errorf("%s: %t, %v, want the workspace of a remote step", dir, got, err)
		}
	}
}

// Positive: while a gate runs in the workspace, the worktree of its stage is on a branch the gate made. Both folders stay the
// workspace of a remote step there, and an audit in the stage finds the forge.
func TestRemoteWorkspace_Positive_StageOfAGate(t *testing.T) {
	repo := stepWorkspace(t, "", []string{"config", WorkspaceForgeKey, "github"})
	ctx := workspaceContext(t)
	stage, err := worktree.NewManager(repo).Create(ctx, "gate-test", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{repo, stage.Path} {
		if got, reason, err := RemoteWorkspace(ctx, dir); err != nil || !got || reason != "" {
			t.Errorf("%s: %t, %q, %v, want the workspace of a remote step", dir, got, reason, err)
		}
		if got, err := AuditedRepositoryForge(ctx, dir); err != nil || got != ForgeGitHub {
			t.Errorf("%s: %q, %v, want github", dir, got, err)
		}
	}
}

// workspaceMark is a workspace of a remote step after commands, with reason, which keeps it from counting: "" for none to give.
type workspaceMark struct {
	name, reason string
	commands     [][]string
	folder       string // the worktree that is asked, "" for the main one
}

// workspaceMarks are the states of TestRemoteWorkspace_Negative_Checkout.
func workspaceMarks() []workspaceMark {
	const elsewhere, stage = " names another host", "refs/heads/" + worktree.BranchPrefix + "gate-test"
	addStage := []string{"worktree", "add", "-q", "-b", worktree.BranchPrefix + "gate-test", "linked"}
	return []workspaceMark{
		{"on a branch", "HEAD is on refs/heads/main", [][]string{{"checkout", "-q", "-b", "main"}}, ""},
		{"new repository, on a branch without a commit", "HEAD is on refs/heads/main", [][]string{{"symbolic-ref", "HEAD", "refs/heads/main"}}, ""},
		{"on no branch beside a branch", "it holds refs/heads/main", [][]string{{"branch", "main"}}, ""},
		{"on no branch beside a branch of a remote", "it holds refs/remotes/origin/main", [][]string{{"update-ref", "refs/remotes/origin/main", "HEAD"}}, ""},
		{"on no branch beside a tag", "it holds refs/tags/v1", [][]string{{"tag", "v1"}}, ""},
		{"on no branch beside a kept stash", "it holds refs/stash", [][]string{{"update-ref", "refs/stash", "HEAD"}}, ""},
		{"on the only branch, named like that of a stage", "HEAD is on " + stage, [][]string{{"checkout", "-q", "-b", worktree.BranchPrefix + "gate-test"}}, ""},
		{"on a branch without a commit beside the one of a stage", "HEAD is on refs/heads/main", [][]string{{"branch", worktree.BranchPrefix + "gate-test"}, {"symbolic-ref", "HEAD", "refs/heads/main"}}, ""},
		{"on no branch beside the one of a stage and a tag behind it", "it holds refs/tags/v1", [][]string{{"branch", worktree.BranchPrefix + "gate-test"}, {"tag", "v1"}}, ""},
		{"on no branch beside one that ends like that of a stage", "it holds refs/heads/topic/wt/gate-test", [][]string{{"branch", "topic/" + worktree.BranchPrefix + "gate-test"}}, ""},
		{"on no branch beside one that starts almost like that of a stage", "it holds refs/heads/wtx", [][]string{{"branch", "wtx"}}, ""},
		{"stage beside a branch", "it holds refs/heads/main", [][]string{addStage, {"branch", "main"}}, "linked"},
		{"stage beside a remote elsewhere", "remote.origin.url" + elsewhere, [][]string{addStage, {"remote", "add", "origin", "https://code.example.org/acme/kit.git"}}, "linked"},
		{"stage beside a main worktree on the branch of another", "HEAD is on refs/heads/wt/other", [][]string{{"checkout", "-q", "-b", worktree.BranchPrefix + "other"}, addStage}, "linked"},
		{"linked worktree on another branch", "HEAD is on refs/heads/topic", [][]string{{"worktree", "add", "-q", "-b", "topic", "linked"}}, "linked"},
		{"origin elsewhere", "remote.origin.url" + elsewhere, [][]string{{"remote", "add", "origin", "https://code.example.org/acme/kit.git"}}, ""},
		{"second remote elsewhere", "remote.upstream.url" + elsewhere, [][]string{
			{"remote", "add", "origin", "/srv/acme/kit.git"},
			{"remote", "add", "upstream", "git@code.example.org:acme/kit.git"},
		}, ""},
		{"remote on this host that pushes elsewhere", "remote.origin.pushurl" + elsewhere, [][]string{
			{"remote", "add", "origin", "/srv/acme/kit.git"},
			{"remote", "set-url", "--push", "origin", "ssh://git@code.example.org/acme/kit.git"},
		}, ""},
		{"no setting", "", [][]string{{"config", "--unset", RemoteWorkspaceKey}}, ""},
		{"setting says false", "", [][]string{{"config", RemoteWorkspaceKey, "false"}}, ""},
		{"setting without a value", "", [][]string{{"config", RemoteWorkspaceKey, ""}}, ""},
		{"setting of one worktree", "", [][]string{
			{"config", "--unset", RemoteWorkspaceKey},
			{"config", "extensions.worktreeConfig", "true"},
			{"config", "--worktree", RemoteWorkspaceKey, "true"},
		}, ""},
	}
}

// Negative: the setting written by hand where a branch, a tag, another ref or a remote elsewhere is, or where HEAD is on a
// branch, as in every checkout on a workstation, does not count, and the reason names what is there and no address. Nor does a
// workspace without the setting, with another value or with one for this worktree alone, which has no reason to give.
func TestRemoteWorkspace_Negative_Checkout(t *testing.T) {
	for _, tc := range workspaceMarks() {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.reason
			if want != "" {
				want = namesItself + want
			}
			if got, reason, err := RemoteWorkspace(workspaceContext(t), filepath.Join(stepWorkspace(t, "", tc.commands...), tc.folder)); err != nil || got || reason != want {
				t.Errorf("%t, %q, %v, want no workspace of a remote step and the reason %q", got, reason, err, want)
			}
		})
	}
}

// Negative: a variable or a file of the user that hands the setting to git does not count, even in a repository that is like a
// workspace in all else. Git itself reads the planted value, so the case shows something.
func TestRemoteWorkspace_Negative_SettingFromOutside(t *testing.T) {
	file := filepath.ToSlash(writePolicyFile(t, t.TempDir(), "gitconfig", "[praetor]\n\tremoteWorkspace = true\n"))
	repo := stepWorkspace(t, "", []string{"config", "--unset", RemoteWorkspaceKey})
	for _, tc := range []struct {
		name    string
		planted []string
	}{
		{"GIT_CONFIG_COUNT", []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=" + RemoteWorkspaceKey, "GIT_CONFIG_VALUE_0=true"}},
		{"GIT_CONFIG_PARAMETERS", []string{"GIT_CONFIG_PARAMETERS='" + RemoteWorkspaceKey + "=true'"}},
		{"GIT_CONFIG_GLOBAL", []string{"GIT_CONFIG_GLOBAL=" + file}},
		{"GIT_CONFIG", []string{"GIT_CONFIG=" + file}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := workspaceContext(t, tc.planted...)
			if read, err := util.RunGit(ctx, repo, "config", "--get", RemoteWorkspaceKey); err != nil || read != "true" {
				t.Fatalf("git reads %q, %v, so the case shows nothing", read, err)
			}
			if got, reason, err := RemoteWorkspace(ctx, repo); err != nil || got || reason != "" {
				t.Errorf("%t, %q, %v, want no workspace of a remote step", got, reason, err)
			}
		})
	}
}

// Boundary: the answer holds for the root and for no folder below it, and a folder that is no repository has none. Inputs that
// cannot be asked and a read that was cancelled are errors.
func TestRemoteWorkspace_Boundary_RootAndInputs(t *testing.T) {
	repo := stepWorkspace(t, "")
	writePolicyFile(t, repo, "below/file", "")
	for _, dir := range []string{filepath.Join(repo, "below"), t.TempDir()} {
		if got, _, err := RemoteWorkspace(workspaceContext(t), dir); err != nil || got {
			t.Errorf("%s: %t, %v, want no workspace of a remote step", dir, got, err)
		}
	}
	if got, _, err := RemoteWorkspace(nil, repo); err == nil || got { //nolint:staticcheck // a nil context is the refused input
		t.Errorf("a nil context: %t, %v", got, err)
	}
	if got, _, err := RemoteWorkspace(workspaceContext(t), filepath.Join(repo, "absent")); err == nil || got {
		t.Errorf("a folder that is not there: %t, %v", got, err)
	}
	ctx, cancel := context.WithCancel(workspaceContext(t))
	cancel()
	if got, _, err := RemoteWorkspace(ctx, repo); err == nil || got {
		t.Errorf("a cancelled read: %t, %v", got, err)
	}
}

// A read that git does not answer is an error, never a yes and never a no.
func TestRemoteWorkspace_UnansweredRead(t *testing.T) {
	refuse := gitRefusing(t)
	repo := stepWorkspace(t, "")
	testsupport.RunFixtureGit(t, repo, []string{"worktree", "add", "-q", "-b", worktree.BranchPrefix + "gate-test", "linked"})
	main, err := filepath.EvalSymlinks(repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{
		"--show-scope", "--show-prefix", "symbolic-ref", "for-each-ref", "--get-regexp", "--git-common-dir", "--git-dir=" + filepath.Join(main, ".git"),
	} {
		refuse(word)
		if got, _, err := RemoteWorkspace(workspaceContext(t), filepath.Join(repo, "linked")); err == nil || got || !strings.Contains(err.Error(), "planted refusal") {
			t.Errorf("git refuses %s: %t, %v", word, got, err)
		}
	}
}

// Only a file URL and words with no colon before the first slash are paths on this host.
func TestPathOnThisHost(t *testing.T) {
	for _, address := range []string{"", "/srv/acme/kit.git", "../kit.git", "kit", "./host:kit", "file:///srv/acme/kit.git"} {
		if !pathOnThisHost(address) {
			t.Errorf("%q is read as a host", address)
		}
	}
	for _, address := range []string{
		"git://code.example.org/kit.git", "https://code.example.org/acme/kit.git", "ssh://git@code.example.org:22/kit.git", "git@code.example.org:kit.git",
		"code.example.org:kit", "file:/srv/acme/kit.git", "file:kit.git", "FILE:///srv/kit.git", "ext::sh -c kit", "ftp://code.example.org/kit",
	} {
		if pathOnThisHost(address) {
			t.Errorf("%q is read as a path on this host", address)
		}
	}
}
