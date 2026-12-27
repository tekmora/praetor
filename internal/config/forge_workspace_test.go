// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// forgeWorkspace is a repository as identityRepo makes it, with kind written down under WorkspaceForgeKey.
func forgeWorkspace(t *testing.T, remote, declared, kind string) string {
	t.Helper()
	repo := identityRepo(t, "kit", remote, forgeManifest(declared))
	if _, err := util.RunGit(t.Context(), repo, "config", WorkspaceForgeKey, kind); err != nil {
		t.Fatal(err)
	}
	return repo
}

// Positive: without a network origin remote the kind written down answers, also in a linked worktree of the workspace.
func TestWorkspaceForge_Positive_AnswersWithoutOrigin(t *testing.T) {
	for _, remote := range []string{"", "/srv/acme/kit.git"} {
		for _, forge := range forges {
			repo := forgeWorkspace(t, remote, "", string(forge))
			if got, err := ResolveRepositoryForge(t.Context(), repo); err != nil || got != forge {
				t.Errorf("remote %q, kind %s: %q, %v", remote, forge, got, err)
			}
		}
	}
	repo := forgeWorkspace(t, "", "", "github")
	linked := filepath.Join(t.TempDir(), "linked")
	testsupport.RunFixtureGit(t, repo, []string{"commit", "-q", "--allow-empty", "-m", "fixture"}, []string{"worktree", "add", "-q", linked})
	if got, err := ResolveRepositoryForge(t.Context(), linked); err != nil || got != ForgeGitHub {
		t.Errorf("linked worktree: %q, %v", got, err)
	}
}

// Negative: a declaration and a network origin remote come first, a kind of no known name is refused by the name of the
// setting, and a setting outside the repository's own configuration does not count.
func TestWorkspaceForge_Negative_NeverOverrules(t *testing.T) {
	if got, err := ResolveRepositoryForge(t.Context(), forgeWorkspace(t, "", "forgejo", "github")); err != nil || got != ForgeForgejo {
		t.Errorf("declared forgejo: %q, %v", got, err)
	}
	if got, err := ResolveRepositoryForge(t.Context(), forgeWorkspace(t, "https://github.com/acme/kit.git", "", "forgejo")); err != nil || got != ForgeGitHub {
		t.Errorf("github.com origin: %q, %v", got, err)
	}
	if got, err := ResolveRepositoryForge(t.Context(), forgeWorkspace(t, "https://code.example.org/acme/kit.git", "", "github")); !errors.Is(err, ErrForgeUndeclared) {
		t.Errorf("unknown origin host: %q, %v, want ErrForgeUndeclared", got, err)
	}
	for _, kind := range []string{"gitea", "GitHub", ""} {
		_, err := ResolveRepositoryForge(t.Context(), forgeWorkspace(t, "", "", kind))
		if err == nil || errors.Is(err, ErrForgeUndeclared) || !strings.Contains(err.Error(), WorkspaceForgeKey) {
			t.Errorf("kind %q: %v, want a refusal naming %s", kind, err, WorkspaceForgeKey)
		}
	}
	settings := t.TempDir()
	writePolicyFile(t, settings, "gitconfig", "[praetor]\n\tworkspaceForge = github\n")
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(settings, "gitconfig"))
	if got, err := ResolveRepositoryForge(t.Context(), identityRepo(t, "kit", "", forgeManifest(""))); !errors.Is(err, ErrForgeUndeclared) {
		t.Errorf("setting of the user: %q, %v, want ErrForgeUndeclared", got, err)
	}
}

// Boundary: the kind holds for the root of the workspace and for no folder below it. A folder that is no repository has no
// kind, and a read that was cancelled is no answer.
func TestWorkspaceForge_Boundary_RootOnly(t *testing.T) {
	repo := forgeWorkspace(t, "", "", "github")
	below := filepath.Join(repo, "below")
	writePolicyFile(t, repo, "below/.standards.yaml", forgeManifest(""))
	if got, err := ResolveRepositoryForge(t.Context(), below); !errors.Is(err, ErrForgeUndeclared) {
		t.Errorf("folder below: %q, %v, want ErrForgeUndeclared", got, err)
	}
	if got, err := ResolveRepositoryForge(t.Context(), filepath.Join(below, "..")); err != nil || got != ForgeGitHub {
		t.Errorf("root by way of a folder: %q, %v", got, err)
	}
	ctx, err := util.WithCommandEnvironment(t.Context(), testsupport.HermeticGitEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveRepositoryForge(ctx, t.TempDir()); !errors.Is(err, ErrForgeUndeclared) {
		t.Errorf("no repository: %q, %v, want ErrForgeUndeclared", got, err)
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := ResolveRepositoryForge(ctx, repo); err == nil || errors.Is(err, ErrForgeUndeclared) {
		t.Errorf("cancelled read: %q, %v", got, err)
	}
}

// OriginForge reads no manifest: a declaration and a broken file leave its answer as it is.
func TestOriginForge_ReadsNoManifest(t *testing.T) {
	for _, manifest := range []string{forgeManifest("forgejo"), "repository: [\n", ""} {
		if got, err := OriginForge(t.Context(), identityRepo(t, "kit", "https://github.com/acme/kit.git", manifest)); err != nil || got != ForgeGitHub {
			t.Errorf("manifest %q: %q, %v", manifest, got, err)
		}
		if got, err := OriginForge(t.Context(), identityRepo(t, "kit", "https://code.example.org/acme/kit.git", manifest)); !errors.Is(err, ErrForgeUndeclared) {
			t.Errorf("manifest %q on an unknown host: %q, %v, want ErrForgeUndeclared", manifest, got, err)
		}
	}
	if _, err := OriginForge(nil, t.TempDir()); err == nil || errors.Is(err, ErrForgeUndeclared) { //nolint:staticcheck // a nil context is the refused input
		t.Error("a nil context must be refused")
	}
	if _, err := OriginForge(t.Context(), filepath.Join(t.TempDir(), "absent")); err == nil || errors.Is(err, ErrForgeUndeclared) {
		t.Errorf("a folder that is not there: %v", err)
	}
}

// A read of the setting that git does not answer is an error and never "no kind": git before 2.26 knows no --show-scope.
func TestWorkspaceForge_UnansweredRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in for git is a shell script")
	}
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skipf("git unavailable: %v", err)
	}
	repo := forgeWorkspace(t, "", "", "github")
	path := os.Getenv("PATH")
	for _, refused := range []string{"--show-scope", "--show-prefix"} {
		bin := t.TempDir()
		stub := writePolicyFile(t, bin, "git", "#!/bin/sh\ncase \" $* \" in *\" "+refused+" \"*) echo planted refusal >&2; exit 129 ;; esac\nexec '"+git+"' \"$@\"\n")
		// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a stub run through PATH needs the owner execute bit
		if err := os.Chmod(stub, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+path)
		if got, err := ResolveRepositoryForge(t.Context(), repo); err == nil || errors.Is(err, ErrForgeUndeclared) || !strings.Contains(err.Error(), "planted refusal") {
			t.Errorf("git refuses %s: %q, %v", refused, got, err)
		}
	}
}
