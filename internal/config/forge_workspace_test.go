// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/worktree"
)

// forgeWorkspace is stepWorkspace with kind written down under WorkspaceForgeKey, and then with an origin remote remote, "" for
// none, as a step can add one.
func forgeWorkspace(t *testing.T, remote, declared, kind string) string {
	t.Helper()
	repo := stepWorkspace(t, declared, []string{"config", WorkspaceForgeKey, kind})
	if remote != "" {
		testsupport.RunFixtureGit(t, repo, []string{"remote", "add", "origin", remote})
	}
	return repo
}

// Positive: in the workspace of a remote step the kind written down answers an audit, also beside an origin remote on this host
// and in a linked worktree. ResolveRepositoryForge and OriginForge, which writers and admission ask, never follow it.
func TestAuditedForge_Positive_AnswersInTheWorkspace(t *testing.T) {
	ctx := workspaceContext(t)
	for _, remote := range []string{"", "/srv/acme/kit.git", "../kit.git", "file:///srv/acme/kit.git"} {
		for _, forge := range forges {
			repo := forgeWorkspace(t, remote, "", string(forge))
			if got, err := AuditedRepositoryForge(ctx, repo); err != nil || got != forge {
				t.Errorf("remote %q, kind %s: %q, %v", remote, forge, got, err)
			}
			if got, err := ResolveRepositoryForge(ctx, repo); !errors.Is(err, ErrForgeUndeclared) {
				t.Errorf("remote %q, kind %s: a writer follows the setting: %q, %v", remote, forge, got, err)
			}
			if got, err := OriginForge(ctx, repo); !errors.Is(err, ErrForgeUndeclared) {
				t.Errorf("remote %q, kind %s: admission would send the setting: %q, %v", remote, forge, got, err)
			}
		}
	}
	repo := forgeWorkspace(t, "", "", "github")
	linked := filepath.Join(t.TempDir(), "linked")
	testsupport.RunFixtureGit(t, repo, []string{"worktree", "add", "-q", "--detach", linked})
	if got, err := AuditedRepositoryForge(ctx, linked); err != nil || got != ForgeGitHub {
		t.Errorf("linked worktree: %q, %v", got, err)
	}
}

// Negative: a declaration and the host of the origin remote come first, a kind of no known name is refused by the name of the
// setting, and a manifest that cannot be read stays an error.
func TestAuditedForge_Negative_NeverOverrules(t *testing.T) {
	ctx := workspaceContext(t)
	if got, err := AuditedRepositoryForge(ctx, forgeWorkspace(t, "", "forgejo", "github")); err != nil || got != ForgeForgejo {
		t.Errorf("declared forgejo: %q, %v", got, err)
	}
	if got, err := AuditedRepositoryForge(ctx, forgeWorkspace(t, "https://github.com/acme/kit.git", "", "forgejo")); err != nil || got != ForgeGitHub {
		t.Errorf("github.com origin: %q, %v", got, err)
	}
	for _, kind := range []string{"gitea", "GitHub", ""} {
		_, err := AuditedRepositoryForge(ctx, forgeWorkspace(t, "", "", kind))
		if err == nil || errors.Is(err, ErrForgeUndeclared) || !strings.Contains(err.Error(), WorkspaceForgeKey) {
			t.Errorf("kind %q: %v, want a refusal naming %s", kind, err, WorkspaceForgeKey)
		}
	}
	broken := forgeWorkspace(t, "", "", "github")
	writePolicyFile(t, broken, ManifestFileName, "repository: [\n")
	if got, err := AuditedRepositoryForge(ctx, broken); err == nil || errors.Is(err, ErrForgeUndeclared) {
		t.Errorf("broken manifest: %q, %v", got, err)
	}
}

// Negative: an origin remote that names a host leaves the forge to the manifest, also when its path has no owner and so names no
// repository.
func TestAuditedForge_Negative_OriginOnAnotherHost(t *testing.T) {
	for _, remote := range []string{
		"git://code.example.org/kit.git", "ssh://git@code.example.org/kit.git", "git@code.example.org:kit.git", "https://code.example.org/kit",
		"https://code.example.org/acme/kit.git", "git://github.com/kit.git",
	} {
		if got, err := AuditedRepositoryForge(workspaceContext(t), forgeWorkspace(t, remote, "", "github")); !errors.Is(err, ErrForgeUndeclared) {
			t.Errorf("%s: %q, %v, want ErrForgeUndeclared", remote, got, err)
		}
	}
}

// Negative: both settings written by hand in a checkout on a workstation name no forge. Neither does a kind in the configuration
// of the user, nor a workspace without one.
func TestAuditedForge_Negative_SettingsByHand(t *testing.T) {
	commit := []string{"commit", "-q", "--allow-empty", "-m", "fixture"}
	for _, tc := range []struct {
		name     string
		commands [][]string
	}{
		{"new repository", nil},
		{"on a branch", [][]string{commit}},
		{"on no branch", [][]string{commit, {"checkout", "-q", "--detach"}}},
		{"on a branch named like that of a stage", [][]string{commit, {"checkout", "-q", "-b", worktree.BranchPrefix + "x"}}},
		{"on the only branch, named like that of a stage", [][]string{commit, {"branch", "-m", worktree.BranchPrefix + "x"}}},
	} {
		repo := identityRepo(t, "kit", "", forgeManifest(""))
		testsupport.RunFixtureGit(t, repo, tc.commands...)
		testsupport.RunFixtureGit(t, repo, []string{"config", RemoteWorkspaceKey, "true"}, []string{"config", WorkspaceForgeKey, "github"})
		if got, err := AuditedRepositoryForge(workspaceContext(t), repo); !errors.Is(err, ErrForgeUndeclared) {
			t.Errorf("%s: %q, %v, want ErrForgeUndeclared", tc.name, got, err)
		}
	}
	file := writePolicyFile(t, t.TempDir(), "gitconfig", "[praetor]\n\tworkspaceForge = github\n")
	if got, err := AuditedRepositoryForge(workspaceContext(t, "GIT_CONFIG_GLOBAL="+filepath.ToSlash(file)), stepWorkspace(t, "")); !errors.Is(err, ErrForgeUndeclared) {
		t.Errorf("workspace, kind of the user: %q, %v, want ErrForgeUndeclared", got, err)
	}
	if got, err := AuditedRepositoryForge(workspaceContext(t), stepWorkspace(t, "")); !errors.Is(err, ErrForgeUndeclared) {
		t.Errorf("workspace, no kind: %q, %v, want ErrForgeUndeclared", got, err)
	}
}

// Negative: once a step made a branch, a tag or a stash or added a remote on another host, the refusal says so and names no address
// of a remote but the host of origin. A workspace that got no kind has the plain refusal, since nothing there keeps one from counting.
func TestAuditedForge_Negative_RefusalNamesTheCause(t *testing.T) {
	for _, tc := range []struct {
		cause   string
		command []string
	}{
		{"it holds refs/heads/main", []string{"branch", "main"}},
		{"HEAD is on refs/heads/main", []string{"checkout", "-q", "-b", "main"}},
		{"it holds refs/tags/v1", []string{"tag", "v1"}},
		{"it holds refs/stash", []string{"update-ref", "refs/stash", "HEAD"}},
		{"remote.upstream.url names another host", []string{"remote", "add", "upstream", "https://planted-user:planted-password@code.example.org/acme/kit.git"}},
	} {
		repo := forgeWorkspace(t, "", "", "github")
		testsupport.RunFixtureGit(t, repo, tc.command)
		want := namesItself + tc.cause + ", so the forge kind written into it does not count: " + ErrForgeUndeclared.Error() + ": "
		_, err := AuditedRepositoryForge(workspaceContext(t), repo)
		if !errors.Is(err, ErrForgeUndeclared) || !strings.HasPrefix(err.Error(), want) || strings.Contains(err.Error(), "planted") {
			t.Errorf("%v: %v, want %q", tc.command, err, want)
		}
		testsupport.RunFixtureGit(t, repo, []string{"config", "--unset", WorkspaceForgeKey})
		if _, err := AuditedRepositoryForge(workspaceContext(t), repo); !errors.Is(err, ErrForgeUndeclared) || strings.Contains(err.Error(), namesItself) {
			t.Errorf("%v without a kind: %v, want the plain refusal", tc.command, err)
		}
	}
}

// Boundary: the kind holds for the root of the workspace and for no folder below it. A folder that is no repository has no
// kind, and a read that was cancelled is no answer.
func TestAuditedForge_Boundary_RootOnly(t *testing.T) {
	repo := forgeWorkspace(t, "", "", "github")
	below := filepath.Join(repo, "below")
	writePolicyFile(t, repo, "below/.standards.yaml", forgeManifest(""))
	ctx := workspaceContext(t)
	if got, err := AuditedRepositoryForge(ctx, below); !errors.Is(err, ErrForgeUndeclared) {
		t.Errorf("folder below: %q, %v, want ErrForgeUndeclared", got, err)
	}
	if got, err := AuditedRepositoryForge(ctx, filepath.Join(below, "..")); err != nil || got != ForgeGitHub {
		t.Errorf("root by way of a folder: %q, %v", got, err)
	}
	if got, err := AuditedRepositoryForge(ctx, t.TempDir()); !errors.Is(err, ErrForgeUndeclared) {
		t.Errorf("no repository: %q, %v, want ErrForgeUndeclared", got, err)
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := AuditedRepositoryForge(ctx, repo); err == nil || errors.Is(err, ErrForgeUndeclared) {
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

// A read of a setting that git does not answer is an error and never "no kind": git before 2.26 knows no --show-scope.
func TestAuditedForge_UnansweredRead(t *testing.T) {
	refuse := gitRefusing(t)
	repo := forgeWorkspace(t, "", "", "github")
	for _, refused := range []string{RemoteWorkspaceKey, WorkspaceForgeKey, "--show-prefix"} {
		refuse(refused)
		if got, err := AuditedRepositoryForge(workspaceContext(t), repo); err == nil || errors.Is(err, ErrForgeUndeclared) || !strings.Contains(err.Error(), "planted refusal") {
			t.Errorf("git refuses %s: %q, %v", refused, got, err)
		}
	}
}
