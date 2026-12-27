// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/internal/worktree"
)

const (
	// RemoteWorkspaceKey is the setting admission writes into the workspace it makes for a remote step
	// (internal/admission/remote_run.go). RemoteWorkspace says where it counts.
	RemoteWorkspaceKey = "praetor.remoteWorkspace"
	// WorkspaceForgeKey is the setting beside it that names the forge the origin remote of the checkout
	// does, since no address leaves the workstation (internal/admission/remote_forge.go).
	WorkspaceForgeKey = "praetor.workspaceForge"
)

// remoteAddresses matches every setting that holds an address of a remote.
const remoteAddresses = `^remote\..*\.(push)?url$`

// stageBranches is where a gate puts the branch of the worktree it makes for a stage, in a remote step too.
const stageBranches = "refs/heads/" + worktree.BranchPrefix

// namesItself starts every reason RemoteWorkspace gives.
const namesItself = "this repository names itself the workspace of a remote step (git setting " + RemoteWorkspaceKey + "), but "

// RemoteWorkspace reports whether repo is the root of the workspace of a remote step as admission makes
// it: a repository of its own that names itself so, with HEAD on no branch, no ref and no remote but one
// on this host. A gate that runs there makes a linked worktree for a stage, on a branch of its own: that
// branch does not count as a ref, and for that worktree HEAD of the main one counts. In a checkout on a
// workstation HEAD is on a branch or another ref is beside it, so the setting written there by hand does
// not count, nor does a variable that hands it to git. Where repo names itself so and does not count,
// such as after a step made a tag, reason is a clause that says why.
func RemoteWorkspace(ctx context.Context, repo string) (inside bool, reason string, err error) {
	if err := requireIdentityInputs(ctx, repo); err != nil {
		return false, "", err
	}
	value, own, err := ownSetting(ctx, repo, RemoteWorkspaceKey)
	if err != nil || !own || value != "true" {
		return false, "", err
	}
	// A folder below the root can be another checkout on the workstation, which nothing here shows.
	below, err := util.RunGit(ctx, repo, "rev-parse", "--show-prefix")
	if err != nil || below != "" {
		return false, "", err
	}
	mark, err := checkoutMark(ctx, repo)
	if err != nil || mark == "" {
		return err == nil, "", err
	}
	return false, namesItself + mark, nil
}

// AuditedRepositoryForge is ResolveRepositoryForge for an audit, which compares and writes nothing. Where
// the manifest and the origin remote leave the forge open, the kind admission wrote into the workspace of
// a remote step answers. Whatever writes a file or sends a kind on asks ResolveRepositoryForge or
// OriginForge, so its result never follows a setting no other checkout has.
func AuditedRepositoryForge(ctx context.Context, repo string) (Forge, error) {
	forge, undeclared := ResolveRepositoryForge(ctx, repo)
	if !errors.Is(undeclared, ErrForgeUndeclared) {
		return forge, undeclared
	}
	inside, reason, err := RemoteWorkspace(ctx, repo)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", ForgeKey, err)
	}
	if !inside && reason == "" {
		return "", undeclared
	}
	kind, recorded, err := ownSetting(ctx, repo, WorkspaceForgeKey)
	switch {
	case err != nil:
		return "", fmt.Errorf("resolve %s: %w", ForgeKey, err)
	case !recorded:
		return "", undeclared
	case !inside:
		return "", fmt.Errorf("%s, so the forge kind written into it does not count: %w", reason, undeclared)
	case !validForge(Forge(kind)):
		return "", fmt.Errorf("git setting %s %q unsupported: one of %s", WorkspaceForgeKey, kind, forgeChoices())
	}
	return Forge(kind), nil
}

// checkoutMark says what repo has that no workspace gets from admission: HEAD on a branch, a ref or a
// remote on another host, "" for none. The branch of a stage of a gate is left out.
func checkoutMark(ctx context.Context, repo string) (string, error) {
	branch, err := workspaceBranch(ctx, repo)
	if err != nil {
		return "", err
	}
	if branch != "" {
		return "HEAD is on " + branch, nil
	}
	refs, err := util.RunGit(ctx, repo, "for-each-ref", "--format=%(refname)")
	if err != nil {
		return "", err
	}
	for _, ref := range strings.Fields(refs) {
		if !strings.HasPrefix(ref, stageBranches) {
			return "it holds " + ref, nil
		}
	}
	return remoteElsewhere(ctx, repo)
}

// workspaceBranch is the branch HEAD of repo is on, "" for none. In the linked worktree a gate made for a
// stage, which is on a branch of the gate, HEAD of the main worktree answers.
func workspaceBranch(ctx context.Context, repo string) (string, error) {
	branch, err := headBranch(ctx, repo)
	if err != nil || !strings.HasPrefix(branch, stageBranches) {
		return branch, err
	}
	folders, err := util.RunGit(ctx, repo, "rev-parse", "--path-format=absolute", "--git-dir", "--git-common-dir")
	if err != nil {
		return "", err
	}
	own, common, _ := strings.Cut(folders, "\n")
	if own == common {
		return branch, nil
	}
	return headBranch(ctx, repo, "--git-dir="+common)
}

// headBranch is the branch HEAD is on for git with options in repo, "" for none.
func headBranch(ctx context.Context, repo string, options ...string) (string, error) {
	branch, err := util.RunGit(ctx, repo, append(options, "symbolic-ref", "--quiet", "HEAD")...)
	if util.GitAnsweredUnset(ctx, err) {
		return "", nil
	}
	return branch, err
}

// remoteElsewhere names the first setting of repo that gives a remote on another host, "" for none. It
// leaves the address out, which can hold a password.
func remoteElsewhere(ctx context.Context, repo string) (string, error) {
	settings, err := util.RunGit(ctx, repo, "config", "--null", "--get-regexp", remoteAddresses)
	if err != nil && !util.GitAnsweredUnset(ctx, err) {
		return "", err
	}
	for _, setting := range strings.Split(settings, "\x00") {
		if key, address, _ := strings.Cut(setting, "\n"); !pathOnThisHost(address) {
			return key + " names another host", nil
		}
	}
	return "", nil
}

// ownSetting reads key from the repository's own configuration, and false when it is not set there: a
// setting of the user covers every repository, and one from a variable every process.
func ownSetting(ctx context.Context, repo, key string) (string, bool, error) {
	setting, err := util.RunGit(ctx, repo, "config", "--show-scope", "--get", key)
	if err != nil && !util.GitAnsweredUnset(ctx, err) {
		return "", false, err
	}
	scope, value, _ := strings.Cut(setting, "\t")
	return value, scope == "local", nil
}

// pathOnThisHost reports whether git takes address for a path and not for a host: a file URL, or words
// with no colon before the first slash.
func pathOnThisHost(address string) bool {
	first, _, _ := strings.Cut(address, "/")
	return strings.HasPrefix(address, "file://") || !strings.Contains(first, ":")
}
