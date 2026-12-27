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

// RemoteWorkspace reports whether repo is the root of the workspace of a remote step as admission makes
// it: a repository of its own that names itself so, with HEAD on no branch, no ref and no remote but one
// on this host. A checkout on a workstation has a ref, and a new one has HEAD on a branch, so the setting
// written there by hand does not count, nor does a variable that hands it to git.
func RemoteWorkspace(ctx context.Context, repo string) (bool, error) {
	if err := requireIdentityInputs(ctx, repo); err != nil {
		return false, err
	}
	value, own, err := ownSetting(ctx, repo, RemoteWorkspaceKey)
	if err != nil || !own || value != "true" {
		return false, err
	}
	// A folder below the root can be another checkout on the workstation, which nothing here shows.
	below, err := util.RunGit(ctx, repo, "rev-parse", "--show-prefix")
	if err != nil || below != "" {
		return false, err
	}
	if _, err := util.RunGit(ctx, repo, "symbolic-ref", "--quiet", "HEAD"); !util.GitAnsweredUnset(ctx, err) {
		return false, err // no error: HEAD is on a branch
	}
	ref, err := util.RunGit(ctx, repo, "for-each-ref", "--count=1", "--format=%(refname)")
	if err != nil || ref != "" {
		return false, err
	}
	return remotesOnThisHost(ctx, repo)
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
	inside, err := RemoteWorkspace(ctx, repo)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", ForgeKey, err)
	}
	if !inside {
		return "", undeclared
	}
	kind, recorded, err := ownSetting(ctx, repo, WorkspaceForgeKey)
	switch {
	case err != nil:
		return "", fmt.Errorf("resolve %s: %w", ForgeKey, err)
	case !recorded:
		return "", undeclared
	case !validForge(Forge(kind)):
		return "", fmt.Errorf("git setting %s %q unsupported: one of %s", WorkspaceForgeKey, kind, forgeChoices())
	}
	return Forge(kind), nil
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

// remotesOnThisHost reports whether every remote of repo is a path on this host, which none is too.
func remotesOnThisHost(ctx context.Context, repo string) (bool, error) {
	settings, err := util.RunGit(ctx, repo, "config", "--null", "--get-regexp", remoteAddresses)
	if err != nil && !util.GitAnsweredUnset(ctx, err) {
		return false, err
	}
	for _, setting := range strings.Split(settings, "\x00") {
		if _, address, _ := strings.Cut(setting, "\n"); !pathOnThisHost(address) {
			return false, nil
		}
	}
	return true, nil
}

// pathOnThisHost reports whether git takes address for a path and not for a host: a file URL, or words
// with no colon before the first slash.
func pathOnThisHost(address string) bool {
	first, _, _ := strings.Cut(address, "/")
	return strings.HasPrefix(address, "file://") || !strings.Contains(first, ":")
}
