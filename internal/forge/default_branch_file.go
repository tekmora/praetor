// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/url"

	"github.com/cordanaLLM/praetor/internal/util"
)

// ErrForgeOffline says that a file was not asked for, because the audit around the call reads nothing from the forge.
var ErrForgeOffline = errors.New("offline")

type publicEndpointKey struct{}

// WithPublicEndpoint names the GitHub REST API DefaultBranchFile asks without a login: the one the login of the audit
// around the call belongs to. Without it that is https://api.github.com.
func WithPublicEndpoint(ctx context.Context, endpoint string) context.Context {
	return context.WithValue(ctx, publicEndpointKey{}, endpoint)
}

// DefaultBranchFile reads the file path of the public repository owner/repo on GitHub as its default branch holds it.
// It asks with the opener the called workflows are read through, the one of the audit around the call
// (WithWorkflowAudit), else the one of the process (UseWorkflowReader). Where that opener has no login, or the forge
// refuses the read made with it, it asks once more without a login: a public file needs none. An offline audit asks
// for nothing and answers ErrForgeOffline.
func DefaultBranchFile(ctx context.Context, owner, repo, path string) ([]byte, error) {
	audit := workflowAuditOf(ctx)
	switch {
	case audit == nil:
		return nil, errors.New("no forge reader is set up")
	case audit.open == nil:
		return nil, fmt.Errorf("%w: rerun without %s to read it", ErrForgeOffline, audit.offlineFlag)
	}
	if err := util.ValidateGitHubRepositoryIdentity(owner, repo); err != nil {
		return nil, err
	}
	escaped, err := escapeSegments(path)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, reusableWorkflowTimeout)
	defer cancel()
	what := fmt.Sprintf("%s of %s/%s", path, owner, repo)
	request := fmt.Sprintf("/repos/%s/%s/contents/%s", url.PathEscape(owner), url.PathEscape(repo), escaped)
	driver, refused := audit.open(ctx)
	if driver != nil {
		data, err := driver.rawFile(ctx, what, request)
		if err == nil {
			return data, nil
		}
		refused = err.Error()
	}
	endpoint := "" // the default of NewGitHubDriver
	if named, ok := ctx.Value(publicEndpointKey{}).(string); ok {
		endpoint = named
	}
	data, err := NewGitHubDriver("", endpoint).rawFile(ctx, what, request)
	if err != nil {
		return nil, fmt.Errorf("%s; without a login: %w", cmp.Or(refused, "no login"), err)
	}
	return data, nil
}
