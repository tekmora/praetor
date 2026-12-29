// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
)

// workflowActive is the state of a workflow GitHub runs.
const workflowActive = "active"

// ForgeState is what GitHub reports beside the protection of a branch that a proof about its merge groups needs. What
// was not read stays empty, and proves nothing.
type ForgeState struct {
	// Head is the commit of the branch.
	Head string
	// Workflows is the state of each workflow of the repository by its path, nil when the list was not read.
	Workflows map[string]string
}

// QueueState reads the ForgeState of branch: the branch itself, and one page of the workflow list, at most
// issuesPerPage workflows. A workflow past that page counts as not read.
func (g *GitHubDriver) QueueState(ctx context.Context, branch string) ForgeState {
	var state ForgeState
	if err := g.Authenticate(ctx); err != nil {
		return state
	}
	ctx, cancel := context.WithTimeout(ctx, defaultHTTPTimeout)
	defer cancel()
	var head struct {
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if g.readRepositoryObject(ctx, "branches/"+url.PathEscape(branch), &head) {
		state.Head = head.Commit.SHA
	}
	var list struct {
		Workflows []struct {
			Path  string `json:"path"`
			State string `json:"state"`
		} `json:"workflows"`
	}
	if !g.readRepositoryObject(ctx, fmt.Sprintf("actions/workflows?per_page=%d", issuesPerPage), &list) {
		return state
	}
	state.Workflows = make(map[string]string, len(list.Workflows))
	for i := 0; i < len(list.Workflows) && i < issuesPerPage; i++ {
		state.Workflows[list.Workflows[i].Path] = list.Workflows[i].State
	}
	return state
}

// readRepositoryObject reads one object of the repository into value, and reports whether GitHub answered with it.
func (g *GitHubDriver) readRepositoryObject(ctx context.Context, resource string, value any) bool {
	path, err := g.repoPath(resource)
	if err != nil {
		return false
	}
	body, status, err := g.sendRequest(ctx, http.MethodGet, path, nil)
	return err == nil && status == http.StatusOK && json.Unmarshal(body, value) == nil
}
