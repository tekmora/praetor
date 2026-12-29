// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package flavor

import (
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/templates"
)

// writeFlavorWorkflows renders the workflows flv scaffolds into a new repository, each through edit, and
// returns the repository and how many there are.
func writeFlavorWorkflows(t *testing.T, flv Flavor, edit func(string) string) (string, int) {
	t.Helper()
	files := map[string]string{}
	for _, tmpl := range flv.RequiredTemplates() {
		if !strings.HasPrefix(tmpl.Path, ".github/workflows/") || tmpl.Source == "" {
			continue
		}
		body, err := templateContent(tmpl, templates.Context{RepoName: "widget", Owner: "acme"})
		if err != nil {
			t.Fatalf("%s %s: %v", flv.Name(), tmpl.Path, err)
		}
		files[tmpl.Path] = edit(body)
	}
	return seedRepo(t, files), len(files)
}

// Every workflow a flavor scaffolds with a required check triggers on merge_group, so no scaffold makes a declared
// queue wait for ever. The same workflows without the trigger are found.
func TestFlavorWorkflows_ReportForMergeGroups(t *testing.T) {
	checked := 0
	for _, flv := range builtinFlavorList() {
		root, written := writeFlavorWorkflows(t, flv, func(body string) string { return body })
		if written == 0 {
			continue
		}
		findings, err := forge.MergeQueueFindings(t.Context(), root, nil)
		if err != nil || len(findings) != 0 {
			t.Errorf("%s: %v, %v", flv.Name(), findings, err)
		}
		contexts, err := forge.RequiredStatusContexts(t.Context(), root, forge.ForMergeQueue(true))
		if err != nil {
			t.Fatal(err)
		}
		if len(contexts) == 0 {
			continue
		}
		checked++
		requireNeverMissing(t, flv.Name(), root, contexts)
		planted, _ := writeFlavorWorkflows(t, flv, func(body string) string { return strings.Replace(body, ghworkflow.HostedGateMergeGroupTrigger, "", 1) })
		if findings, err = forge.MergeQueueFindings(t.Context(), planted, nil); err != nil || len(findings) == 0 {
			t.Errorf("%s: workflows without the trigger were not found: %v", flv.Name(), err)
		}
	}
	if checked == 0 {
		t.Fatal("no flavor with a required check was judged")
	}
}

// requireNeverMissing judges the checks of the flavor's workflows for a declared queue. None may be missing, which
// would stop a sync and fail an audit. Each workflow carries a concurrency block, which is not a plain form, so each
// check is unknown under that word and the queue is not on by default.
func requireNeverMissing(t *testing.T, flavor, root string, contexts []string) {
	t.Helper()
	testsupport.InitGitRepoWithOrigin(t, root, "")
	testsupport.RunFixtureGit(t, root, []string{"add", "-A"}, []string{"commit", "--quiet", "--allow-empty", "-m", "scaffold"},
		[]string{"update-ref", "refs/remotes/origin/main", "HEAD"})
	declared := forge.QueueTarget{Repository: "acme/widget", Contexts: contexts, Policy: config.BranchProtectionPolicy{MergeQueue: true}}
	got, err := forge.DecideMergeQueue(t.Context(), root, declared, &forge.LiveBranchProtection{Branch: "main"}, forge.RepositoryFacts{})
	if err != nil || got.Stall != "" || len(got.Unknown) != len(contexts) {
		t.Errorf("%s: %+v, %v; want %d unknown checks and none missing", flavor, got, err, len(contexts))
		return
	}
	for _, unknown := range got.Unknown {
		if !strings.Contains(unknown, "is unknown (concurrency)") {
			t.Errorf("%s: %s", flavor, unknown)
		}
	}
}

// A flavor workflow that compares with the base of a pull request takes the one of a merge group too, so a
// queued run never compares with nothing.
func TestFlavorWorkflows_TakeTheBaseOfAMergeGroup(t *testing.T) {
	compared := 0
	for _, flv := range builtinFlavorList() {
		writeFlavorWorkflows(t, flv, func(body string) string {
			if strings.Contains(body, ghworkflow.PullRequestBaseField) {
				compared++
				if strings.Count(body, ghworkflow.PullRequestBaseField) != strings.Count(body, ghworkflow.MergeGroupBaseField) {
					t.Errorf("%s: a base that is empty for a merge group:\n%s", flv.Name(), body)
				}
			}
			return body
		})
	}
	if compared == 0 {
		t.Fatal("no flavor workflow compares with a base")
	}
}
