// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// TestUncalledReusableWorkflows: a call by owner and name is one of this repository when the origin remote says so, and
// without a readable origin whoever it names.
func TestUncalledReusableWorkflows(t *testing.T) {
	const shared = plannedWorkflowDir + "shared.yml"
	for _, tc := range []struct {
		name, origin, uses string
		uncalled           bool
	}{
		{"own name", "https://github.com/acme/widgets.git", "acme/widgets/" + shared + "@main", false},
		{"own name over ssh", "git@github.com:acme/widgets.git", "acme/widgets/" + shared + "@release/v1", false},
		{"recommended path", "https://github.com/acme/widgets.git", "$/" + shared, false},
		{"another repository", "https://github.com/acme/widgets.git", "acme/shared/" + shared + "@main", true},
		{"no origin", "", "acme/shared/" + shared + "@main", false},
		{"path with blanks", "https://github.com/acme/widgets.git", "\" ./" + shared + " \"", false},
		{"another file", "https://github.com/acme/widgets.git", "./" + plannedWorkflowDir + "shared.yaml", true},
		{"action in the same folder", "https://github.com/acme/widgets.git", "acme/widgets/.github/actions/shared.yml@main", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for name, body := range map[string]string{
				"shared.yml": "on: workflow_call\njobs: {a: {runs-on: x, steps: [{run: gh release create v1}]}}\n",
				"ci.yml":     "on: push\njobs:\n  a:\n    uses: " + tc.uses + "\n",
			} {
				writeWorkflow(t, root, name, body)
			}
			testsupport.InitGitRepoWithOrigin(t, root, tc.origin)
			got, err := UncalledReusableWorkflows(t.Context(), root, []string{shared, plannedWorkflowDir + "ci.yml"})
			if err != nil || slices.Contains(got, shared) != tc.uncalled || slices.Contains(got, plannedWorkflowDir+"ci.yml") {
				t.Fatalf("uncalled %v, %v; want shared.yml in it: %t", got, err, tc.uncalled)
			}
		})
	}
}

// TestUncalledReusableWorkflows_Refusals: no context, a cancelled one and a file that is no workflow are errors, and an
// empty list reads nothing.
func TestUncalledReusableWorkflows_Refusals(t *testing.T) {
	var none context.Context
	if _, err := UncalledReusableWorkflows(none, ".", nil); err == nil {
		t.Error("a nil context was accepted")
	}
	root := t.TempDir()
	if got, err := UncalledReusableWorkflows(t.Context(), root, nil); err != nil || got != nil {
		t.Errorf("no path: %v, %v", got, err)
	}
	writeWorkflow(t, root, "broken.yml", "on: [\n")
	if _, err := UncalledReusableWorkflows(t.Context(), root, []string{plannedWorkflowDir + "broken.yml"}); err == nil || !strings.Contains(err.Error(), "broken.yml") {
		t.Errorf("error = %v; want one naming broken.yml", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := UncalledReusableWorkflows(cancelled, root, []string{plannedWorkflowDir + "broken.yml"}); err == nil {
		t.Error("a cancelled context was accepted")
	}
}

// TestLocalCallSpellings: every reader of a call gives the same answer for ./ and $/, so a repository that follows GitHub's
// recommendation is judged as before.
func TestLocalCallSpellings(t *testing.T) {
	const pin = "0123456789abcdef0123456789abcdef01234567"
	read := func(root string) string {
		dir := t.TempDir()
		writeWorkflow(t, dir, "ci.yml", "on: pull_request\njobs:\n  call:\n    name: Call\n    uses: "+root+".github/workflows/called.yml\n")
		writeWorkflow(t, dir, "release.yml", "on:\n  push:\n    tags: ['v*']\njobs:\n  build:\n    uses: "+root+".github/workflows/build.yml\n")
		writeWorkflow(t, dir, "called.yml", "on: workflow_call\njobs:\n  inner:\n    name: Inner\n    runs-on: x\n    steps:\n"+ghworkflow.HostedGateDraftStep+"      - run: make\n")
		writeWorkflow(t, dir, "deep.yml", "on: workflow_call\njobs: {deep: {runs-on: x, steps: [{run: make}]}}\n")
		writeWorkflow(t, dir, "build.yml", "on: workflow_call\njobs:\n  again:\n    uses: "+root+".github/workflows/deep.yml\n  build:\n    runs-on: x\n    steps:\n      - run: go build ./...\n      - uses: actions/attest-build-provenance@"+pin+"\n")
		contexts, err := RequiredStatusContexts(t.Context(), dir)
		measured, provenanceErr := MeasureProvenance(t.Context(), dir)
		audit, auditErr := AuditWorkflowTriggers(t.Context(), WorkflowTriggerOptions{Root: dir})
		said := fmt.Sprintf("%v %v\n%+v %v\n%s %v", contexts, err, measured, provenanceErr, audit, auditErr)
		return strings.ReplaceAll(strings.ReplaceAll(said, "$/", "./"), dir, "")
	}
	short, recommended := read("./"), read("$/")
	if short != recommended || !strings.Contains(short, "Call / Inner") || !strings.Contains(short, "is not followed") {
		t.Errorf("the two forms differ:\n%s\n---\n%s", short, recommended)
	}
	if strings.Contains(short, "runs on a draft pull request") {
		t.Errorf("the called job begins with the draft step and is not read:\n%s", short)
	}
}

// TestRequiredContexts_AliasedFilters: a path filter counts behind an alias of the event, of its value and of the filter's
// own key, so a job that some pull requests never start is no required check.
func TestRequiredContexts_AliasedFilters(t *testing.T) {
	for on, want := range map[string]int{
		"{push: &filters {paths: ['src/**']}, *pr : *filters}":              0,
		"{push: &filters {paths: ['src/**']}, pull_request: *filters}":      0,
		"{pull_request: {*key : ['src/**']}}":                               0,
		"{push: &filters {branches: [main]}, pull_request: *filters}":       1,
		"{push: {paths: ['src/**']}, *pr : {types: [opened, synchronize]}}": 1,
	} {
		root := t.TempDir()
		writeWorkflow(t, root, "ci.yml", "env: {EVENT: &pr pull_request, KEY: &key paths}\non: "+on+"\njobs: {build: {name: Build, runs-on: x, steps: [{run: make}]}}\n")
		if got, err := RequiredStatusContexts(t.Context(), root); err != nil || len(got) != want {
			t.Errorf("%s: contexts %v, %v; want %d", on, got, err, want)
		}
	}
}

// TestWorkflowTriggers_Alias: an alias names the event it points to, in each shape an "on" key takes.
func TestWorkflowTriggers_Alias(t *testing.T) {
	const anchors = "env: {A: &workflow_call push, B: &ev workflow_call}\n"
	for on, want := range map[string]string{"*ev": "workflow_call", "[*ev]": "workflow_call", "[*workflow_call, pull_request]": "push pull_request",
		"{*workflow_call : {tags: [v1]}}": "push", "{workflow_call: *ev}": "workflow_call"} {
		spec, err := ghworkflow.Parse([]byte(anchors + "on: " + on + "\njobs: {a: {runs-on: x}}\n"))
		if err != nil {
			t.Fatalf("%s: %v", on, err)
		}
		if got := strings.Join(triggerNames(&spec.On), " "); got != want || startedByCallAlone(&spec.On) != (want == "workflow_call") {
			t.Errorf("%s: triggers %q, want %q", on, got, want)
		}
	}
}
