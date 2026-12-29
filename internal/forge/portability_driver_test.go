// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
)

// A workflow may come from a newer merge commit than the PR head under test.
// Replay both jobs in an empty checkout, with a stub for the read-only contents API.
func TestPortability_WorkflowDriver(t *testing.T) {
	spec, err := ghworkflow.Parse([]byte(readPortability(t)))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"harness", "windows-shard"} {
		job := spec.Jobs[name]
		i, j := driverStepIndices(t, job)
		loader, checkout := job.Steps[i], job.Steps[j]
		if i >= j || checkout.With["persist-credentials"] != false ||
			checkout.With["ref"] != "${{ github.event.pull_request.head.sha || github.sha }}" {
			t.Fatalf("%s needs the workflow driver before a credential-free topic checkout", name)
		}
		run, found := findJobStep(job, "Test Every Package")
		if !found || !strings.Contains(run.Run, `source "$RUNNER_TEMP/portability_isolated.sh" "$adopt" "$cli" "$cli_half"`) {
			t.Fatalf("%s must use the staged driver", name)
		}
		replayDriverFetch(t, loader.Run)
		// Moving an alias leaves its reported source line at the anchor.
		job.Steps[i], job.Steps[j] = job.Steps[j], job.Steps[i]
		if moved, source := driverStepIndices(t, job); moved < source {
			t.Errorf("%s accepted a loader moved after checkout", name)
		}
	}
}

// driverStepIndices returns the execution positions of the loader and checkout.
func driverStepIndices(t *testing.T, job workflowJob) (int, int) {
	t.Helper()
	loader := mustStepIndex(t, job, func(s workflowStep) bool { return s.Name == "Stage Workflow Test Driver" })
	checkout := mustStepIndex(t, job, func(s workflowStep) bool { return s.Name == "Checkout Source Code" })
	return loader, checkout
}

// replayDriverFetch checks that only a complete, nonempty workflow driver runs.
func replayDriverFetch(t *testing.T, run string) {
	t.Helper()
	const stub = `set -euo pipefail
RUNNER_TEMP=$1 GITHUB_REPOSITORY=sample/fork GITHUB_WORKFLOW_SHA=workflow GITHUB_SHA=topic result=$2
gh() {
  test "$*" = "api -H Accept: application/vnd.github.raw+json repos/sample/fork/contents/.github/scripts/portability_isolated.sh?ref=workflow" || return 99
  if [ "$result" = empty ]; then return 0; fi
  printf '%s\n' 'echo workflow-driver'
  if [ "$result" = failure ]; then return 7; fi
}
`
	for _, result := range []string{"ok", "failure", "empty"} {
		root := t.TempDir()
		out, err := util.RunCommand(t.Context(), root, "bash", "-c", stub+run+"\n"+`source "$RUNNER_TEMP/portability_isolated.sh"`,
			"driver", filepath.ToSlash(root), result)
		if result == "ok" && (err != nil || out != "workflow-driver") || result != "ok" && (err == nil || strings.Contains(out, "workflow-driver")) {
			t.Fatalf("driver retrieval %s yielded %q, %v", result, out, err)
		}
	}
}
