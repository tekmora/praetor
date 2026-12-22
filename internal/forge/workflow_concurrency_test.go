// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
)

// TestRequiredCheckCancellation plants the original group and both review payloads.
func TestRequiredCheckCancellation(t *testing.T) {
	for _, event := range [...]string{"pull_request_review", "pull_request_review_comment"} {
		t.Run(event, func(t *testing.T) {
			doc := strings.Replace(hostedGateWorkflow, "jobs:", "  "+event+":\n"+ghworkflow.HostedGateConcurrency+"jobs:", 1)
			cancel := "${{ github.event_name == 'pull_request' || github.event_name == '" + event + "' }}"
			doc = strings.Replace(doc, ghworkflow.HostedGateConcurrencyCancel, cancel, 1)
			out := auditTriggers(t, triggerRepository(t, map[string]string{"matrix.yml": doc}))
			for _, want := range []string{"[WARN]", ".github/workflows/matrix.yml:", "pull_request and " + event,
				ghworkflow.HostedGateConcurrencyGroup, "required check", "rerun"} {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q in %s", want, out)
				}
			}
		})
	}
}

// TestRequiredCheckCancellationBoundaries distinguishes disjoint groups, optional jobs and unknown expressions.
func TestRequiredCheckCancellationBoundaries(t *testing.T) {
	const pair = "[pull_request, pull_request_review]"
	cases := []struct{ name, events, group, cancel, option, want string }{
		{"literal", pair, "ci", "true", "", "can cancel"},
		{"review only cancels", pair, "ci-${{ github.event.pull_request.number }}", "${{ github.event_name == 'pull_request_review' }}", "", "can cancel"},
		{"PR only cancels", pair, "ci", ghworkflow.HostedGateConcurrencyCancel, "", "can cancel"},
		{"unrelated cancellation", pair, "ci", "${{ github.event_name == 'push' }}", "", "replace a pending"},
		{"unrelated event", "[pull_request, merge_group]", ghworkflow.HostedGateConcurrencyGroup, "true", "", ""},
		{"other shared event", "[pull_request, push]", "ci", "true", "", "can cancel"},
		// Disabling in-progress cancellation still leaves one pending slot.
		{"disabled", pair, "ci", "false", "", "replace a pending"},
		{"absent", pair, "ci", "", "", "replace a pending"},
		{"absent disjoint", pair, "${{ github.run_id }}", "", "", ""},
		{"single event", "pull_request", "ci", "true", "", ""},
		{"no PR", "[pull_request_review, pull_request_review_comment]", "ci", "true", "", ""},
		{"distinct events", pair, "ci-${{ github.event_name }}", "true", "", ""},
		{"distinct runs", pair, "${{ github.run_id }}", "true", "", ""},
		{"optional", pair, "ci", "true", "    continue-on-error: true\n", ""},
		{"unknown group", pair, "${{ vars.pool }}", "true", "", "[NOTE]"},
		{"mixed group", pair, "${{ github.event_name }}-${{ vars.pool }}", "true", "", "[NOTE]"},
		{"unknown cancel", pair, "ci", "${{ inputs.cancel }}", "", "replace a pending"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := "on: " + tc.events + "\nconcurrency:\n  group: " + tc.group
			if tc.cancel != "" {
				doc += "\n  cancel-in-progress: " + tc.cancel
			}
			doc += "\njobs:\n  gate:\n" + tc.option + "    runs-on: ubuntu-latest\n    steps:\n" + ghworkflow.HostedGateDraftStep + gateRunStep
			out := auditTriggers(t, triggerRepository(t, map[string]string{"ci.yml": doc}))
			if tc.want == "" && strings.Contains(out, "concurrency group") || !strings.Contains(out, tc.want) {
				t.Fatalf("want concurrency diagnostic %q, got %s", tc.want, out)
			}
		})
	}
}

// TestWorkflowConcurrencyQueues covers shorthand and the bounded multi-run queue.
func TestWorkflowConcurrencyQueues(t *testing.T) {
	for _, tc := range []struct{ group, want string }{
		{"ci", "replace a pending"},
		{"{group: ci, queue: single}", "replace a pending"},
		{"{group: ci, queue: max}", "queue is full"},
	} {
		t.Run(tc.group, func(t *testing.T) {
			doc := strings.Replace(hostedGateWorkflow, "jobs:", "  pull_request_review:\nconcurrency: "+tc.group+"\njobs:", 1)
			out := auditTriggers(t, triggerRepository(t, map[string]string{"ci.yml": doc}))
			if !strings.Contains(out, "[WARN]") || !strings.Contains(out, tc.want) {
				t.Fatalf("want warning about %q, got %s", tc.want, out)
			}
		})
	}
}

// TestWorkflowConcurrencyPartialContexts keeps proven jobs on either side of an unread call.
func TestWorkflowConcurrencyPartialContexts(t *testing.T) {
	const call = "  commits:\n    uses: " + testExternalRef + "\n"
	const header = "on: [pull_request, pull_request_review]\nconcurrency: {group: ci, cancel-in-progress: true}\njobs:\n"
	for _, tc := range []struct{ name, id, want string }{
		{"before", "build", "can cancel"},
		{"after", "gate", "can cancel"},
		{"only unread", "", "cannot determine required checks"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := header + call
			if tc.id != "" {
				doc += "  " + tc.id + ":\n    runs-on: x\n    steps:\n" + ghworkflow.HostedGateDraftStep + gateRunStep
			}
			out := auditTriggers(t, triggerRepository(t, map[string]string{"ci.yml": doc}))
			if !strings.Contains(out, tc.want) || strings.Contains(out, "[NOTE]") != (tc.id == "") {
				t.Fatalf("want %q, got %s", tc.want, out)
			}
			if names, err := workflowPullRequestContexts([]byte(doc)); err == nil || names != nil {
				t.Fatalf("ruleset must reject partial inventory, got %v, %v", names, err)
			}
		})
	}
}
