// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"strconv"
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
				ghworkflow.HostedGateConcurrencyGroup, "required check", "github.event_name"} {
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
		{"push ref", "[pull_request, push]", "${{ github.workflow }}-${{ github.ref }}", "true", "", ""},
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
			if tc.want == "replace a pending" && strings.Contains(out, "can cancel") {
				t.Fatalf("unrelated event must not cancel in progress: %s", out)
			}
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
		{"{group: ci, queue: max}", ""},
		{"~", ""}, {"", ""}, {"''", ""}, {"{group: null}", ""},
		{"*shared", "can cancel"},
	} {
		t.Run(tc.group, func(t *testing.T) {
			doc := "defaults: &shared {group: ci, cancel-in-progress: true}\n" + strings.Replace(hostedGateWorkflow, "jobs:", "  pull_request_review:\nconcurrency: "+tc.group+"\njobs:", 1)
			out := auditTriggers(t, triggerRepository(t, map[string]string{"ci.yml": doc}))
			if tc.want == "" {
				if strings.Contains(out, "concurrency group") {
					t.Fatalf("unexpected finding: %s", out)
				}
				return
			}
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

// TestWorkflowConcurrencyLengthBounds plants understood expressions on both sides of each limit.
func TestWorkflowConcurrencyLengthBounds(t *testing.T) {
	const comparison = "github.event_name == 'pull_request'"
	for _, n := range []int{maxConditionLength, maxConditionLength + 1} {
		group := strings.Repeat("x", n)
		doc := strings.Replace(hostedGateWorkflow, "jobs:", "  pull_request_review:\nconcurrency: "+group+"\njobs:", 1)
		out := auditTriggers(t, triggerRepository(t, map[string]string{"ci.yml": doc}))
		if strings.Contains(out, "[NOTE]") != (n > maxConditionLength) || strings.Contains(out, group) || !strings.Contains(out, "github.event_name") {
			t.Errorf("group length %d: unexpected diagnostic %.300s", n, out)
		}
		expr := strings.Replace(comparison, "==", strings.Repeat(" ", n-len(comparison))+"==", 1)
		cancel := yamlNode(t, "${{ "+expr+" }}")
		if pairCancellation(&cancel, "pull_request_review") != (n == maxConditionLength) {
			t.Errorf("cancel length %d", n)
		}
	}
}

// TestReviewReleaseWriteExpression evaluates the rendered job guards with the existing boolean reducer.
func TestReviewReleaseWriteExpression(t *testing.T) {
	spec, err := ghworkflow.Parse([]byte(ghworkflow.RenderReviewHoldReleaseWorkflow()))
	if err != nil {
		t.Fatal(err)
	}
	writer, reader := spec.Jobs["release"], spec.Jobs["inspect"]
	scopes, _ := writeScopes(&writer.Permissions)
	if grantsWrite(&spec.Permissions) || grantsWrite(&reader.Permissions) || len(scopes) != 1 || scopes[0] != "actions" {
		t.Error("only release may request write access")
	}
	for _, tc := range []struct {
		event, ref, workflow string
		fork, write, inspect bool
	}{
		{"schedule", "", "", false, true, false},
		{"workflow_dispatch", "refs/heads/main", "", false, true, false},
		{"workflow_dispatch", "refs/heads/topic", "", false, false, false},
		{"pull_request_review", "refs/pull/1/merge", "refs/pull/1/merge", false, false, true},
		{"pull_request_review_comment", "refs/pull/1/merge", "", false, false, true},
		{"pull_request_review", "refs/pull/1/merge", "refs/heads/main", true, false, true},
		{"pull_request_review", "refs/pull/1/merge", "refs/heads/main", false, true, false},
		{"pull_request_review", "refs/heads/main", "refs/heads/topic", false, false, true},
		{"pull_request_review", "", "", false, false, true},
	} {
		facts := strings.NewReplacer(
			ghworkflow.ReviewHoldReleaseCondition(), "true",
			"github.event_name == 'schedule'", strconv.FormatBool(tc.event == "schedule"),
			"github.event_name == 'pull_request_review'", strconv.FormatBool(tc.event == "pull_request_review"),
			"github.event_name == 'pull_request_review_comment'", strconv.FormatBool(tc.event == "pull_request_review_comment"),
			"github.event.pull_request.head.repo.full_name != github.repository", strconv.FormatBool(tc.fork),
			"github.event.repository.default_branch != ''", "true",
			"github.workflow_ref == format('{0}/.github/workflows/review-hold-release.yml@refs/heads/{1}', github.repository, github.event.repository.default_branch)", strconv.FormatBool(tc.workflow == "refs/heads/main"),
			"github.workflow_ref == ''", strconv.FormatBool(tc.workflow == ""),
			"github.ref == format('refs/heads/{0}', github.event.repository.default_branch)", strconv.FormatBool(tc.ref == "refs/heads/main"),
		)
		requireJobRuns(t, "release "+tc.event, facts.Replace(writer.If), "fixture/repo", pullRequestRun{}, tc.write)
		requireJobRuns(t, "inspect "+tc.event, facts.Replace(reader.If), "fixture/repo", pullRequestRun{}, tc.inspect)
	}
}
