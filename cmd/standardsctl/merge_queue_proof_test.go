// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
)

const (
	// dynamicNameWorkflow reports a check named by a run alone.
	dynamicNameWorkflow = "on: [push, merge_group]\njobs:\n  x:\n    name: ${{ matrix.target }}\n    strategy:\n      matrix: ${{ fromJSON(needs.p.outputs.m) }}\n    runs-on: x\n"
	// toldWorkflow has a job whose condition a run alone tells.
	toldWorkflow = "on: [pull_request, merge_group]\njobs:\n  plan:\n    name: Plan\n    runs-on: x\n  told:\n    name: Told\n    needs: plan\n    if: needs.plan.outputs.go == 'true'\n    runs-on: x\n"
	// queueRecordPath is where sync --remote records the queue it wrote.
	queueRecordPath = ".github/rulesets/merge-queue.record.json"
)

// declaredQueuePolicy is the default policy with merge_queue: true.
func declaredQueuePolicy() *config.ResolvedPolicy {
	policy := config.DefaultPolicy()
	policy.BranchProtection.MergeQueue = true
	return policy
}

// liveQueueWith is a live praetor ruleset requiring checks beside a live queue.
func liveQueueWith(t *testing.T, checks ...string) map[int]map[string]any {
	t.Helper()
	return withQueueRuleset(liveRuleset(t, declaredProtection(false), checks, "active"), "refs/heads/main")
}

// Negative: a job named by a run alone beside a declared, live queue does not hide the required check whose workflow
// lacks the trigger.
func TestMergeQueueProof_AuditSeesPastARunTimeName(t *testing.T) {
	stub := &forgeStub{rulesets: liveQueueWith(t, "CI"), repo: orgRepo(true)}
	f := protectedFixture(t, false, "", stub)
	writeFixtureFile(t, f.dir, ".github/workflows/dyn.yml", dynamicNameWorkflow)
	publishDefaultBranch(t, f)
	out, err := liveProtectionAudit(t, f, declaredQueuePolicy())
	if err == nil {
		t.Fatalf("the audit passed a queue that waits for CI for ever:\n%s", out)
	}
	mustErrContain(t, err, "no merge group gets a result for the required check CI")
}

// Boundary: a required check that is not proven fails no audit of a declared, live queue. It is named on a [SKIP] line
// with the way out, with and without the settings of the repository.
func TestMergeQueueProof_AuditNamesTheUnprovenCheck(t *testing.T) {
	for label, status := range map[string]int{"settings read": 0, "settings unread": 500} {
		stub := &forgeStub{rulesets: liveQueueWith(t, "CI", "plan", "Told"), repo: orgRepo(true), repoStatus: status}
		out, err := mergeAudit(t, queuedCI+"  plan:\n    runs-on: x\n  told:\n    name: Told\n    needs: plan\n    if: needs.plan.outputs.go == 'true'\n    runs-on: x\n", stub, declaredQueuePolicy())
		if err != nil {
			t.Errorf("%s: the audit failed on what is not proven: %v", label, err)
		}
		mustContain(t, out, "[SKIP] Merge queue of main: declared, and not judged in full: Told is unknown (needs)", "list it in `status_contexts`")
	}
}

// Positive: sync --remote writes a declared queue although a required check is unknown, names the check, and the audit
// of a declared queue GitHub does not have yet passes with that line.
func TestMergeQueueProof_DeclaredQueueIsRespected(t *testing.T) {
	f, stub := queueRemoteFixture(t, true), &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset("Told")}, repo: orgRepo(false)}
	writeFixtureFile(t, f.dir, ".github/workflows/told.yml", toldWorkflow)
	contexts, err := forge.RequiredStatusContexts(t.Context(), f.dir, forge.ForMergeQueue(true))
	if err != nil {
		t.Fatal(err)
	}
	policy := config.DefaultPolicy().BranchProtection
	policy.MergeQueue = true
	if err := synthesizeRuleset(f.dir, "main", policy, contexts); err != nil {
		t.Fatal(err)
	}
	publishDefaultBranch(t, f)
	out, _, _ := runGuardedRemoteSync(t, f, stub)
	mustContain(t, out, "[SKIP] Merge queue of main: declared, and not judged in full: Told is unknown (needs)")
	if queueOf(stub) == nil {
		t.Errorf("the declared queue was not written:\n%s", out)
	}
	notLive := &forgeStub{rulesets: liveRuleset(t, declaredProtection(false), []string{"CI", "plan", "Told"}, "active"), repo: orgRepo(true)}
	out, err = mergeAudit(t, queuedCI+"  plan:\n    runs-on: x\n  told:\n    name: Told\n    needs: plan\n    runs-on: x\n", notLive, declaredQueuePolicy())
	if err != nil {
		t.Errorf("the audit failed a declared queue that is not there yet beside an unknown check: %v", err)
	}
	mustContain(t, out, "[SKIP] Merge queue of main: declared, and not judged in full: Told is unknown (needs)")
}

// A second sync of a converged forge writes nothing, and the record of the queue stays as the first one wrote it.
func TestMergeQueueProof_SecondSyncWritesNothing(t *testing.T) {
	f, stub := eligibleRemoteFixture(t), &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset()}, repo: orgRepo(false)}
	first, _, _ := runGuardedRemoteSync(t, f, stub)
	before := len(stub.recorded())
	out, _, _ := runGuardedRemoteSync(t, f, stub)
	if writes := stub.recorded()[before:]; len(writes) != 0 {
		t.Errorf("a second sync wrote %v\n%s", writes, out)
	}
	mustContain(t, first, "[INFO] Recording the merge queue in "+queueRecordPath)
	mustContain(t, readFixtureFile(t, f.dir, queueRecordPath), `"repository": "acme/widgets"`, `"branch": "main"`)
	if strings.Contains(out, "Recording the merge queue") {
		t.Errorf("the record was written again:\n%s", out)
	}
}

// Negative: a queue a person removes stays removed, the rule alone or the whole ruleset, and sync says which.
func TestMergeQueueProof_SyncLeavesARemovedQueueOff(t *testing.T) {
	for label, tc := range map[string]struct {
		remove func(*forgeStub)
		want   string
	}{
		"rule":    {func(s *forgeStub) { s.rulesets[2]["rules"] = []any{} }, "not on by default: somebody took the merge_queue rule out of ruleset"},
		"ruleset": {func(s *forgeStub) { delete(s.rulesets, 2) }, "not on by default: " + queueRecordPath + " says praetor wrote the merge queue of main"},
	} {
		f, stub := eligibleRemoteFixture(t), &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset()}, repo: orgRepo(true)}
		runGuardedRemoteSync(t, f, stub)
		tc.remove(stub)
		before := len(stub.recorded())
		out, _, _ := runGuardedRemoteSync(t, f, stub)
		mustContain(t, out, tc.want)
		if writes := stub.recorded()[before:]; len(writes) != 0 {
			t.Errorf("%s removed: the sync wrote %v", label, writes)
		}
		if strings.Contains(out, "still exists on GitHub while the policy declares no merge queue") {
			t.Errorf("%s removed: a ruleset without a queue is called an audit failure\n%s", label, out)
		}
	}
}

// Negative: GitHub refusing the queue leaves everything else written, and the sync still fails with a line that says
// what to do.
func TestMergeQueueProof_RefusedQueueLeavesTheRest(t *testing.T) {
	f, stub := eligibleRemoteFixture(t), &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset()}, repo: orgRepo(false)}
	inner := stub.handler()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rulesets") {
			stubRespond(w, http.StatusUnprocessableEntity, map[string]any{"message": "Invalid rule 'merge_queue'"})
			return
		}
		inner(w, r)
	}))
	defer server.Close()
	out, err := runSyncCmd(t, "--config="+f.manifestPath, "--remote", "--token=ghp_x", "--endpoint="+server.URL)
	mustErrContain(t, err, "the merge queue of main was not written, and the sync goes on with everything else")
	mustErrContain(t, err, "set overrides.branch_protection.merge_queue_off to the reason")
	mustErrContain(t, err, "Invalid rule 'merge_queue'")
	if stub.repo["allow_auto_merge"] != true || len(stub.storedLabels()) == 0 {
		t.Errorf("repository = %v, %d labels\n%s", stub.repo, len(stub.storedLabels()), out)
	}
	if _, err := os.Stat(filepath.Join(f.dir, filepath.FromSlash(queueRecordPath))); !os.IsNotExist(err) {
		t.Errorf("a queue GitHub refused was recorded: %v", err)
	}
}

// Boundary: a declared queue of a branch GitHub does not have yet is judged on the checkout all the same: a required
// check whose workflow lacks the trigger fails, and nothing is skipped in place of that verdict.
func TestMergeQueueProof_AuditJudgesAMissingBranch(t *testing.T) {
	stub := &forgeStub{rulesets: liveQueueWith(t, "CI"), repo: orgRepo(true), branchMissing: true}
	out, err := mergeAudit(t, ciWorkflow, stub, declaredQueuePolicy())
	if err == nil {
		t.Fatalf("a queue that waits for CI passed:\n%s", out)
	}
	mustErrContain(t, err, "no merge group gets a result for the required check CI")
}
