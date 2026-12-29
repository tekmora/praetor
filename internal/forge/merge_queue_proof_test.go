// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// forgeStateOf is what GitHub reports for the checkout at root: origin/main as the head of main, and every workflow
// active.
func forgeStateOf(t *testing.T, root string) ForgeState {
	t.Helper()
	state := ForgeState{Workflows: map[string]string{}}
	if probe, err := util.RunGitProbe(t.Context(), root, 256, "rev-parse", "--verify", "--quiet", "refs/remotes/origin/main"); err == nil {
		state.Head = strings.TrimSpace(string(probe.Stdout))
	}
	files, err := filepath.Glob(filepath.Join(root, ".github", "workflows", "*.y*ml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		state.Workflows[".github/workflows/"+filepath.Base(file)] = workflowActive
	}
	return state
}

// decideAt is DecideMergeQueue with what GitHub reports for the checkout at root.
func decideAt(t *testing.T, root string, target QueueTarget, live *LiveBranchProtection, facts RepositoryFacts) (QueueDecision, error) {
	t.Helper()
	target.Forge = forgeStateOf(t, root)
	return DecideMergeQueue(t.Context(), root, target, live, facts)
}

// publishCheckout commits the files of the checkout at root and records the commit as origin/main: the default branch as
// the checkout knows it from the forge remote.
func publishCheckout(t *testing.T, root string) {
	t.Helper()
	testsupport.InitGitRepoWithOrigin(t, root, "")
	testsupport.RunFixtureGit(t, root, []string{"add", "-A"}, []string{"commit", "--quiet", "--allow-empty", "-m", "workflows"},
		[]string{"update-ref", "refs/remotes/origin/main", "HEAD"})
}

// writeCheckoutFile writes the file at rel, a slash path, of the checkout at root.
func writeCheckoutFile(t *testing.T, root, rel, content string) {
	t.Helper()
	if err := util.MkdirConfined(root, filepath.Dir(filepath.FromSlash(rel)), util.TrackedDirPerm); err != nil {
		t.Fatal(err)
	}
	if err := util.WriteFileConfined(root, filepath.FromSlash(rel), []byte(content), util.TrackedFilePerm); err != nil {
		t.Fatal(err)
	}
}

// proofDecision decides for a public organisation repository with the workflows in files, over live.
func proofDecision(t *testing.T, files map[string]string, policy config.BranchProtectionPolicy, live *LiveBranchProtection) QueueDecision {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		writeCheckoutFile(t, root, name, body)
	}
	publishCheckout(t, root)
	got, err := decideAt(t, root, QueueTarget{Repository: "acme/widgets", Policy: policy}, live, orgFacts)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// A matrix name only a run can tell hides no check: one without the trigger and one of no workflow still stall a
// declared queue.
func TestMergeQueueProof_RunTimeNameHidesNothing(t *testing.T) {
	files := map[string]string{
		".github/workflows/ci.yml":   groupedWorkflow,
		".github/workflows/docs.yml": ungroupedDocs,
		".github/workflows/dyn.yml":  "on: [push, merge_group]\njobs:\n  x:\n    name: ${{ matrix.target }}\n    strategy:\n      matrix: ${{ fromJSON(needs.p.outputs.m) }}\n    runs-on: x\n",
	}
	for _, check := range []string{"Docs Check", "external/cla"} {
		got := proofDecision(t, files, config.BranchProtectionPolicy{MergeQueue: true}, liveBranch(t, "q", "SQUASH", check))
		if !strings.Contains(got.Stall, check) {
			t.Errorf("%s is not named: stall=%q reason=%q", check, got.Stall, got.Reason)
		}
	}
}

// A matrix or a call behind a job that skips is not proven either way: nothing is evaluated, so the default stays off
// and the check is named with its word.
func TestMergeQueueProof_NeedsAndCallsAreUnknown(t *testing.T) {
	files := map[string]string{
		".github/workflows/ci.yml": "on: [pull_request, merge_group]\njobs:\n  plan:\n    name: Plan\n    if: github.event_name == 'pull_request'\n    runs-on: x\n" +
			"  legs:\n    needs: plan\n    name: Leg ${{ matrix.os }}\n    strategy:\n      matrix:\n        os: [a]\n    runs-on: x\n" +
			"  call:\n    needs: plan\n    name: Call\n    uses: ./.github/workflows/called.yml\n",
		".github/workflows/called.yml": "on: workflow_call\njobs:\n  inner: {name: Inner, runs-on: x}\n",
	}
	for check, word := range map[string]string{"Leg a": "matrix", "Call / Inner": "uses"} {
		got := proofDecision(t, files, config.BranchProtectionPolicy{}, liveBranch(t, "", "", check))
		if got.On || !got.Unread || !strings.Contains(got.Reason, check+" is unknown ("+word+")") {
			t.Errorf("%s: %+v", check, got)
		}
	}
}

// A skipped, an advisory and an aggregate-covered job of a called workflow stall no declared queue: what a called
// workflow reports is not read, so each is unknown.
func TestMergeQueueProof_CalledJobsStallNothing(t *testing.T) {
	const gate = "  gate: {name: Gate, needs: [inner], if: \"always()\", runs-on: x}\n"
	for label, called := range map[string]string{
		"skipped":  "  inner: {name: Inner, if: \"github.event_name == 'pull_request'\", runs-on: x}\n",
		"advisory": "  inner: {name: Inner, continue-on-error: true, runs-on: x}\n",
		"covered":  "  inner: {name: Inner, runs-on: x}\n" + gate,
	} {
		files := map[string]string{
			".github/workflows/ci.yml":     "on: [pull_request, merge_group]\njobs:\n  call:\n    name: Call\n    uses: ./.github/workflows/called.yml\n",
			".github/workflows/called.yml": "on: workflow_call\njobs:\n" + called,
		}
		got := proofDecision(t, files, config.BranchProtectionPolicy{MergeQueue: true}, liveBranch(t, "q", "SQUASH", "Call / Inner"))
		if got.Stall != "" || !got.Unread || !strings.Contains(got.Reason, "Call / Inner is unknown (uses)") {
			t.Errorf("%s: %+v", label, got)
		}
	}
}

// A queue whose rule a person took out of praetor's ruleset, or whose ruleset a person deleted after praetor recorded
// it, stays off and is named.
func TestMergeQueueProof_RemovedQueueStaysOff(t *testing.T) {
	const record = `{"repository":"acme/widgets","branch":"main","ruleset":"praetor-main-protection merge queue"}`
	ci := map[string]string{".github/workflows/ci.yml": groupedWorkflow}
	stripped := liveBranch(t, "", "", "Unit Tests")
	stripped.QueueRuleset = &LiveQueueRuleset{ID: 2, Enforcement: "active"}
	if got := proofDecision(t, ci, config.BranchProtectionPolicy{}, stripped); got.On || !strings.Contains(got.Reason, "took the merge_queue rule out of ruleset") {
		t.Errorf("rule taken out: %+v", got)
	}
	deleted := map[string]string{".github/workflows/ci.yml": groupedWorkflow, ".github/rulesets/merge-queue.record.json": record}
	if got := proofDecision(t, deleted, config.BranchProtectionPolicy{}, liveBranch(t, "", "", "Unit Tests")); got.On || !strings.Contains(got.Reason, "somebody deleted it") {
		t.Errorf("ruleset deleted: %+v", got)
	}
}

// No shape outside the plain forms turns the default on: each was once read as proven, or could hold a group back.
func TestMergeQueueProof_OnlyPlainFormsTurnTheDefaultOn(t *testing.T) {
	const head = "on: [pull_request, merge_group]\njobs:\n"
	job := func(extra string) string { return head + "  a:\n    name: A\n    runs-on: x\n" + extra }
	for label, tc := range map[string]struct{ workflow, check string }{
		"negated head ref":       {job("    if: \"!github.head_ref == 'x'\"\n"), "A"},
		"negated event":          {job("    if: \"!github.event_name == 'pull_request'\"\n"), "A"},
		"skipped need overruled": {head + "  p: {name: P, if: \"github.event_name == 'pull_request'\", runs-on: x}\n  a: {name: A, needs: [p], if: \"!failure()\", runs-on: x}\n", "A"},
		"matrix":                 {head + "  a:\n    name: A ${{ matrix.os }}\n    strategy: {matrix: {os: [l]}}\n    runs-on: x\n", "A l"},
		"workflow concurrency":   {"concurrency:\n  group: ci\n  cancel-in-progress: true\n" + job(""), "A"},
		"job concurrency":        {job("    concurrency: ci-${{ github.head_ref }}\n"), "A"},
		"environment":            {job("    environment: production\n"), "A"},
	} {
		got := proofDecision(t, map[string]string{".github/workflows/ci.yml": tc.workflow}, config.BranchProtectionPolicy{}, liveBranch(t, "", "", tc.check))
		if got.On || !got.Unread {
			t.Errorf("%s: %+v", label, got)
		}
	}
}

// A matrix behind a call whose called jobs all skip for a merge group never reports: the default stays off.
func TestMergeQueueProof_MatrixBehindACall(t *testing.T) {
	files := map[string]string{
		".github/workflows/ci.yml": "on: [pull_request, merge_group]\njobs:\n  pre: {name: Pre, uses: ./.github/workflows/called.yml}\n" +
			"  legs:\n    needs: [pre]\n    name: Leg ${{ matrix.os }}\n    strategy: {matrix: {os: [a, b]}}\n    runs-on: x\n",
		".github/workflows/called.yml": "on: workflow_call\njobs:\n  i: {name: I, if: \"github.event_name == 'pull_request'\", runs-on: x}\n",
	}
	if got := proofDecision(t, files, config.BranchProtectionPolicy{}, liveBranch(t, "", "", "Leg a", "Leg b")); got.On {
		t.Errorf("the default turned the queue on: %+v", got)
	}
}

// The proof reads the default branch of the forge remote: a trigger only the working tree has proves nothing, and a
// checkout without that branch leaves every check unknown.
func TestMergeQueueProof_ReadsTheDefaultBranch(t *testing.T) {
	root := t.TempDir()
	writeCheckoutFile(t, root, ".github/workflows/ci.yml", "on: pull_request\njobs:\n  a: {name: A, runs-on: x}\n")
	publishCheckout(t, root)
	writeCheckoutFile(t, root, ".github/workflows/ci.yml", "on: [pull_request, merge_group]\njobs:\n  a: {name: A, runs-on: x}\n")
	writeCheckoutFile(t, root, ".github/workflows/new.yml", "on: merge_group\njobs:\n  n: {name: New, runs-on: x}\n")
	target := QueueTarget{Repository: "acme/widgets", Contexts: []string{"A", "New"}}
	got, err := decideAt(t, root, target, liveBranch(t, "", ""), orgFacts)
	if err != nil || got.On || !strings.Contains(got.Reason, "A (no merge_group trigger in .github/workflows/ci.yml on origin/main") ||
		!strings.Contains(got.Reason, "New (no workflow on origin/main names it; merge its workflow into main and fetch it)") {
		t.Errorf("the working tree was read: %+v, %v", got, err)
	}
	bare := t.TempDir()
	writeCheckoutFile(t, bare, ".github/workflows/ci.yml", "on: [pull_request, merge_group]\njobs:\n  a: {name: A, runs-on: x}\n")
	got, err = decideAt(t, bare, QueueTarget{Repository: "acme/widgets"}, liveBranch(t, "", "", "A"), orgFacts)
	if err != nil || got.On || !got.Unread || !strings.Contains(got.Reason, "A is unknown (unfetched); run 'git fetch origin main'") {
		t.Errorf("a checkout without the default branch: %+v, %v", got, err)
	}
}

// A check pinned to an App of its own is required from that App alone: the default of every other check adds no second
// requirement for it, which no job of the repository could meet, and the way out asks for no change of a pin.
func TestMergeQueueProof_CheckWithAnAppOfItsOwn(t *testing.T) {
	const actions, other = 15368, 1861
	policy := config.BranchProtectionPolicy{StatusChecksApp: actionsAppSlug, StatusContextApps: config.StatusContextApps{"DCO": other}}
	want := []StatusCheckRef{{Context: "DCO", IntegrationID: other}, {Context: "Build", IntegrationID: actions}}
	live := &LiveBranchProtection{Branch: "main", Rules: []LiveBranchRule{{Type: "required_status_checks",
		Parameters: []byte(`{"required_status_checks":[{"context":"DCO","integration_id":1861}]}`)}}}
	got, err := live.requiredWith(QueueTarget{Policy: policy, Contexts: []string{"Build", "DCO"}}, false)
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("required checks %+v, %v; want %+v", got, err, want)
	}
	files := map[string]string{".github/workflows/ci.yml": groupedWorkflow}
	policy.MergeQueue = true
	if stall := proofDecision(t, files, policy, live).Stall; !strings.Contains(stall, "required check DCO (required from the GitHub App 1861") ||
		strings.Contains(stall, "status_context_apps") || strings.Contains(stall, "status_checks_app") {
		t.Errorf("the way out touches the pin of the check: %q", stall)
	}
}
