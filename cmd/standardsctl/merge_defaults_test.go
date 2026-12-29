package main

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
)

// queuedCI is the fixture's CI workflow with the trigger of a merge group.
const queuedCI = "on: [pull_request, merge_group]\njobs:\n  ci:\n    name: CI\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"

// orgRepo is a public repository of an organisation with auto-merge as given.
func orgRepo(auto any) map[string]any {
	return map[string]any{"visibility": "public", "topics": []any{}, "owner": map[string]any{"type": "Organization"},
		"allow_auto_merge": auto, "squash_merge_commit_message": "COMMIT_MESSAGES"}
}

// eligibleRemoteFixture is queueRemoteFixture without a declaration and with every workflow on merge_group.
func eligibleRemoteFixture(t *testing.T) *auditFixture {
	t.Helper()
	f := queueRemoteFixture(t, false)
	writeFixtureFile(t, f.dir, ".github/workflows/docs.yml", strings.Replace(plainDocsWorkflow, "on: pull_request", "on: [pull_request, merge_group]", 1))
	publishDefaultBranch(t, f)
	return f
}

// Positive: a public repository of an organisation whose required checks all run for a merge group gets
// the queue ruleset and auto-merge without a declaration, and the main ruleset keeps every check. A
// second sync writes neither again.
func TestSync_Remote_EligibleRepositoryGetsQueueAndAutoMerge(t *testing.T) {
	f, stub := eligibleRemoteFixture(t), &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset()}, repo: orgRepo(false)}
	out, remote, _ := runGuardedRemoteSync(t, f, stub)
	if got := ruleTypes(t, stub.storedRuleset(t, 2)); !slices.Equal(got, []string{forge.MergeQueueRule}) {
		t.Errorf("queue ruleset rules = %v", got)
	}
	requireRulesetCheck(t, "main GitHub ruleset", remote, "Unit Tests", true)
	requireRulesetCheck(t, "main GitHub ruleset", remote, "Docs Check", true)
	mustContain(t, out, "[PASS] Merge queue of main: on by default (public repository of an organisation, and all 2 required checks run for a merge group) and active on GitHub",
		`[OK] Merge queue ruleset "`+forge.MergeQueueRulesetName+`" synchronized on GitHub (main only, read back)`,
		`[OK] Merge queue: by default required, live required by ruleset "`+forge.MergeQueueRulesetName+`" #2`,
		"[OK] Auto-merge allowed on GitHub (main requires 2 status checks, read back)")
	if stub.repo["allow_auto_merge"] != true {
		t.Errorf("repository = %v", stub.repo)
	}
	before := len(stub.recorded())
	out, _, _ = runGuardedRemoteSync(t, f, stub)
	mustContain(t, out, "[PASS] Merge queue of main: on by default", "[PASS] Auto-merge: on, and main requires 2 status checks")
	for _, write := range stub.recorded()[before:] {
		if write == "PATCH /repos/acme/widgets" || strings.HasPrefix(write, "POST ") && strings.HasSuffix(write, "/rulesets") {
			t.Errorf("a converged forge was written again: %s", write)
		}
	}
}

// Negative: nothing is turned on that GitHub does not offer, that would stall, or that the manifest turns
// off. A repository of a person still gets auto-merge.
func TestSync_Remote_MergeDefaultsStayOff(t *testing.T) {
	user, private := orgRepo(false), orgRepo(true)
	user["owner"], private["visibility"] = map[string]any{"type": "User"}, "private"
	hidden := orgRepo(nil)
	delete(hidden, "allow_auto_merge")
	for _, tc := range []struct {
		name string
		f    func() *auditFixture
		repo map[string]any
		want string
		auto bool
	}{
		{"user-owned", func() *auditFixture { return eligibleRemoteFixture(t) }, user, "[INFO] Merge queue of main: not on by default: GitHub offers a merge queue to repositories of an organisation, and this one belongs to a user", true},
		{"private", func() *auditFixture { return eligibleRemoteFixture(t) }, private, "not on by default: the repository is private", false},
		{"trigger missing", func() *auditFixture { return queueRemoteFixture(t, false) }, orgRepo(true), "[WARN] .github/workflows/docs.yml: no merge_group trigger, so Docs Check never report for a merge group", false},
		{"setting hidden", func() *auditFixture { return eligibleRemoteFixture(t) }, hidden, "[SKIP] Auto-merge not compared", false},
	} {
		stub := &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset()}, repo: tc.repo}
		out, _, _ := runGuardedRemoteSync(t, tc.f(), stub)
		mustContain(t, out, tc.want)
		if created := slices.ContainsFunc(stub.recorded(), func(w string) bool { return strings.HasPrefix(w, "POST ") && strings.HasSuffix(w, "/rulesets") }); created != (tc.name == "setting hidden") {
			t.Errorf("%s: queue ruleset created = %v: %v", tc.name, created, stub.recorded())
		}
		if strings.Contains(out, "[OK] Auto-merge allowed") != tc.auto {
			t.Errorf("%s: auto-merge turned on = %v, want %v\n%s", tc.name, !tc.auto, tc.auto, out)
		}
	}
}

// Negative: without a required check auto-merge would merge untested, so the sync leaves it off and the
// line is a finding of its own.
func TestSync_Remote_NoRequiredCheckLeavesAutoMergeAlone(t *testing.T) {
	f := newSyncValidationFixture(t)
	if err := synthesizeRuleset(f.dir, "main", config.DefaultPolicy().BranchProtection, nil); err != nil {
		t.Fatal(err)
	}
	env := initGitFixture(t, f.dir)
	if out, err := runFixtureGit(t, f.dir, env, "remote", "add", "origin", "https://github.com/acme/widgets.git"); err != nil {
		t.Fatalf("remote add: %v (%s)", err, out)
	}
	stub := &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset()}, repo: orgRepo(false)}
	out, _, _ := runGuardedRemoteSync(t, f, stub)
	mustContain(t, out, "[WARN] Auto-merge: main requires no status check on GitHub, so auto-merge would merge untested; praetor leaves allow_auto_merge as it is (off)",
		"not on by default: no status check is required")
	if stub.repo["allow_auto_merge"] != false || strings.Contains(out, "[OK] Auto-merge") {
		t.Errorf("auto-merge changed: %v\n%s", stub.repo, out)
	}
}

// Boundary: a queue another ruleset already carries stays the only one.
func TestSync_Remote_ForeignQueueRulesetIsLeftAlone(t *testing.T) {
	foreign := liveQueueRuleset("refs/heads/main")
	foreign["name"] = "praetor-merge-queue"
	stub := &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset(), 2: foreign}, repo: orgRepo(true)}
	out, _, _ := runGuardedRemoteSync(t, eligibleRemoteFixture(t), stub)
	mustContain(t, out, `[INFO] Merge queue of main already comes from ruleset "praetor-merge-queue" #2`, "[PASS] Merge queue of main: on by default")
	for _, write := range stub.recorded() {
		if strings.HasSuffix(write, "/rulesets") || strings.HasSuffix(write, "/rulesets/2") {
			t.Errorf("a queue ruleset was written: %s", write)
		}
	}
}

// plan --remote previews the queue sync --remote would write: it is drift until it is there.
func TestPlan_Remote_PreviewsTheDefaultQueue(t *testing.T) {
	f, stub := eligibleRemoteFixture(t), &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset()}, repo: orgRepo(true)}
	runGuardedRemoteSync(t, f, stub)
	plan := func() string {
		srv := httptest.NewServer(stub.handler())
		defer srv.Close()
		out, err := runPlanCmd(t, "--config="+f.manifestPath, "--remote", "--token=ghp_x", "--endpoint="+srv.URL)
		if err != nil {
			t.Fatalf("plan: %v\n%s", err, out)
		}
		return out
	}
	mustContain(t, plan(), "[PASS] Merge queue of main", "[OK] Merge queue: ", "Status: GitHub enforces every declared branch protection property.")
	delete(stub.rulesets, 2)
	mustContain(t, plan(), "[INFO] Merge queue of main: not on by default: "+queueRecordPath+" says praetor wrote the merge queue of main")
	removeFixturePath(t, f, queueRecordPath)
	mustContain(t, plan(), "[WARN] Merge queue of main: on by default", "[DRIFT] Merge queue: ")
}

// remoteCmd runs sync or plan with --remote for f against stub.
func remoteCmd(t *testing.T, run func(*testing.T, ...string) (string, error), f *auditFixture, stub *forgeStub) (string, error) {
	t.Helper()
	srv := httptest.NewServer(stub.handler())
	defer srv.Close()
	return run(t, "--config="+f.manifestPath, "--remote", "--token=ghp_x", "--endpoint="+srv.URL)
}

// queueOf returns the stored queue ruleset, nil when the sync wrote none.
func queueOf(stub *forgeStub) map[string]any {
	for _, ruleset := range stub.rulesets {
		if ruleset["name"] == forge.MergeQueueRulesetName {
			return ruleset
		}
	}
	return nil
}

// Negative: a check GitHub requires that no merge group gets a result for keeps the queue off, by its name, whichever
// mechanism requires it. A check of a job that only skips for a group is not proven, and keeps it off as well.
func TestSync_Remote_LiveCheckKeepsTheQueueOff(t *testing.T) {
	const odd = "on:\n  pull_request:\n    paths: ['docs/**']\njobs:\n  p:\n    name: Paths Check\n    runs-on: ubuntu-latest\n"
	const title = "on: pull_request_target\njobs:\n  t:\n    name: PR title\n    runs-on: ubuntu-latest\n"
	const skips = "on: [pull_request, merge_group]\njobs:\n  t:\n    name: PR title\n    if: github.event_name == 'pull_request'\n    runs-on: ubuntu-latest\n"
	classic := map[string]any{"required_status_checks": map[string]any{"contexts": []any{"external/cla"}}}
	for _, tc := range []struct {
		name, workflow string
		live           []string
		legacy         map[string]any
		off            string
	}{
		{"legacy protection", "", nil, classic, "external/cla"},
		{"proven", "", []string{"Unit Tests"}, nil, ""},
		{"added by hand", "", []string{"external/cla"}, nil, "external/cla"},
		{"path filter", odd, []string{"Paths Check"}, nil, "Paths Check"},
		{"pull_request_target", title, []string{"PR title"}, nil, "PR title"},
		{"skipped for a group", skips, []string{"PR title"}, nil, "PR title is unknown (if)"},
		{"legacy protection from another app", "", nil, map[string]any{"required_status_checks": map[string]any{"contexts": []any{"Unit Tests"},
			"checks": []any{map[string]any{"context": "Unit Tests", "app_id": 99999}}}}, "Unit Tests (required from the GitHub App 99999"},
	} {
		f := eligibleRemoteFixture(t)
		if tc.workflow != "" {
			writeFixtureFile(t, f.dir, ".github/workflows/odd.yml", tc.workflow)
			publishDefaultBranch(t, f)
		}
		stub := &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset(tc.live...)}, repo: orgRepo(true), legacy: tc.legacy}
		out, _, _ := runGuardedRemoteSync(t, f, stub)
		if queued := queueOf(stub) != nil; queued != (tc.off == "") {
			t.Errorf("%s: queue written = %v\n%s", tc.name, queued, out)
		}
		switch {
		case tc.name == "skipped for a group":
			mustContain(t, out, "[SKIP] Merge queue of main: left as it is: "+tc.off)
		case tc.off != "":
			mustContain(t, out, "[INFO] Merge queue of main: not on by default: no merge group gets a result for the required check "+tc.off)
		}
	}
}

// Negative: once the queue is active, a new job a merge group does not run stops the sync before it writes, by its
// name, and plan --remote says so. With the trigger the same sync goes through.
func TestSync_Remote_NewCheckNeverJoinsAnActiveQueue(t *testing.T) {
	const extra = "on: pull_request\njobs:\n  x:\n    name: New Lint\n    runs-on: ubuntu-latest\n"
	f, stub := eligibleRemoteFixture(t), &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset()}, repo: orgRepo(true)}
	runGuardedRemoteSync(t, f, stub)
	require := func(workflow string) {
		writeFixtureFile(t, f.dir, ".github/workflows/extra.yml", workflow)
		defer publishDefaultBranch(t, f)
		contexts, err := forge.RequiredStatusContexts(t.Context(), f.dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := synthesizeRuleset(f.dir, "main", config.DefaultPolicy().BranchProtection, contexts); err != nil {
			t.Fatal(err)
		}
	}
	require(extra)
	before := len(stub.recorded())
	out, err := remoteCmd(t, runSyncCmd, f, stub)
	mustErrContain(t, err, "nothing written to GitHub, since main would stand behind a merge queue that waits for ever: no merge group gets a result for the required check New Lint")
	mustErrContain(t, err, "no merge_group trigger in .github/workflows/extra.yml in this checkout")
	if writes := stub.recorded()[before:]; len(writes) != 0 || strings.Contains(out, "[OK] Remote branch protection") {
		t.Errorf("the refused sync wrote %v\n%s", writes, out)
	}
	out, err = remoteCmd(t, runPlanCmd, f, stub)
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, out, "[WARN] 'praetorctl sync --remote' stops here and writes nothing: no merge group gets a result for the required check New Lint")
	require(strings.Replace(extra, "on: pull_request", "on: [pull_request, merge_group]", 1))
	_, remote, _ := runGuardedRemoteSync(t, f, stub)
	requireRulesetCheck(t, "main GitHub ruleset", remote, "New Lint", true)
}

// A declared queue is judged as any other: with a check GitHub requires that no merge group gets a result for, sync
// --remote writes nothing and names it, plan --remote says so, and the audit fails. The check passes once the operator
// lists it in status_contexts, which says that an app reports it.
func TestSync_Remote_DeclaredQueueIsJudgedToo(t *testing.T) {
	for _, queue := range []map[string]any{nil, liveQueueRuleset("refs/heads/main")} {
		f, stub := queueRemoteFixture(t, true), &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset("external/cla")}, repo: orgRepo(true)}
		if queue != nil {
			stub.rulesets[2] = queue
		}
		const want = "no merge group gets a result for the required check external/cla"
		_, err := remoteCmd(t, runSyncCmd, f, stub)
		mustErrContain(t, err, want)
		mustErrContain(t, err, "take it off main on GitHub")
		if len(stub.recorded()) != 0 {
			t.Errorf("the refused sync wrote %v", stub.recorded())
		}
		out, err := remoteCmd(t, runPlanCmd, f, stub)
		if err != nil {
			t.Fatal(err)
		}
		mustContain(t, out, "stops here and writes nothing: "+want)
		writeFixtureFile(t, f.dir, ".standards.yaml", strings.Replace(readFixtureFile(t, f.dir, ".standards.yaml"), "    merge_queue: true\n", "    merge_queue: true\n    status_contexts: [external/cla]\n", 1))
		policy := config.DefaultPolicy().BranchProtection
		policy.MergeQueue, policy.StatusContexts = true, []string{"external/cla"}
		if err := synthesizeRuleset(f.dir, "main", policy, []string{"Unit Tests", "external/cla"}); err != nil {
			t.Fatal(err)
		}
		runGuardedRemoteSync(t, f, stub)
		if queueOf(stub) == nil {
			t.Error("the queue stays off although the operator answers for the check")
		}
	}
}

// Negative: a required check that may be one of a called workflow nobody can read is no error. The queue stays as it
// is with a line that names the check and the call, the rest is written, and the audit passes, with a live queue too.
func TestSync_Remote_UnreadableCallLeavesTheQueue(t *testing.T) {
	for _, workflow := range []string{
		"on: [push, merge_group]\njobs:\n  x:\n    uses: other/repo/.github/workflows/w.yml@main\n",
		"on: [merge_group]\njobs:\n  x:\n    uses: ./.github/workflows/nothere.yml\n",
	} {
		const want = "list it in `status_contexts`"
		f, stub := eligibleRemoteFixture(t), &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset("x / Build")}, repo: orgRepo(true)}
		writeFixtureFile(t, f.dir, ".github/workflows/extra.yml", workflow)
		publishDefaultBranch(t, f)
		out, remote, _ := runGuardedRemoteSync(t, f, stub)
		mustContain(t, out, "[SKIP] Merge queue of main: left as it is: x / Build is unknown (uses)", want)
		requireRulesetCheck(t, "main GitHub ruleset", remote, "Unit Tests", true)
		if queueOf(stub) != nil {
			t.Error("a queue was written although a call was not read")
		}
		for _, rulesets := range []map[int]map[string]any{liveRuleset(t, declaredProtection(false), []string{"CI", "x / Build"}, "active"),
			withQueueRuleset(liveRuleset(t, declaredProtection(false), []string{"CI", "x / Build"}, "active"), "refs/heads/main")} {
			g := protectedFixture(t, false, "", &forgeStub{rulesets: rulesets, repo: orgRepo(true)})
			writeFixtureFile(t, g.dir, ".github/workflows/ci.yml", queuedCI)
			writeFixtureFile(t, g.dir, ".github/workflows/extra.yml", workflow)
			publishDefaultBranch(t, g)
			out, err := liveProtectionAudit(t, g, config.DefaultPolicy())
			if err != nil {
				t.Errorf("the audit failed: %v", err)
			}
			mustContain(t, out, "[SKIP] Merge queue of main: left as it is", want)
		}
	}
}

// What is unread is said the same way everywhere: a refused read of the classic protection leaves an active queue
// alone, and no line announces an audit failure that does not come.
func TestSync_Remote_UnreadClassicProtection(t *testing.T) {
	stub := &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset(), 2: liveQueueRuleset("refs/heads/main")}, repo: orgRepo(true), legacyStatus: http.StatusForbidden}
	out, _, _ := runGuardedRemoteSync(t, eligibleRemoteFixture(t), stub)
	mustContain(t, out, "[SKIP] Merge queue of main: left as it is: GitHub does not show the classic branch protection")
	if strings.Contains(out, "the audit fails") {
		t.Errorf("an unread queue is called an audit failure:\n%s", out)
	}
	live := withQueueRuleset(liveRuleset(t, declaredProtection(false), []string{"CI"}, "active"), "refs/heads/main")
	if out, err := mergeAudit(t, queuedCI, &forgeStub{rulesets: live, repo: orgRepo(true), legacyStatus: http.StatusForbidden}, config.DefaultPolicy()); err != nil {
		t.Errorf("the audit failed on what it could not read: %v\n%s", err, out)
	}
}

// An archived repository keeps its settings, and no line sends the reader to a sync that leaves them alone.
func TestPlan_Remote_ArchivedRepository(t *testing.T) {
	repo := orgRepo(false)
	repo["archived"] = true
	out, err := remoteCmd(t, runPlanCmd, eligibleRemoteFixture(t), &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset("Unit Tests")}, repo: repo})
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, out, "[INFO] Auto-merge: the repository is archived, so praetor leaves allow_auto_merge as it is (off)")
	if strings.Contains(out, "[WARN] Auto-merge") {
		t.Errorf("auto-merge of an archived repository is a warning:\n%s", out)
	}
}

// An explicit merge_queue: false turns the default off.
func TestSync_Remote_ExplicitFalseKeepsTheQueueOff(t *testing.T) {
	f, stub := eligibleRemoteFixture(t), &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset()}, repo: orgRepo(true)}
	writeFixtureFile(t, f.dir, ".standards.yaml", strings.Replace(readFixtureFile(t, f.dir, ".standards.yaml"), "register:\n",
		"overrides:\n  branch_protection:\n    merge_queue: false # queue squashes added co-authors\nregister:\n", 1))
	out, _, _ := runGuardedRemoteSync(t, f, stub)
	mustContain(t, out, "[INFO] Merge queue of main: turned off by merge_queue: false")
	if queueOf(stub) != nil {
		t.Error("the default overruled an explicit false")
	}
}

// Boundary: a queue somebody switched off stays as it is, praetor's own or another, and no second one is written. A
// ruleset for another branch is no such queue, and a declared queue is turned on again with a line that says so.
func TestSync_Remote_SwitchedOffQueueStaysOff(t *testing.T) {
	for _, tc := range []struct{ name, ruleset, enforcement, ref string }{
		{"own disabled", forge.MergeQueueRulesetName, "disabled", "refs/heads/main"},
		{"own evaluate", forge.MergeQueueRulesetName, "evaluate", "~DEFAULT_BRANCH"},
		{"another disabled", "praetor-merge-queue", "disabled", "refs/heads/ma*"},
	} {
		queue := liveQueueRuleset(tc.ref)
		queue["name"], queue["enforcement"] = tc.ruleset, tc.enforcement
		stub := &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset(), 2: queue}, repo: orgRepo(true)}
		out, _, _ := runGuardedRemoteSync(t, eligibleRemoteFixture(t), stub)
		if stub.rulesets[2]["enforcement"] != tc.enforcement || len(stub.rulesets) != 2 {
			t.Errorf("%s: %v", tc.name, stub.rulesets)
		}
		mustContain(t, out, "not on by default: ruleset \""+tc.ruleset+"\" #2 ("+tc.enforcement+") holds a merge queue that is switched off, and praetor leaves it so")
		if strings.Contains(out, "the audit fails main until then") {
			t.Errorf("%s: a queue that is not active was called an audit failure\n%s", tc.name, out)
		}
	}
	other := liveQueueRuleset("refs/heads/release")
	other["name"], other["enforcement"] = "release queue", "disabled"
	stub := &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset(), 2: other}, repo: orgRepo(true)}
	runGuardedRemoteSync(t, eligibleRemoteFixture(t), stub)
	if queueOf(stub) == nil {
		t.Error("a queue switched off for another branch kept the default off")
	}
	own := liveQueueRuleset("refs/heads/main")
	own["enforcement"] = "disabled"
	stub = &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset(), 2: own}, repo: orgRepo(true)}
	out, _, _ := runGuardedRemoteSync(t, queueRemoteFixture(t, true), stub)
	mustContain(t, out, `" #2 (disabled) is switched off on GitHub; merge_queue: true turns the queue on`)
	if stub.rulesets[2]["enforcement"] != "active" {
		t.Errorf("a declared queue stayed off: %v", stub.rulesets[2])
	}
}

// Negative: the queue stays off where its commits would lose the sign-off, where GitHub does not show whether they
// would, and in a fork or an archived repository. A line says each.
func TestSync_Remote_FactsKeepTheQueueOff(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value any
		want  string
	}{
		{"squash_merge_commit_message", "PR_BODY", "[INFO] Merge queue of main: not on by default: the queue squashes, and with squash_merge_commit_message PR_BODY"},
		{"squash_merge_commit_message", "BLANK", "squash_merge_commit_message BLANK its commits lose the trailers of the commits they squash, all but the sign-off"},
		{"squash_merge_commit_message", nil, "[SKIP] Merge queue of main: left as it is: GitHub does not show squash_merge_commit_message to this token"},
		{"fork", true, "not on by default: the repository is a fork"},
		{"archived", true, "not on by default: the repository is archived"},
	} {
		repo := orgRepo(false)
		repo[tc.name] = tc.value
		if tc.value == nil {
			delete(repo, tc.name)
		}
		stub := &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset()}, repo: repo}
		out, _, _ := runGuardedRemoteSync(t, eligibleRemoteFixture(t), stub)
		mustContain(t, out, tc.want)
		if queueOf(stub) != nil {
			t.Errorf("%s=%v: a queue was written", tc.name, tc.value)
		}
		if on := stub.repo["allow_auto_merge"] == true; on != (tc.name != "archived") {
			t.Errorf("%s=%v: auto-merge on = %v", tc.name, tc.value, on)
		}
	}
}

// plan --remote says what sync --remote does in a repository GitHub requires nothing in yet.
func TestPlan_Remote_FreshRepositoryMatchesTheSync(t *testing.T) {
	f, stub := eligibleRemoteFixture(t), &forgeStub{rulesets: map[int]map[string]any{}, repo: orgRepo(false)}
	out, err := remoteCmd(t, runPlanCmd, f, stub)
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, out, "[WARN] Merge queue of main: on by default (public repository of an organisation, and all 2 required checks run for a merge group) and missing on GitHub",
		"[WARN] Auto-merge: off on GitHub, and main requires no status check there yet; 'praetorctl sync --remote' requires 2 and turns auto-merge on")
	if len(stub.recorded()) != 0 {
		t.Errorf("the plan wrote %v", stub.recorded())
	}
	runGuardedRemoteSync(t, f, stub)
	if stub.repo["allow_auto_merge"] != true || queueOf(stub) == nil {
		t.Errorf("the sync did not do what the plan said: %v, queue %v", stub.repo, queueOf(stub))
	}
}

// mergeAudit audits a repository whose CI workflow is workflow against live rulesets and settings.
func mergeAudit(t *testing.T, workflow string, stub *forgeStub, policy *config.ResolvedPolicy) (string, error) {
	t.Helper()
	f := protectedFixture(t, false, "", stub)
	writeFixtureFile(t, f.dir, ".github/workflows/ci.yml", workflow)
	publishDefaultBranch(t, f)
	return liveProtectionAudit(t, f, policy)
}

// The audit reports both defaults without failing: an eligible repository without the queue or the switch,
// the workflow that lacks the trigger, a repository without a required check, one of a person.
func TestAuditMergeDefaults_ReportsWithoutFailing(t *testing.T) {
	user := orgRepo(true)
	user["owner"] = map[string]any{"type": "User"}
	for _, tc := range []struct {
		name, workflow string
		checks         []string
		repo           map[string]any
		want           []string
	}{
		{"eligible", queuedCI, []string{"CI"}, orgRepo(false), []string{"[WARN] Merge queue of main: on by default", "[WARN] Auto-merge: off on GitHub although main requires 1 status checks"}},
		{"trigger missing", ciWorkflow, []string{"CI"}, orgRepo(true), []string{"[WARN] .github/workflows/ci.yml: no merge_group trigger, so CI never report", "[PASS] Auto-merge: on"}},
		{"user-owned", queuedCI, []string{"CI"}, user, []string{"[INFO] Merge queue of main: not on by default", "belongs to a user", "[PASS] Auto-merge: on"}},
		{"no required check", "on: push\njobs:\n  ci:\n    runs-on: ubuntu-latest\n", nil, orgRepo(true), []string{"[WARN] Auto-merge: main requires no status check on GitHub"}},
	} {
		out, err := mergeAudit(t, tc.workflow, &forgeStub{rulesets: liveRuleset(t, declaredProtection(false), tc.checks, "active"), repo: tc.repo}, config.DefaultPolicy())
		if err != nil {
			t.Errorf("%s failed the audit: %v\n%s", tc.name, err, out)
		}
		mustContain(t, out, tc.want...)
	}
}

// A live queue without a declaration passes where the default turns it on, still fails where a check would
// stall or the manifest turns it off, and is not judged when GitHub does not describe the repository.
func TestAuditMergeDefaults_UndeclaredLiveQueue(t *testing.T) {
	queued := func(repo map[string]any, status int) *forgeStub {
		return &forgeStub{rulesets: withQueueRuleset(liveRuleset(t, declaredProtection(false), []string{"CI"}, "active"), "refs/heads/main"), repo: repo, repoStatus: status}
	}
	out, err := mergeAudit(t, queuedCI, queued(orgRepo(true), 0), config.DefaultPolicy())
	if err != nil {
		t.Errorf("an eligible queue failed: %v\n%s", err, out)
	}
	mustContain(t, out, "[PASS] Merge queue of main: on by default")
	_, err = mergeAudit(t, ciWorkflow, queued(orgRepo(true), 0), config.DefaultPolicy())
	mustErrContain(t, err, "Live branch protection of main has an active merge queue: no merge group gets a result for the required check CI (no merge_group trigger")
	off := config.DefaultPolicy()
	off.BranchProtection.MergeQueueOff = "bot co-authors"
	_, err = mergeAudit(t, queuedCI, queued(orgRepo(true), 0), off)
	mustErrContain(t, err, "carries an active merge_queue rule, but the queue is turned off by merge_queue_off: bot co-authors")
	out, err = mergeAudit(t, queuedCI, queued(nil, 500), config.DefaultPolicy())
	if err != nil {
		t.Errorf("an unread repository failed the live queue: %v", err)
	}
	mustContain(t, out, "[SKIP] Merge queue and auto-merge not compared with the forge: unexpected status 500")
	hidden, dropped := orgRepo(true), orgRepo(true)
	delete(hidden, "squash_merge_commit_message")
	dropped["squash_merge_commit_message"] = "BLANK"
	out, err = mergeAudit(t, queuedCI, queued(hidden, 0), config.DefaultPolicy())
	if err != nil {
		t.Errorf("a setting GitHub does not show failed the live queue: %v", err)
	}
	mustContain(t, out, "[SKIP] Merge queue of main: left as it is: GitHub does not show squash_merge_commit_message")
	_, err = mergeAudit(t, queuedCI, queued(dropped, 0), config.DefaultPolicy())
	mustErrContain(t, err, "It is not on by default here: the queue squashes, and with squash_merge_commit_message BLANK")
}

// A pull request that renames a required job passes the audit of a repository with a queue nobody declared: GitHub
// requires the old name until the rename lands.
func TestAuditMergeDefaults_RenameUnderAnUndeclaredQueue(t *testing.T) {
	stub := &forgeStub{rulesets: withQueueRuleset(liveRuleset(t, declaredProtection(false), []string{"CI"}, "active"), "refs/heads/main"), repo: orgRepo(true)}
	f := protectedFixture(t, false, "", stub)
	writeFixtureFile(t, f.dir, ".github/workflows/ci.yml", queuedCI)
	gitCommitAll(t, f.dir, f.gitEnv, "queued CI on main")
	for _, args := range [][]string{{"update-ref", "refs/remotes/origin/main", "HEAD"}, {"checkout", "-b", "rename"}} {
		if out, err := runFixtureGit(t, f.dir, f.gitEnv, args...); err != nil {
			t.Fatal(err, out)
		}
	}
	writeFixtureFile(t, f.dir, ".github/workflows/ci.yml", strings.Replace(queuedCI, "name: CI", "name: Build", 1))
	writeDeclaredRuleset(t, f.dir, declaredProtection(false))
	gitCommitAll(t, f.dir, f.gitEnv, "rename job")
	out, err := liveProtectionAudit(t, f, config.DefaultPolicy())
	if err != nil {
		t.Errorf("the rename failed: %v\n%s", err, out)
	}
	mustContain(t, out, "[PASS] Merge queue of main: on by default")
}
