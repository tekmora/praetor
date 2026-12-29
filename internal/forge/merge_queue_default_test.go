// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
)

const (
	groupedWorkflow = "on:\n  pull_request:\n  merge_group:\njobs:\n  unit:\n    name: Unit Tests\n    runs-on: ubuntu-latest\n"
	ungroupedDocs   = "on: pull_request\njobs:\n  docs:\n    name: Docs Check\n    runs-on: ubuntu-latest\n"
)

// orgFacts is a public repository of an organisation whose squashes keep the messages of the commits.
var orgFacts = RepositoryFacts{Visibility: "public", OwnerType: "Organization", SquashMessage: squashKeepsTrailers}

// factsWith is orgFacts with one difference.
func factsWith(change func(*RepositoryFacts)) RepositoryFacts {
	facts := orgFacts
	change(&facts)
	return facts
}

// queueWorkflows is a repository with a workflow a merge group runs and four it does not run or runs in part: a plain
// pull request workflow, one with a path filter, one on pull_request_target.
func queueWorkflows(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeWorkflow(t, root, "ci.yml", groupedWorkflow+"  title:\n    name: PR title\n    if: github.event_name == 'pull_request'\n    runs-on: ubuntu-latest\n")
	writeWorkflow(t, root, "docs.yml", ungroupedDocs)
	writeWorkflow(t, root, "paths.yml", "on:\n  pull_request:\n    paths: ['docs/**']\njobs:\n  p:\n    name: Paths Check\n    runs-on: ubuntu-latest\n")
	writeWorkflow(t, root, "target.yml", "on: pull_request_target\njobs:\n  t:\n    name: Target Check\n    runs-on: ubuntu-latest\n")
	publishCheckout(t, root)
	return root
}

// The merge queue is on by default only where GitHub offers one, every required check runs for a merge group and the
// commits keep their sign-off. The policy overrules it both ways, and whatever is unknown keeps it off.
func TestDecideMergeQueue(t *testing.T) {
	root := queueWorkflows(t)
	none := config.BranchProtectionPolicy{EnforceLinearHistory: true}
	unit, both := []string{"Unit Tests"}, []string{"Unit Tests", "Docs Check"}
	bare := liveBranch(t, "", "")
	for _, tc := range []struct {
		name     string
		policy   config.BranchProtectionPolicy
		contexts []string
		facts    RepositoryFacts
		on       bool
		reason   string
		missing  int
	}{
		{"eligible", none, unit, orgFacts, true, "all 1 required checks run for a merge group", 0},
		{"one workflow without the trigger", none, both, orgFacts, false, "no merge group gets a result for the required check Docs Check (no merge_group trigger", 1},
		{"no required check", none, nil, orgFacts, false, "merge untested", 0},
		{"declared check of no workflow", none, []string{"Unit Tests", "vendor/scan"}, orgFacts, false, "for the required check vendor/scan (no workflow on origin/main names it; merge its workflow into main", 0},
		{"user-owned", none, unit, factsWith(func(f *RepositoryFacts) { f.OwnerType = "User" }), false, "belongs to a user", 0},
		{"private", none, unit, factsWith(func(f *RepositoryFacts) { f.Visibility = "private" }), false, "is private", 0},
		{"fork", none, unit, factsWith(func(f *RepositoryFacts) { f.Fork = true }), false, "is a fork", 0},
		{"archived", none, unit, factsWith(func(f *RepositoryFacts) { f.Archived = true }), false, "is archived", 0},
		{"squash drops trailers", none, unit, factsWith(func(f *RepositoryFacts) { f.SquashMessage = "PR_BODY" }), false, "squash_merge_commit_message PR_BODY its commits lose the trailers", 0},
		{"merge commits keep trailers", config.BranchProtectionPolicy{}, unit, factsWith(func(f *RepositoryFacts) { f.SquashMessage = "BLANK" }), true, "all 1 required checks", 0},
		{"declared", config.BranchProtectionPolicy{MergeQueue: true}, both, RepositoryFacts{}, true, "", 0},
		{"declared off without a reason", config.BranchProtectionPolicy{MergeQueueOff: config.MergeQueueDeclaredFalse}, unit, orgFacts, false, "turned off by merge_queue: false", 0},
		{"turned off", config.BranchProtectionPolicy{MergeQueueOff: "bot co-authors"}, unit, orgFacts, false, "merge_queue_off: bot co-authors", 0},
	} {
		got, err := decideAt(t, root, QueueTarget{Repository: "acme/widgets", Policy: tc.policy, Contexts: tc.contexts}, bare, tc.facts)
		if err != nil || got.On != tc.on || got.Unread || !strings.Contains(got.Reason, tc.reason) || len(got.Missing) != tc.missing {
			t.Errorf("%s: %+v, %v; want on=%v, %q, %d workflows", tc.name, got, err, tc.on, tc.reason, tc.missing)
		}
		if declared := tc.policy.MergeQueue || tc.policy.MergeQueueOff != ""; got.Declared != declared {
			t.Errorf("%s: declared = %v", tc.name, got.Declared)
		}
	}
	if _, err := decideAt(t, t.TempDir()+"/absent\x00", QueueTarget{Repository: "acme/widgets", Policy: none, Contexts: unit}, bare, orgFacts); err == nil {
		t.Error("an unreadable checkout decided on a queue")
	}
}

// What GitHub does not report keeps the queue off and is told apart from a reason against it.
func TestDecideMergeQueue_Unread(t *testing.T) {
	root := queueWorkflows(t)
	policy := config.BranchProtectionPolicy{EnforceLinearHistory: true}
	for reason, facts := range map[string]RepositoryFacts{
		"did not report who owns":                     factsWith(func(f *RepositoryFacts) { f.OwnerType = "" }),
		"did not report the visibility":               factsWith(func(f *RepositoryFacts) { f.Visibility = "" }),
		"does not show squash_merge_commit_message":   factsWith(func(f *RepositoryFacts) { f.SquashMessage = "" }),
		"does not show squash_merge_commit_message t": {},
	} {
		got, err := decideAt(t, root, QueueTarget{Repository: "acme/widgets", Policy: policy, Contexts: []string{"Unit Tests"}}, liveBranch(t, "", ""), facts)
		if err != nil || got.On || !got.Unread || !strings.Contains(got.Reason, reason) {
			t.Errorf("%q: %+v, %v", reason, got, err)
		}
		got, err = decideAt(t, root, QueueTarget{Repository: "acme/widgets", Policy: policy, Contexts: []string{"Docs Check"}}, liveBranch(t, "", ""), facts)
		if err != nil || got.On || got.Unread {
			t.Errorf("a check that stalls the queue was not read: %+v, %v", got, err)
		}
	}
}

// A classic protection object the token may not read can require any check.
func TestDecideMergeQueue_LegacyUnread(t *testing.T) {
	for _, live := range []*LiveBranchProtection{liveBranch(t, "", "", "Unit Tests"), liveBranch(t, "", "")} {
		live.LegacyUnread = true
		got, err := decideAt(t, queueWorkflows(t), QueueTarget{Repository: "acme/widgets"}, live, orgFacts)
		if err != nil || got.On || !got.Unread || !strings.Contains(got.Reason, "classic branch protection") {
			t.Errorf("%+v, %v", got, err)
		}
		lines, err := MergeDefaultLines(QueueTarget{}, live, orgFacts, got)
		if err != nil || !strings.HasPrefix(lines[0], "[SKIP] Merge queue of main: left as it is: GitHub does not show the classic") {
			t.Errorf("%q, %v", lines, err)
		}
		if unread := strings.HasPrefix(lines[1], "[SKIP] Auto-merge not compared: GitHub does not show the classic branch protection of main"); unread != (len(live.Rules[0].Parameters) < 40) {
			t.Errorf("auto-merge: %q", lines[1])
		}
	}
}

// The checks GitHub requires already decide as the written ones do, whichever mechanism requires them.
func TestDecideMergeQueue_LiveChecks(t *testing.T) {
	root := queueWorkflows(t)
	legacy := liveBranch(t, "", "", "Unit Tests")
	legacy.Legacy = &LegacyBranchProtection{RequiredStatusChecks: &LegacyStatusChecks{Contexts: []string{"external/cla"}}}
	fromApp := func(id int) *LiveBranchProtection {
		live := liveBranch(t, "", "")
		live.Rules[0].Parameters = json.RawMessage(fmt.Sprintf(`{"required_status_checks":[{"context":"Unit Tests","integration_id":%d}]}`, id))
		return live
	}
	classicApp := func(id string) *LiveBranchProtection {
		live := liveBranch(t, "", "")
		live.Legacy = &LegacyBranchProtection{}
		if err := json.Unmarshal([]byte(`{"required_status_checks":{"contexts":["Unit Tests"],"checks":[{"context":"Unit Tests","app_id":`+id+`}]}}`), live.Legacy); err != nil {
			t.Fatal(err)
		}
		return live
	}
	const other = "required check Unit Tests (required from the GitHub App 99999, and jobs report as 15368; take it off main"
	idle := liveBranch(t, "", "", "Unit Tests")
	idle.IdleQueue = `ruleset "queue" #2 (disabled)`
	idleBesideActive := liveBranch(t, "other", "SQUASH", "Unit Tests")
	idleBesideActive.IdleQueue = idle.IdleQueue
	broken := liveBranch(t, "", "", "Unit Tests")
	broken.Rules[0].Parameters = json.RawMessage(`[`)
	rename := []StatusContextRename{{Old: "Old Tests", New: "Unit Tests"}}
	for _, tc := range []struct {
		name    string
		live    *LiveBranchProtection
		renames []StatusContextRename
		on      bool
		reason  string
	}{
		{"required already", liveBranch(t, "", "", "Unit Tests"), nil, true, "all 1 required checks"},
		{"skipped for a group", liveBranch(t, "", "", "PR title"), nil, false, "PR title is unknown (if)"},
		{"external", liveBranch(t, "", "", "external/cla"), nil, false, "for the required check external/cla (no workflow on origin/main names it; take it off main on GitHub, or, where a merge group does report it, declare `overrides.branch_protection.merge_queue: true`, list it in `status_contexts`"},
		{"external in the legacy object", legacy, nil, false, "required check external/cla"},
		{"path filter and pull_request_target", liveBranch(t, "", "", "Paths Check", "Target Check"), nil, false, "Paths Check (no merge_group trigger in .github/workflows/paths.yml on origin/main"},
		{"from another app", fromApp(99999), nil, false, other},
		{"from GitHub Actions", fromApp(15368), nil, true, "all 1 required checks"},
		{"from another app in the legacy object", classicApp("99999"), nil, false, other},
		{"from GitHub Actions in the legacy object", classicApp("15368"), nil, true, "all 1 required checks"},
		{"from any app in the legacy object", classicApp("-1"), nil, true, "all 1 required checks"},
		{"from no named app in the legacy object", classicApp("null"), nil, true, "all 1 required checks"},
		{"renamed here", liveBranch(t, "", "", "Old Tests"), rename, true, "all 1 required checks"},
		{"renamed elsewhere", liveBranch(t, "", "", "Old Tests"), nil, false, "required check Old Tests ("},
		{"queue switched off", idle, nil, false, `ruleset "queue" #2 (disabled) holds a merge queue that is switched off`},
		{"queue switched off beside an active one", idleBesideActive, nil, true, "all 1 required checks"},
	} {
		target := QueueTarget{Repository: "acme/widgets", Policy: config.BranchProtectionPolicy{EnforceLinearHistory: true}, Contexts: []string{"Unit Tests"}, Renames: tc.renames}
		got, err := decideAt(t, root, target, tc.live, orgFacts)
		if err != nil || got.On != tc.on || !strings.Contains(got.Reason, tc.reason) {
			t.Errorf("%s: %+v, %v; want on=%v, %q", tc.name, got, err, tc.on, tc.reason)
		}
	}
	if _, err := decideAt(t, root, QueueTarget{Repository: "acme/widgets"}, broken, orgFacts); err == nil {
		t.Error("an unreadable rule decided on a queue")
	}
}

// The stall is told wherever a queue is active or declared, for a declared one as for any other. A check the operator lists
// in status_contexts under a declared queue is reported by their word; without the declaration it is not.
func TestDecideMergeQueue_Stall(t *testing.T) {
	root := queueWorkflows(t)
	declared := config.BranchProtectionPolicy{MergeQueue: true}
	vouched := config.BranchProtectionPolicy{MergeQueue: true, StatusContexts: []string{"external/cla"}}
	for _, tc := range []struct {
		name     string
		policy   config.BranchProtectionPolicy
		live     *LiveBranchProtection
		contexts []string
		want     []string
	}{
		{"no active queue", config.BranchProtectionPolicy{}, liveBranch(t, "", "", "external/cla"), []string{"Docs Check"}, nil},
		{"every check runs", config.BranchProtectionPolicy{}, liveBranch(t, "q", "SQUASH", "PR title"), []string{"Unit Tests"}, nil},
		{"new check", config.BranchProtectionPolicy{}, liveBranch(t, "q", "SQUASH", "Unit Tests"), []string{"Unit Tests", "Docs Check"},
			[]string{"required check Docs Check (no merge_group trigger in .github/workflows/docs.yml in this checkout; add `merge_group:` there and merge that into main)", "praetor never removes a check GitHub requires"}},
		{"turned off", config.BranchProtectionPolicy{MergeQueueOff: "x"}, liveBranch(t, "q", "SQUASH", "external/cla"), nil, []string{"required check external/cla"}},
		{"declared and active", declared, liveBranch(t, "q", "SQUASH", "external/cla"), []string{"Unit Tests"}, []string{"required check external/cla"}},
		{"declared before the rule", declared, liveBranch(t, "", "", "Docs Check"), []string{"Unit Tests"}, []string{"required check Docs Check"}},
		{"declared with the operator's word", vouched, liveBranch(t, "q", "SQUASH", "external/cla"), []string{"Unit Tests", "external/cla"}, nil},
		{"the word without a declaration", config.BranchProtectionPolicy{StatusContexts: vouched.StatusContexts}, liveBranch(t, "q", "SQUASH"), []string{"external/cla"}, []string{"required check external/cla"}},
		{"the word against a workflow without the trigger", config.BranchProtectionPolicy{MergeQueue: true, StatusContexts: []string{"Docs Check"}},
			liveBranch(t, "q", "SQUASH", "Docs Check"), []string{"Docs Check"}, []string{"required check Docs Check (no merge_group trigger in .github/workflows/docs.yml"}},
		{"default setup checks without default setup", declared, liveBranch(t, "q", "SQUASH", "CodeQL"), []string{"Unit Tests"}, []string{"required check CodeQL"}},
		{"default setup checks of the classic protection", config.BranchProtectionPolicy{MergeQueue: true, CodeQLDefaultSetup: true},
			withLegacyChecks(liveBranch(t, "q", "SQUASH", "CodeQL"), "CodeQL"), []string{"Unit Tests"}, []string{"required check CodeQL"}},
		{"default setup checks of another ruleset", config.BranchProtectionPolicy{MergeQueue: true, CodeQLDefaultSetup: true},
			withForeignChecks(t, liveBranch(t, "q", "SQUASH"), "CodeQL"), []string{"Unit Tests"}, []string{"required check CodeQL"}},
		{"default setup checks the write drops", config.BranchProtectionPolicy{MergeQueue: true, CodeQLDefaultSetup: true}, liveBranch(t, "q", "SQUASH", "CodeQL"), []string{"Unit Tests"}, nil},
	} {
		got, err := decideAt(t, root, QueueTarget{Repository: "acme/widgets", Policy: tc.policy, Contexts: tc.contexts}, tc.live, orgFacts)
		if err != nil || (got.Stall == "") != (tc.want == nil) {
			t.Errorf("%s: %q, %v", tc.name, got.Stall, err)
		}
		for _, part := range tc.want {
			if !strings.Contains(got.Stall, part) {
				t.Errorf("%s lacks %q: %s", tc.name, part, got.Stall)
			}
		}
	}
}

// withLegacyChecks adds checks the classic protection object requires.
func withLegacyChecks(live *LiveBranchProtection, checks ...string) *LiveBranchProtection {
	live.Legacy = &LegacyBranchProtection{RequiredStatusChecks: &LegacyStatusChecks{Contexts: checks}}
	return live
}

// withForeignChecks adds a ruleset of the organisation that requires checks.
func withForeignChecks(t *testing.T, live *LiveBranchProtection, checks ...string) *LiveBranchProtection {
	t.Helper()
	var refs []StatusCheckRef
	for _, check := range checks {
		refs = append(refs, StatusCheckRef{Context: check})
	}
	raw, err := json.Marshal(statusCheckParameters{RequiredStatusChecks: refs})
	if err != nil {
		t.Fatal(err)
	}
	live.Rules = append(live.Rules, LiveBranchRule{Type: "required_status_checks", RulesetID: 99, RulesetSourceType: "Organization", Parameters: raw})
	return live
}

// A rule that requires whole workflows leaves it open whether they run for a merge group, so the default stays off and says so.
func TestDecideMergeQueue_RequiredWorkflows(t *testing.T) {
	live := liveBranch(t, "", "", "Unit Tests")
	live.Rules = append(live.Rules, LiveBranchRule{Type: "workflows", RulesetID: 98, RulesetSourceType: "Organization", RulesetSource: "acme"})
	got, err := decideAt(t, queueWorkflows(t), QueueTarget{Repository: "acme/widgets"}, live, orgFacts)
	if err != nil || got.On || !strings.Contains(got.Reason, "ruleset #98 of organization acme requires workflows to pass") {
		t.Fatalf("%+v, %v; want the queue off, naming the ruleset", got, err)
	}
}

// liveBranch is a live main branch that requires checks and, with method, stands behind a merge queue of
// the ruleset named queue.
func liveBranch(t *testing.T, queue, method string, checks ...string) *LiveBranchProtection {
	t.Helper()
	refs := make([]StatusCheckRef, 0, len(checks))
	for _, name := range checks {
		refs = append(refs, StatusCheckRef{Context: name})
	}
	required, err := json.Marshal(statusCheckParameters{RequiredStatusChecks: refs})
	if err != nil {
		t.Fatal(err)
	}
	live := &LiveBranchProtection{Branch: "main", managedID: 1, RulesetNames: map[int]string{1: RepositoryRulesetName, 2: queue},
		Rules: []LiveBranchRule{{Type: "required_status_checks", RulesetID: 1, Parameters: required}}}
	if method != "" {
		live.Rules = append(live.Rules, LiveBranchRule{Type: MergeQueueRule, RulesetID: 2, Parameters: json.RawMessage(`{"merge_method":"` + method + `"}`)})
	}
	return live
}

// Each setting that is off although nothing speaks against it is a [WARN] with the command that turns it
// on; a branch without a required check is a finding of its own, whatever auto-merge says.
func TestMergeDefaultLines(t *testing.T) {
	on, off := true, false
	byDefault := QueueDecision{On: true, Reason: "eligible"}
	missing := QueueDecision{Reason: "stalls", Missing: []MergeQueueFinding{{Workflow: ".github/workflows/docs.yml", Contexts: []string{"Docs Check"}}}}
	linear := QueueTarget{Policy: config.BranchProtectionPolicy{EnforceLinearHistory: true}}
	declaredOn := QueueDecision{On: true, Declared: true}
	for _, tc := range []struct {
		name     string
		live     *LiveBranchProtection
		auto     *bool
		message  string
		decision QueueDecision
		want     []string
	}{
		{"both missing", liveBranch(t, "", "", "CI"), &off, squashKeepsTrailers, byDefault,
			[]string{"[WARN] Merge queue of main: on by default (eligible) and missing on GitHub; run 'praetorctl sync --remote'", "[WARN] Auto-merge: off on GitHub although main requires 1 status checks"}},
		{"both on", liveBranch(t, "q", "SQUASH", "CI"), &on, squashKeepsTrailers, byDefault,
			[]string{"[PASS] Merge queue of main: on by default (eligible) and active on GitHub", "[PASS] Auto-merge: on, and main requires 1 status checks"}},
		{"a declared squash that drops trailers", liveBranch(t, "q", "SQUASH", "CI"), &on, "PR_BODY", declaredOn,
			[]string{"[PASS] Auto-merge", "[WARN] Merge queue of main: the queue squashes, and with squash_merge_commit_message PR_BODY"}},
		{"a declared squash GitHub does not show", liveBranch(t, "q", "SQUASH", "CI"), &on, "", declaredOn,
			[]string{"[PASS] Auto-merge", "[SKIP] Merge queue of main: GitHub does not show squash_merge_commit_message"}},
		{"a declared queue that merges", liveBranch(t, "q", "MERGE", "CI"), &on, "BLANK", declaredOn, []string{"[PASS] Auto-merge"}},
		{"unread", liveBranch(t, "q", "SQUASH", "CI"), &on, "", QueueDecision{Unread: true, Reason: "not shown"},
			[]string{"[SKIP] Merge queue of main: left as it is: not shown", "[PASS] Auto-merge"}},
		{"declared and unread", liveBranch(t, "q", "SQUASH", "CI"), &on, squashKeepsTrailers, QueueDecision{On: true, Declared: true, Unread: true, Reason: "not shown"},
			[]string{"[SKIP] Merge queue of main: declared, and not judged in full: not shown", "[PASS] Auto-merge"}},
		{"trigger missing", liveBranch(t, "", "", "CI"), &on, "PR_BODY", missing,
			[]string{"[INFO] Merge queue of main: not on by default: stalls", "[WARN] .github/workflows/docs.yml: no merge_group trigger, so Docs Check never report", "[PASS] Auto-merge"}},
		{"no required check", liveBranch(t, "", ""), &on, "", QueueDecision{Reason: "none"},
			[]string{"[INFO] Merge queue of main: not on by default: none", "[WARN] Auto-merge: main requires no status check on GitHub, so auto-merge would merge untested; praetor leaves allow_auto_merge as it is (on)"}},
		{"setting not shown", liveBranch(t, "", "", "CI"), nil, "", QueueDecision{Declared: true, Reason: "turned off by merge_queue_off: x"},
			[]string{"[INFO] Merge queue of main: turned off by merge_queue_off: x", "[SKIP] Auto-merge not compared: allow_auto_merge is not shown to this token"}},
		{"declared", liveBranch(t, "", "", "CI"), &on, squashKeepsTrailers, declaredOn, []string{"[PASS] Auto-merge"}},
	} {
		lines, err := MergeDefaultLines(linear, tc.live, RepositoryFacts{AllowAutoMerge: tc.auto, SquashMessage: tc.message}, tc.decision)
		if err != nil || len(lines) != len(tc.want) {
			t.Errorf("%s: %q, %v", tc.name, lines, err)
			continue
		}
		for i := range lines {
			if !strings.HasPrefix(lines[i], tc.want[i]) {
				t.Errorf("%s: line %d = %q, want %q", tc.name, i, lines[i], tc.want[i])
			}
		}
	}
}

// A repository GitHub requires nothing in yet is judged by what the next sync writes, an archived one keeps its setting,
// and a rule nobody can read is an error.
func TestMergeDefaultLines_FreshArchivedBroken(t *testing.T) {
	off := false
	byDefault := QueueDecision{On: true, Reason: "eligible"}
	linear := QueueTarget{Policy: config.BranchProtectionPolicy{EnforceLinearHistory: true}}
	fresh := linear
	fresh.Contexts = []string{"CI", "Docs"}
	lines, err := MergeDefaultLines(fresh, liveBranch(t, "", ""), RepositoryFacts{AllowAutoMerge: &off, SquashMessage: squashKeepsTrailers}, byDefault)
	if want := "[WARN] Auto-merge: off on GitHub, and main requires no status check there yet; 'praetorctl sync --remote' requires 2 and turns auto-merge on"; err != nil || lines[1] != want {
		t.Errorf("fresh repository: %q, %v; want %q", lines, err, want)
	}
	for _, live := range []*LiveBranchProtection{liveBranch(t, "", ""), liveBranch(t, "", "", "CI")} {
		lines, err := MergeDefaultLines(fresh, live, RepositoryFacts{AllowAutoMerge: &off, Archived: true}, QueueDecision{Reason: "archived"})
		if want := "[INFO] Auto-merge: the repository is archived, so praetor leaves allow_auto_merge as it is (off)"; err != nil || lines[1] != want {
			t.Errorf("archived repository: %q, %v", lines, err)
		}
	}
	broken := liveBranch(t, "", "", "CI")
	broken.Rules[0].Parameters = json.RawMessage(`[`)
	if _, err := MergeDefaultLines(linear, broken, RepositoryFacts{}, byDefault); err == nil {
		t.Error("an unreadable rule was reported as no required check")
	}
}

// A queue from a ruleset praetor does not write is named, so no second one is written beside it.
func TestForeignMergeQueue(t *testing.T) {
	if got := liveBranch(t, "praetor-merge-queue", "SQUASH", "CI").ForeignMergeQueue(); got != `ruleset "praetor-merge-queue" #2` {
		t.Errorf("foreign queue = %q", got)
	}
	own := liveBranch(t, MergeQueueRulesetName, "SQUASH", "CI")
	own.QueueRuleset = &LiveQueueRuleset{ID: 2}
	if got := own.ForeignMergeQueue(); got != "" {
		t.Errorf("praetor's own queue is foreign: %q", got)
	}
	own.QueueRuleset = &LiveQueueRuleset{ID: 7, Enforcement: "disabled"}
	if got := own.ForeignMergeQueue(); got != `ruleset "`+MergeQueueRulesetName+`" #2` {
		t.Errorf("an active queue beside praetor's own disabled one = %q", got)
	}
	if got := liveBranch(t, "", "", "CI").ForeignMergeQueue(); got != "" {
		t.Errorf("no queue is foreign: %q", got)
	}
}

// A ruleset with a queue for the branch that somebody switched off is found by its own read. One of the organisation,
// one without a queue, one for another branch and the main ruleset are no such queue, and a failed read is an error.
func TestReadBranchProtection_IdleQueue(t *testing.T) {
	queue := []map[string]any{{"type": MergeQueueRule}}
	details := map[string]map[string]any{
		"3": {"rules": []map[string]any{{"type": "deletion"}}, "conditions": map[string]any{"ref_name": map[string]any{"include": []string{"~ALL"}}}},
		"4": {"rules": queue, "conditions": map[string]any{"ref_name": map[string]any{"include": []string{"refs/heads/release"}}}},
		"6": {"rules": queue, "conditions": map[string]any{"ref_name": map[string]any{"include": []string{"refs/heads/m*"}}}},
	}
	entry := func(id int, name, enforcement, source string) map[string]any {
		return map[string]any{"id": id, "name": name, "enforcement": enforcement, "source_type": source, "source": "acme"}
	}
	listing := []map[string]any{entry(1, "live", "active", "Repository"), entry(2, "inherited", "disabled", "Organization"),
		entry(3, "plain", "disabled", "Repository"), entry(4, "release queue", "disabled", "Repository"), entry(5, RepositoryRulesetName, "disabled", "Repository")}
	read := func(listing []map[string]any) (*LiveBranchProtection, error) {
		gh, _ := newFakeForge(t, func(w http.ResponseWriter, r *http.Request, _ int) {
			id := strings.TrimPrefix(r.URL.Path, "/repos/acme/widgets/rulesets/")
			switch {
			case strings.Contains(r.URL.Path, "/rules/branches/"):
				writeJSON(t, w, http.StatusOK, []map[string]any{})
			case strings.HasSuffix(r.URL.Path, "/rulesets"):
				writeJSON(t, w, http.StatusOK, listing)
			case details[id] != nil:
				writeJSON(t, w, http.StatusOK, details[id])
			default:
				writeJSON(t, w, http.StatusNotFound, map[string]any{"message": legacyProtectionAbsent})
			}
		})
		return gh.ReadBranchProtection(t.Context(), "main")
	}
	live, err := read(listing)
	if err != nil || live.IdleQueue != "" {
		t.Errorf("no switched-off queue for main: %+v, %v", live, err)
	}
	live, err = read(append(slices.Clone(listing), entry(6, "team queue", "evaluate", "Repository")))
	if err != nil || live.IdleQueue != `ruleset "team queue" #6 (evaluate)` {
		t.Errorf("the switched-off queue: %+v, %v", live, err)
	}
	if _, err := read([]map[string]any{entry(9, "gone", "disabled", "Repository")}); err == nil || !strings.Contains(err.Error(), `ruleset "gone"`) {
		t.Errorf("an unread ruleset was called no queue: %v", err)
	}
	details["9"] = map[string]any{"rules": queue, "conditions": "x"}
	if _, err := read([]map[string]any{entry(9, "odd", "disabled", "Repository")}); err == nil {
		t.Error("a ruleset without readable refs was called no queue")
	}
}

// AllowAutoMerge writes one setting and believes GitHub only once it reads it back.
func TestGitHubDriver_AllowAutoMerge(t *testing.T) {
	for _, tc := range []struct {
		name, after string
		status      int
		want        string
	}{
		{"on", `{"allow_auto_merge":true}`, http.StatusOK, ""},
		{"kept off", `{"allow_auto_merge":false}`, http.StatusOK, "still reports it off"},
		{"not shown", `{}`, http.StatusOK, "still reports it off"},
		{"refused", `{}`, http.StatusForbidden, "allow auto-merge: unexpected status 403"},
	} {
		gh, fake := newFakeForge(t, func(w http.ResponseWriter, r *http.Request, _ int) {
			if r.Method == http.MethodPatch {
				w.WriteHeader(tc.status)
			}
			if _, err := w.Write([]byte(tc.after)); err != nil {
				t.Error(err)
			}
		})
		err := gh.AllowAutoMerge(t.Context())
		if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
		if patch := fake.requests[0]; patch.Method != http.MethodPatch || strings.TrimSpace(patch.Raw) != `{"allow_auto_merge":true}` {
			t.Errorf("%s: first request %s %s", tc.name, patch.Method, patch.Raw)
		}
	}
}

// The facts come from the repository object, and a setting GitHub leaves out stays unknown.
func TestGitHubDriver_RepositoryFacts(t *testing.T) {
	body := `{"visibility":"public","owner":{"type":"Organization"},"allow_auto_merge":false,"squash_merge_commit_message":"BLANK"}`
	gh, _ := newFakeForge(t, func(w http.ResponseWriter, _ *http.Request, index int) {
		if _, err := w.Write([]byte([]string{body, `{}`}[index])); err != nil {
			t.Error(err)
		}
	})
	facts, err := gh.RepositoryFacts(t.Context())
	if err != nil || facts.Visibility != "public" || facts.OwnerType != "Organization" || facts.AllowAutoMerge == nil || *facts.AllowAutoMerge || facts.SquashMessage != "BLANK" {
		t.Errorf("facts = %+v, %v", facts, err)
	}
	if facts, err = gh.RepositoryFacts(t.Context()); err != nil || facts != (RepositoryFacts{}) {
		t.Errorf("an object without the settings = %+v, %v", facts, err)
	}
}

// A new queue starts with the values of a queue that runs long suites, with one group of patience.
func TestMergeQueueRuleOf_StartingValues(t *testing.T) {
	parameters, ok := mergeQueueRuleOf(true)["parameters"].(map[string]any)
	if !ok {
		t.Fatal("the rule has no parameters")
	}
	want := map[string]any{"check_response_timeout_minutes": 360, "grouping_strategy": "ALLGREEN", "max_entries_to_build": 2, "max_entries_to_merge": 5,
		"merge_method": "SQUASH", "min_entries_to_merge": 1, "min_entries_to_merge_wait_minutes": 5}
	names := make([]string, 0, len(parameters))
	for name, value := range parameters {
		names = append(names, name)
		if want[name] != value {
			t.Errorf("%s = %v, want %v", name, value, want[name])
		}
	}
	if slices.Sort(names); len(names) != len(want) {
		t.Errorf("parameters = %v", names)
	}
}
