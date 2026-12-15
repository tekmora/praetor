// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package ghworkflow

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// gateJob is a hosted gate's job header at the indentation the shape's step texts assume.
const gateJob = "jobs:\n  gate:\n    name: Gate\n    runs-on: ubuntu-latest\n    steps:\n"

// gateStep is one gate step carrying the not-a-draft condition.
const gateStep = "      - name: Run the gate" + HostedGateStepIf + "\n        run: make gate\n"

// hostedGateFixture is a one-job workflow in the hosted gate shape for main.
const hostedGateFixture = HostedGateOn + HostedGateConcurrency + gateJob + HostedGateDraftStep + gateStep

// hostedGateFault parses doc and judges its job gate against the shape for branch.
func hostedGateFault(t *testing.T, doc, branch string) error {
	t.Helper()
	spec, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("parse %q: %v", doc, err)
	}
	return HostedGateFault(&spec, "gate", branch)
}

// mutate replaces old with replacement in hostedGateFixture once, failing when old is absent so
// a case never tests the unchanged text.
func mutate(t *testing.T, old, replacement string) string {
	t.Helper()
	if !strings.Contains(hostedGateFixture, old) {
		t.Fatalf("the fixture lacks %q", old)
	}
	return strings.Replace(hostedGateFixture, old, replacement, 1)
}

// Positive: the shape the gates render passes, with a gate step condition bare or as one
// expression, and rendered for another default branch it passes for that branch. Boundary: one
// gate step after the draft step is enough.
func TestHostedGateFault_Positive(t *testing.T) {
	wrapped := mutate(t, HostedGateStepIf, "\n        if: ${{ "+HostedGateNotDraft+" }}")
	develop := mutate(t, HostedGatePushBranchesPrefix+HostedGateDefaultBranch, HostedGatePushBranchesPrefix+"develop")
	for name, test := range map[string]struct{ doc, branch string }{
		"rendered, one gate step": {hostedGateFixture, HostedGateDefaultBranch},
		"wrapped condition":       {wrapped, HostedGateDefaultBranch},
		"develop rendering":       {develop, "develop"},
		"two gate steps":          {hostedGateFixture + gateStep, HostedGateDefaultBranch},
	} {
		if err := hostedGateFault(t, test.doc, test.branch); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Negative: removing the concurrency group, changing its key or cancelling non-PR events fails.
// TestHostedGateFault_Negative_RequiresConcurrency refuses unsafe cancellation policies.
func TestHostedGateFault_Negative_RequiresConcurrency(t *testing.T) {
	without := strings.Replace(hostedGateFixture, HostedGateConcurrency, "", 1)
	wrongGroup := mutate(t, hostedGateConcurrencyGroupPR, "${{ github.workflow }}-${{ github.ref ||")
	wrongCancel := strings.Replace(hostedGateFixture, "github.event_name == 'pull_request'", "true", 1)
	for name, doc := range map[string]string{
		"missing block": without,
		"wrong group":   wrongGroup,
		"wrong cancel":  wrongCancel,
		"push admitted": mutate(t, HostedGateConcurrencyCancel,
			"${{ github.event_name == 'pull_request' || github.event_name == 'push' }}"),
		"merge group admitted": mutate(t, HostedGateConcurrencyCancel,
			"${{ github.event_name == 'pull_request' || github.event_name == 'merge_group' }}"),
	} {
		t.Run(name, func(t *testing.T) {
			if err := hostedGateFault(t, doc, HostedGateDefaultBranch); err == nil {
				t.Error("HostedGateFault accepted the workflow")
			}
		})
	}
}

// TestHostedGateConcurrencyPayloads checks shared PR groups across webhook payload shapes,
// distinct PRs and workflows, and unique run groups for every non-PR trigger.
func TestHostedGateConcurrencyPayloads(t *testing.T) {
	cases := []struct{ name, payload, runID, workflow, want string }{
		{"pull_request", `{"number":42,"pull_request":{"number":42}}`, "1001", "CI", "CI-42"},
		{"pull_request_review submitted", `{"action":"submitted","pull_request":{"number":42}}`, "1002", "CI", "CI-42"},
		{"pull_request_review dismissed", `{"action":"dismissed","pull_request":{"number":42}}`, "1003", "CI", "CI-42"},
		{"pull_request_review_comment", `{"action":"created","pull_request":{"number":42}}`, "1004", "CI", "CI-42"},
		{"other PR", `{"pull_request":{"number":43}}`, "1005", "CI", "CI-43"},
		{"other workflow", `{"pull_request":{"number":42}}`, "1006", "Platform", "Platform-42"},
		{"push", `{"ref":"refs/heads/main"}`, "1007", "CI", "CI-1007"},
		{"push same branch", `{"ref":"refs/heads/main"}`, "1008", "CI", "CI-1008"},
		{"merge_group", `{"merge_group":{"head_ref":"refs/heads/gh-readonly-queue/main/pr-42"}}`, "1009", "CI", "CI-1009"},
		{"workflow_dispatch", `{"inputs":{}}`, "1010", "CI", "CI-1010"},
		{"schedule", `{"schedule":"0 4 * * *"}`, "1011", "CI", "CI-1011"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := concurrencyPayloadGroup(t, HostedGateConcurrencyGroup, tc.payload, tc.runID, tc.workflow)
			if got != tc.want {
				t.Errorf("group = %q, want %q", got, tc.want)
			}
		})
	}
}

// concurrencyPayloadGroup evaluates the group's dotted property lookups and OR fallback against
// JSON webhook fixtures; unknown expression syntax fails instead of silently passing.
func concurrencyPayloadGroup(t *testing.T, group, payload, runID, workflow string) string {
	t.Helper()
	var event map[string]any
	if err := json.Unmarshal([]byte(payload), &event); err != nil {
		t.Fatal(err)
	}
	context := map[string]any{"github": map[string]any{"event": event, "run_id": runID}}
	key, found := strings.CutPrefix(group, "${{ github.workflow }}-")
	if !found {
		t.Fatalf("unsupported group prefix: %q", group)
	}
	expression, closed := UnwrapExpression(key)
	if !closed {
		t.Fatalf("unclosed group expression: %q", key)
	}
	terms := strings.Split(expression, " || ")
	for i := 0; i < len(terms) && i < 3; i++ {
		value := concurrencyPayloadValue(t, context, terms[i])
		if value != "" && value != "0" {
			return workflow + "-" + value
		}
	}
	t.Fatalf("group has no truthy operand: %q", expression)
	return ""
}

// concurrencyPayloadValue resolves only dotted properties used by the concurrency fixture.
func concurrencyPayloadValue(t *testing.T, context map[string]any, path string) string {
	t.Helper()
	switch path {
	case "github.event.number", "github.event.pull_request.number", "github.run_id":
	default:
		t.Fatalf("unsupported group operand: %q", path)
	}
	var value any = context
	parts := strings.Split(path, ".")
	for i := 0; i < len(parts) && i < 4; i++ {
		mapping, ok := value.(map[string]any)
		if !ok {
			return ""
		}
		value = mapping[parts[i]]
	}
	if value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

// TestEnginePullRequestWorkflowConcurrency pins every engine PR workflow to the shared group
// and allows cancellation only for the pull request event types that workflow subscribes to.
func TestEnginePullRequestWorkflowConcurrency(t *testing.T) {
	workflows := os.DirFS(filepath.Join("..", "..", ".github", "workflows"))
	names, err := fs.Glob(workflows, "*.yml")
	if err != nil || len(names) == 0 || len(names) > 64 {
		t.Fatalf("find engine workflows: %v", err)
	}
	for i := 0; i < len(names) && i < 64; i++ {
		t.Run(names[i], func(t *testing.T) {
			checkEngineWorkflowConcurrency(t, workflows, names[i])
		})
	}
}

// checkEngineWorkflowConcurrency parses one engine workflow, read through a file system rooted at
// .github/workflows so no name can leave that folder, and checks its PR concurrency policy.
func checkEngineWorkflowConcurrency(t *testing.T, workflows fs.FS, name string) {
	t.Helper()
	data, err := fs.ReadFile(workflows, name)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if problem := engineConcurrencyProblem(&spec); problem != "" {
		t.Error(problem)
	}
}

// reviewEventConcurrencyGroup is the group of an engine workflow that also triggers on
// pull_request_review: the hosted gate group with a -review suffix on review events, so a review
// run replaces only an older review run of the same pull request and never the pull_request run
// branch protection reads (issue 2089).
const reviewEventConcurrencyGroup = HostedGateConcurrencyGroup +
	"${{ github.event_name == 'pull_request_review' && '-review' || '' }}"

// reviewEventConcurrencyCancel cancels an older run of the group on both pull request events.
const reviewEventConcurrencyCancel = "${{ github.event_name == 'pull_request' || github.event_name == 'pull_request_review' }}"

// engineConcurrencyProblem returns how spec departs from the engine's pull request concurrency
// policy, or "": a pull_request workflow carries the hosted gate group and cancel rule, and one
// that also triggers on pull_request_review the separated review group.
func engineConcurrencyProblem(spec *Spec) string {
	if util.YAMLMappingValue(&spec.On, "pull_request") == nil {
		return ""
	}
	group, cancel := HostedGateConcurrencyGroup, HostedGateConcurrencyCancel
	if util.YAMLMappingValue(&spec.On, "pull_request_review") != nil {
		group, cancel = reviewEventConcurrencyGroup, reviewEventConcurrencyCancel
	}
	if got := scalarValue(&spec.Concurrency, "group"); got != group {
		return fmt.Sprintf("group = %q, want %q", got, group)
	}
	if got := scalarValue(&spec.Concurrency, "cancel-in-progress"); got != cancel {
		return fmt.Sprintf("cancel-in-progress = %q, want %q", got, cancel)
	}
	return ""
}

// Positive: a workflow with a review trigger passes with the separated group, one without it
// with the hosted gate group. Negative: the former shared group under a review trigger, and the
// separated group without one, are refused. Boundary: a workflow without pull_request needs none.
func TestEngineConcurrencyReviewGroup(t *testing.T) {
	const pullRequest = "on:\n  pull_request:\n"
	const review = pullRequest + "  pull_request_review:\n    types: [submitted, dismissed]\n"
	cases := []struct {
		name, on, group, cancel string
		ok                      bool
	}{
		{"review trigger, separated group", review, reviewEventConcurrencyGroup, reviewEventConcurrencyCancel, true},
		{"review trigger, shared group", review, HostedGateConcurrencyGroup, reviewEventConcurrencyCancel, false},
		{"pull_request only, hosted group", pullRequest, HostedGateConcurrencyGroup, HostedGateConcurrencyCancel, true},
		{"pull_request only, separated group", pullRequest, reviewEventConcurrencyGroup, HostedGateConcurrencyCancel, false},
		{"no pull_request trigger", "on: [push]\n", "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := tc.on
			if tc.group != "" {
				doc += "concurrency:\n  group: \"" + tc.group + "\"\n  cancel-in-progress: \"" + tc.cancel + "\"\n"
			}
			spec, err := Parse([]byte(doc + gateJob + gateStep))
			if err != nil {
				t.Fatal(err)
			}
			if problem := engineConcurrencyProblem(&spec); (problem == "") != tc.ok {
				t.Errorf("problem = %q, want ok=%t", problem, tc.ok)
			}
		})
	}
}

// TestPortabilityReviewEventGroups resolves the committed portability.yml group for webhook
// payloads. Positive: two reviews of one pull request share a group. Negative: a pull_request run
// and a review of one pull request, and two pull requests, get different groups. Boundary: push,
// merge_group and dispatch runs get a run-id group each.
func TestPortabilityReviewEventGroups(t *testing.T) {
	spec := loadPortabilityWorkflow(t)
	group := scalarValue(&spec.Concurrency, "group")
	cases := []struct{ name, event, payload, runID, want string }{
		{"pull_request 42", "pull_request", `{"number":42,"pull_request":{"number":42}}`, "1001", "PN-42"},
		{"review 42", "pull_request_review", `{"action":"submitted","pull_request":{"number":42}}`, "1002", "PN-42-review"},
		{"second review 42", "pull_request_review", `{"action":"dismissed","pull_request":{"number":42}}`, "1003", "PN-42-review"},
		{"review 43", "pull_request_review", `{"action":"submitted","pull_request":{"number":43}}`, "1004", "PN-43-review"},
		{"pull_request 43", "pull_request", `{"number":43,"pull_request":{"number":43}}`, "1005", "PN-43"},
		{"push", "push", `{"ref":"refs/heads/main"}`, "1006", "PN-1006"},
		{"merge_group", "merge_group", `{"merge_group":{"head_ref":"refs/heads/gh-readonly-queue/main/pr-42"}}`, "1007", "PN-1007"},
		{"workflow_dispatch", "workflow_dispatch", `{"inputs":{}}`, "1008", "PN-1008"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := eventConcurrencyGroup(t, group, tc.event, tc.payload, tc.runID, "PN"); got != tc.want {
				t.Errorf("group = %q, want %q", got, tc.want)
			}
		})
	}
}

// eventConcurrencyGroup evaluates a group whose pull request key may be followed by one event
// suffix expression for a run of event: the event name compared with ==, then && with a quoted
// suffix, then || with the empty string. Any other suffix shape fails the test instead of passing
// silently.
func eventConcurrencyGroup(t *testing.T, group, event, payload, runID, workflow string) string {
	t.Helper()
	base, suffix, split := strings.Cut(group, "}}${{")
	if !split {
		return concurrencyPayloadGroup(t, group, payload, runID, workflow)
	}
	key := concurrencyPayloadGroup(t, base+"}}", payload, runID, workflow)
	body, closed := UnwrapExpression("${{" + suffix)
	comparison, found := strings.CutPrefix(body, "github.event_name == '")
	name, rest, named := strings.Cut(comparison, "' && '")
	value, tail, valued := strings.Cut(rest, "'")
	if !closed || !found || !named || !valued || tail != " || ''" {
		t.Fatalf("unsupported group suffix: %q", suffix)
	}
	if event == name {
		return key + value
	}
	return key
}

// Positive: harness, windows-shard and windows run on pull_request, push, merge_group and
// workflow_dispatch, review-gate on pull_request_review too. Negative: the three heavy jobs do not
// run on pull_request_review. Boundary: a conjunct reading the event in another shape fails.
func TestPortabilityJobsOnReviewEvents(t *testing.T) {
	spec := loadPortabilityWorkflow(t)
	events := []string{"pull_request", "pull_request_review", "push", "merge_group", "workflow_dispatch"}
	for _, id := range []string{"harness", "windows-shard", "windows", "review-gate"} {
		for _, event := range events {
			want := id == "review-gate" || event != "pull_request_review"
			if got := jobRunsOnEvent(t, spec.Jobs[id].If, event); got != want {
				t.Errorf("%s on %s: runs = %t, want %t", id, event, got, want)
			}
		}
	}
}

// Positive: review-gate holds a step that runs on pull_request_review only, also after a held review, names every job the
// review event skips, names the pull_request run as their coverage and writes the step summary.
// Negative: a job skipped on review events but missing from the step fails. Boundary: the step
// stays off every other event.
func TestPortabilityReviewEventNamesSkippedJobs(t *testing.T) {
	spec := loadPortabilityWorkflow(t)
	step := reviewSkipStep(t, spec)
	if step.If != "!cancelled() && "+HostedGateNotDraft+" && github.event_name == 'pull_request_review'" {
		t.Errorf("the naming step runs on %q, want the review event alone, also after a held review", step.If)
	}
	for _, want := range []string{"pull_request run of this head covers them", "GITHUB_STEP_SUMMARY"} {
		if !strings.Contains(step.Run, want) {
			t.Errorf("the naming step lacks %q", want)
		}
	}
	for id, job := range spec.Jobs {
		if id != "skipped" && !jobRunsOnEvent(t, job.If, "pull_request_review") && !namesJob(step.Run, id) {
			t.Errorf("job %s is skipped on a review event and not named in the review-gate step", id)
		}
	}
}

// reviewSkipStep returns the review-gate step that names the jobs a review event skips, failing the test without one.
func reviewSkipStep(t *testing.T, spec Spec) *Step {
	t.Helper()
	steps := spec.Jobs["review-gate"].Steps
	for i := 0; i < len(steps) && i < MaxStepsPerJob; i++ {
		if steps[i].Name == "Name the jobs a review skips" {
			return &steps[i]
		}
	}
	t.Fatal("review-gate has no step that names the jobs a review event skips")
	return nil
}

// namesJob reports whether text names the job id as a whole word: harness does not name harness-shard.
func namesJob(text, id string) bool {
	return regexp.MustCompile(`(^|[^\w-])` + regexp.QuoteMeta(id) + `([^\w-]|$)`).MatchString(text)
}

// jobRunsOnEvent reports whether a job condition can hold on a run of event: every top-level
// conjunct that reads github.event_name is one comparison with a quoted event name, and no other
// conjunct depends on the event. A top-level || or an unreadable event conjunct fails the test.
func jobRunsOnEvent(t *testing.T, condition, event string) bool {
	t.Helper()
	expression, closed := UnwrapExpression(condition)
	conjuncts := topLevelConjuncts(expression)
	if !closed || conjuncts == nil {
		t.Fatalf("unreadable job condition: %q", condition)
	}
	runs := true
	for i := 0; i < len(conjuncts) && i < MaxStepsPerJob; i++ {
		if strings.Contains(conjuncts[i], "github.event_name") {
			name, negated := eventComparison(t, conjuncts[i])
			runs = runs && (event == name) != negated
		}
	}
	return runs
}

// eventComparison reads github.event_name == '<name>' or != '<name>'; negated is true for !=.
func eventComparison(t *testing.T, conjunct string) (name string, negated bool) {
	t.Helper()
	for _, operator := range []string{" != '", " == '"} {
		rest, found := strings.CutPrefix(conjunct, "github.event_name"+operator)
		value, closed := strings.CutSuffix(rest, "'")
		if found && closed && value != "" && !strings.ContainsAny(value, "' ") {
			return value, operator == " != '"
		}
	}
	t.Fatalf("unreadable event conjunct: %q", conjunct)
	return "", false
}

// maxConditionBytes bounds the bytes topLevelConjuncts reads from one condition (HISS-02).
const maxConditionBytes = 4096

// topLevelConjuncts splits expression at && outside parentheses and single-quoted strings, or
// returns nil when it holds a top-level ||, which would bind around the conjunction, or exceeds
// maxConditionBytes.
func topLevelConjuncts(expression string) []string {
	if len(expression) > maxConditionBytes {
		return nil
	}
	parts := []string{}
	depth, quoted, start := 0, false, 0
	for i := 0; i < len(expression) && i < maxConditionBytes; i++ {
		if expression[i] == '\'' {
			quoted = !quoted
		}
		if quoted {
			continue
		}
		depth += parenDepthChange(expression[i])
		if depth == 0 && strings.HasPrefix(expression[i:], "||") {
			return nil
		}
		if depth == 0 && strings.HasPrefix(expression[i:], "&&") {
			parts = append(parts, strings.TrimSpace(expression[start:i]))
			start = i + 2
		}
	}
	return append(parts, strings.TrimSpace(expression[start:]))
}

// parenDepthChange returns how one byte changes the parenthesis depth: +1, -1 or 0.
func parenDepthChange(c byte) int {
	switch c {
	case '(':
		return 1
	case ')':
		return -1
	}
	return 0
}

// checkoutStep checks out the source with the given with: block, empty for none.
func checkoutStep(with string) string {
	return "      - name: Checkout" + HostedGateStepIf + "\n        uses: " + CheckoutActionPrefix + "v7\n" + with
}

// Positive: a checkout that drops its credentials passes, as does a step that is no checkout.
// Negative: a checkout without the input, with it true, or with a quoted string keeps the token
// in .git/config and is refused. Boundary: another action's persist-credentials is not read.
func TestHostedGateFault_CheckoutCredentials(t *testing.T) {
	dropped := "        with:\n          persist-credentials: false\n"
	other := "      - name: Other" + HostedGateStepIf + "\n        uses: example/other@v1\n"
	for name, test := range map[string]struct {
		step string
		ok   bool
	}{
		"dropped":       {checkoutStep(dropped), true},
		"other action":  {other, true},
		"no with block": {checkoutStep(""), false},
		"kept":          {checkoutStep(strings.Replace(dropped, "false", "true", 1)), false},
		"quoted string": {checkoutStep(strings.Replace(dropped, "false", "'false'", 1)), false},
		"other input":   {checkoutStep("        with:\n          fetch-depth: 0\n"), false},
	} {
		err := hostedGateFault(t, hostedGateFixture+test.step, HostedGateDefaultBranch)
		if (err == nil) != test.ok {
			t.Errorf("%s: fault %v, want ok=%t", name, err, test.ok)
		}
	}
}

func TestHostedGateScheduledOn_Boundary_ExtendsOneHostedShape(t *testing.T) {
	if !strings.HasPrefix(HostedGateScheduledOn, HostedGateOn) {
		t.Fatal("scheduled gate restates instead of extending HostedGateOn")
	}
	want := "  schedule:\n    - cron: '" + HostedGateScheduleCron + "'\n"
	if strings.Count(HostedGateScheduledOn, want) != 1 {
		t.Fatalf("scheduled gate has %d copies of %q", strings.Count(HostedGateScheduledOn, want), want)
	}
	spec, err := Parse([]byte(HostedGateScheduledOn + gateJob + HostedGateDraftStep + gateStep))
	if err != nil || util.YAMLMappingValue(&spec.On, "pull_request") == nil || util.YAMLMappingValue(&spec.On, "schedule") == nil {
		t.Fatalf("scheduled gate lacks a pull request or schedule trigger: %v", err)
	}
}

// Negative: every departure from the shape is refused, a job-level draft skip first among them,
// since GitHub reports the skipped job as successful and a required check accepts it.
func TestHostedGateFault_Negative(t *testing.T) {
	jobLine := "    name: Gate\n"
	cases := map[string]struct{ doc, fault string }{
		"job draft skip":        {mutate(t, jobLine, jobLine+"    if: "+HostedGateNotDraft+"\n"), "carries the condition"},
		"advisory job":          {mutate(t, jobLine, jobLine+"    continue-on-error: true\n"), "continues on error"},
		"no ready_for_review":   {mutate(t, ", ready_for_review]", "]"), "pull_request trigger"},
		"default types":         {mutate(t, "\n    types: [opened, synchronize, reopened, ready_for_review]", ""), "pull_request trigger"},
		"path filter":           {mutate(t, "  push:", "    paths: ['**']\n  push:"), "pull_request trigger"},
		"every branch":          {mutate(t, HostedGatePushBranchesPrefix+"main']", ""), "push trigger"},
		"other branch":          {mutate(t, "['main']", "['develop']"), "push trigger"},
		"two branches":          {mutate(t, "['main']", "['main', 'release']"), "push trigger"},
		"tags too":              {mutate(t, "['main']\n", "['main']\n    tags: ['v*']\n"), "push trigger"},
		"extra trigger":         {mutate(t, "  push:", "  workflow_dispatch:\n  push:"), "not exactly pull_request, push and merge_group"},
		"no merge_group":        {mutate(t, HostedGateMergeGroupTrigger, "  workflow_dispatch:\n"), "merge_group trigger"},
		"merge_group filtered":  {mutate(t, HostedGateMergeGroupTrigger, "  merge_group:\n    types: [checks_requested]\n"), "merge_group trigger"},
		"draft step missing":    {mutate(t, HostedGateDraftStep, "") + gateStep, "first step does not run on a draft"},
		"draft step reworded":   {mutate(t, "exit 1\n", "exit 0\n"), "draft step's script"},
		"draft step tolerated":  {mutate(t, "        run: |\n", "        continue-on-error: true\n        run: |\n"), "draft step's script"},
		"draft step unshelled":  {mutate(t, "        shell: bash\n", ""), "does not name the shell bash"},
		"draft step pwsh":       {mutate(t, "        shell: bash\n", "        shell: pwsh\n"), "does not name the shell bash"},
		"draft marker edited":   {mutate(t, "TITLE: "+HostedGateDraftTitle, "TITLE: Draft"), "title and message"},
		"draft marker extended": {mutate(t, "        env:\n", "        env:\n          EXTRA: x\n"), "title and message"},
		"gate step unguarded":   {mutate(t, HostedGateStepIf, ""), "step 2 (Run the gate)"},
		"gate step joined":      {mutate(t, HostedGateStepIf, HostedGateStepIf+" && github.actor != 'bot'"), "step 2"},
		"gate step unclosed":    {mutate(t, HostedGateStepIf, "\n        if: '${{ "+HostedGateNotDraft+"'"), "step 2"},
		"gate step tolerated":   {mutate(t, "        run: make gate\n", "        continue-on-error: true\n        run: make gate\n"), "step 2"},
		"draft step only":       {mutate(t, gateStep, ""), "at least one gate step"},
	}
	for name, test := range cases {
		err := hostedGateFault(t, test.doc, HostedGateDefaultBranch)
		if err == nil || !strings.Contains(err.Error(), test.fault) {
			t.Errorf("%s: fault = %v, want one naming %q", name, err, test.fault)
		}
	}
	spec, err := Parse([]byte(hostedGateFixture))
	if err != nil {
		t.Fatal(err)
	}
	if err := HostedGateFault(&spec, "other", HostedGateDefaultBranch); err == nil || !strings.Contains(err.Error(), "no job") {
		t.Errorf("an absent job: %v", err)
	}
}

// Boundary: the rendered draft step folds its message into HostedGateDraftMessage, the text the
// checkpoint planner matches, and the planner carries the same title and message
// (.config/lefthook/scripts/checkpoint.py); neither carries a character a workflow command would
// need escaped.
func TestHostedGateDraftMarker_Boundary(t *testing.T) {
	spec, err := Parse([]byte(hostedGateFixture))
	if err != nil {
		t.Fatal(err)
	}
	step := spec.Jobs["gate"].Steps[0]
	if got := scalarValue(&step.Env, "MESSAGE"); got != HostedGateDraftMessage {
		t.Fatalf("folded message = %q, want %q", got, HostedGateDraftMessage)
	}
	if strings.ContainsAny(HostedGateDraftTitle, ":,%\r\n") || strings.ContainsAny(HostedGateDraftMessage, "%\r\n") {
		t.Fatal("the draft marker carries a character a workflow command escapes")
	}
	planner, err := os.ReadFile(filepath.Join("..", "..", ".config", "lefthook", "scripts", "checkpoint.py"))
	if err != nil {
		t.Fatal(err)
	}
	// A Windows checkout under core.autocrlf holds the script in CRLF.
	text, _ := util.NormalizeLineEndings(string(planner))
	for _, lines := range []string{
		"DRAFT_GATE_TITLE = " + strconv.Quote(HostedGateDraftTitle),
		"DRAFT_GATE_MESSAGE = (\n    " + strconv.Quote(hostedGateDraftReason) + "\n    " +
			strconv.Quote(" "+hostedGateDraftReady) + "\n)",
	} {
		if !strings.Contains(text, "\n"+lines+"\n") {
			t.Errorf("checkpoint.py lacks the lines\n%s", lines)
		}
	}
}

// DraftStepFault, which the HISS-18 trigger audit reads (#817). Positive: the rendered draft step
// passes. Negative: a gate step, a reworded draft step, no step at all, and the draft step under
// the default shell, PowerShell or a bash template are refused: without shell: bash a Windows
// runner or a defaults.run.shell reads the script as something else and prints no annotation.
// Boundary: the draft condition as one ${{ }} expression is the same step.
func TestDraftStepFault(t *testing.T) {
	spec, err := Parse([]byte(hostedGateFixture))
	if err != nil {
		t.Fatal(err)
	}
	steps := spec.Jobs["gate"].Steps
	if err := DraftStepFault(&steps[0]); err != nil {
		t.Fatalf("the rendered draft step: %v", err)
	}
	wrapped := steps[0]
	wrapped.If = "${{ " + HostedGateDraft + " }}"
	if err := DraftStepFault(&wrapped); err != nil {
		t.Fatalf("the draft step with a wrapped condition: %v", err)
	}
	reworded := steps[0]
	reworded.Run = strings.Replace(reworded.Run, "exit 1", "exit 0", 1)
	shelled := func(shell string) *Step {
		step := steps[0]
		step.Shell = shell
		return &step
	}
	for name, test := range map[string]struct {
		step  *Step
		fault string
	}{
		"gate step":     {&steps[1], "does not run on a draft alone"},
		"reworded":      {&reworded, "draft step's script"},
		"no step":       {nil, "no first step"},
		"default shell": {shelled(""), "does not name the shell bash"},
		"pwsh":          {shelled("pwsh"), "does not name the shell bash"},
		"bash template": {shelled("bash -e {0}"), "does not name the shell bash"},
	} {
		if err := DraftStepFault(test.step); err == nil || !strings.Contains(err.Error(), test.fault) {
			t.Errorf("%s: fault = %v, want one naming %q", name, err, test.fault)
		}
	}
}

// laneJob parses a one-job workflow whose job lane carries the given needs: value.
func laneJob(t *testing.T, needs string) Job {
	t.Helper()
	spec, err := Parse([]byte("jobs:\n  lane:\n    needs: " + needs + "\n    runs-on: x\n"))
	if err != nil {
		t.Fatalf("parse needs %s: %v", needs, err)
	}
	return spec.Jobs["lane"]
}

// Job.NeedIDs on the shapes it shares with StringList (TestJob_NeedIDs covers the rest: NeedIDs
// skips non-scalar entries and stops after MaxJobsPerFile ids, where StringList refuses the whole
// list). Positive: one id and a list. Negative: a null key names no job. Boundary: a null entry in
// a list is skipped.
func TestNeedIDsSharedShapes(t *testing.T) {
	for needs, want := range map[string][]string{"plan": {"plan"}, "[plan, build]": {"plan", "build"}, "null": nil, "[plan, null]": {"plan"}} {
		lane := laneJob(t, needs)
		if got := lane.NeedIDs(); !slices.Equal(got, want) || (want == nil) != (got == nil) {
			t.Errorf("NeedIDs for needs %s = %#v, want %#v", needs, got, want)
		}
	}
}

// StringList. Positive: one string and a list of strings. Negative: an absent or null key, a
// mapping and a list holding a mapping yield nil. Boundary: a list of MaxStepsPerJob entries is
// read in full and one more entry yields nil.
func TestStringList(t *testing.T) {
	read := func(needs string) []string {
		t.Helper()
		lane := laneJob(t, needs)
		return StringList(&lane.Needs)
	}
	cases := map[string][]string{
		"plan":             {"plan"},
		"[plan, build]":    {"plan", "build"},
		"[]":               {},
		"null":             nil,
		"{plan: x}":        nil,
		"[plan, {a: b}]":   nil,
		"'[not, a, list]'": {"[not, a, list]"},
	}
	for text, want := range cases {
		if got := read(text); !slices.Equal(got, want) || (want == nil) != (got == nil) {
			t.Errorf("needs %s = %#v, want %#v", text, got, want)
		}
	}
	if got := StringList(nil); got != nil {
		t.Errorf("StringList(nil) = %v", got)
	}
	ids := make([]string, MaxStepsPerJob+1)
	for i := range ids {
		ids[i] = "j" + strconv.Itoa(i)
	}
	if got := read("[" + strings.Join(ids[:MaxStepsPerJob], ", ") + "]"); len(got) != MaxStepsPerJob {
		t.Errorf("a list of %d entries read %d", MaxStepsPerJob, len(got))
	}
	if got := read("[" + strings.Join(ids, ", ") + "]"); got != nil {
		t.Errorf("a list of %d entries read %d, want nil", len(ids), len(got))
	}
}

// UnwrapExpression. Positive: a bare condition and one ${{ }} expression read alike. Negative: an
// unclosed wrapper is not closed. Boundary: surrounding space, an empty condition and a wrapper
// that does not span the whole condition.
func TestUnwrapExpression(t *testing.T) {
	cases := []struct {
		condition, want string
		closed          bool
	}{
		{"github.ref == 'x'", "github.ref == 'x'", true},
		{"${{ github.ref == 'x' }}", "github.ref == 'x'", true},
		{"${{ github.ref", "${{ github.ref", false},
		{"  ${{false}}  ", "false", true},
		{"", "", true},
		{"a && ${{ b }}", "a && ${{ b }}", true},
	}
	for _, tc := range cases {
		got, closed := UnwrapExpression(tc.condition)
		if got != tc.want || closed != tc.closed {
			t.Errorf("UnwrapExpression(%q) = %q, %v; want %q, %v", tc.condition, got, closed, tc.want, tc.closed)
		}
	}
}
