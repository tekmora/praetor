package forge

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"go.yaml.in/yaml/v3"
)

const (
	engineRoot          = "../.."
	forkIdentity        = "operator/praetor"
	portabilityVariable = "vars.PRAETOR_FORK_PORTABILITY == 'enabled'"
	scheduleLegPrefix   = "github.event_name != 'schedule' || "
)

// The guard rule decides on the same workflow subset the audits parse, so it reads
// workflowSpec (internal/forge/workflow_checks.go) rather than declaring a second copy of
// the `on`, `permissions` and per-job shape for the two of them to drift apart on.

// workflowGuardViolations reports every job of one workflow that may run outside the
// repository named identity although the workflow is scheduled or can publish on its own.
func workflowGuardViolations(name string, data []byte, identity string) ([]string, error) {
	var spec workflowSpec
	if err := yaml.Unmarshal(data, &spec); err != nil {
		return nil, fmt.Errorf("workflow %s: parse: %w", name, err)
	}
	if len(spec.Jobs) > maxJobsPerFile {
		return nil, fmt.Errorf("workflow %s exceeds %d jobs", name, maxJobsPerFile)
	}
	// sortedJobIDs (internal/forge/workflow_checks.go) is what both audits enumerate jobs
	// with; a second collect-and-sort here would be one more copy to drift.
	ids := sortedJobIDs(spec.Jobs)
	publishes := grantsWrite(&spec.Permissions)
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		permissions := spec.Jobs[ids[i]].Permissions
		publishes = publishes || grantsWrite(&permissions)
	}
	engineOnly := startsUnattended(&spec.On) && (publishes || hasTrigger(&spec.On, "schedule"))
	var violations []string
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		condition := spec.Jobs[ids[i]].If
		if strings.Count(condition, "github.repository ==") != strings.Count(condition, repositoryGuard(identity)) {
			violations = append(violations, fmt.Sprintf("%s: job %s: guard differs from the manifest identity %s", name, ids[i], identity))
		}
		if engineOnly && !confinesToRepository(condition, identity, publishes) {
			violations = append(violations, fmt.Sprintf("%s: job %s: scheduled or publishing job has no repository guard", name, ids[i]))
		}
	}
	return violations, nil
}

// confinesToRepository reports whether a condition keeps every unattended run inside the
// repository: the guard itself, the guard as a first or last conjunct without a top-level
// disjunction, or the schedule-leg form
// that lets push and pull request verification run everywhere. A workflow that can publish
// never gets the schedule-leg form: its push leg would publish from any copy. A leading Renovate
// branch skip only narrows the job further, so the rest of the condition decides.
func confinesToRepository(condition, identity string, publishes bool) bool {
	guard := repositoryGuard(identity)
	condition = withoutRenovateBranchSkip(condition)
	if condition == guard {
		return true
	}
	if strings.HasPrefix(condition, guard+" && ") || strings.HasSuffix(condition, " && "+guard) {
		return !topLevelDisjunction(condition)
	}
	return !publishes && condition == scheduleLegPrefix+guard
}

// grantsWrite reports whether a permissions node grants any write scope. The scope shapes
// themselves are writeScopes' business (internal/forge/workflow_permissions.go); a second
// reading of the same node here would stop matching it the first time GitHub adds a
// permission spelling.
func grantsWrite(permissions *yaml.Node) bool {
	scopes, _ := writeScopes(permissions)
	return len(scopes) > 0
}

// startsUnattended reports whether any trigger fires without an operator asking for it.
// adopt.yml and adopt-comment.yml are counter-examples: dispatch and comments are a person's
// decision in the repository they are made in, so they run wherever they are asked to.
func startsUnattended(on *yaml.Node) bool {
	attended := map[string]bool{"workflow_dispatch": true, "issue_comment": true, "workflow_call": true}
	triggers := triggerNames(on)
	for i := 0; i < len(triggers) && i < maxJobsPerFile; i++ {
		if !attended[triggers[i]] {
			return true
		}
	}
	return false
}

// hasTrigger reports whether a workflow declares the named event, through the same lookup
// the audits use.
func hasTrigger(on *yaml.Node, event string) bool {
	_, declared := eventTrigger(on, event)
	return declared
}

func engineWorkflows(t *testing.T) (map[string][]byte, string) {
	t.Helper()
	files, err := readWorkflowFiles(t.Context(), engineRoot)
	if err != nil {
		t.Fatalf("read engine workflows: %v", err)
	}
	identity, err := manifestIdentity(engineRoot)
	if err != nil || identity == "" {
		t.Fatalf("engine manifest identity = %q, %v", identity, err)
	}
	byName := make(map[string][]byte, len(files))
	for i := 0; i < len(files) && i < maxWorkflowFiles; i++ {
		byName[files[i].Name] = files[i].Data
	}
	return byName, identity
}

// Positive: with the manifest identity every scheduled or publishing job in the real
// workflow files is confined, and the literal in each guard equals .standards.yaml.
func TestEngineWorkflowsGuardEveryScheduledOrPublishingJob(t *testing.T) {
	workflows, identity := engineWorkflows(t)
	if len(workflows) < 11 {
		t.Fatalf("expected the eleven engine workflows, read %d", len(workflows))
	}
	guarded := 0
	for name, data := range workflows {
		violations, err := workflowGuardViolations(name, data, identity)
		if err != nil || len(violations) != 0 {
			t.Errorf("%s: violations %v, err %v", name, violations, err)
		}
		guarded += strings.Count(string(data), repositoryGuard(identity))
	}
	if guarded == 0 {
		t.Fatal("no workflow carries the repository guard; the rule passed on nothing")
	}
}

// Negative: the same files judged against another identity fail, so the literal is tied to
// the manifest rather than merely present.
func TestEngineWorkflowGuardsFailForAnotherIdentity(t *testing.T) {
	workflows, _ := engineWorkflows(t)
	for _, name := range []string{"sync-flavors.yml", "sync-models.yml", "pages.yml", "wiki-sync.yml", "release-binaries.yml", "security.yml", "devcontainer-refresh.yml", "planning-sync.yml"} {
		violations, err := workflowGuardViolations(name, workflows[name], forkIdentity)
		if err != nil || len(violations) == 0 {
			t.Errorf("%s: a guard for another repository passed (violations %v, err %v)", name, violations, err)
		}
	}
}

// Verification follows the code: these run in every copy and must never gain a guard.
func TestVerificationWorkflowsStayUnguarded(t *testing.T) {
	workflows, _ := engineWorkflows(t)
	for _, name := range []string{"ci.yml", "compliance.yml", "adopt.yml", "adopt-comment.yml"} {
		if data, ok := workflows[name]; !ok || strings.Contains(string(data), "github.repository") {
			t.Errorf("%s: missing, or carries a repository guard although it runs everywhere", name)
		}
	}
}

// TestWorkflowGuardViolationsSyntheticShapes verifies guard recognition across synthetic workflow shapes.
func TestWorkflowGuardViolationsSyntheticShapes(t *testing.T) {
	guard := repositoryGuard("acme/engine")
	const head = "permissions:\n  contents: %s\njobs:\n  job:\n    runs-on: ubuntu-latest\n%s"
	cases := []struct {
		name, on, permission, condition string
		want                            int
	}{
		{"guarded publisher", "on: [push]", "write", "    if: " + guard + "\n", 0},
		{"guard as first conjunct", "on: [push]", "write", "    if: " + guard + " && github.ref == 'refs/heads/main'\n", 0},
		{"guard as last conjunct", "on: [push]", "write", "    if: github.ref == 'refs/heads/main' && " + guard + "\n", 0},
		{"first guard bypassed by top-level disjunction", "on: [push]", "write", "    if: " + guard + " && a || b\n", 1},
		{"last guard bypassed by top-level disjunction", "on: [push]", "write", "    if: a || b && " + guard + "\n", 1},
		{"first guard with grouped disjunction", "on: [push]", "write", "    if: " + guard + " && (a || b)\n", 0},
		{"last guard with grouped disjunction", "on: [push]", "write", "    if: (a || b) && " + guard + "\n", 0},
		{"first guard with quoted disjunction", "on: [push]", "write", "    if: " + guard + " && contains(github.ref, '||')\n", 0},
		{"last guard with quoted disjunction", "on: [push]", "write", "    if: github.ref == '||' && " + guard + "\n", 0},
		{"first guard with escaped quote", "on: [push]", "write", "    if: " + guard + " && github.ref == 'it''s || (main)'\n", 0},
		{"last guard with escaped quote", "on: [push]", "write", "    if: github.ref == 'it''s || (main)' && " + guard + "\n", 0},
		{"quoted opening parenthesis cannot hide bypass", "on: [push]", "write", "    if: " + guard + " && github.ref == '(' || b\n", 1},
		{"quoted closing parenthesis cannot expose grouped disjunction", "on: [push]", "write", "    if: " + guard + " && (github.ref == ')' || b)\n", 0},
		{"schedule leg form", "on:\n  push:\n  schedule:\n    - cron: '0 4 * * *'", "read", "    if: " + scheduleLegPrefix + guard + "\n", 0},
		{"read-only push verification", "on: [push, pull_request]", "read", "", 0},
		{"dispatch-only writer", "on:\n  workflow_dispatch:\n  issue_comment:", "write", "", 0},
		{"schedule leg form on a publisher", "on:\n  push:\n  schedule:\n    - cron: '0 4 * * *'", "write", "    if: " + scheduleLegPrefix + guard + "\n", 1},
		{"unguarded publisher", "on: push", "write", "", 1},
		{"unguarded schedule", "on:\n  schedule:\n    - cron: '0 3 * * *'", "read", "", 1},
		{"negated guard", "on: [push]", "write", "    if: \"!(" + guard + ")\"\n", 1},
		{"guard that an alternative bypasses", "on: [push]", "write", "    if: " + guard + " || github.actor == 'someone'\n", 1},
		{"bare literal without the variable", "on: [push]", "write", "    if: github.repository == 'acme/engine'\n", 2},
		{"literal of another repository", "on: [push]", "write", "    if: " + repositoryGuard("other/engine") + "\n", 2},
	}
	for _, tc := range cases {
		data := []byte(tc.on + "\n" + fmt.Sprintf(head, tc.permission, tc.condition))
		violations, err := workflowGuardViolations(tc.name, data, "acme/engine")
		if err != nil || len(violations) != tc.want {
			t.Errorf("%s: violations %v, err %v, want %d", tc.name, violations, err, tc.want)
		}
	}
}

// TestWorkflowGuardTopLevelDisjunction checks grouping, quoted strings and the scan bound.
func TestWorkflowGuardTopLevelDisjunction(t *testing.T) {
	cases := []struct {
		name, expression string
		want             bool
	}{
		{"empty", "", false},
		{"top-level", "a || b", true},
		{"nested", "((a || b) && c)", false},
		{"after group", "(a || b) || c", true},
		{"quoted", "a == '||'", false},
		{"escaped quote", "a == 'it''s || (main)'", false},
		{"after escaped quote", "a == 'it''s (main)' || b", true},
		{"quoted opening parenthesis", "a == '(' || b", true},
		{"quoted closing parenthesis", "(a == ')' || b)", false},
		{"at bound", strings.Repeat("a", maxConditionLength), false},
		{"operator at bound", strings.Repeat("a", maxConditionLength-2) + "||", true},
		{"over bound", strings.Repeat("a", maxConditionLength+1), true},
		{"operator past bound", strings.Repeat("a", maxConditionLength) + "||", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := topLevelDisjunction(tc.expression); got != tc.want {
				t.Errorf("topLevelDisjunction(%q) = %t, want %t", tc.expression, got, tc.want)
			}
		})
	}
}

func TestWorkflowGuardViolationsBounds(t *testing.T) {
	build := func(jobs int) []byte {
		var b strings.Builder
		b.WriteString("on: [push]\njobs:\n")
		for i := 0; i < jobs && i <= maxJobsPerFile; i++ {
			fmt.Fprintf(&b, "  job%d:\n    runs-on: ubuntu-latest\n", i)
		}
		return []byte(b.String())
	}
	if _, err := workflowGuardViolations("limit", build(maxJobsPerFile), "acme/engine"); err != nil {
		t.Fatalf("%d jobs: %v", maxJobsPerFile, err)
	}
	if _, err := workflowGuardViolations("over", build(maxJobsPerFile+1), "acme/engine"); err == nil {
		t.Fatalf("%d jobs accepted", maxJobsPerFile+1)
	}
	if _, err := workflowGuardViolations("broken", []byte("jobs: [\n"), "acme/engine"); err == nil {
		t.Fatal("malformed workflow accepted")
	}
}

// Boundary: portability outside the canonical repository follows a repository variable, a
// Renovate pull request skips the matrix everywhere, and exactly one of the matrix and its
// stated-reason job runs for any repository and branch.
func TestPortabilityFollowsTheRepositoryVariable(t *testing.T) {
	workflows, identity := engineWorkflows(t)
	var spec workflowSpec
	if err := yaml.Unmarshal(workflows["portability.yml"], &spec); err != nil {
		t.Fatalf("parse portability.yml: %v", err)
	}
	runs := renovateBranchSkip + " && (" + repositoryGuard(identity) + " || " + portabilityVariable + ")"
	gateRuns := renovateBranchSkip + " && !cancelled() && " + reviewEventSkip + " && (" + repositoryGuard(identity) + " || " + portabilityVariable + ")"
	shardRuns := "!cancelled() && " + reviewEventSkip + " && " + runs
	windowsRuns := renovateBranchSkip + " && " + reviewEventSkip + " && (" + repositoryGuard(identity) + " || " + portabilityVariable + ") && always()"
	if got := spec.Jobs["review-gate"].If; got != runs {
		t.Errorf("review-gate condition = %q, want %q", got, runs)
	}
	if got := spec.Jobs["harness"].If; got != gateRuns {
		t.Errorf("harness condition = %q, want %q", got, gateRuns)
	}
	if got := spec.Jobs["windows-shard"].If; got != shardRuns {
		t.Errorf("windows-shard condition = %q, want %q", got, shardRuns)
	}
	if got := spec.Jobs["windows"].If; got != windowsRuns {
		t.Errorf("windows condition = %q, want %q", got, windowsRuns)
	}
	if got := spec.Jobs["skipped"].If; got != "!("+runs+")" {
		t.Errorf("skipped condition = %q, want the exact negation of the harness condition", got)
	}
}

// renovateSkippingJobs are the engine's pull request jobs that lead their condition with
// renovateBranchSkip, keyed "<workflow>/<job id>": Go tests, the Platform Neutrality legs, the
// preset builds, the security scan and the documentation site. Every other job of a pull request
// workflow keeps running on a Renovate branch, the DCO and REUSE gate included, and the
// portability stated-reason job runs there because its condition negates the matrix's.
var renovateSkippingJobs = []string{
	"ci.yml/docs-presets", "ci.yml/verify", "pages.yml/build",
	"portability.yml/harness", "portability.yml/review-gate", "portability.yml/windows",
	"security.yml/security",
}

// renovateSkipConditions returns, keyed "<workflow>/<job id>", the condition of every job of a
// workflow that triggers on pull_request and leads its condition with renovateBranchSkip. A job
// whose condition reads the renovate/ prefix without the whole term fails the test: such a skip is
// looser than the one the required-context discovery recognises, and would skip a person's pull
// request from a branch named renovate/... too.
func renovateSkipConditions(t *testing.T, workflows map[string][]byte) map[string]string {
	t.Helper()
	skipping := map[string]string{}
	for name, data := range workflows {
		var spec workflowSpec
		if err := yaml.Unmarshal(data, &spec); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		if _, declared := eventTrigger(&spec.On, pullRequestEvent); !declared {
			continue
		}
		for id, job := range spec.Jobs {
			condition := strings.TrimSpace(job.If)
			if strings.Contains(condition, "renovate/") && !strings.Contains(condition, renovateBranchSkip) {
				t.Errorf("%s/%s skips the renovate/ prefix without the Renovate author: %q", name, id, condition)
			}
			if strings.HasPrefix(condition, renovateBranchSkip) {
				skipping[name+"/"+id] = condition
			}
		}
	}
	return skipping
}

// Positive: exactly the heavy pull request jobs skip a Renovate branch. Negative: the DCO and
// REUSE gate, the configuration validation and the documentation governance gate do not.
// Boundary: every skipping job stays a required context, and the stated-reason job does not
// become one.
func TestRenovateBranchesSkipOnlyTheHeavyPullRequestJobs(t *testing.T) {
	workflows, identity := engineWorkflows(t)
	got := slices.Sorted(maps.Keys(renovateSkipConditions(t, workflows)))
	if !slices.Equal(got, renovateSkippingJobs) {
		t.Fatalf("jobs skipping Renovate pull requests = %v, want %v", got, renovateSkippingJobs)
	}
	for _, kept := range []string{"compliance.yml", "praetor-docs.yml"} {
		if strings.Contains(string(workflows[kept]), "github.head_ref") {
			t.Errorf("%s reads github.head_ref; it must keep running on Renovate branches", kept)
		}
	}
	contexts, err := RequiredStatusContexts(t.Context(), engineRoot)
	if err != nil {
		t.Fatalf("RequiredStatusContexts: %v", err)
	}
	want := append([]string{"Standards & Invariant Verification Gate", "Documentation Preset Builds",
		"Release & Bot Configuration Validation", "DCO 1.1 & REUSE Compliance Gate"}, platformNeutralityLegs...)
	requireContexts(t, "canonical", contexts, append(want, securityScanContext), nil)
	if canonical, err := workflowContextsIn(workflows["portability.yml"], identity); err != nil || len(canonical) != 4 {
		t.Errorf("canonical portability contexts = %v, %v; want the review gate and three legs", canonical, err)
	}
}

// pullRequestRun is one pull request run in the canonical repository with no repository variable
// set, described by the two facts a Renovate skip reads. An empty headRef and author describe a
// push run, where github.head_ref and github.event.pull_request are absent.
type pullRequestRun struct {
	headRef, author string
}

// conditionFacts replaces every fact the engine's Renovate-skipping job conditions read with its
// value for run in the repository named identity. GitHub compares strings and evaluates
// startsWith ignoring case, and so do the two Renovate facts here.
func conditionFacts(identity string, run pullRequestRun) *strings.Replacer {
	return strings.NewReplacer(
		renovateHeadBranch, strconv.FormatBool(strings.HasPrefix(strings.ToLower(run.headRef), "renovate/")),
		renovateAuthor, strconv.FormatBool(strings.EqualFold(run.author, "renovate[bot]")),
		repositoryGuard(identity), "true",
		portabilityVariable, "false",
		pullRequestRunTerm, "true",
		reviewEventSkip, "true",
		"always()", "true",
		"!cancelled()", "true",
	)
}

// literalReduction rewrites one step of a boolean expression of literals: a negated literal, a
// parenthesised literal, a conjunction of two literals, or a parenthesised disjunction of two.
// A conjunction binds tighter than a disjunction, so only an enclosed disjunction is reduced.
var literalReduction = strings.NewReplacer(
	"!true", "false", "!false", "true", "(true)", "true", "(false)", "false",
	"true && true", "true", "true && false", "false", "false && true", "false", "false && false", "false",
	"(true || true)", "true", "(true || false)", "true", "(false || true)", "true", "(false || false)", "false",
)

// evaluateJobCondition evaluates condition for run by replacing its facts and reducing the literal
// expression left in bounded steps. ok is false when a fact is unknown, so no literal remains.
func evaluateJobCondition(condition, identity string, run pullRequestRun) (value, ok bool) {
	expression := conditionFacts(identity, run).Replace(strings.TrimSpace(condition))
	for range 32 {
		if expression == "true" || expression == "false" {
			return expression == "true", true
		}
		next := literalReduction.Replace(expression)
		if next == expression {
			return false, false
		}
		expression = next
	}
	return false, false
}

// requireJobRuns fails the test unless condition evaluates for run, and to want.
func requireJobRuns(t *testing.T, job, condition, identity string, run pullRequestRun, want bool) {
	t.Helper()
	runs, ok := evaluateJobCondition(condition, identity, run)
	if !ok {
		t.Errorf("%s condition %q does not evaluate", job, condition)
	} else if runs != want {
		t.Errorf("%s runs = %v, want %v", job, runs, want)
	}
}

// Positive: a pull request the Renovate app opened from a renovate/ branch skips every
// Renovate-skipping job and runs the stated-reason job. Negative: a person's pull request from a
// renovate/ branch, a look-alike login and the app's pull request from another branch run every
// job, and the stated-reason job does not run. Boundary: a push run and a branch named renovate
// without the slash run every job; a branch prefix in capitals matches as GitHub's startsWith does.
func TestRenovateSkipRequiresTheRenovateAuthor(t *testing.T) {
	workflows, identity := engineWorkflows(t)
	var portability workflowSpec
	if err := yaml.Unmarshal(workflows["portability.yml"], &portability); err != nil {
		t.Fatalf("parse portability.yml: %v", err)
	}
	conditions := renovateSkipConditions(t, workflows)
	cases := []struct {
		name  string
		run   pullRequestRun
		skips bool
	}{
		{"positive Renovate app on a renovate branch", pullRequestRun{"renovate/go-1.x", "renovate[bot]"}, true},
		{"negative person on a renovate branch", pullRequestRun{"renovate/go-1.x", "lusoris"}, false},
		{"negative look-alike login", pullRequestRun{"renovate/go-1.x", "renovate"}, false},
		{"negative Renovate app on another branch", pullRequestRun{"fix/renovate-12", "renovate[bot]"}, false},
		{"boundary push run", pullRequestRun{}, false},
		{"boundary branch without the slash", pullRequestRun{"renovate", "renovate[bot]"}, false},
		{"boundary prefix in capitals", pullRequestRun{"Renovate/go-1.x", "renovate[bot]"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, job := range renovateSkippingJobs {
				requireJobRuns(t, job, conditions[job], identity, tc.run, !tc.skips)
			}
			requireJobRuns(t, "portability.yml/skipped", portability.Jobs["skipped"].If, identity, tc.run, tc.skips)
		})
	}
}

// Positive, negative and boundary coverage for withoutRenovateBranchSkip: a leading term is
// removed with the group it is joined to, and with a cancel guard and a review-event skip after
// it; a term elsewhere, a negated term, another event skip or a rest whose ||
// would bind around the conjunction is left in place; the term alone leaves nothing.
func TestWithoutRenovateBranchSkip(t *testing.T) {
	guard := repositoryGuard("acme/engine")
	cases := []struct {
		name, condition, want string
	}{
		{"positive simple rest", renovateBranchSkip + " && " + guard, guard},
		{"positive enclosed group", renovateBranchSkip + " && (" + guard + " || " + portabilityVariable + ")", guard + " || " + portabilityVariable},
		{"positive surrounding space", "  " + renovateBranchSkip + " && ( " + pullRequestRunTerm + " )  ", pullRequestRunTerm},
		{"positive review-event skip", renovateBranchSkip + " && " + reviewEventSkip + " && (" + guard + ")", guard},
		{"positive cancel guard then review-event skip", renovateBranchSkip + " && !cancelled() && " + reviewEventSkip + " && " + guard, guard},
		{"negative review-event skip without the term", reviewEventSkip + " && " + guard, reviewEventSkip + " && " + guard},
		{"negative other event skip", renovateBranchSkip + " && github.event_name != 'push' && " + guard, "github.event_name != 'push' && " + guard},
		{"boundary review-event skip before the cancel guard", renovateBranchSkip + " && " + reviewEventSkip + " && !cancelled() && " + guard, "!cancelled() && " + guard},
		{"negative no term", guard, guard},
		{"negative term last", guard + " && " + renovateBranchSkip, guard + " && " + renovateBranchSkip},
		{"negative term in a disjunction", renovateBranchSkip + " || " + guard, renovateBranchSkip + " || " + guard},
		{"negative ungrouped disjunction", renovateBranchSkip + " && a || " + guard, renovateBranchSkip + " && a || " + guard},
		{"negative two groups", renovateBranchSkip + " && (a) || (" + guard + ")", renovateBranchSkip + " && (a) || (" + guard + ")"},
		{"negative negated term", "!(" + renovateBranchSkip + ")", "!(" + renovateBranchSkip + ")"},
		{"negative other prefix", "!startsWith(github.head_ref, 'dependabot/') && " + guard, "!startsWith(github.head_ref, 'dependabot/') && " + guard},
		{"negative head branch alone", "!" + renovateHeadBranch + " && " + guard, "!" + renovateHeadBranch + " && " + guard},
		{"negative author alone", "github.event.pull_request.user.login != 'renovate[bot]' && " + guard, "github.event.pull_request.user.login != 'renovate[bot]' && " + guard},
		{"negative either fact", "!(" + renovateHeadBranch + " || " + renovateAuthor + ") && " + guard, "!(" + renovateHeadBranch + " || " + renovateAuthor + ") && " + guard},
		{"negative facts not negated", "(" + renovateHeadBranch + " && " + renovateAuthor + ") && " + guard, "(" + renovateHeadBranch + " && " + renovateAuthor + ") && " + guard},
		{"boundary term alone", renovateBranchSkip, ""},
		{"boundary unclosed group", renovateBranchSkip + " && (" + guard, renovateBranchSkip + " && (" + guard},
		{"boundary empty", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := withoutRenovateBranchSkip(tc.condition); got != strings.TrimSpace(tc.want) {
				t.Fatalf("withoutRenovateBranchSkip(%q) = %q, want %q", tc.condition, got, tc.want)
			}
		})
	}
}

// Positive: a leading Renovate branch skip keeps an unconditional job, a guarded matrix and the
// schedule-leg form required. Negative: joined to a condition that is itself conditional, or
// trailing, it does not. Boundary: the identity still decides a guarded rest.
func TestRenovateBranchSkipKeepsAJobRequired(t *testing.T) {
	guard := repositoryGuard("acme/engine")
	cases := []struct {
		name, condition, identity string
		want                      bool
	}{
		{"positive term alone", renovateBranchSkip, "", true},
		{"positive guarded disjunction", renovateBranchSkip + " && (" + guard + " || " + portabilityVariable + ")", "acme/engine", true},
		{"positive schedule leg", renovateBranchSkip + " && (" + scheduleLegPrefix + guard + ")", "", true},
		{"positive every run", renovateBranchSkip + " && !cancelled()", "", true},
		{"negative conditional rest", renovateBranchSkip + " && needs.plan.outputs.go == 'true'", "", false},
		{"negative trailing term", guard + " && " + renovateBranchSkip, "acme/engine", false},
		{"negative head branch alone", "!" + renovateHeadBranch + " && (" + guard + " || " + portabilityVariable + ")", "acme/engine", false},
		{"negative head branch alone on an unconditional job", "!" + renovateHeadBranch, "", false},
		{"boundary guard of another identity", renovateBranchSkip + " && " + guard, forkIdentity, false},
		{"boundary guard without identity", renovateBranchSkip + " && " + guard, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := reportsOnEveryPullRequest(tc.condition, tc.identity); got != tc.want {
				t.Fatalf("reportsOnEveryPullRequest(%q, %q) = %v, want %v", tc.condition, tc.identity, got, tc.want)
			}
		})
	}
}

const markdownGateSelfTest = "node tools/markdownlint/verify.mjs --self-test"

// markdownGateSelfTestGap names why a job does not replay the Markdown gate self-test on
// every leg, or returns "" when it does. A step skipped by an OS condition would restore
// the silent Windows gap HISS-21 forbids, so only unconditional steps count.
func markdownGateSelfTestGap(job workflowJob, jobID string) string {
	if advisoryJob(job.ContinueOnError) {
		return "job is advisory"
	}
	setupNode := false
	for i := 0; i < len(job.Steps) && i < maxStepsPerJob; i++ {
		step := job.Steps[i]
		if strings.HasPrefix(step.Uses, "actions/setup-node@") && runsInPortabilityScope(step, jobID, "node") {
			setupNode = true
		}
		if strings.TrimSpace(step.Run) != markdownGateSelfTest {
			continue
		}
		switch {
		case !setupNode:
			return "self-test runs before an unconditional setup-node step"
		case !runsInPortabilityScope(step, jobID, "markdown"):
			return "self-test step is conditional: " + step.If
		}
		return ""
	}
	return "no step runs " + markdownGateSelfTest
}

// everyLegConditions are the step conditions that cannot differ between matrix legs: none,
// !cancelled(), review-cleared non-draft work (ghworkflow.HostedGateLegReady for per-leg
// review hold, ghworkflow.HostedGateGateLegReady for the gate-job pattern),
// and the Windows shard-2 carrier condition.
var everyLegConditions = []string{
	"",
	"${{ !cancelled() }}",
	"${{ " + ghworkflow.HostedGateLegReady + " }}",
	"${{ " + ghworkflow.HostedGateLegReady + " && matrix.shard == 2 }}",
	"${{ " + ghworkflow.HostedGateGateLegReady + " }}",
	"${{ " + ghworkflow.HostedGateGateLegReady + " && matrix.shard == 2 }}",
}

// runsOnEveryLeg reports whether a step's condition cannot differ between matrix legs.
func runsOnEveryLeg(step workflowStep, jobID string) bool {
	cond := strings.TrimSpace(step.If)
	if cond == everyLegConditions[3] || cond == everyLegConditions[5] {
		return jobID == "windows-shard"
	}
	return slices.Contains(everyLegConditions[:3], cond) || cond == everyLegConditions[4]
}

// runsInPortabilityScope permits only the declared step scope, never a platform condition.
// Push and dispatch set every flag; PR fixtures exercise each selector branch.
func runsInPortabilityScope(step workflowStep, jobID, flag string) bool {
	if runsOnEveryLeg(step, jobID) {
		return true
	}
	term := "steps.scope.outputs." + flag + " == 'true'"
	if flag == "node" {
		term = "(steps.scope.outputs.figures == 'true' || steps.scope.outputs.interfig == 'true' || steps.scope.outputs.markdown == 'true')"
	}
	condition := strings.TrimSpace(step.If)
	for _, ready := range []string{ghworkflow.HostedGateLegReady, ghworkflow.HostedGateGateLegReady} {
		base := "${{ " + ready + " && " + term
		if condition == base+" }}" {
			return true
		}
		if jobID == "windows-shard" && condition == base+" && matrix.shard == 2 }}" {
			return true
		}
	}
	return false
}

// The Markdown gate runner is emitted into adopters' verify-all, and only the portability
// matrix runs it on Windows. Positive: the real harness job and Windows shard replay it on
// every leg. Negative and boundary: a missing step, a step before Node exists, or an OS-guarded step.
func TestPortabilityReplaysMarkdownGateSelfTestOnEveryLeg(t *testing.T) {
	workflows, _ := engineWorkflows(t)
	var spec workflowSpec
	if err := yaml.Unmarshal(workflows["portability.yml"], &spec); err != nil {
		t.Fatalf("parse portability.yml: %v", err)
	}
	for _, jobID := range []string{"harness", "windows-shard"} {
		if gap := markdownGateSelfTestGap(spec.Jobs[jobID], jobID); gap != "" {
			t.Fatalf("portability %s: %s", jobID, gap)
		}
	}
	winShard := spec.Jobs["windows-shard"]
	if !windowsLeg(winShard) {
		t.Fatalf("portability windows-shard runs-on = %v, want a Windows leg", ghworkflow.RunnerLabels(&winShard.RunsOn))
	}
	node := workflowStep{Uses: "actions/setup-node@v4", If: "${{ !cancelled() }}"}
	selfTest := workflowStep{Run: markdownGateSelfTest + "\n", If: "${{ !cancelled() }}"}
	cases := []struct {
		name string
		job  workflowJob
		want string
	}{
		{"positive", workflowJob{Steps: []workflowStep{node, selfTest}}, ""},
		{"negative missing", workflowJob{Steps: []workflowStep{node}}, "no step runs"},
		{"boundary order", workflowJob{Steps: []workflowStep{selfTest, node}}, "before an unconditional setup-node"},
		{"boundary conditional node", workflowJob{Steps: []workflowStep{
			{Uses: node.Uses, If: "runner.os != 'Windows'"}, selfTest}}, "before an unconditional setup-node"},
		{"boundary os guard", workflowJob{Steps: []workflowStep{
			node, {Run: markdownGateSelfTest, If: "runner.os != 'Windows'"}}}, "conditional"},
		{"boundary advisory", workflowJob{ContinueOnError: "true", Steps: []workflowStep{node, selfTest}}, "advisory"},
		{"boundary held off a draft", workflowJob{Steps: []workflowStep{
			{Uses: node.Uses, If: everyLegConditions[2]}, {Run: markdownGateSelfTest, If: everyLegConditions[2]}}}, ""},
		{"boundary draft term beside a leg term", workflowJob{Steps: []workflowStep{node,
			{Run: markdownGateSelfTest, If: "${{ " + ghworkflow.HostedGateLegReady + " && runner.os != 'Windows' }}"}}}, "conditional"},
		{"negative shard condition in harness", workflowJob{Steps: []workflowStep{
			node, {Run: markdownGateSelfTest, If: everyLegConditions[3]}}}, "conditional"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := markdownGateSelfTestGap(tc.job, "harness")
			if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
				t.Fatalf("gap = %q, want containing %q", got, tc.want)
			}
		})
	}
}

// The guards must not cost the canonical repository its required checks, and a fork must
// not be told to require checks its own runs will never report.
func TestRepositoryGuardKeepsRequiredContextsOnlyWhereItHolds(t *testing.T) {
	canonical, err := RequiredStatusContexts(t.Context(), engineRoot)
	if err != nil {
		t.Fatalf("RequiredStatusContexts: %v", err)
	}
	want := []string{"Platform Neutrality (Linux)", "Platform Neutrality (macOS)", "Platform Neutrality (Windows)", "Go Vulnerability & AST Security Scan"}
	joined := "\n" + strings.Join(canonical, "\n") + "\n"
	for _, context := range want {
		if !strings.Contains(joined, "\n"+context+"\n") {
			t.Errorf("canonical repository lost required context %q: %v", context, canonical)
		}
	}
	if strings.Contains(joined, "skipped") {
		t.Errorf("the stated-reason job became a required context: %v", canonical)
	}
	workflows, identity := engineWorkflows(t)
	for _, other := range []string{"", forkIdentity} {
		contexts, err := workflowContextsIn(workflows["portability.yml"], other)
		if err != nil || len(contexts) != 0 {
			t.Errorf("identity %q: portability contexts %v, err %v; want none", other, contexts, err)
		}
	}
	if contexts, err := workflowContextsIn(workflows["portability.yml"], identity); err != nil || len(contexts) != 4 {
		t.Errorf("canonical portability contexts = %v, %v", contexts, err)
	}
}

func TestGuardHoldsInRepository(t *testing.T) {
	guard := repositoryGuard("acme/engine")
	cases := []struct {
		condition, identity string
		want                bool
	}{
		{guard, "acme/engine", true},
		{"  " + scheduleLegPrefix + guard + "  ", "acme/engine", true},
		{guard + " || " + portabilityVariable, "acme/engine", true},
		{guard, "operator/engine", false},
		{guard, "", false},
		{"", "acme/engine", false},
		{"github.ref == 'refs/heads/main' && " + guard, "acme/engine", false},
		{"!(" + guard + ")", "acme/engine", false},
		{"github.repository == 'acme/engine'", "acme/engine", false},
	}
	for _, tc := range cases {
		if got := guardHoldsInRepository(tc.condition, tc.identity); got != tc.want {
			t.Errorf("guardHoldsInRepository(%q, %q) = %v, want %v", tc.condition, tc.identity, got, tc.want)
		}
	}
}

func TestManifestIdentity(t *testing.T) {
	if identity, err := manifestIdentity(engineRoot); err != nil || identity != "tekmora/praetor" {
		t.Errorf("engine identity = %q, %v", identity, err)
	}
	empty := t.TempDir()
	if identity, err := manifestIdentity(empty); err != nil || identity != "" {
		t.Errorf("repository without a manifest: %q, %v", identity, err)
	}
	if identity, err := guardIdentity([]workflowFile{{Name: "ci.yml", Data: []byte("on: push\n")}}, filepath.Join(empty, "absent")); err != nil || identity != "" {
		t.Errorf("unguarded workflows must not read the manifest: %q, %v", identity, err)
	}
	if err := os.WriteFile(filepath.Join(empty, manifestFileName), []byte("repository: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := manifestIdentity(empty); err == nil {
		t.Error("malformed manifest yielded an identity")
	}
	guarded := []workflowFile{{Name: "sync.yml", Data: []byte("if: " + repositoryGuard("acme/engine"))}}
	if _, err := guardIdentity(guarded, empty); err == nil {
		t.Error("guarded workflows beside a malformed manifest must fail closed")
	}
}

// manifestWithRepository writes a minimal manifest carrying only the repository fields the
// case supplies, omitting a blank source rather than writing an empty key.
func manifestWithRepository(t *testing.T, owner, name, source string) string {
	t.Helper()
	dir := t.TempDir()
	body := "version: 1\nrepository:\n  owner: \"" + owner + "\"\n  name: \"" + name + "\"\n  visibility: \"private\"\n"
	if source != "" {
		body += "  source: \"" + source + "\"\n"
	}
	if err := os.WriteFile(filepath.Join(dir, manifestFileName), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Positive, negative and boundary coverage for the repository.source precedence #255 adds:
// an operational fork's overlaid manifest resolves to the public source, a manifest that
// predates the field is unaffected, a source equal to owner/name still resolves (redundant,
// not wrong), and a source that is not an owner/name pair fails closed rather than silently
// falling back to the fork's own owner/name.
func TestManifestIdentityPrefersRepositorySource(t *testing.T) {
	overlaid := manifestWithRepository(t, "example-owner", "praetor", "cordanaLLM/praetor")
	if identity, err := manifestIdentity(overlaid); err != nil || identity != "cordanaLLM/praetor" {
		t.Errorf("overlaid manifest identity = %q, %v, want cordanaLLM/praetor", identity, err)
	}
	canonical := manifestWithRepository(t, "cordanaLLM", "praetor", "")
	if identity, err := manifestIdentity(canonical); err != nil || identity != "cordanaLLM/praetor" {
		t.Errorf("manifest without source = %q, %v, want owner/name unchanged", identity, err)
	}
	redundant := manifestWithRepository(t, "cordanaLLM", "praetor", "cordanaLLM/praetor")
	if identity, err := manifestIdentity(redundant); err != nil || identity != "cordanaLLM/praetor" {
		t.Errorf("source equal to owner/name = %q, %v, want cordanaLLM/praetor", identity, err)
	}
	for _, malformed := range []string{"not-an-identity", "cordanaLLM/praetor/extra", "/praetor", "cordanaLLM/"} {
		dir := manifestWithRepository(t, "example-owner", "praetor", malformed)
		if _, err := manifestIdentity(dir); err == nil {
			t.Errorf("malformed source %q yielded an identity instead of failing closed", malformed)
		}
	}
}

// overlaidEngineRoot copies the engine's own checked-in workflow files -- unchanged, exactly
// as operational sync's owner overlay leaves them -- beside a manifest shaped the way
// internal/operationalsync's overlay() (owner: example-owner, source: cordanaLLM/praetor) leaves
// .standards.yaml. It reproduces issue #255's failure shape without touching the real fork
// checkout or any forge state.
func overlaidEngineRoot(t *testing.T) string {
	t.Helper()
	files, err := readWorkflowFiles(t.Context(), engineRoot)
	if err != nil {
		t.Fatalf("read engine workflows: %v", err)
	}
	root := manifestWithRepository(t, "example-owner", "praetor", "tekmora/praetor")
	workflows := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(workflows, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(files) && i < maxWorkflowFiles; i++ {
		if err := os.WriteFile(filepath.Join(workflows, files[i].Name), files[i].Data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// TestOverlaidManifestKeepsEngineGuardsAndRequiredContexts is the guard+ruleset regression
// issue #255 asks for: run against a temp copy of the repository manifest with the owner
// overlay applied (owner example-owner, source tekmora/praetor), it must guard every scheduled
// or publishing job exactly as the canonical repository does, and it must derive the same
// required status contexts -- so a fork's own pushed-checks.sh gate, and internal/adopt's
// generated ruleset, do not drift from the checked-in one just because the fork carries the
// overlay.
func TestOverlaidManifestKeepsEngineGuardsAndRequiredContexts(t *testing.T) {
	root := overlaidEngineRoot(t)
	identity, err := manifestIdentity(root)
	if err != nil || identity != "tekmora/praetor" {
		t.Fatalf("overlaid manifest identity = %q, %v", identity, err)
	}
	workflows, _ := engineWorkflows(t)
	for name, data := range workflows {
		violations, err := workflowGuardViolations(name, data, identity)
		if err != nil || len(violations) != 0 {
			t.Errorf("%s: violations %v, err %v", name, violations, err)
		}
	}
	overlaidContexts, err := RequiredStatusContexts(t.Context(), root)
	if err != nil {
		t.Fatalf("RequiredStatusContexts(overlaid): %v", err)
	}
	canonicalContexts, err := RequiredStatusContexts(t.Context(), engineRoot)
	if err != nil {
		t.Fatalf("RequiredStatusContexts(canonical): %v", err)
	}
	sort.Strings(overlaidContexts)
	sort.Strings(canonicalContexts)
	if strings.Join(overlaidContexts, "\n") != strings.Join(canonicalContexts, "\n") {
		t.Fatalf("required contexts drifted under the overlay:\noverlaid:  %v\ncanonical: %v", overlaidContexts, canonicalContexts)
	}
}

// The container image and the Helm chart are published under the repository identity too,
// but GHCR accepts lowercase names only, so the literal there is the lowercased identity
// rather than the guard's. It is written down in three files that must agree: the image
// .goreleaser.yaml pushes, the repository values.yaml pulls and the job environment the
// release workflow verifies and pushes the chart with. A drift between them publishes an
// image no install pulls, which is the ImagePullBackOff this rule exists for.

// ghcrImage is the GHCR image repository of identity.
func ghcrImage(identity string) string {
	return "ghcr.io/" + strings.ToLower(identity)
}

// ghcrChartRepository is the OCI repository the release job pushes the chart to: the
// charts namespace of the identity's owner, beside its image.
func ghcrChartRepository(identity string) string {
	owner, _, _ := strings.Cut(strings.ToLower(identity), "/")
	return "oci://ghcr.io/" + owner + "/charts"
}

// containerSources are the three files a container reference is written down in.
type containerSources struct {
	goreleaser, values, workflow []byte
}

// maxPushedImages bounds the dockers_v2 image scan (HISS-02).
const maxPushedImages = 16

// pushedImages lists every image name the dockers_v2 blocks of a GoReleaser configuration
// push.
func pushedImages(goreleaser []byte) ([]string, error) {
	var config struct {
		Dockers []struct {
			Images []string `yaml:"images"`
		} `yaml:"dockers_v2"`
	}
	if err := yaml.Unmarshal(goreleaser, &config); err != nil {
		return nil, fmt.Errorf("parse goreleaser: %w", err)
	}
	var images []string
	for i := 0; i < len(config.Dockers) && i < maxPushedImages; i++ {
		images = append(images, config.Dockers[i].Images...)
	}
	if len(images) > maxPushedImages {
		return nil, fmt.Errorf("goreleaser pushes more than %d images", maxPushedImages)
	}
	return images, nil
}

// jobEnvironment returns the value every job of a workflow sets for key, keyed by job ID.
func jobEnvironment(workflow []byte, key string) (map[string]string, error) {
	var spec struct {
		Jobs map[string]struct {
			Env map[string]string `yaml:"env"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(workflow, &spec); err != nil {
		return nil, fmt.Errorf("parse workflow: %w", err)
	}
	if len(spec.Jobs) > maxJobsPerFile {
		return nil, fmt.Errorf("workflow exceeds %d jobs", maxJobsPerFile)
	}
	values := make(map[string]string, len(spec.Jobs))
	for id, job := range spec.Jobs {
		if value, ok := job.Env[key]; ok {
			values[id] = value
		}
	}
	return values, nil
}

// referenceViolations reports each reference in got that differs from want, and reports the
// reference set itself when it is empty, so the rule cannot pass on a file that names none.
func referenceViolations(what, want string, got map[string]string) []string {
	if len(got) == 0 {
		return []string{fmt.Sprintf("%s: no reference found; want %s", what, want)}
	}
	keys := make([]string, 0, len(got))
	for key := range got {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var violations []string
	for i := 0; i < len(keys); i++ {
		if got[keys[i]] != want {
			violations = append(violations, fmt.Sprintf("%s %s = %q, want %q", what, keys[i], got[keys[i]], want))
		}
	}
	return violations
}

// containerReferenceViolations names every image or chart reference that is not the GHCR
// repository of identity.
func containerReferenceViolations(identity string, sources containerSources) ([]string, error) {
	images, err := pushedImages(sources.goreleaser)
	if err != nil {
		return nil, err
	}
	var values struct {
		Image struct {
			Repository string `yaml:"repository"`
		} `yaml:"image"`
	}
	if err := yaml.Unmarshal(sources.values, &values); err != nil {
		return nil, fmt.Errorf("parse values: %w", err)
	}
	imageEnv, err := jobEnvironment(sources.workflow, "IMAGE")
	if err != nil {
		return nil, err
	}
	chartEnv, err := jobEnvironment(sources.workflow, "CHART_REPOSITORY")
	if err != nil {
		return nil, err
	}
	pushed := make(map[string]string, len(images))
	for i := 0; i < len(images); i++ {
		pushed[fmt.Sprintf("[%d]", i)] = images[i]
	}
	image := ghcrImage(identity)
	violations := referenceViolations(".goreleaser.yaml dockers_v2 image", image, pushed)
	pulled := make(map[string]string, 1)
	if values.Image.Repository != "" {
		pulled["image.repository"] = values.Image.Repository
	}
	violations = append(violations, referenceViolations("values.yaml", image, pulled)...)
	violations = append(violations, referenceViolations("release job IMAGE", image, imageEnv)...)
	return append(violations, referenceViolations("release job CHART_REPOSITORY", ghcrChartRepository(identity), chartEnv)...), nil
}

// engineContainerSources reads the three shipped files a container reference lives in.
func engineContainerSources(t *testing.T) containerSources {
	t.Helper()
	workflows, _ := engineWorkflows(t)
	read := func(rel string) []byte {
		data, err := os.ReadFile(filepath.Join(engineRoot, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		return data
	}
	return containerSources{
		goreleaser: read(".goreleaser.yaml"),
		values:     read("deploy/helm/praetor/values.yaml"),
		workflow:   workflows["release-binaries.yml"],
	}
}

// Positive: the image .goreleaser.yaml pushes, the repository the chart pulls and the release
// job's IMAGE and CHART_REPOSITORY are all the lowercased manifest identity.
func TestContainerReferencesFollowTheManifestIdentity(t *testing.T) {
	_, identity := engineWorkflows(t)
	violations, err := containerReferenceViolations(identity, engineContainerSources(t))
	if err != nil || len(violations) != 0 {
		t.Fatalf("container references: violations %v, err %v", violations, err)
	}
}

// Negative: judged against another identity every one of the four references fails, so each
// literal is tied to the manifest rather than merely present.
func TestContainerReferencesFailForAnotherIdentity(t *testing.T) {
	violations, err := containerReferenceViolations(forkIdentity, engineContainerSources(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, where := range []string{"dockers_v2 image", "values.yaml", "release job IMAGE", "release job CHART_REPOSITORY"} {
		if !strings.Contains(strings.Join(violations, "\n"), where) {
			t.Errorf("a reference in %s passed for %s: %v", where, forkIdentity, violations)
		}
	}
}

// Boundary: the mixed-case identity lowercases to the GHCR name, a configuration that pushes
// no image or a chart that names no repository fails rather than passing on nothing, and
// malformed input is an error.
func TestContainerReferenceViolationsBoundaries(t *testing.T) {
	if got := ghcrImage("cordanaLLM/praetor"); got != "ghcr.io/cordanallm/praetor" {
		t.Errorf("ghcrImage = %q", got)
	}
	if got := ghcrChartRepository("cordanaLLM/praetor"); got != "oci://ghcr.io/cordanallm/charts" {
		t.Errorf("ghcrChartRepository = %q", got)
	}
	workflow := []byte("jobs:\n  release:\n    env:\n      IMAGE: ghcr.io/acme/engine\n      CHART_REPOSITORY: oci://ghcr.io/acme/charts\n")
	goreleaser := []byte("dockers_v2:\n  - images: [ghcr.io/acme/engine]\n")
	values := []byte("image:\n  repository: ghcr.io/acme/engine\n")
	cases := []struct {
		name    string
		sources containerSources
		want    int
	}{
		{"all agree for a mixed-case identity", containerSources{goreleaser, values, workflow}, 0},
		{"no image pushed", containerSources{[]byte("builds: []\n"), values, workflow}, 1},
		{"chart names no repository", containerSources{goreleaser, []byte("replicaCount: 1\n"), workflow}, 1},
		{"workflow sets neither variable", containerSources{goreleaser, values, []byte("jobs:\n  release: {}\n")}, 2},
		{"uppercase image literal", containerSources{[]byte("dockers_v2:\n  - images: [ghcr.io/Acme/engine]\n"), values, workflow}, 1},
	}
	for _, tc := range cases {
		violations, err := containerReferenceViolations("Acme/engine", tc.sources)
		if err != nil || len(violations) != tc.want {
			t.Errorf("%s: violations %v, err %v, want %d", tc.name, violations, err, tc.want)
		}
	}
	if _, err := containerReferenceViolations("acme/engine", containerSources{[]byte("dockers_v2: [\n"), values, workflow}); err == nil {
		t.Error("malformed goreleaser configuration accepted")
	}
}

// docsAuditConditionGap names why a job does not run the Documentation Integrity Audit
// on run_docs, or returns "" when it does.
func docsAuditConditionGap(job workflowJob) string {
	for i := 0; i < len(job.Steps) && i < maxStepsPerJob; i++ {
		step := job.Steps[i]
		if step.Name == "Documentation Integrity Audit" {
			condition := strings.TrimSpace(step.If)
			if condition == "" {
				return "unconditional"
			}
			if condition != "steps.filter.outputs.run_docs == 'true' && github.event_name == 'pull_request'" {
				return "condition differs: " + condition
			}
			return ""
		}
	}
	return "no step named 'Documentation Integrity Audit'"
}

func TestVerifyJobRunsDocsAuditOnRunDocs(t *testing.T) {
	workflows, _ := engineWorkflows(t)
	var spec workflowSpec
	if err := yaml.Unmarshal(workflows["ci.yml"], &spec); err != nil {
		t.Fatalf("parse ci.yml: %v", err)
	}
	verify := spec.Jobs["verify"]
	if gap := docsAuditConditionGap(verify); gap != "" {
		t.Fatalf("verify job: %s", gap)
	}

	cases := []struct {
		name string
		job  workflowJob
		want string
	}{
		{"positive", workflowJob{Steps: []workflowStep{{Name: "Documentation Integrity Audit", If: "steps.filter.outputs.run_docs == 'true' && github.event_name == 'pull_request'"}}}, ""},
		{"negative missing", workflowJob{Steps: []workflowStep{}}, "no step named"},
		{"negative condition", workflowJob{Steps: []workflowStep{{Name: "Documentation Integrity Audit", If: "steps.filter.outputs.docs_only == 'true' && github.event_name == 'pull_request'"}}}, "condition differs"},
		{"boundary unconditional", workflowJob{Steps: []workflowStep{{Name: "Documentation Integrity Audit", If: ""}}}, "unconditional"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := docsAuditConditionGap(tc.job)
			if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
				t.Fatalf("gap = %q, want containing %q", got, tc.want)
			}
		})
	}
}

// Heavy legs require review clearance; extra selectors and platform skips remain conditional.
func TestPortabilityLegReviewHoldConditions(t *testing.T) {
	ready := ghworkflow.HostedGateLegReady
	legacy := "!cancelled() && " + ghworkflow.HostedGateNotDraft
	cases := []struct {
		name, jobID, condition string
		every, scope           bool
	}{
		{"ready harness", "harness", ready, true, true},
		{"ready windows", "windows-shard", ready, true, true},
		{"windows carrier", "windows-shard", ready + " && matrix.shard == 2", true, true},
		{"harness carrier", "harness", ready + " && matrix.shard == 2", false, false},
		{"declared scope", "harness", ready + " && steps.scope.outputs.harness == 'true'", false, true},
		{"extra scope", "harness", ready + " && steps.scope.outputs.harness == 'true' && steps.scope.outputs.go == 'true'", false, false},
		{"platform skip", "harness", ready + " && runner.os != 'Windows'", false, false},
		{"missing hold harness", "harness", legacy, false, false},
		{"missing hold windows", "windows-shard", legacy + " && matrix.shard == 2", false, false},
		{"missing hold scoped", "harness", legacy + " && steps.scope.outputs.harness == 'true'", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			step := workflowStep{If: "${{ " + tc.condition + " }}"}
			if got := runsOnEveryLeg(step, tc.jobID); got != tc.every {
				t.Errorf("runsOnEveryLeg = %v, want %v", got, tc.every)
			}
			if got := runsInPortabilityScope(step, tc.jobID, "harness"); got != tc.scope {
				t.Errorf("runsInPortabilityScope = %v, want %v", got, tc.scope)
			}
		})
	}
}

// Scope guards accept only the named selector output and still reject platform skips.
func TestPortabilityScopeConditions(t *testing.T) {
	prefix := "${{ " + ghworkflow.HostedGateLegReady + " && "
	cases := []struct {
		jobID           string
		condition, flag string
		want            bool
	}{
		{"harness", everyLegConditions[2], "harness", true},
		{"harness", everyLegConditions[3], "harness", false},
		{"windows-shard", everyLegConditions[3], "harness", true},
		{"harness", prefix + "steps.scope.outputs.harness == 'true' }}", "harness", true},
		{"harness", prefix + "steps.scope.outputs.harness == 'true' && matrix.shard == 2 }}", "harness", false},
		{"windows-shard", prefix + "steps.scope.outputs.harness == 'true' && matrix.shard == 2 }}", "harness", true},
		{"harness", prefix + "steps.scope.outputs.markdown == 'true' }}", "markdown", true},
		{"harness", prefix + "steps.scope.outputs.markdown == 'true' && matrix.shard == 2 }}", "markdown", false},
		{"windows-shard", prefix + "steps.scope.outputs.markdown == 'true' && matrix.shard == 2 }}", "markdown", true},
		{"harness", prefix + "(steps.scope.outputs.figures == 'true' || steps.scope.outputs.interfig == 'true' || steps.scope.outputs.markdown == 'true') }}", "node", true},
		{"harness", prefix + "(steps.scope.outputs.figures == 'true' || steps.scope.outputs.interfig == 'true' || steps.scope.outputs.markdown == 'true') && matrix.shard == 2 }}", "node", false},
		{"windows-shard", prefix + "(steps.scope.outputs.figures == 'true' || steps.scope.outputs.interfig == 'true' || steps.scope.outputs.markdown == 'true') && matrix.shard == 2 }}", "node", true},
		{"harness", prefix + "steps.scope.outputs.go == 'true' }}", "harness", false},
		{"harness", prefix + "steps.scope.outputs.harness == 'true' && matrix.shard == 1 }}", "harness", false},
		{"harness", prefix + "steps.scope.outputs.harness == 'true' && runner.os != 'Windows' }}", "harness", false},
		{"harness", "${{ !cancelled() && steps.scope.outputs.harness == 'true' }}", "harness", false},
		{"harness", prefix + "steps.scope.outputs.harness != 'true' }}", "harness", false},
	}
	for _, tc := range cases {
		if got := runsInPortabilityScope(workflowStep{If: tc.condition}, tc.jobID, tc.flag); got != tc.want {
			t.Errorf("job %s, condition %q, flag %s: got %v, want %v", tc.jobID, tc.condition, tc.flag, got, tc.want)
		}
	}
}
