// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

const scanCheck = "Secret scan"

// scanContexts are the required checks of the pin tests: two GitHub Actions jobs and one check a
// second App reports.
func scanContexts() []string { return []string{"Build", "Lint", scanCheck} }

// scanPolicy pins scanCheck to App 999 and, when app is set, every other check to app.
func scanPolicy(app string) config.BranchProtectionPolicy {
	policy := validatePolicy()
	policy.StatusChecksApp = app
	policy.StatusContextApps = config.StatusContextApps{scanCheck: 999}
	return policy
}

// renderedPins returns the integration_id of every required check of a ruleset, 0 for none, and
// fails when an unpinned check carries the key at all.
func renderedPins(t *testing.T, data []byte) map[string]int {
	t.Helper()
	ruleset, err := parseStatusRuleset(data)
	if err != nil {
		t.Fatal(err)
	}
	pins := map[string]int{}
	pinned := 0
	for _, rule := range ruleset.Rules {
		for _, check := range rule.Parameters.RequiredStatusChecks {
			pins[check.Context] = check.IntegrationID
			if check.IntegrationID > 0 {
				pinned++
			}
		}
	}
	if got := strings.Count(string(data), `"integration_id"`); got != pinned {
		t.Fatalf("%d integration_id keys for %d pinned checks:\n%s", got, pinned, data)
	}
	return pins
}

// rulesetWithPins renders the ruleset of scanPolicy(app) and replaces the App of each check.
func rulesetWithPins(t *testing.T, app string, pins map[string]int) []byte {
	t.Helper()
	policy := scanPolicy(app)
	policy.StatusChecksApp, policy.StatusContextApps = "", config.StatusContextApps{}
	for check, id := range pins {
		if id > 0 {
			policy.StatusContextApps[check] = id
		}
	}
	data, err := RenderRepositoryRuleset("main", policy, scanContexts())
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Positive: a check with an entry carries its own App and every other the default. Boundary: no
// default leaves the others unpinned, and the full bound of entries renders.
func TestRenderRepositoryRuleset_StatusContextApps_Positive(t *testing.T) {
	bySlug := validatePolicy()
	bySlug.StatusContextApps = config.StatusContextApps{"Lint": 15368}
	many := validatePolicy()
	many.StatusChecksApp, many.StatusContextApps = "github-actions", config.StatusContextApps{}
	contexts, manyWant := []string{"unlisted"}, map[string]int{"unlisted": 15368}
	for i := 0; i < config.MaxDeclaredStatusContexts; i++ {
		name := fmt.Sprintf("check %d", i)
		contexts = append(contexts, name)
		many.StatusContextApps[name], manyWant[name] = i+1, i+1
	}
	cases := []struct {
		name     string
		policy   config.BranchProtectionPolicy
		contexts []string
		want     map[string]int
	}{
		{"with a default", scanPolicy("github-actions"), scanContexts(), map[string]int{"Build": 15368, "Lint": 15368, scanCheck: 999}},
		{"without a default", scanPolicy(""), scanContexts(), map[string]int{"Build": 0, "Lint": 0, scanCheck: 999}},
		{"the default App on one check", bySlug, scanContexts(), map[string]int{"Build": 0, "Lint": 15368, scanCheck: 0}},
		{"every entry", many, contexts, manyWant},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data, err := RenderRepositoryRuleset("main", tc.policy, tc.contexts)
			if err != nil {
				t.Fatal(err)
			}
			if got := renderedPins(t, data); !maps.Equal(got, tc.want) {
				t.Errorf("integration ids = %v, want %v", got, tc.want)
			}
			if err := ValidateRepositoryRuleset(data, "main", tc.policy, tc.contexts); err != nil {
				t.Errorf("the rendering does not validate: %v", err)
			}
		})
	}
}

// Negative: an entry for a context the ruleset does not require is refused by name, in the
// renderer and the validator alike: a renamed check, no check at all, and a CodeQL default setup
// context a merge queue replaces with its code_scanning rule. Many absent names are cut.
func TestRenderRepositoryRuleset_StatusContextApps_Negative(t *testing.T) {
	queued := validatePolicy()
	queued.MergeQueue, queued.CodeQLDefaultSetup = true, true
	queued.StatusContextApps = config.StatusContextApps{"CodeQL": 999}
	if !IsDefaultSetupContext("CodeQL") {
		t.Fatal("CodeQL is no default setup context, so the case proves nothing")
	}
	many := validatePolicy()
	many.StatusContextApps = config.StatusContextApps{}
	for i := 0; i < 20; i++ {
		many.StatusContextApps[fmt.Sprintf("gone %02d", i)] = 1
	}
	cases := []struct {
		name     string
		policy   config.BranchProtectionPolicy
		contexts []string
		want     string
	}{
		{"renamed", scanPolicy(""), []string{"Build", "Secret scan / full"}, `["Secret scan"]`},
		{"other case", scanPolicy(""), []string{"Build", "secret scan"}, `["Secret scan"]`},
		{"no checks", scanPolicy("github-actions"), nil, `["Secret scan"]`},
		{"replaced by code scanning", queued, []string{"Build", "CodeQL"}, `["CodeQL"]`},
		{"many", many, []string{"Build"}, `pins 20 context(s)`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { requirePinsRefused(t, tc.policy, tc.contexts, tc.want) })
	}
}

// requirePinsRefused fails unless the renderer and the validator both refuse policy over contexts,
// naming the entry as want does and no more than eight entries.
func requirePinsRefused(t *testing.T, policy config.BranchProtectionPolicy, contexts []string, want string) {
	t.Helper()
	plain := policy
	plain.StatusContextApps = nil
	committed, err := RenderRepositoryRuleset("main", plain, contexts)
	if err != nil {
		t.Fatal(err)
	}
	_, renderErr := RenderRepositoryRuleset("main", policy, contexts)
	for by, err := range map[string]error{"renderer": renderErr, "validator": ValidateRepositoryRuleset(committed, "main", policy, contexts)} {
		if err == nil {
			t.Errorf("the %s accepted the entry", by)
			continue
		}
		if text := err.Error(); !strings.Contains(text, "status_context_apps") || !strings.Contains(text, want) || strings.Contains(text, "gone 08") {
			t.Errorf("the %s does not name %s: %v", by, want, err)
		}
	}
}

// pinDefects are the App of each check in a ruleset that does not hold what scanPolicy declares,
// with the check a report has to name. onlyFile marks a defect the live comparison accepts, since
// a check bound to more than declared is still required there.
var pinDefects = []struct {
	name, app, names string
	pins             map[string]int
	onlyFile         bool
}{
	{"other App", "", scanCheck, map[string]int{scanCheck: 998}, false},
	{"the default's App", "github-actions", scanCheck, map[string]int{"Build": 15368, "Lint": 15368, scanCheck: 15368}, false},
	{"dropped", "", scanCheck, map[string]int{}, false},
	{"dropped beside a default", "github-actions", scanCheck, map[string]int{"Build": 15368, "Lint": 15368}, false},
	{"moved to another check", "", scanCheck, map[string]int{"Lint": 999}, false},
	{"moved beside a default", "github-actions", scanCheck, map[string]int{"Build": 15368, "Lint": 999, scanCheck: 15368}, false},
	{"copied over the default", "github-actions", "Lint", map[string]int{"Build": 15368, "Lint": 999, scanCheck: 999}, false},
	{"copied without a default", "", "Lint", map[string]int{"Lint": 999, scanCheck: 999}, true},
}

// Negative: a committed ruleset with another App on the pinned check, without its pin, or with
// the pin on another check is drift, and the error names a check that differs.
func TestValidateRepositoryRuleset_StatusContextApps_Negative(t *testing.T) {
	for _, tc := range pinDefects {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateRepositoryRuleset(rulesetWithPins(t, tc.app, tc.pins), "main", scanPolicy(tc.app), scanContexts())
			if !errors.Is(err, ErrRulesetDrift) {
				t.Fatalf("want drift, got %v", err)
			}
			if !strings.Contains(err.Error(), "integration_id") || (!strings.Contains(err.Error(), tc.names) && !strings.Contains(err.Error(), `"Lint"`)) {
				t.Errorf("the error names no differing check: %v", err)
			}
		})
	}
	err := ValidateRepositoryRuleset(rulesetWithPins(t, "", map[string]int{scanCheck: 998}), "main", scanPolicy(""), scanContexts())
	if err == nil || !strings.Contains(err.Error(), `"Secret scan" has integration_id 998, want 999 (status_context_apps)`) {
		t.Errorf("found and declared App not both named: %v", err)
	}
}

// liveWithChecks is matchingRuleset requiring checks.
func liveWithChecks(t *testing.T, pins map[string]int) *LiveBranchProtection {
	t.Helper()
	var checks []any
	for _, check := range scanContexts() {
		entry := map[string]any{"context": check}
		if pins[check] > 0 {
			entry["integration_id"] = pins[check]
		}
		checks = append(checks, entry)
	}
	live := matchingRuleset(t)
	live.Rules[5] = liveRule(t, "required_status_checks", 7, map[string]any{"required_status_checks": checks})
	return live
}

// livePins is scanPolicy over the review settings matchingRuleset enforces.
func livePins(app string) config.BranchProtectionPolicy {
	policy := declaredHighSecurity()
	policy.StatusChecksApp, policy.StatusContextApps = app, scanPolicy(app).StatusContextApps
	return policy
}

// checksFindingOf evaluates policy against live and returns the status check finding.
func checksFindingOf(t *testing.T, policy config.BranchProtectionPolicy, contexts []string, live *LiveBranchProtection, renames ...StatusContextRename) ProtectionFinding {
	t.Helper()
	findings, err := EvaluateBranchProtectionWithRenames(policy, contexts, live, renames)
	if err != nil {
		t.Fatal(err)
	}
	return findingOf(t, findings, "Required status checks")
}

// The live comparison follows the pins of the committed ruleset: the declared Apps are enforced,
// and every defect of pinDefects is drift that names the check with the App it needs.
func TestEvaluateBranchProtection_StatusContextApps(t *testing.T) {
	for app, others := range map[string]int{"": 0, "github-actions": 15368} {
		live := liveWithChecks(t, map[string]int{"Build": others, "Lint": others, scanCheck: 999})
		if finding := checksFindingOf(t, livePins(app), scanContexts(), live); finding.Verdict != ProtectionEnforced {
			t.Errorf("default %q: declared Apps read as %+v", app, finding)
		}
	}
	for _, tc := range pinDefects {
		t.Run(tc.name, func(t *testing.T) {
			finding := checksFindingOf(t, livePins(tc.app), scanContexts(), liveWithChecks(t, tc.pins))
			if tc.onlyFile {
				if finding.Verdict != ProtectionEnforced {
					t.Errorf("a check no pin covers is bound live, which is not less than declared: %+v", finding)
				}
				return
			}
			want := map[string]string{scanCheck: "Secret scan (integration_id 999)", "Lint": "Lint (integration_id 15368)"}[tc.names]
			if finding.Verdict != ProtectionDrift || !strings.Contains(finding.Live, want) {
				t.Errorf("want drift naming %s, got %+v", want, finding)
			}
		})
	}
}

// The legacy protection object names an App app_id. Positive: a check bound there to the declared
// App is enforced. Negative: another App, a null app_id and a context named without its App are not.
func TestEvaluateBranchProtection_StatusContextApps_LegacyAppID(t *testing.T) {
	for name, tc := range map[string]struct {
		checks string
		want   ProtectionVerdict
	}{
		"declared App": {`{"contexts":["Secret scan"],"checks":[{"context":"Secret scan","app_id":999}]}`, ProtectionEnforced},
		"other App":    {`{"contexts":["Secret scan"],"checks":[{"context":"Secret scan","app_id":998}]}`, ProtectionDrift},
		"any App":      {`{"contexts":["Secret scan"],"checks":[{"context":"Secret scan","app_id":null}]}`, ProtectionDrift},
		"name alone":   {`{"contexts":["Secret scan"]}`, ProtectionDrift},
	} {
		t.Run(name, func(t *testing.T) {
			var legacy LegacyBranchProtection
			if err := json.Unmarshal([]byte(`{"required_status_checks":`+tc.checks+`}`), &legacy); err != nil {
				t.Fatal(err)
			}
			live := &LiveBranchProtection{Branch: "main", Legacy: &legacy}
			if finding := checksFindingOf(t, livePins(""), []string{scanCheck}, live); finding.Verdict != tc.want {
				t.Errorf("finding = %+v, want %s", finding, tc.want)
			}
		})
	}
}

// Positive: while a rename is pending, the branch requires the old name from the App the new name
// is pinned to, also beside a default. Negative: the old name bound to another App covers nothing.
// Boundary: a new name without an entry leaves the old one to the default.
func TestEvaluateBranchProtection_StatusContextApps_PendingRename(t *testing.T) {
	const newName = "Secret scan / full"
	rename := StatusContextRename{Old: scanCheck, New: newName}
	contexts := []string{"Build", "Lint", newName}
	for _, tc := range []struct {
		name, app string
		apps      config.StatusContextApps
		scan      int
		want      ProtectionVerdict
	}{
		{"declared App", "github-actions", config.StatusContextApps{newName: 999}, 999, ProtectionPending},
		{"declared App, no default", "", config.StatusContextApps{newName: 999}, 999, ProtectionPending},
		{"other App", "github-actions", config.StatusContextApps{newName: 999}, 15368, ProtectionDrift},
		{"default App", "github-actions", nil, 15368, ProtectionPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := livePins(tc.app)
			policy.StatusContextApps = tc.apps
			live := liveWithChecks(t, map[string]int{"Build": 15368, "Lint": 15368, scanCheck: tc.scan})
			if finding := checksFindingOf(t, policy, contexts, live, rename); finding.Verdict != tc.want {
				t.Errorf("finding = %+v, want %s", finding, tc.want)
			}
		})
	}
}

// sync --remote merges per check: the pinned check takes its declared App over a wrong or absent
// one, and a check no pin covers keeps what the operator bound it to. The readback converges only
// on the declared App.
func TestMergeRuleset_StatusContextApps(t *testing.T) {
	const doc = `{"name":"p","target":"branch","enforcement":"active",
	 "conditions":{"ref_name":{"include":["refs/heads/main"],"exclude":[]}},
	 "rules":[{"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":true,"required_status_checks":[%s]}}]}`
	desired := mustJSONObject(t, fmt.Sprintf(doc, `{"context":"Build"},{"context":"Secret scan","integration_id":999}`))
	for name, scan := range map[string]string{
		"other App": `{"context":"Secret scan","integration_id":998}`, "no App": `{"context":"Secret scan"}`, "null": `{"context":"Secret scan","integration_id":null}`,
	} {
		t.Run(name, func(t *testing.T) {
			live := mustJSONObject(t, fmt.Sprintf(doc, `{"context":"Build","integration_id":5},`+scan))
			if err := rulesetConverged(live, desired); err == nil || !strings.Contains(err.Error(), scanCheck) {
				t.Fatalf("the live App converged on the declared one: %v", err)
			}
			merged, _, _, mergeErr := mergeRuleset(live, desired)
			data, err := json.Marshal(merged)
			if err := errors.Join(mergeErr, err, rulesetConverged(merged, desired)); err != nil {
				t.Fatalf("the merged ruleset does not converge: %v", err)
			}
			if got := renderedPins(t, data); !maps.Equal(got, map[string]int{"Build": 5, scanCheck: 999}) {
				t.Errorf("merged Apps = %v", got)
			}
		})
	}
}

// Positive: a check the committed ruleset requires and the repository on the forge does not
// leaves with its entry. Negative: an entry neither requires is refused by name. Boundary: with
// nothing left off the policy stays, and the caller's policy is never changed.
func TestRemoteBranchPolicy(t *testing.T) {
	policy := scanPolicy("github-actions")
	policy.StatusContextApps["Leg (Linux)"] = 7
	local := append(scanContexts(), "Leg (Linux)")
	hosted, err := RemoteBranchPolicy(policy, scanContexts(), local)
	if err != nil || !maps.Equal(hosted.StatusContextApps, config.StatusContextApps{scanCheck: 999}) || hosted.StatusChecksApp != "github-actions" {
		t.Errorf("hosted policy = %+v, %v", hosted, err)
	}
	if len(policy.StatusContextApps) != 2 {
		t.Errorf("the caller's entries changed: %v", policy.StatusContextApps)
	}
	if _, err := RemoteBranchPolicy(policy, scanContexts(), scanContexts()); err == nil || !strings.Contains(err.Error(), `["Leg (Linux)"]`) {
		t.Errorf("an entry nothing requires passed: %v", err)
	}
	if same, err := RemoteBranchPolicy(policy, local, local); err != nil || !same.Equal(policy) {
		t.Errorf("a policy with nothing left off changed: %+v, %v", same, err)
	}
}

// A repository that removes its merge queue and pins a check only the queue-less ruleset requires
// still carries Praetor's own queue rendering, so adoption refreshes it without --force. An edited
// one stays the operator's.
func TestPriorRulesetDigests_StatusContextAppOutsideTheQueue(t *testing.T) {
	policy := scanPolicy("")
	queued := policy
	queued.MergeQueue, queued.StatusContextApps = true, nil
	onDisk, err := RenderRepositoryRuleset("main", queued, []string{"Build"})
	if err != nil {
		t.Fatal(err)
	}
	current, err := RenderRepositoryRuleset("main", policy, scanContexts())
	if err != nil {
		t.Fatal(err)
	}
	baseline := RulesetBaseline{Branch: "main", Policy: policy, Contexts: scanContexts(), QueuedContexts: []string{"Build"}, queuedRead: true}
	if _, known, _ := util.LookupCanonicalText(onDisk, PriorRulesetDigests(baseline, current)); !known {
		t.Error("the queue rendering is not a prior")
	}
	queued.RequiredApprovingReviewers += 2
	edited, err := RenderRepositoryRuleset("main", queued, []string{"Build"})
	if err != nil {
		t.Fatal(err)
	}
	if _, known, _ := util.LookupCanonicalText(edited, PriorRulesetDigests(baseline, current)); known {
		t.Error("an edited queue rendering is a prior")
	}
	if !slices.Equal(baseline.Contexts, scanContexts()) || len(policy.StatusContextApps) != 1 {
		t.Error("reading the priors changed the baseline")
	}
}
