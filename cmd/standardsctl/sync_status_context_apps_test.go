// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"encoding/json"
	"maps"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
)

// rulesetPins returns the integration_id of every check a ruleset requires, 0 for none.
func rulesetPins(t *testing.T, ruleset string) map[string]int {
	t.Helper()
	var doc struct {
		Rules []struct {
			Parameters struct {
				Checks []forge.StatusCheckRef `json:"required_status_checks"`
			} `json:"parameters"`
		} `json:"rules"`
	}
	if err := json.Unmarshal([]byte(ruleset), &doc); err != nil {
		t.Fatal(err)
	}
	pins := map[string]int{}
	for _, rule := range doc.Rules {
		for _, check := range rule.Parameters.Checks {
			pins[check.Context] = check.IntegrationID
		}
	}
	return pins
}

// declareProtection appends a branch_protection override to the fixture manifest and removes the
// committed ruleset, which the next sync then renders from it.
func (f *auditFixture) declareProtection(t *testing.T, lines string) {
	t.Helper()
	writeFixtureFile(t, f.dir, ".standards.yaml", readFixtureFile(t, f.dir, ".standards.yaml")+"overrides:\n  branch_protection:\n"+lines)
	if err := os.Remove(filepath.Join(f.dir, forge.RepositoryRulesetPath)); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

const scanPinLines = "    status_contexts: [Secret scan, evaluator/status]\n    status_checks_app: github-actions\n" +
	"    status_context_apps:\n      Secret scan: 123456\n"

// Positive: sync renders the App of the one pinned check and the default on the other, writes
// both to GitHub over a wrong live App, and plan --remote then finds nothing to change. Negative:
// with the live check moved to another App plan names it with the App it needs.
func TestSync_Remote_StatusContextApps(t *testing.T) {
	live := liveLegRuleset("Secret scan")
	stub := &forgeStub{rulesets: map[int]map[string]any{1: live}}
	f, endpoint := remoteProtectionFixture(t, stub)
	f.declareProtection(t, scanPinLines)
	out, err := runSyncCmd(t, "--config="+f.manifestPath, "--remote", "--token=ghp_x", "--endpoint="+endpoint)
	if err != nil {
		t.Fatalf("remote sync: %v\n%s", err, out)
	}
	mustContain(t, out, "[DRIFT] Required status checks: declared 2, live 0 of 2 required; missing: Secret scan (integration_id 123456), evaluator/status (integration_id 15368)")
	want := map[string]int{"Secret scan": 123456, "evaluator/status": 15368}
	for label, ruleset := range map[string]string{
		"committed": readFixtureFile(t, f.dir, forge.RepositoryRulesetPath), "GitHub": stub.storedRuleset(t, 1),
	} {
		if got := rulesetPins(t, ruleset); !maps.Equal(got, want) {
			t.Errorf("%s ruleset Apps = %v, want %v", label, got, want)
		}
	}
	plan := func() string {
		out, err := runPlanCmd(t, "--config="+f.manifestPath, "--remote", "--token=ghp_x", "--endpoint="+endpoint)
		if err != nil {
			t.Fatalf("plan --remote: %v\n%s", err, out)
		}
		return out
	}
	mustContain(t, plan(), "[OK] Required status checks: declared 2, live 2 of 2 required")

	moved := strings.Replace(stub.storedRuleset(t, 1), "123456", "123457", 1)
	var doc map[string]any
	if err := json.Unmarshal([]byte(moved), &doc); err != nil {
		t.Fatal(err)
	}
	stub.mu.Lock()
	stub.rulesets[1] = doc
	stub.mu.Unlock()
	mustContain(t, plan(), "[DRIFT] Required status checks: declared 2, live 1 of 2 required; missing: Secret scan (integration_id 123456)")
}

// An operational fork's committed ruleset requires a check its own repository never runs, so
// sync leaves the check off GitHub. Positive: the check's App stays in the committed ruleset and
// leaves the remote one with the check, and plan --remote compares the rest. Negative: an entry
// neither ruleset requires fails sync and plan by name, before any write.
func TestSync_Remote_StatusContextApps_GuardedCheck(t *testing.T) {
	const pins = "    status_context_apps:\n      Leg (Linux): 7\n      Unit Tests: 8\n"
	f := guardedRemoteFixture(t, "upstream/widgets")
	f.declareProtection(t, pins)
	stub := &forgeStub{}
	out, remote, local := runGuardedRemoteSync(t, f, stub)
	mustContain(t, out, "Not required on GitHub for acme/widgets, because a repository guard skips their jobs there by default: Leg (Linux), Leg (Windows)")
	if got := rulesetPins(t, remote); !maps.Equal(got, map[string]int{"Unit Tests": 8}) {
		t.Errorf("GitHub ruleset Apps = %v", got)
	}
	if got := rulesetPins(t, local); !maps.Equal(got, map[string]int{"Leg (Linux)": 7, "Leg (Windows)": 0, "Unit Tests": 8}) {
		t.Errorf("committed ruleset Apps = %v", got)
	}
	srv := httptest.NewServer(stub.handler())
	t.Cleanup(srv.Close)
	args := []string{"--config=" + f.manifestPath, "--remote", "--token=ghp_x", "--endpoint=" + srv.URL}
	out, err := runPlanCmd(t, args...)
	if err != nil {
		t.Fatalf("plan --remote: %v\n%s", err, out)
	}
	mustContain(t, out, "[OK] Required status checks: declared 1, live 1 of 1 required")

	writes := len(stub.recorded())
	writeFixtureFile(t, f.dir, ".standards.yaml", strings.Replace(readFixtureFile(t, f.dir, ".standards.yaml"), "Leg (Linux): 7", "Leg (macOS): 7", 1))
	const refusal = `status_context_apps pins 1 context(s) the ruleset does not require: ["Leg (macOS)"]`
	_, err = runPlanCmd(t, args...)
	mustErrContain(t, err, refusal)
	_, err = runSyncCmd(t, args...)
	mustErrContain(t, err, refusal)
	if got := len(stub.recorded()); got != writes {
		t.Errorf("a refused entry wrote to the forge: %v", stub.recorded()[writes:])
	}
}

// audit compares the committed ruleset and the live branch protection with the declared App.
// Positive: both hold it, and a legacy protection object that names it as app_id serves as well.
// Negative: another live App fails the live gate, and a committed ruleset without the pin fails
// the file gate.
func TestAudit_StatusContextApps(t *testing.T) {
	policy := declaredProtection(false)
	policy.StatusContextApps = config.StatusContextApps{"CI": 123456}
	pinnedFixture := func(t *testing.T, stub *forgeStub) *auditFixture {
		t.Helper()
		f := protectedFixture(t, false, "", stub)
		f.declareProtection(t, "    status_context_apps:\n      CI: 123456\n")
		writeDeclaredRuleset(t, f.dir, policy)
		gitCommitAll(t, f.dir, f.gitEnv, "pin the CI check")
		return f
	}
	legacy := classicProtection("CI")
	legacy["required_status_checks"] = map[string]any{"contexts": []any{"CI"}, "checks": []any{map[string]any{"context": "CI", "app_id": 123456}}}
	for name, stub := range map[string]*forgeStub{
		"ruleset": {rulesets: liveRuleset(t, policy, []string{"CI"}, "active")}, "legacy": {legacy: legacy},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := pinnedFixture(t, stub).audit(t)
			if err != nil {
				t.Fatalf("the declared App failed the audit: %v\n%s", err, out)
			}
			mustContain(t, out, "GitHub enforces every declared property")
		})
	}
	other := policy
	other.StatusContextApps = config.StatusContextApps{"CI": 15368}
	t.Run("other live App", func(t *testing.T) {
		_, err := pinnedFixture(t, &forgeStub{rulesets: liveRuleset(t, other, []string{"CI"}, "active")}).audit(t)
		mustErrContain(t, err, "live 0 of 1 required; missing: CI (integration_id 123456)")
	})
	t.Run("committed without the pin", func(t *testing.T) {
		f := pinnedFixture(t, &forgeStub{rulesets: liveRuleset(t, policy, []string{"CI"}, "active")})
		writeDeclaredRuleset(t, f.dir, declaredProtection(false))
		gitCommitAll(t, f.dir, f.gitEnv, "drop the pin")
		_, err := f.audit(t)
		mustErrContain(t, err, `required status check "CI" has integration_id 0, want 123456 (status_context_apps)`)
	})
}
