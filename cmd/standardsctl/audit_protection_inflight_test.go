// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
)

const windowsJob = "  windows:\n    name: Windows transport errors\n    runs-on: windows-latest\n    steps:\n      - run: make\n"

// inFlightFixture records a completed main run before the checkout changes ci.yml and its ruleset.
func inFlightFixture(t *testing.T, branch, before, after string, live []string, external bool) *auditFixture {
	t.Helper()
	stub := &forgeStub{
		rulesets: liveRuleset(t, declaredProtection(false), live, "active"),
		runs:     map[string]map[string]any{"ci.yml": completedMainRunsPage()},
	}
	f := protectedFixture(t, false, "", stub)
	if before != ciWorkflow {
		f.commitWorkflows(t, map[string]string{"ci.yml": before})
	}
	f.recordOriginMain(t)
	if branch != "main" {
		runFixtureGitOutput(t, f.dir, f.gitEnv, "switch", "-c", branch)
	}
	writeFixtureFile(t, f.dir, ".github/workflows/ci.yml", after)
	policy := declaredProtection(false)
	if external {
		policy.StatusContexts = []string{"evaluator/status"}
		writeFixtureFile(t, f.dir, ".standards.yaml", fixtureManifest("acme", "widgets", false)+
			"overrides:\n  branch_protection:\n    status_contexts: [evaluator/status]\n")
	}
	ruleset, _, err := forge.RenderRulesetForRepository(t.Context(), f.dir, policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, f.dir, forge.RepositoryRulesetPath, string(ruleset))
	gitCommitAll(t, f.dir, f.gitEnv, "update required checks")
	if branch != "main" {
		runFixtureGitOutput(t, f.dir, f.gitEnv, "update-ref", "refs/remotes/origin/"+branch, "HEAD")
	}
	return f
}

// TestAuditLiveBranchProtection_InFlightJob distinguishes workflow runs from evidence for a new job.
func TestAuditLiveBranchProtection_InFlightJob(t *testing.T) {
	f := inFlightFixture(t, "feature/windows", ciWorkflow, ciWorkflow+windowsJob, []string{"CI"}, false)
	out, err := f.audit(t)
	if err != nil || strings.Contains(out, "[FAIL]") {
		t.Fatalf("new job blocked the feature branch: %v\n%s", err, out)
	}
	mustContain(t, out,
		"[INFO] Live branch protection of main: not compared yet, as origin/main does not report them: Windows transport errors.",
		"After the merge, run 'praetorctl plan --remote' then 'praetorctl sync --remote' from main",
		"[PASS] Live branch protection of main compared with the forge")
}

// TestAuditLiveBranchProtection_InFlightDrift keeps removed and unprovided checks and other policy drift blocking.
func TestAuditLiveBranchProtection_InFlightDrift(t *testing.T) {
	const added = ciWorkflow + windowsJob
	for _, tc := range []struct {
		name, branch, before, after string
		live                        []string
		external                    bool
		want                        string
	}{
		{"removed live job", "feature", added, ciWorkflow, []string{"CI", "Windows transport errors"}, false, "no longer declared: Windows transport errors"},
		{"unprovided", "feature", ciWorkflow, ciWorkflow, []string{"CI"}, true, "missing: evaluator/status"},
		{"default branch", "main", ciWorkflow, added, []string{"CI"}, false, "missing: Windows transport errors"},
		{"mixed", "feature", ciWorkflow, added, []string{"CI"}, true, "missing: evaluator/status"},
		{"existing job missing", "feature", ciWorkflow, added, nil, false, "missing: CI"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := inFlightFixture(t, tc.branch, tc.before, tc.after, tc.live, tc.external)
			out, err := f.audit(t)
			mustErrContain(t, err, "[FAIL] Live branch protection of main on GitHub")
			mustErrContain(t, err, tc.want)
			if tc.branch != "main" && tc.after == added {
				mustContain(t, out, "not compared yet, as origin/main does not report them: Windows transport errors.")
				if strings.Contains(err.Error(), "Windows transport errors") {
					t.Fatalf("excused job in drift: %v", err)
				}
			}
		})
	}
}

// TestAuditLiveBranchProtection_InFlightApp checks the binding of a job already required live.
func TestAuditLiveBranchProtection_InFlightApp(t *testing.T) {
	policy := config.DefaultPolicy()
	policy.BranchProtection = declaredProtection(false)
	policy.BranchProtection.StatusChecksApp = "github-actions"
	const windows = "Windows transport errors"
	for _, tc := range []struct {
		name   string
		pinned []string
		legacy map[string]any
	}{
		{"unpinned Windows", []string{"CI"}, classicProtection(windows)},
		{"pinned Windows", []string{"CI", windows}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &forgeStub{rulesets: liveRuleset(t, policy.BranchProtection, tc.pinned, "active"), legacy: tc.legacy}
			f := protectedFixture(t, false, "", stub)
			f.recordOriginMain(t)
			runFixtureGitOutput(t, f.dir, f.gitEnv, "switch", "-c", "feature")
			f.commitWorkflows(t, map[string]string{"ci.yml": ciWorkflow + windowsJob})
			runFixtureGitOutput(t, f.dir, f.gitEnv, "update-ref", "refs/remotes/origin/feature", "HEAD")
			out, err := liveProtectionAudit(t, f, policy)
			if tc.legacy != nil {
				mustErrContain(t, err, "Required status checks: declared 2, live 1 of 2 required; missing: "+windows)
			} else if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out, "not compared yet") {
				t.Fatalf("already required job excused:\n%s", out)
			}
		})
	}
}

// TestLiveProtectionGuideDrift keeps the legacy protection example aligned with both drift directions.
func TestLiveProtectionGuideDrift(t *testing.T) {
	f := protectedFixture(t, true, "", &forgeStub{legacy: classicProtection("Lint")})
	policy := config.DefaultPolicy()
	policy.BranchProtection = declaredProtection(true)
	_, err := liveProtectionAudit(t, f, policy)
	mustErrContain(t, err, "Required status checks no longer declared: Lint")
	guide := readFixtureFile(t, "../..", "docs/guides/actions-live-checks.md")
	if !strings.Contains(guide, err.Error()) {
		t.Fatalf("guide missing live protection diagnostic:\n%v", err)
	}
}
