// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

// A declared or live queue is judged on the checkout: a branch that adds the trigger passes, one that drops it fails,
// and a checkout without origin/main gets the same verdict, never a skip line in place of it.
func TestMergeQueueReview_AuditJudgesTheCheckout(t *testing.T) {
	for label, policy := range map[string]*config.ResolvedPolicy{"declared": declaredQueuePolicy(), "live": config.DefaultPolicy()} {
		for _, tc := range []struct {
			name, merged, checkout string
			publish, fails         bool
		}{
			{"trigger on both", queuedCI, queuedCI, true, false},
			{"branch adds the trigger", ciWorkflow, queuedCI, true, false},
			{"branch drops the trigger", queuedCI, ciWorkflow, true, true},
			{"no origin/main, trigger lacking", ciWorkflow, ciWorkflow, false, true},
		} {
			stub := &forgeStub{rulesets: liveQueueWith(t, "CI"), repo: orgRepo(true)}
			f := protectedFixture(t, false, "", stub)
			writeFixtureFile(t, f.dir, ".github/workflows/ci.yml", tc.merged)
			if tc.publish {
				publishDefaultBranch(t, f)
			}
			writeFixtureFile(t, f.dir, ".github/workflows/ci.yml", tc.checkout)
			if out, err := runFixtureGit(t, f.dir, f.gitEnv, "commit", "-aq", "--allow-empty", "-m", "branch state "+tc.name); err != nil {
				t.Fatal(err, out)
			}
			out, err := liveProtectionAudit(t, f, policy)
			if (err != nil) != tc.fails {
				t.Errorf("%s queue, %s: err = %v\n%s", label, tc.name, err, out)
				continue
			}
			if tc.fails {
				mustErrContain(t, err, "no merge group gets a result for the required check CI")
			}
		}
	}
}

// killEnvironment names the variables that turn TestMergeQueueReview_KillHelper into the sync to be killed.
const killEndpoint, killConfig = "PRAETOR_TEST_KILL_ENDPOINT", "PRAETOR_TEST_KILL_CONFIG"

// TestMergeQueueReview_KillHelper is the sync process of TestMergeQueueReview_KilledSync.
func TestMergeQueueReview_KillHelper(t *testing.T) {
	endpoint := os.Getenv(killEndpoint)
	if endpoint == "" {
		t.Skip("helper of TestMergeQueueReview_KilledSync")
	}
	out, err := runSyncCmd(t, "--config="+os.Getenv(killConfig), "--remote", "--token=ghp_x", "--endpoint="+endpoint)
	t.Logf("%v %s", err, out)
}

// A sync killed before the rule or between the rule and the record leaves nothing that keeps the queue off: the next
// sync writes it, or finds it live and records it.
func TestMergeQueueReview_KilledSync(t *testing.T) {
	for label, afterWrite := range map[string]bool{"before the rule": false, "between the rule and the record": true} {
		t.Run(label, func(t *testing.T) {
			f, stub := eligibleRemoteFixture(t), plainForge(orgRepo(true))
			killSyncAt(t, f, stub, afterWrite)
			if queued := queueOf(stub) != nil; queued != afterWrite {
				t.Fatalf("queue on the forge after the kill = %v", queued)
			}
			out, _, _ := runGuardedRemoteSync(t, f, stub)
			if queueOf(stub) == nil {
				t.Fatalf("the next sync left the queue off:\n%s", out)
			}
			mustContain(t, readFixtureFile(t, f.dir, queueRecordPath), `"repository": "acme/widgets"`)
		})
	}
}

// killSyncAt runs a sync in a process of its own and kills it: before the queue ruleset is created, or once it was
// created and is read back.
func killSyncAt(t *testing.T, f *auditFixture, stub *forgeStub, afterWrite bool) {
	t.Helper()
	ctx, kill := context.WithCancel(t.Context())
	defer kill()
	inner, written, gone := stub.handler(), false, make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		post := r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rulesets")
		readBack := written && r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/rulesets/")
		if readBack || post && !afterWrite {
			kill()
			<-gone // the process is dead before the request ends, so it sees no answer
			panic(http.ErrAbortHandler)
		}
		inner(w, r)
		written = written || post
	}))
	defer server.Close()
	t.Setenv(killEndpoint, server.URL)
	t.Setenv(killConfig, f.manifestPath)
	result, err := util.RunCommandBytes(ctx, "", os.Args[0], 1<<20, "-test.run=^TestMergeQueueReview_KillHelper$", "-test.count=1")
	close(gone)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("the sync was not killed: %v %s", err, result.Stdout)
	}
}

// A queue ruleset a person retargeted counts as removed: sync leaves its refs alone and says so in one line. A declared
// queue is turned on again.
func TestMergeQueueReview_RetargetedQueueIsLeftAlone(t *testing.T) {
	for label, tc := range map[string]struct {
		refs map[string]any
		back string
	}{
		"another branch": {map[string]any{"include": []any{"refs/heads/release"}, "exclude": []any{}},
			`"include":["refs/heads/release","refs/heads/main"]`},
		"main excluded": {map[string]any{"include": []any{"refs/heads/main"}, "exclude": []any{"refs/heads/main"}},
			`"exclude":[],"include":["refs/heads/main"]`},
	} {
		t.Run(label, func(t *testing.T) {
			f, stub := eligibleRemoteFixture(t), plainForge(orgRepo(true))
			runGuardedRemoteSync(t, f, stub)
			stub.rulesets[2]["conditions"] = map[string]any{"ref_name": tc.refs}
			before, writes := queueConditions(t, stub), len(stub.recorded())
			out, _, _ := runGuardedRemoteSync(t, f, stub)
			if got := queueConditions(t, stub); got != before || len(stub.recorded()) != writes {
				t.Errorf("the refs were written: %s, then %s (%v)", before, got, stub.recorded()[writes:])
			}
			if n := strings.Count(out, "somebody retargeted ruleset"); n != 1 || strings.Contains(out, "still exists on GitHub") {
				t.Errorf("want one line about it, got %d:\n%s", n, out)
			}
			declareQueue(t, f, "")
			runGuardedRemoteSync(t, f, stub)
			if got := queueConditions(t, stub); !strings.Contains(got, tc.back) {
				t.Errorf("a declared queue stayed retargeted: %s", got)
			}
		})
	}
}

// queueConditions spells the conditions of the stored queue ruleset.
func queueConditions(t *testing.T, stub *forgeStub) string {
	t.Helper()
	data, err := json.Marshal(stub.rulesets[2]["conditions"])
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// The default turns on only for the commit GitHub reports: a checkout behind it, a head GitHub does not report or a
// workflow GitHub does not run proves nothing, the line says what to do, and doing it turns the queue on.
func TestMergeQueueReview_DefaultNeedsTheHeadGitHubReports(t *testing.T) {
	const ci = ".github/workflows/ci.yml"
	refused := func(set func(*forgeStub)) func(*testing.T, *auditFixture, *forgeStub) {
		return func(_ *testing.T, _ *auditFixture, s *forgeStub) { set(s) }
	}
	for label, tc := range map[string]struct {
		set, follow func(*testing.T, *auditFixture, *forgeStub)
		want        string
	}{
		"behind": {pushPastTheCheckout, fetchTheHead,
			"Unit Tests is unknown (stale); run 'git fetch origin main' first"},
		"head not reported": {refused(func(s *forgeStub) { s.headStatus = http.StatusForbidden }),
			refused(func(s *forgeStub) { s.headStatus = 0 }), "Unit Tests is unknown (head); use a token that can read main"},
		"workflow disabled": {refused(func(s *forgeStub) { s.states = map[string]string{ci: "disabled_manually"} }),
			refused(func(s *forgeStub) { s.states = nil }), "Unit Tests is unknown (disabled); enable its workflow on GitHub"},
		"workflow not listed": {refused(func(s *forgeStub) { s.states = map[string]string{ci: "unlisted"} }),
			refused(func(s *forgeStub) { s.states = nil }), "Unit Tests is unknown (unread)"},
		"workflow list refused": {refused(func(s *forgeStub) { s.statesStatus = http.StatusForbidden }),
			refused(func(s *forgeStub) { s.statesStatus = 0 }), "Unit Tests is unknown (unread)"},
	} {
		t.Run(label, func(t *testing.T) {
			f, stub := eligibleRemoteFixture(t), plainForge(orgRepo(true))
			tc.set(t, f, stub)
			out, _, _ := runGuardedRemoteSync(t, f, stub)
			mustContain(t, out, "[SKIP] Merge queue of main: left as it is: "+tc.want)
			if queueOf(stub) != nil {
				t.Fatalf("a queue was turned on:\n%s", out)
			}
			tc.follow(t, f, stub)
			out, _, _ = runGuardedRemoteSync(t, f, stub)
			if queueOf(stub) == nil {
				t.Errorf("the way out failed:\n%s", out)
			}
		})
	}
}

// pushPastTheCheckout gives GitHub a commit of main that origin/main of the checkout does not have yet.
func pushPastTheCheckout(t *testing.T, f *auditFixture, stub *forgeStub) {
	t.Helper()
	writeFixtureFile(t, f.dir, "PUSHED.md", "pushed\n")
	gitCommitAll(t, f.dir, f.gitEnv, "a commit on GitHub")
	head, err := runFixtureGit(t, f.dir, f.gitEnv, "rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err, head)
	}
	stub.head = strings.TrimSpace(head)
}

// fetchTheHead is what 'git fetch origin main' does: origin/main becomes the commit GitHub reports.
func fetchTheHead(t *testing.T, f *auditFixture, stub *forgeStub) {
	t.Helper()
	if out, err := runFixtureGit(t, f.dir, f.gitEnv, "update-ref", "refs/remotes/origin/main", stub.head); err != nil {
		t.Fatal(err, out)
	}
}

// A workflow with an alias or a merge key proves nothing, whatever the alias hides: the default stays off.
func TestMergeQueueReview_AliasesProveNothing(t *testing.T) {
	const on = "on: [pull_request, merge_group]\n"
	const job = "jobs:\n  unit:\n    name: Unit Tests\n    runs-on: x\n"
	for label, workflow := range map[string]string{
		"aliased if key":          on + "env:\n  K: &env if\n" + job + "    *env : github.event_name == 'pull_request'\n",
		"aliased needs key":       on + "env:\n  K: &defaults needs\n" + job + "    *defaults : [p]\n  p: {name: P, if: \"false\", runs-on: x}\n",
		"aliased concurrency key": on + "env:\n  K: &name concurrency\n*name : {group: g, cancel-in-progress: true}\n" + job,
		"aliased trigger":         "env:\n  K: &k merge_group\non: *k\n" + job,
		"merge key":               on + "env:\n  X: &d {if: \"false\"}\n" + job + "    <<: *d\n",
	} {
		t.Run(label, func(t *testing.T) {
			// GitHub requires the check already: praetor derives none from a job it sees as conditional.
			f := eligibleRemoteFixture(t)
			stub := &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset("Unit Tests")}, repo: orgRepo(true)}
			writeFixtureFile(t, f.dir, ".github/workflows/ci.yml", workflow)
			removeFixturePath(t, f, ".github/rulesets/main.json") // the sync renders it for this workflow
			publishDefaultBranch(t, f)
			out, _, _ := runGuardedRemoteSync(t, f, stub)
			mustContain(t, out, "Unit Tests is unknown (alias)")
			if queueOf(stub) != nil {
				t.Errorf("a queue was turned on:\n%s", out)
			}
		})
	}
}

// A job name of constant expressions is unknown, not missing: a declared queue is written beside it.
func TestMergeQueueReview_ConstantNameIsNotMissing(t *testing.T) {
	for _, name := range []string{"\"${{ 'Unit Tests' }}\"", "\"${{ format('{0} Tests', 'Unit') }}\""} {
		f, stub := queueRemoteFixture(t, true), queuedForge(liveMainRuleset("Unit Tests"))
		writeFixtureFile(t, f.dir, ".github/workflows/ci.yml", strings.Replace(queuedUnitWorkflow, "name: Unit Tests", "name: "+name, 1))
		writeFixtureFile(t, f.dir, ".standards.yaml", strings.Replace(readFixtureFile(t, f.dir, ".standards.yaml"), "    merge_queue: true\n",
			"    merge_queue: true\n    status_contexts: []\n", 1))
		publishDefaultBranch(t, f)
		out, err := remoteCmd(t, runPlanCmd, f, stub)
		if err != nil {
			t.Fatal(err)
		}
		mustContain(t, out, "Unit Tests is unknown (name)")
		if strings.Contains(out, "stops here and writes nothing") {
			t.Errorf("%s: a constant name counts as missing:\n%s", name, out)
		}
	}
}
