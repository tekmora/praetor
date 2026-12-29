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

// The ways out the merge queue names, followed once each: what a line says is done, the command runs again, and the
// same line does not come back.

// declareSentence is what every line that says to declare the queue carries.
const declareSentence = "declare `overrides.branch_protection.merge_queue: true`"

// declareQueue declares the queue as the lines say: the manifest, and main.json removed for the sync to render again.
func declareQueue(t *testing.T, f *auditFixture, extra string) {
	t.Helper()
	manifest := readFixtureFile(t, f.dir, ".standards.yaml")
	if strings.Contains(manifest, "    merge_queue: true\n") {
		manifest = strings.Replace(manifest, "    merge_queue: true\n", "    merge_queue: true\n"+extra, 1)
	} else {
		manifest = strings.Replace(manifest, "register:\n", "overrides:\n  branch_protection:\n    merge_queue: true\n"+extra+"register:\n", 1)
	}
	writeFixtureFile(t, f.dir, ".standards.yaml", manifest)
	removeFixturePath(t, f, ".github/rulesets/main.json")
}

// sayThenFollow syncs, requires want in the output or the error, does what it says, and syncs again without it.
func sayThenFollow(t *testing.T, f *auditFixture, stub *forgeStub, want string, follow func()) string {
	t.Helper()
	out, err := remoteCmd(t, runSyncCmd, f, stub)
	said := out
	if err != nil {
		said += err.Error()
	}
	mustContain(t, said, want)
	follow()
	out, err = remoteCmd(t, runSyncCmd, f, stub)
	if err != nil {
		t.Fatalf("the way out failed: %v\n%s", err, out)
	}
	if strings.Contains(out, want) {
		t.Fatalf("the same line came back:\n%s", out)
	}
	return out
}

// appRuleset is the live main ruleset that also requires codecov/project from the app 254.
func appRuleset() map[string]any {
	ruleset := liveMainRuleset("Unit Tests", "Docs Check")
	ruleset["rules"] = []any{map[string]any{"type": "deletion"}, map[string]any{"type": "required_status_checks", "parameters": map[string]any{
		"strict_required_status_checks_policy": true, "required_status_checks": []any{map[string]any{"context": "Unit Tests"},
			map[string]any{"context": "Docs Check"}, map[string]any{"context": "codecov/project", "integration_id": 254}},
	}}}
	return ruleset
}

// queuedForge is a forge with the live main ruleset and a live queue in a public organisation repository.
func queuedForge(main map[string]any) *forgeStub {
	return &forgeStub{rulesets: map[int]map[string]any{1: main, 2: liveQueueRuleset("refs/heads/main")}, repo: orgRepo(true)}
}

// plainForge is a forge without a queue.
func plainForge(repo map[string]any) *forgeStub {
	return &forgeStub{rulesets: map[int]map[string]any{1: liveMainRuleset()}, repo: repo}
}

// codecovApp pins the check of appRuleset to the app that reports it.
const codecovApp = "    status_context_apps:\n      codecov/project: 254\n"

// followForeignCheck answers for a check another app reports, under a policy that holds the lines of app. The check stays
// required from its own app, and no line asks to drop a pin.
func followForeignCheck(t *testing.T, app string) {
	f, stub := eligibleRemoteFixture(t), queuedForge(appRuleset())
	want, declared := "take it off main on GitHub, or, where a merge group does report it, "+declareSentence, app
	if app != "" {
		writeFixtureFile(t, f.dir, ".standards.yaml", strings.Replace(readFixtureFile(t, f.dir, ".standards.yaml"), "register:\n",
			"overrides:\n  branch_protection:\n"+app+"register:\n", 1))
		removeFixturePath(t, f, ".github/rulesets/main.json")
	}
	if app != "" && !strings.Contains(app, codecovApp) {
		want, declared = "name 254 for it in `overrides.branch_protection.status_context_apps` as well", declared+codecovApp
	}
	if !strings.Contains(declared, "status_contexts:") {
		declared += "    status_contexts: [codecov/project]\n"
	}
	out := sayThenFollow(t, f, stub, want, func() {
		manifest := strings.Replace(readFixtureFile(t, f.dir, ".standards.yaml"), "overrides:\n  branch_protection:\n"+app+"register:\n", "register:\n", 1)
		writeFixtureFile(t, f.dir, ".standards.yaml", manifest)
		declareQueue(t, f, declared)
	})
	if strings.Contains(out, "drop ") {
		t.Errorf("a line asks to drop a pin:\n%s", out)
	}
	mustContain(t, stub.storedRuleset(t, 1), `{"context":"codecov/project","integration_id":254}`)
}

func TestMergeQueueWayOuts_MissingChecks(t *testing.T) {
	t.Run("add the trigger and merge it", func(t *testing.T) {
		f, stub := queueRemoteFixture(t, false), queuedForge(liveMainRuleset("Unit Tests", "Docs Check"))
		sayThenFollow(t, f, stub, "add `merge_group:` there and merge that into main", func() {
			writeFixtureFile(t, f.dir, ".github/workflows/docs.yml", strings.Replace(plainDocsWorkflow, "on: pull_request", "on: [pull_request, merge_group]", 1))
			publishDefaultBranch(t, f)
		})
	})
	t.Run("take the check off on GitHub", func(t *testing.T) {
		f, stub := eligibleRemoteFixture(t), queuedForge(appRuleset())
		sayThenFollow(t, f, stub, "codecov/project (required from the GitHub App 254", func() {
			stub.rulesets[1] = liveMainRuleset("Unit Tests", "Docs Check")
		})
	})
	for label, app := range map[string]string{"answer for the check": "", "answer for the check, one app for all": "    status_checks_app: github-actions\n",
		"answer for the check, app of its own": "    status_checks_app: github-actions\n    status_contexts: [codecov/project]\n" + codecovApp} {
		t.Run(label, func(t *testing.T) { followForeignCheck(t, app) })
	}
	t.Run("merge the new workflow and fetch it", func(t *testing.T) {
		f, stub := eligibleRemoteFixture(t), plainForge(orgRepo(true))
		writeFixtureFile(t, f.dir, ".github/workflows/lint.yml", "on: [pull_request, merge_group]\njobs:\n  l:\n    name: Lint\n    runs-on: ubuntu-latest\n")
		contexts, err := forge.RequiredStatusContexts(t.Context(), f.dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := synthesizeRuleset(f.dir, "main", config.DefaultPolicy().BranchProtection, contexts); err != nil {
			t.Fatal(err)
		}
		sayThenFollow(t, f, stub, "Lint (no workflow on origin/main names it; merge its workflow into main and fetch it)", func() {
			publishDefaultBranch(t, f)
		})
		if queueOf(stub) == nil {
			t.Error("no queue after the merge")
		}
	})
}

func TestMergeQueueWayOuts_UnknownChecks(t *testing.T) {
	t.Run("answer for the check", func(t *testing.T) {
		f, stub := queueRemoteFixture(t, true), queuedForge(liveMainRuleset("Told"))
		writeFixtureFile(t, f.dir, ".github/workflows/told.yml", toldWorkflow)
		publishDefaultBranch(t, f)
		removeFixturePath(t, f, ".github/rulesets/main.json")
		sayThenFollow(t, f, stub, "Told is unknown (needs)", func() { declareQueue(t, f, "    status_contexts: [Told]\n") })
	})
	t.Run("fetch the default branch", func(t *testing.T) {
		f, stub := eligibleRemoteFixture(t), plainForge(orgRepo(true))
		if out, err := runFixtureGit(t, f.dir, f.gitEnv, "update-ref", "-d", "refs/remotes/origin/main"); err != nil {
			t.Fatal(err, out)
		}
		sayThenFollow(t, f, stub, "Unit Tests is unknown (unfetched); run 'git fetch origin main'", func() { publishDefaultBranch(t, f) })
		if queueOf(stub) == nil {
			t.Error("the queue stays off after the fetch")
		}
	})
}

func TestMergeQueueWayOuts_Facts(t *testing.T) {
	for label, tc := range map[string]struct {
		set  func(map[string]any)
		want string
		undo bool
	}{
		"squash setting": {func(r map[string]any) { r["squash_merge_commit_message"] = "BLANK" }, "set it to COMMIT_MESSAGES in the repository's settings on GitHub", true},
		"fork":           {func(r map[string]any) { r["fork"] = true }, "to give it a queue of its own, " + declareSentence, false},
		"private":        {func(r map[string]any) { r["visibility"] = "private" }, "where the plan of the organisation offers a queue, " + declareSentence, false},
	} {
		t.Run(label, func(t *testing.T) {
			repo := orgRepo(true)
			tc.set(repo)
			f, stub := eligibleRemoteFixture(t), plainForge(repo)
			sayThenFollow(t, f, stub, tc.want, func() {
				if tc.undo {
					stub.repo["squash_merge_commit_message"] = "COMMIT_MESSAGES"
					return
				}
				declareQueue(t, f, "")
			})
			if queueOf(stub) == nil {
				t.Error("no queue after the way out")
			}
		})
	}
}

func TestMergeQueueWayOuts_QueueTakenAway(t *testing.T) {
	stripped := func(s *forgeStub) { s.rulesets[2]["rules"] = []any{} }
	deleted := func(s *forgeStub) { delete(s.rulesets, 2) }
	for label, tc := range map[string]struct {
		take    func(*forgeStub)
		want    string
		declare bool
	}{
		"rule, delete ruleset and record": {stripped, "delete the ruleset and " + queueRecordPath, false},
		"rule, declare":                   {stripped, "took the merge_queue rule out of ruleset", true},
		"ruleset, delete the record":      {deleted, "so somebody deleted it, and praetor leaves it so; delete that file", false},
		"ruleset, declare":                {deleted, "so somebody deleted it", true},
	} {
		t.Run(label, func(t *testing.T) {
			f, stub := eligibleRemoteFixture(t), plainForge(orgRepo(true))
			runGuardedRemoteSync(t, f, stub)
			tc.take(stub)
			sayThenFollow(t, f, stub, tc.want, func() {
				if tc.declare {
					declareQueue(t, f, "")
					return
				}
				delete(stub.rulesets, 2)
				removeFixturePath(t, f, queueRecordPath)
			})
			if queue := queueOf(stub); queue == nil || len(ruleTypes(t, stub.storedRuleset(t, 2))) != 1 {
				t.Errorf("no queue after the way out: %v", queue)
			}
		})
	}
}

func TestMergeQueueWayOuts_SwitchedOffAndStray(t *testing.T) {
	for label, declare := range map[string]bool{"set it active": false, "declare it": true} {
		t.Run(label, func(t *testing.T) {
			f, stub := eligibleRemoteFixture(t), queuedForge(liveMainRuleset())
			stub.rulesets[2]["enforcement"] = "disabled"
			sayThenFollow(t, f, stub, "set the ruleset active on GitHub, or "+declareSentence, func() {
				if declare {
					declareQueue(t, f, "")
					return
				}
				stub.rulesets[2]["enforcement"] = "active"
			})
		})
	}
	for label, declare := range map[string]bool{"delete the stray ruleset": false, "declare the stray ruleset": true} {
		t.Run(label, func(t *testing.T) {
			repo := orgRepo(true)
			repo["visibility"] = "private"
			f, stub := eligibleRemoteFixture(t), queuedForge(liveMainRuleset())
			stub.repo = repo
			sayThenFollow(t, f, stub, "so delete it by hand, or "+declareSentence, func() {
				if declare {
					declareQueue(t, f, "")
					return
				}
				delete(stub.rulesets, 2)
			})
		})
	}
}

// GitHub refusing the queue: with merge_queue_off in place of the declaration, or beside none, the sync goes through.
func TestMergeQueueWayOuts_RefusedQueue(t *testing.T) {
	for label, declared := range map[string]bool{"on by default": false, "declared": true} {
		t.Run(label, func(t *testing.T) {
			f, stub := eligibleRemoteFixture(t), plainForge(orgRepo(true))
			if declared {
				declareQueue(t, f, "")
			}
			inner := stub.handler()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rulesets") {
					stubRespond(w, http.StatusUnprocessableEntity, map[string]any{"message": "Invalid rule 'merge_queue'"})
					return
				}
				inner(w, r)
			}))
			defer server.Close()
			sync := func() (string, error) {
				return runSyncCmd(t, "--config="+f.manifestPath, "--remote", "--token=ghp_x", "--endpoint="+server.URL)
			}
			_, err := sync()
			mustErrContain(t, err, "set overrides.branch_protection.merge_queue_off to the reason, in place of merge_queue where that is declared")
			manifest := strings.Replace(readFixtureFile(t, f.dir, ".standards.yaml"), "    merge_queue: true\n", "    merge_queue_off: no queue here\n", 1)
			if !declared {
				manifest = strings.Replace(manifest, "register:\n", "overrides:\n  branch_protection:\n    merge_queue_off: no queue here\nregister:\n", 1)
			}
			writeFixtureFile(t, f.dir, ".standards.yaml", manifest)
			removeFixturePath(t, f, ".github/rulesets/main.json")
			if out, err := sync(); err != nil {
				t.Fatalf("the way out failed: %v\n%s", err, out)
			}
		})
	}
}

// The audit's ways out: delete the queue the policy turns off, and declare the queue nothing turns on by default.
func TestMergeQueueWayOuts_Audit(t *testing.T) {
	off := config.DefaultPolicy()
	off.BranchProtection.MergeQueueOff = "no queue here"
	stub := &forgeStub{rulesets: liveQueueWith(t, "CI"), repo: orgRepo(true)}
	_, err := mergeAudit(t, queuedCI, stub, off)
	mustErrContain(t, err, "delete the queue ruleset on GitHub")
	delete(stub.rulesets, 2)
	if out, err := mergeAudit(t, queuedCI, stub, off); err != nil {
		t.Errorf("the way out failed: %v\n%s", err, out)
	}
	private := orgRepo(true)
	private["visibility"] = "private"
	stub = &forgeStub{rulesets: liveQueueWith(t, "CI"), repo: private}
	_, err = mergeAudit(t, queuedCI, stub, config.DefaultPolicy())
	mustErrContain(t, err, declareSentence)
	if out, err := mergeAudit(t, queuedCI, stub, declaredQueuePolicy()); err != nil {
		t.Errorf("the way out failed: %v\n%s", err, out)
	}
}

// The record follows the rule GitHub was read back with, before any later step: a later step that fails leaves it, so a
// queue somebody then deletes stays deleted.
func TestMergeQueueProof_RecordAfterReadBack(t *testing.T) {
	f, stub := eligibleRemoteFixture(t), plainForge(orgRepo(false))
	record := filepath.Join(f.dir, filepath.FromSlash(queueRecordPath))
	inner, before := stub.handler(), false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/rulesets") {
			_, err := os.Stat(record)
			before = err == nil
		}
		if r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/repos/acme/widgets") {
			stubRespond(w, http.StatusForbidden, map[string]any{"message": "Resource not accessible"})
			return
		}
		inner(w, r)
	}))
	defer server.Close()
	out, err := runSyncCmd(t, "--config="+f.manifestPath, "--remote", "--token=ghp_x", "--endpoint="+server.URL)
	mustErrContain(t, err, "allow auto-merge")
	if before {
		t.Errorf("the record was written before the rule:\n%s", out)
	}
	mustContain(t, readFixtureFile(t, f.dir, queueRecordPath), `"repository": "acme/widgets"`)
	delete(stub.rulesets, 2)
	stub.repo["allow_auto_merge"] = true
	out, _, _ = runGuardedRemoteSync(t, f, stub)
	mustContain(t, out, "so somebody deleted it")
	if queueOf(stub) != nil {
		t.Error("the deleted queue was written again")
	}
}

// A queue praetor wrote that this sync does not write, because a check is unknown, is recorded all the same: deleted
// later, it stays deleted.
func TestMergeQueueProof_RecordsAQueueItDoesNotWrite(t *testing.T) {
	f, stub := eligibleRemoteFixture(t), queuedForge(liveMainRuleset())
	writeFixtureFile(t, f.dir, ".github/workflows/ci.yml", "concurrency: ci\n"+queuedUnitWorkflow)
	publishDefaultBranch(t, f)
	out, _, _ := runGuardedRemoteSync(t, f, stub)
	mustContain(t, out, "Unit Tests is unknown (concurrency)", "[INFO] Recording the merge queue in "+queueRecordPath)
	delete(stub.rulesets, 2)
	out, _, _ = runGuardedRemoteSync(t, f, stub)
	mustContain(t, out, "so somebody deleted it")
}
