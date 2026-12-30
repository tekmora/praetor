// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/adopt"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	otherHoristesSHA = "1111222233334444555566667777888899990000"
	horistesCaller   = forge.PluranoHoristesLicenceAction + "@" + otherHoristesSHA
	licenceJob       = "on: workflow_call\njobs:\n  reuse:\n    name: REUSE lint\n"
)

type horistesCase struct {
	name, ref, status, file, refusal string
	checks                           []string
}

// TestAuditHoristes checks the committed ruleset against jobs at the caller's exact commit.
func TestAuditHoristes(t *testing.T) {
	standard := []string{"Licence / REUSE lint"}
	cases := []horistesCase{
		{"pin", forge.PluranoHoristesLicenceAction + "@" + forge.PluranoHoristesLicenceWorkflowSHA, "", "", "", standard},
		{"equal", horistesCaller, "identical", licenceJob, "", standard},
		{"step", horistesCaller, "behind", licenceJob + "    steps: [{run: changed}]\n", "", standard},
		{"rename", horistesCaller, "behind", strings.Replace(licenceJob, "REUSE lint", "New lint", 1), "", []string{"Licence / New lint"}},
		{"optional", horistesCaller, "behind", strings.Replace(licenceJob, "workflow_call", "{workflow_call: {inputs: {extra: {type: string, required: false}}}}", 1), "", standard},
		{"added", horistesCaller, "behind", licenceJob + "  second: {name: Required}\n", "", []string{"Licence / REUSE lint", "Licence / Required"}},
		{"diverged", horistesCaller, "diverged", "", "diverged", standard},
		{"ahead", horistesCaller, "ahead", "", "pin a commit from that branch", standard},
		{"invalid status", horistesCaller, "unexpected", "", "unexpected", standard},
		{"timeout", horistesCaller, "behind", "", "deadline exceeded", standard},
		{"read error", horistesCaller, "behind", "", "HTTP 500", standard},
		{"parse error", horistesCaller, "behind", "[", "parse reusable workflow", standard},
		{"missing trigger", horistesCaller, "behind", "on: push", "no workflow_call", standard},
		{"empty jobs", horistesCaller, "behind", "on: workflow_call\njobs: {}", "no jobs", standard},
		{"no token", horistesCaller, "", "", "no forge token", standard},
		{"unknown", "plurano/horistes/.github/workflows/unknown.yml@" + otherHoristesSHA, "", "", "unknown workflow", standard},
		{"tag", forge.PluranoHoristesLicenceAction + "@v1", "", "", "full commit SHA", standard},
		{"branch", forge.PluranoHoristesLicenceAction + "@main", "", "", "full commit SHA", standard},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { checkHoristesAudit(t, tc) })
	}
}

// checkHoristesAudit refuses any unexpected request, including a read before ancestry is established.
func checkHoristesAudit(t *testing.T, tc horistesCase) {
	t.Helper()
	var reads, compares atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { tc.serve(t, w, r, &reads, &compares) }))
	defer server.Close()
	oldEndpoint, oldResolver := actionsForgeEndpoint, resolveActionsToken
	t.Cleanup(func() { actionsForgeEndpoint, resolveActionsToken = oldEndpoint, oldResolver })
	actionsForgeEndpoint = server.URL
	resolveActionsToken = func(context.Context) (string, string) {
		if tc.name == "no token" {
			return "", ""
		}
		return "fixture", ""
	}
	ctx := workflowAuditContext(t.Context(), false)
	if tc.name == "timeout" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Second)
		defer cancel()
	}
	runHoristesAudit(t, ctx, tc)
	var wantCompare, wantRead int32
	if tc.status != "" {
		wantCompare = 1
	}
	if tc.status == "behind" || tc.status == "identical" {
		wantRead = 1
	}
	if compares.Load() != wantCompare || reads.Load() != wantRead {
		t.Errorf("compare/read = %d/%d, want %d/%d", compares.Load(), reads.Load(), wantCompare, wantRead)
	}
}

// runHoristesAudit creates an independent expected ruleset so a mirror substitution fails.
func runHoristesAudit(t *testing.T, ctx context.Context, tc horistesCase) {
	t.Helper()
	root := t.TempDir()
	policy := &config.ResolvedPolicy{BranchProtection: config.BranchProtectionPolicy{EnforceLinearHistory: true}}
	data, err := forge.RenderRepositoryRuleset("main", policy.BranchProtection, tc.checks)
	if err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, root, forge.RepositoryRulesetPath, string(data))
	writeFixtureFile(t, root, ".github/workflows/ci.yml", "on: pull_request\njobs:\n  lint:\n    name: Licence\n    uses: "+tc.ref+"\n")
	err = auditBranchProtection(ctx, &config.Manifest{}, root, policy)
	if tc.refusal != "" {
		mustErrContain(t, err, tc.refusal)
		mustErrContain(t, err, tc.ref)
		return
	}
	if err != nil {
		t.Fatal(err)
	}
}

// serve simulates only the repository metadata, comparison and exact pinned file reads.
func (tc horistesCase) serve(t *testing.T, w http.ResponseWriter, r *http.Request, reads, compares *atomic.Int32) {
	const base = "/repos/plurano/horistes"
	var reply string
	switch r.URL.Path {
	case base:
		reply = `{"default_branch":"main"}`
	case base + "/compare/main..." + otherHoristesSHA:
		compares.Add(1)
		reply = fmt.Sprintf(`{"status":%q}`, tc.status)
	case base + "/contents/.github/workflows/licence.yml":
		reads.Add(1)
		if compares.Load() == 0 {
			t.Error("read before ancestry check")
		}
		if r.URL.Query().Get("ref") != otherHoristesSHA {
			t.Errorf("wrong ref %q", r.URL.RawQuery)
		}
		if tc.name == "timeout" {
			<-r.Context().Done()
			return
		}
		if tc.file == "" {
			http.Error(w, "unavailable", http.StatusInternalServerError)
			return
		}
		reply = tc.file
	default:
		t.Errorf("unexpected request %q", r.URL.Path)
	}
	if tc.status == "" {
		t.Errorf("unexpected network read %q", r.URL.Path)
	}
	if _, err := w.Write([]byte(reply)); err != nil {
		t.Errorf("reply: %v", err)
	}
}

// offlineFixture is a repository with every documentation asset whose only foreign call is at ref.
func offlineFixture(t *testing.T, ref string) string {
	t.Helper()
	root := documentationAuditFixture(t)
	writeFixtureFile(t, root, ".github/workflows/ci.yml", "on: pull_request\njobs:\n  lint:\n    name: Licence\n    uses: "+ref+"\n")
	return root
}

// offlineAudit runs the ruleset gate and the documentation gate offline on offlineFixture after change.
func offlineAudit(t *testing.T, ref string, change func(root string)) (string, error) {
	t.Helper()
	return rulesetGates(t, true, ref, change)
}

// rulesetGates runs the ruleset gate and the documentation gate on offlineFixture after change.
func rulesetGates(t *testing.T, offline bool, ref string, change func(root string)) (string, error) {
	t.Helper()
	root := offlineFixture(t, ref)
	change(root)
	ctx := workflowAuditContext(t.Context(), offline)
	policy := &config.ResolvedPolicy{BranchProtection: config.DefaultPolicy().BranchProtection}
	policy.BranchProtection.EnforceLinearHistory = true
	return captureStdout(t, func() error {
		return errors.Join(auditBranchProtection(ctx, &config.Manifest{}, root, policy),
			docGate(ctx, &config.Manifest{Facets: []string{"docs:seo-portal"}}, root))
	})
}

// TestAuditHoristesOffline: the commit hook audits offline. A call the engine cannot expand leaves its own checks uncompared and names them;
// TestAuditHoristesOfflineRuleset changes every other part of the file.
func TestAuditHoristesOffline(t *testing.T) {
	const skip = "[SKIP] Branch protection ruleset .github/rulesets/main.json: required checks not compared with the policy: [\"" + offlineCheck + "\"]"
	nothing := func(string) {}
	out, err := offlineAudit(t, horistesCaller, func(root string) { listCallCheck(t, root) })
	if err != nil || strings.Count(out, skip) != 2 || strings.Count(out, "job \"lint\" calls "+horistesCaller+": ") != 2 || !strings.Contains(out, "rerun without --offline") {
		t.Fatalf("a commit is blocked, or the gap has no name: %v\n%s", err, out)
	}
	if out, err := offlineAudit(t, forge.PluranoHoristesLicenceAction+"@"+forge.PluranoHoristesLicenceWorkflowSHA, nothing); err == nil || strings.Contains(out, "[SKIP]") {
		t.Fatalf("a ruleset without the check of a known call passed: %v\n%s", err, out)
	}
	if out, err := offlineAudit(t, forge.PluranoHoristesLicenceAction+"@main", nothing); err == nil || strings.Contains(out, "[SKIP]") {
		t.Fatalf("a call at a branch passed offline: %v\n%s", err, out)
	}
	_, err = offlineAudit(t, horistesCaller, func(root string) {
		if err := os.Remove(filepath.Join(root, ".github", "rulesets", "main.json")); err != nil {
			t.Fatal(err)
		}
	})
	mustErrContain(t, err, "is missing while policy requires")
	// The comparison of the assets would name an edited workflow first, so the check behind the skip is asked alone.
	root := offlineFixture(t, horistesCaller)
	writeFixtureFile(t, root, adopt.DocumentationWorkflowFile, strings.Replace(adopt.DocumentationWorkflow(), "name: "+adopt.DocumentationStatusContext, "name: Other", 1))
	err = auditDocumentationHostedWiring(workflowAuditContext(t.Context(), true), &config.Manifest{}, config.DefaultPolicy().BranchProtection, root, false)
	mustErrContain(t, err, "does not report required context")
}

// listCallCheck writes the documentation fixture's ruleset with the check of the call added.
func listCallCheck(t *testing.T, root string) {
	t.Helper()
	data, err := forge.RenderRepositoryRuleset("main", config.DefaultPolicy().BranchProtection, []string{offlineCheck, adopt.DocumentationStatusContext})
	if err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, root, forge.RepositoryRulesetPath, string(data))
}

// TestAuditHoristesOfflineBehindAMergeQueue: offline, the queue check still runs. A call in a workflow the queue leaves out costs nothing
// but the line that names its commit while the ruleset requires none of its checks. One that nothing else declares or reports is refused, and one that a queued job of the same name
// or the policy accounts for passes with a [SKIP] line.
func TestAuditHoristesOfflineBehindAMergeQueue(t *testing.T) {
	root := t.TempDir()
	writeFixtureFile(t, root, ".github/workflows/ci.yml", horistesCall)
	writeFixtureFile(t, root, ".github/workflows/gate.yml", "on: [pull_request, merge_group]\njobs:\n  gate:\n    name: Gate\n    runs-on: x\n    steps: [{run: make}]\n")
	policy := offlinePolicy()
	policy.MergeQueue = true
	var said string
	audit := func(checks ...string) (err error) {
		said, err = rulesetGate(t, root, true, policy, checks...)
		return err
	}
	// Nobody reviewed the commit of the call, so one [SKIP] line names it, and no line says that a check was not compared.
	if err := audit("Gate"); err != nil || strings.Count(said, "[SKIP]") != 1 || !strings.Contains(said, `commit not verified, needs token: job "lint"`) ||
		strings.Contains(said, "not compared") {
		t.Fatalf("the queued check alone: %v, %q", err, said)
	}
	mustErrContain(t, audit("Gate", offlineCheck), "does not match the declared policy")

	skipped := func(name string, checks ...string) {
		t.Helper()
		if err := audit(checks...); err != nil || !strings.Contains(said, "[SKIP]") || !strings.Contains(said, `a merge group reports ["`+offlineCheck+`"]`) {
			t.Errorf("%s: %v, %q", name, err, said)
		}
	}
	queuedCall := strings.Replace(horistesCall, "on: pull_request", "on: [pull_request, merge_group]", 1)
	writeFixtureFile(t, root, ".github/workflows/queued.yml", queuedCall)
	skipped("a queued call not read under the same job name", "Gate", offlineCheck)
	if !strings.Contains(said, "required checks not compared with the policy") {
		t.Errorf("the queued call itself is not named: %q", said)
	}
	writeFixtureFile(t, root, ".github/workflows/queued.yml", queuedCall+"    if: vars.SKIP != 'true'\n")
	mustErrContain(t, audit("Gate", offlineCheck), "does not match the declared policy")
	policy.StatusContexts = []string{offlineCheck}
	skipped("a conditional queued call whose check the policy declares", "Gate", offlineCheck)

	// What the audit reads of a workflow the queue leaves out is a finding, unless a queued workflow reports the check too.
	writeFixtureFile(t, root, ".github/workflows/ci.yml", horistesCall+"  gate:\n    name: Gate\n    runs-on: x\n    steps: [{run: make}]\n")
	skipped("a read job whose check the queued job reports", "Gate", offlineCheck)
	writeFixtureFile(t, root, ".github/workflows/ci.yml", horistesCall+"  late:\n    name: Late\n    runs-on: x\n    steps: [{run: make}]\n")
	mustErrContain(t, audit("Gate", offlineCheck, "Late"), "ci.yml: no merge_group trigger, so Late never")
}

// rulesetGate writes the ruleset that policy renders for checks into root and runs the ruleset gate on it.
func rulesetGate(t *testing.T, root string, offline bool, policy config.BranchProtectionPolicy, checks ...string) (string, error) {
	t.Helper()
	data, err := forge.RenderRepositoryRuleset("main", policy, checks)
	if err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, root, forge.RepositoryRulesetPath, string(data))
	return captureStdout(t, func() error {
		return auditBranchProtection(workflowAuditContext(t.Context(), offline), &config.Manifest{}, root, &config.ResolvedPolicy{BranchProtection: policy})
	})
}

// offlineCheck is the required check of the call offlineFixture makes, as the ruleset file names it.
const offlineCheck = "Licence / REUSE lint"

// offlinePolicy asks for signatures and linear history, so both gates compare a ruleset with every rule.
func offlinePolicy() config.BranchProtectionPolicy {
	policy := config.DefaultPolicy().BranchProtection
	policy.EnforceLinearHistory, policy.RequireSignedCommits = true, true
	return policy
}

// writeCommittedRuleset writes the ruleset the offline policy renders for checks, after edit.
func writeCommittedRuleset(t *testing.T, root string, edit func(map[string]any), checks ...string) {
	t.Helper()
	data, err := forge.RenderRepositoryRuleset("main", offlinePolicy(), checks)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	edit(doc)
	if data, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, root, forge.RepositoryRulesetPath, string(data))
}

// offlineGates runs the ruleset gate and the documentation gate's ruleset comparison offline, each on its own.
func offlineGates(t *testing.T, root string) (map[string]string, map[string]error) {
	t.Helper()
	policy := offlinePolicy()
	gates := map[string]func(context.Context) error{
		"ruleset": func(ctx context.Context) error {
			return auditBranchProtection(ctx, &config.Manifest{}, root, &config.ResolvedPolicy{BranchProtection: policy})
		},
		"documentation": func(ctx context.Context) error {
			return auditDocumentationHostedWiring(ctx, &config.Manifest{}, policy, root, false)
		},
	}
	outs, errs := map[string]string{}, map[string]error{}
	for name, gate := range gates {
		ctx := workflowAuditContext(t.Context(), true)
		outs[name], errs[name] = captureStdout(t, func() error { return gate(ctx) })
	}
	return outs, errs
}

// ruleKind reports whether one entry of a ruleset's rules is of kind.
func ruleKind(entry any, kind string) bool {
	rule, ok := entry.(map[string]any)
	return ok && rule["type"] == kind
}

// dropRule removes the rule of kind from a ruleset document.
func dropRule(kind string) func(map[string]any) {
	return func(doc map[string]any) {
		if rules, ok := doc["rules"].([]any); ok {
			doc["rules"] = slices.DeleteFunc(rules, func(entry any) bool { return ruleKind(entry, kind) })
		}
	}
}

// statusParameters returns the parameters of the status rule of a ruleset document, nil without one.
func statusParameters(doc map[string]any) map[string]any {
	rules, ok := doc["rules"].([]any)
	if !ok {
		return nil
	}
	index := slices.IndexFunc(rules, func(entry any) bool { return ruleKind(entry, "required_status_checks") })
	if index < 0 {
		return nil
	}
	rule, isRule := rules[index].(map[string]any)
	if !isRule {
		return nil
	}
	parameters, isMap := rule["parameters"].(map[string]any)
	if !isMap {
		return nil
	}
	return parameters
}

// editChecks replaces the required status checks of a ruleset document with edit's result.
func editChecks(edit func([]any) []any) func(map[string]any) {
	return func(doc map[string]any) {
		parameters := statusParameters(doc)
		if checks, ok := parameters["required_status_checks"].([]any); ok {
			parameters["required_status_checks"] = edit(checks)
		}
	}
}

// dropCheck removes the required status check named context.
func dropCheck(context string) func(map[string]any) {
	return editChecks(func(checks []any) []any {
		return slices.DeleteFunc(checks, func(entry any) bool {
			check, ok := entry.(map[string]any)
			return ok && check["context"] == context
		})
	})
}

// addCheck requires one more status check.
func addCheck(context string) func(map[string]any) {
	return editChecks(func(checks []any) []any { return append(checks, map[string]any{"context": context}) })
}

// offlineRulesetEdits are changes of the committed ruleset that no called workflow is needed to see.
var offlineRulesetEdits = []struct {
	name string
	edit func(map[string]any)
}{
	{"disabled", func(doc map[string]any) { doc["enforcement"] = "disabled" }},
	{"signature rule gone", dropRule("required_signatures")},
	{"pull request rule gone", dropRule("pull_request")},
	{"status rule gone", dropRule("required_status_checks")},
	{"admin bypass added", func(doc map[string]any) {
		doc["bypass_actors"] = []any{map[string]any{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}}
	}},
	{"check of a local workflow gone", dropCheck(adopt.DocumentationStatusContext)},
	{"check of the call gone", dropCheck(offlineCheck)},
	{"check of no job added", addCheck("Licence/REUSE lint")},
}

// TestAuditHoristesOfflineRuleset: a call not read offline leaves only its own checks uncompared. Every other part of the ruleset file
// is still checked, by the ruleset gate and by the documentation gate alike.
func TestAuditHoristesOfflineRuleset(t *testing.T) {
	root := offlineFixture(t, horistesCaller)
	for _, edit := range offlineRulesetEdits {
		t.Run(edit.name, func(t *testing.T) {
			writeCommittedRuleset(t, root, edit.edit, offlineCheck, adopt.DocumentationStatusContext)
			requireBothRefuse(t, root)
		})
	}
	for name, text := range map[string]string{"empty object": "{}", "not JSON": "no json"} {
		t.Run(name, func(t *testing.T) {
			writeFixtureFile(t, root, forge.RepositoryRulesetPath, text)
			requireBothRefuse(t, root)
		})
	}
	for _, name := range []string{offlineCheck, "Licence / another name"} {
		writeCommittedRuleset(t, root, func(map[string]any) {}, name, adopt.DocumentationStatusContext)
		outs, errs := offlineGates(t, root)
		for gate, err := range errs {
			if err != nil || !strings.Contains(outs[gate], "[SKIP] Branch protection ruleset") || !strings.Contains(outs[gate], strconv.Quote(name)) {
				t.Errorf("%s gate, check %q of the call: %v\n%s", gate, name, err, outs[gate])
			}
		}
	}
}

// requireBothRefuse fails unless the ruleset gate and the documentation gate both refuse root's ruleset.
func requireBothRefuse(t *testing.T, root string) {
	t.Helper()
	outs, errs := offlineGates(t, root)
	for gate, err := range errs {
		if err == nil {
			t.Errorf("the %s gate passed it:\n%s", gate, outs[gate])
		}
	}
}

// refuseLogin makes every forge read through the audit login fail the test.
func refuseLogin(t *testing.T) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected forge request %q", r.URL.Path)
		http.Error(w, "refused", http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)
	pointLiveChecksAt(t, server.URL)
	resolveActionsToken = func(context.Context) (string, string) {
		t.Error("the CLI login was asked")
		return "", ""
	}
}

// horistesCall is a pull request workflow whose job calls the shared licence gate at another commit than the engine pin.
const horistesCall = "on: pull_request\njobs:\n  lint:\n    name: Licence\n    uses: " + horistesCaller + "\n"

// TestAuditOfflineAsksNoReader: audit --offline, as the commit hook runs it, asks the forge nothing about a called workflow and passes
// with the gap named.
func TestAuditOfflineAsksNoReader(t *testing.T) {
	t.Cleanup(func() { forge.UseWorkflowReader(nil) })
	f := newAuditFixture(t)
	writeFixtureFile(t, f.dir, ".github/workflows/ci.yml", horistesCall)
	data, err := forge.RenderRepositoryRuleset("main", config.DefaultPolicy().BranchProtection, []string{offlineCheck})
	if err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, f.dir, forge.RepositoryRulesetPath, string(data))
	gitCommitAll(t, f.dir, f.gitEnv, "call the shared licence gate")
	refuseLogin(t)
	out, err := f.audit(t, "--offline")
	if err != nil {
		t.Fatalf("audit --offline: %v\n%s", err, out)
	}
	mustContain(t, out, "[SKIP] Branch protection ruleset", "rerun without --offline")
}

// horistesForge serves the shared workflow repository beside the stub of the audited repository.
func horistesForge(t *testing.T, stub *forgeStub, reads, compares *atomic.Int32) *httptest.Server {
	t.Helper()
	tc := horistesCase{status: "behind", file: strings.Replace(licenceJob, "REUSE lint", "Pinned job", 1)}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/repos/plurano/") {
			tc.serve(t, w, r, reads, compares)
			return
		}
		stub.handler().ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return server
}

// TestRulesAuditRemoteReadsWithItsFlags: with --remote, --token and --endpoint open the workflow read too. Neither the environment nor
// the CLI login is asked, and without a token the refusal is that of the remote reader.
func TestRulesAuditRemoteReadsWithItsFlags(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")
	t.Cleanup(func() { forge.UseWorkflowReader(nil) })
	var reads, compares atomic.Int32
	live := liveRuleset(t, declaredProtection(false), []string{"CI", "Licence / Pinned job"}, "active")
	server := horistesForge(t, &forgeStub{rulesets: live}, &reads, &compares)
	f := rulesAuditForgeFixture(t)
	writeFixtureFile(t, f.dir, ".github/workflows/pinned.yml", horistesCall)
	refuseLogin(t)
	audit := func(args ...string) (string, error) {
		all := append([]string{"audit", "--root", f.dir, "--remote", "--endpoint=" + server.URL}, args...)
		return captureStdout(t, func() error { return dispatchCommandFrom(t.Context(), "rules", all) })
	}
	out, err := audit("--token=fixture")
	if err != nil || reads.Load() != 1 || compares.Load() != 1 {
		t.Fatalf("reads %d, comparisons %d: %v\n%s", reads.Load(), compares.Load(), err, out)
	}
	mustContain(t, out, "forge:required_checks asserted 2")
	out, err = audit()
	if err == nil || !strings.Contains(out+err.Error(), ErrRemoteTokenMissing.Error()) || reads.Load() != 1 {
		t.Fatalf("without a token: reads %d: %v\n%s", reads.Load(), err, out)
	}
}

// TestRemoteReaderChecksOrigin: a --remote command reads no called workflow for a checkout whose origin names another repository.
func TestRemoteReaderChecksOrigin(t *testing.T) {
	t.Cleanup(func() { forge.UseWorkflowReader(nil) })
	for _, name := range []string{"sync", "plan", "rules audit"} {
		t.Run(name, func(t *testing.T) { requireOriginCheckedFirst(t, name) })
	}
}

// requireOriginCheckedFirst runs name with --remote on a checkout of another repository that calls the shared licence gate.
func requireOriginCheckedFirst(t *testing.T, name string) {
	t.Helper()
	var reads, compares atomic.Int32
	server := horistesForge(t, &forgeStub{}, &reads, &compares)
	build := func() *auditFixture { return guardedRemoteFixture(t, "") }
	if name == "rules audit" {
		build = func() *auditFixture { return rulesAuditForgeFixture(t) }
	}
	f := build()
	writeFixtureFile(t, f.dir, ".github/workflows/ci.yml", horistesCall)
	if _, err := util.RunGit(t.Context(), f.dir, "remote", "set-url", "origin", "https://github.com/acme/other.git"); err != nil {
		t.Fatal(err)
	}
	remote := []string{"--remote", "--token=fixture", "--endpoint=" + server.URL}
	command, args := name, append([]string{"--config=" + f.manifestPath}, remote...)
	if name == "rules audit" {
		command, args = "rules", append([]string{"audit", "--root", f.dir}, remote...)
	}
	out, err := captureStdout(t, func() error { return dispatchCommandFrom(t.Context(), command, args) })
	if err == nil || !strings.Contains(out+err.Error(), "origin points at acme/other") {
		t.Fatalf("another repository's checkout: %v\n%s", err, out)
	}
	if reads.Load() != 0 || compares.Load() != 0 {
		t.Errorf("read before the origin check: reads %d, comparisons %d", reads.Load(), compares.Load())
	}
}

// TestDispatchGivesEveryCommandTheReader: a command needs no line of its own to read called workflows.
func TestDispatchGivesEveryCommandTheReader(t *testing.T) {
	forge.UseWorkflowReader(nil)
	t.Cleanup(func() { forge.UseWorkflowReader(nil) })
	root := t.TempDir()
	writeFixtureFile(t, root, ".github/workflows/ci.yml", "on: pull_request\njobs:\n  lint:\n    name: Licence\n    uses: "+horistesCaller+"\n")
	_, err := forge.RequiredStatusContexts(t.Context(), root)
	mustErrContain(t, err, "no reusable workflow reader configured")
	var reads, compares atomic.Int32
	tc := horistesCase{status: "behind", file: licenceJob}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { tc.serve(t, w, r, &reads, &compares) }))
	defer server.Close()
	pointLiveChecksAt(t, server.URL)
	if _, err := captureStdout(t, func() error { return dispatchCommandFrom(t.Context(), "version", nil) }); err != nil {
		t.Fatal(err)
	}
	if got, err := forge.RequiredStatusContexts(t.Context(), root); err != nil || !slices.Equal(got, []string{"Licence / REUSE lint"}) {
		t.Fatalf("contexts %q: %v", got, err)
	}
}

// TestWorkflowReaderCommands exercises entry points, including local and remote discovery in one sync. A command that computes the checks
// once reads the workflow once; the others read it again, always behind a comparison.
func TestWorkflowReaderCommands(t *testing.T) {
	t.Cleanup(func() { forge.UseWorkflowReader(nil) })
	for _, name := range []string{"sync", "sync --remote", "plan --remote", "adopt", "flavor apply", "rules audit"} {
		t.Run(name, func(t *testing.T) {
			stub := &forgeStub{}
			var reads, compares atomic.Int32
			tc := horistesCase{status: "behind", file: strings.Replace(licenceJob, "REUSE lint", "Pinned job", 1)}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/repos/plurano/") {
					tc.serve(t, w, r, &reads, &compares)
					return
				}
				stub.handler().ServeHTTP(w, r)
			}))
			defer server.Close()
			if !strings.HasSuffix(name, "--remote") {
				pointLiveChecksAt(t, server.URL)
			}
			runWorkflowCommand(t, name, server.URL, stub)
			once := strings.HasPrefix(name, "sync") || strings.HasPrefix(name, "plan")
			if reads.Load() == 0 || reads.Load() != compares.Load() || once && reads.Load() != 1 {
				t.Errorf("reads %d, comparisons %d", reads.Load(), compares.Load())
			}
		})
	}
}

// runWorkflowCommand checks the context independently of the engine mirror's job name.
func runWorkflowCommand(t *testing.T, name, endpoint string, stub *forgeStub) {
	t.Helper()
	const path = ".github/workflows/pinned.yml"
	const caller = "on: pull_request\njobs:\n  lint:\n    name: Licence\n    uses: " + horistesCaller + "\n"
	const check = "Licence / Pinned job"
	var out string
	var err error
	switch name {
	case "adopt":
		dir := gitRepoDir(t)
		writeFixtureFile(t, dir, path, caller)
		out, err = captureStdout(t, func() error {
			return dispatchCommandFrom(t.Context(), "adopt", []string{"--dry-run", "--record-baseline=false", "--profile=framework", "--path", dir})
		})
	case "flavor apply":
		dir := t.TempDir()
		writeFixtureFile(t, dir, path, caller)
		out, err = captureStdout(t, func() error {
			return dispatchCommandFrom(t.Context(), "flavor", []string{"apply", dir, "--flavor=go-service"})
		})
		if err == nil {
			requireRulesetCheck(t, name, readFixtureFile(t, dir, forge.RepositoryRulesetPath), check, true)
		}
	case "rules audit":
		f := rulesAuditForgeFixture(t)
		pointLiveChecksAt(t, endpoint) // the fixture points them at a stub of its own
		writeFixtureFile(t, f.dir, path, caller)
		out, err = captureStdout(t, func() error { return dispatchCommandFrom(t.Context(), "rules", []string{"audit", "--root", f.dir}) })
		mustContain(t, out, "forge:required_checks asserted 2")
	default:
		f := guardedRemoteFixture(t, "")
		writeFixtureFile(t, f.dir, ".github/workflows/ci.yml", caller)
		if err := synthesizeRuleset(f.dir, "main", config.DefaultPolicy().BranchProtection, []string{check}); err != nil {
			t.Fatal(err)
		}
		args := []string{"--config=" + f.manifestPath, "--remote", "--token=fixture", "--endpoint=" + endpoint}
		switch name {
		case "plan --remote":
			out, err = runPlanCmd(t, args...)
		case "sync --remote":
			out, err = runSyncCmd(t, args...)
			if err == nil {
				requireRulesetCheck(t, name, stub.storedRuleset(t, 1), check, true)
			}
		default:
			out, err = runSyncCmd(t, args[0])
		}
	}
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
