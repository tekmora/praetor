// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cordanaLLM/praetor/internal/forge"
)

// formerHoristesCaller calls the shared licence gate at the former engine pin, a reviewed commit that the embedded definition serves.
const formerHoristesCaller = forge.PluranoHoristesLicenceAction + "@5a2700ef8898bc377f0f9d13d5c95abf54f0fa4c"

// withoutForgeToken leaves the audit without a token and fails the test on any forge request.
func withoutForgeToken(t *testing.T) {
	t.Helper()
	refuseLogin(t)
	resolveActionsToken = func(context.Context) (string, string) { return "", "" }
}

// TestAuditHoristesWithoutToken: without a forge token a call at the former pin, or at the commit the update bot raised the callers to, is compared by
// both gates like the pin it was or is: no [SKIP] line.
func TestAuditHoristesWithoutToken(t *testing.T) {
	withoutForgeToken(t)
	listed := func(root string) { listCallCheck(t, root) }
	for name, ref := range map[string]string{"former pin": formerHoristesCaller,
		"raised commit": forge.PluranoHoristesLicenceAction + "@e429c986e0a0b9db975894f63936cb8e72fc2eed"} {
		if out, err := rulesetGates(t, false, ref, listed); err != nil || strings.Contains(out, "[SKIP]") {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
}

// formerPinTree is a workflow that runs on pull requests only and calls the licence gate at the former pin, with the lines of with behind the call,
// beside one that a merge queue runs.
func formerPinTree(t *testing.T, with string) string {
	t.Helper()
	root := t.TempDir()
	writeFixtureFile(t, root, ".github/workflows/ci.yml", "on: pull_request\njobs:\n  lint:\n    name: Licence\n    uses: "+formerHoristesCaller+"\n"+with)
	writeFixtureFile(t, root, ".github/workflows/gate.yml", "on: [pull_request, merge_group]\njobs:\n  gate:\n    name: Gate\n    runs-on: x\n    steps: [{run: make}]\n")
	return root
}

// TestAuditHoristesFormerPinFindsChangedRoot: a root input changes the name of the check, so the former name left in the ruleset is drift, without a
// token as offline.
func TestAuditHoristesFormerPinFindsChangedRoot(t *testing.T) {
	withoutForgeToken(t)
	root := formerPinTree(t, "    with: {root: src}\n")
	for _, offline := range []bool{false, true} {
		// The checks are listed in the order the workflow files give them, so the name alone differs.
		_, err := rulesetGate(t, root, offline, offlinePolicy(), offlineCheck, "Gate")
		mustErrContain(t, err, "does not match the declared policy")
		if said, err := rulesetGate(t, root, offline, offlinePolicy(), offlineCheck+" (src)", "Gate"); err != nil || strings.Contains(said, "[SKIP]") {
			t.Errorf("offline %t, the renamed check: %v\n%s", offline, err, said)
		}
	}
}

// TestAuditHoristesFormerPinFindsDeclaredQueueCheck: a check the policy declares, of a workflow the merge queue leaves out, is a finding: no merge
// group reports it.
func TestAuditHoristesFormerPinFindsDeclaredQueueCheck(t *testing.T) {
	withoutForgeToken(t)
	root := formerPinTree(t, "")
	policy := offlinePolicy()
	policy.MergeQueue, policy.StatusContexts = true, []string{offlineCheck}
	for _, offline := range []bool{false, true} {
		_, err := rulesetGate(t, root, offline, policy, "Gate", offlineCheck)
		mustErrContain(t, err, "ci.yml: no merge_group trigger, so "+offlineCheck+" never")
	}
}

// TestAuditHoristesFormerPinAcceptsQueueOmission: a ruleset that requires no check of the workflow the merge queue leaves out passes.
func TestAuditHoristesFormerPinAcceptsQueueOmission(t *testing.T) {
	withoutForgeToken(t)
	root := formerPinTree(t, "")
	policy := offlinePolicy()
	policy.MergeQueue = true
	for _, offline := range []bool{false, true} {
		if said, err := rulesetGate(t, root, offline, policy, "Gate"); err != nil || strings.Contains(said, "[SKIP]") {
			t.Errorf("offline %t: %v\n%s", offline, err, said)
		}
	}
}

// TestAuditHoristesWithoutTokenRefusals: a call at a commit nobody reviewed is a finding of both gates as not verified, whether the ruleset lists its
// check or not; without a ruleset the audit refuses as before.
func TestAuditHoristesWithoutTokenRefusals(t *testing.T) {
	withoutForgeToken(t)
	removed := func(root string) {
		if err := os.Remove(filepath.Join(root, ".github", "rulesets", "main.json")); err != nil {
			t.Fatal(err)
		}
	}
	unread := "workflow ci.yml: job \"lint\" calls " + horistesCaller + ": \"no forge token"
	for name, tc := range map[string]struct {
		change  func(string)
		ruleset string
		named   int
	}{
		"check listed": {func(root string) { listCallCheck(t, root) }, "discover required status checks: " + unread, 2},
		"check absent": {func(string) {}, "discover required status checks: " + unread, 2},
		"no ruleset":   {removed, "is missing while policy requires", 1},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := rulesetGates(t, false, horistesCaller, tc.change)
			if err == nil || strings.Contains(out, "[SKIP]") {
				t.Fatalf("passed: %v\n%s", err, out)
			}
			mustErrContain(t, err, tc.ruleset)
			mustErrContain(t, err, "Discover hosted documentation context: "+unread)
			if got := strings.Count(err.Error(), "; commit not verified, needs token"); got != tc.named {
				t.Errorf("named unverified %d times, want %d: %v", got, tc.named, err)
			}
		})
	}
}

// TestAuditHoristesOfflineNamesCommitsNotReviewed: offline, both gates pass a call at a commit nobody reviewed and name it in a line of its own; a
// reviewed commit is compared and gets no line.
func TestAuditHoristesOfflineNamesCommitsNotReviewed(t *testing.T) {
	const named = "[SKIP] Branch protection ruleset .github/rulesets/main.json: commit not verified, needs token: job \"lint\" calls "
	listed := func(root string) { listCallCheck(t, root) }
	if out, err := offlineAudit(t, horistesCaller, listed); err != nil || strings.Count(out, named+horistesCaller) != 2 {
		t.Errorf("the commit nobody reviewed has no line of its own: %v\n%s", err, out)
	}
	if out, err := offlineAudit(t, formerHoristesCaller, listed); err != nil || strings.Contains(out, "[SKIP]") {
		t.Errorf("a reviewed commit: %v\n%s", err, out)
	}
}

// TestAuditHoristesTokenFindsChangedName: with a token the file is read at the unknown commit, so a renamed job is a finding as before, although the
// ruleset lists a check under the calling job.
func TestAuditHoristesTokenFindsChangedName(t *testing.T) {
	var reads, compares atomic.Int32
	renamed := horistesCase{status: "behind", file: strings.Replace(licenceJob, "REUSE lint", "New lint", 1)}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { renamed.serve(t, w, r, &reads, &compares) }))
	defer server.Close()
	pointLiveChecksAt(t, server.URL)
	out, err := rulesetGates(t, false, horistesCaller, func(root string) { listCallCheck(t, root) })
	mustErrContain(t, err, "does not match the declared policy")
	mustErrContain(t, err, "is not reconciled in the branch ruleset")
	if strings.Contains(out, "[SKIP]") || reads.Load() != 1 {
		t.Fatalf("read %d times:\n%s", reads.Load(), out)
	}
}
