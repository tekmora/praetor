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

// formerHoristesCaller calls the shared licence gate at the former engine pin, a reviewed commit the engine holds no mirror of.
const formerHoristesCaller = forge.PluranoHoristesLicenceAction + "@5a2700ef8898bc377f0f9d13d5c95abf54f0fa4c"

// withoutForgeToken leaves the audit without a token and fails the test on any forge request.
func withoutForgeToken(t *testing.T) {
	t.Helper()
	refuseLogin(t)
	resolveActionsToken = func(context.Context) (string, string) { return "", "" }
}

// TestAuditHoristesWithoutToken: a call at a reviewed commit passes both gates in a run without a forge token where the ruleset lists its check: the
// former pin with a [SKIP] line that names the call, the commit the update bot raised the callers to outright.
func TestAuditHoristesWithoutToken(t *testing.T) {
	withoutForgeToken(t)
	const skip = "[SKIP] Branch protection ruleset .github/rulesets/main.json: required checks not compared with the policy: [\"" + offlineCheck + "\"]"
	listed := func(root string) { listCallCheck(t, root) }
	out, err := rulesetGates(t, false, formerHoristesCaller, listed)
	if err != nil || strings.Count(out, skip) != 2 || strings.Count(out, "job \"lint\" calls "+formerHoristesCaller+": \"no forge token") != 2 ||
		strings.Contains(out, "commit not verified") {
		t.Errorf("former pin: blocked, or the gap has no name: %v\n%s", err, out)
	}
	out, err = rulesetGates(t, false, forge.PluranoHoristesLicenceAction+"@e429c986e0a0b9db975894f63936cb8e72fc2eed", listed)
	if err != nil || strings.Contains(out, "[SKIP]") {
		t.Errorf("the raised commit: %v\n%s", err, out)
	}
}

// TestAuditHoristesWithoutTokenRefusals: a call at a commit nobody reviewed is a finding of both gates although the ruleset lists its check; a reviewed
// one whose check the ruleset lacks, or without a ruleset, is refused too.
func TestAuditHoristesWithoutTokenRefusals(t *testing.T) {
	withoutForgeToken(t)
	removed := func(root string) {
		if err := os.Remove(filepath.Join(root, ".github", "rulesets", "main.json")); err != nil {
			t.Fatal(err)
		}
	}
	listed := func(root string) { listCallCheck(t, root) }
	unread := func(ref string) string { return "workflow ci.yml: job \"lint\" calls " + ref + ": \"no forge token" }
	for name, tc := range map[string]struct {
		ref      string
		change   func(string)
		ruleset  string
		verified bool
	}{
		"not reviewed, check listed": {horistesCaller, listed, "discover required status checks: " + unread(horistesCaller), false},
		"not reviewed, check absent": {horistesCaller, func(string) {}, "discover required status checks: " + unread(horistesCaller), false},
		"reviewed, check absent":     {formerHoristesCaller, func(string) {}, "discover required status checks: " + unread(formerHoristesCaller), true},
		"reviewed, no ruleset":       {formerHoristesCaller, removed, "is missing while policy requires", true},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := rulesetGates(t, false, tc.ref, tc.change)
			if err == nil || strings.Contains(out, "[SKIP]") {
				t.Fatalf("passed: %v\n%s", err, out)
			}
			mustErrContain(t, err, tc.ruleset)
			mustErrContain(t, err, "Discover hosted documentation context: "+unread(tc.ref))
			named := 2
			if tc.verified {
				named = 0
			}
			if got := strings.Count(err.Error(), "; commit not verified, needs token"); got != named {
				t.Errorf("named unverified %d times, want %d: %v", got, named, err)
			}
		})
	}
}

// TestAuditHoristesOfflineNamesCommitsNotReviewed: offline, both gates pass a call at a commit nobody reviewed and name it in a line of its own; a
// reviewed commit gets no such line.
func TestAuditHoristesOfflineNamesCommitsNotReviewed(t *testing.T) {
	const named = "[SKIP] Branch protection ruleset .github/rulesets/main.json: commit not verified, needs token: job \"lint\" calls "
	listed := func(root string) { listCallCheck(t, root) }
	if out, err := offlineAudit(t, horistesCaller, listed); err != nil || strings.Count(out, named+horistesCaller) != 2 {
		t.Errorf("the commit nobody reviewed has no line of its own: %v\n%s", err, out)
	}
	out, err := offlineAudit(t, formerHoristesCaller, listed)
	if err != nil || !strings.Contains(out, "[SKIP] Branch protection ruleset") || strings.Contains(out, "commit not verified") {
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
