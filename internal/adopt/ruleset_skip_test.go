// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
)

// TestRulesetSkipLine: a line exists only for a call left unread, and only that line reads as a ruleset not checked in full.
func TestRulesetSkipLine(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, ".github", "workflows", "ci.yml"), "on: pull_request\njobs:\n  lint:\n    name: Licence\n    uses: "+
		forge.PluranoHoristesLicenceAction+"@1111222233334444555566667777888899990000\n")
	policy := config.DefaultPolicy().BranchProtection
	data, err := forge.RenderRepositoryRuleset("main", policy, []string{"Licence / REUSE lint"})
	if err != nil {
		t.Fatal(err)
	}
	unread := forge.NewUnreadCalls(data)
	var none *forge.UnreadCalls
	for name, collector := range map[string]*forge.UnreadCalls{"no collector": none, "nothing unread yet": unread} {
		if line := RulesetSkipLine(collector); line != "" || RulesetSkipped(line) {
			t.Errorf("%s: %q", name, line)
		}
	}
	ctx := forge.WithOfflineWorkflowAudit(context.Background(), "--offline")
	if _, err := forge.RequiredStatusContexts(ctx, root, forge.WithUnreadCalls(unread)); err != nil {
		t.Fatal(err)
	}
	line := RulesetSkipLine(unread)
	if !RulesetSkipped(line) || !strings.Contains(line, rulesetFile) || !strings.Contains(line, `"Licence / REUSE lint"`) {
		t.Fatalf("line %q", line)
	}
	requireUnverifiedLine(t, line)
	if RulesetSkipped("[SKIP] rust-msrv: no Cargo.toml found.") || RulesetSkipped("[PASS] Branch protection & merge ruleset "+rulesetFile+" verified.") {
		t.Fatal("another line reads as a ruleset not checked in full")
	}
}

// TestRulesetSkipLine_UnreviewedCallBesideAComparedRuleset: a call at a commit nobody reviewed, in a workflow the merge queue leaves out and with no
// check in the ruleset, has the only line.
func TestRulesetSkipLine_UnreviewedCallBesideAComparedRuleset(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, ".github", "workflows", "ci.yml"), "on: pull_request\njobs:\n  lint:\n    name: Licence\n    uses: "+
		forge.PluranoHoristesLicenceAction+"@1111222233334444555566667777888899990000\n")
	unread := forge.NewUnreadCalls([]byte(`{"rules":[]}`))
	ctx := forge.WithOfflineWorkflowAudit(context.Background(), "--offline")
	if _, err := forge.MergeQueueFindings(ctx, root, nil, forge.WithUnreadCalls(unread)); err != nil {
		t.Fatal(err)
	}
	line := RulesetSkipLine(unread)
	if !RulesetSkipped(line) || strings.Contains(line, "\n") || !strings.Contains(line, `commit not verified, needs token: job "lint" calls `) {
		t.Fatalf("line %q", line)
	}
}

// requireUnverifiedLine fails unless a second line of line, a ruleset skip line too, names the call at a commit nobody reviewed.
func requireUnverifiedLine(t *testing.T, line string) {
	t.Helper()
	_, second, two := strings.Cut(line, "\n")
	if !two || !RulesetSkipped(second) || !strings.Contains(second, `commit not verified, needs token: job "lint" calls `) {
		t.Fatalf("the commit nobody reviewed has no line of its own: %q", line)
	}
}
