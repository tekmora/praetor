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

// TestRulesetSkipLine: a line exists only for a call left unread, and only that line reads as a ruleset compared in part.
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
	if RulesetSkipped("[SKIP] rust-msrv: no Cargo.toml found.") || RulesetSkipped("[PASS] Branch protection & merge ruleset "+rulesetFile+" verified.") {
		t.Fatal("another line reads as a ruleset compared in part")
	}
}
