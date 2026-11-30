// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/tools/secrets/rules"
)

// TestMakeSecretsEntries_AuditAndGateAgree proves praetorctl audit (config.Exception.Problem) and the emitted secrets
// gate (rules.CategoryExpiryProblem over the rendered entry, resolved as tools/secrets/gate/main.go does) give one
// verdict per entry, and that the rendered entry carries a category named only by the reason prefix (order
// engine-secrets-category-prefix-shared-20261130: the audit passed a prefix-only entry the gate then refused).
func TestMakeSecretsEntries_AuditAndGateAgree(t *testing.T) {
	today := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	base := config.Exception{Rule: config.ExceptionRuleSecrets, Path: "creds.py", Tool: "generic-api-key",
		Entered: "2026-11-30", Expires: "2026-12-05"}
	cases := []struct {
		name, category, reason, rendered string
		valid                            bool
	}{
		{"field category (positive)", "C", "field waiver", "C", true},
		{"reason prefix only (positive)", "", "category C: prefix-only waiver", "C", true},
		{"prefix at its interval end (boundary)", "", "category C. ten days", "C", true},
		{"prefix shorter than the expiry (negative)", "", "category B: three days only", "B", false},
		{"unknown prefix (negative)", "", "category E: fixture waiver", "", false},
		{"no category (negative)", "", "plain waiver", "", false},
	}
	for _, tc := range cases {
		entry := base
		entry.Category, entry.Reason = tc.category, tc.reason
		if tc.name == "prefix at its interval end (boundary)" {
			entry.Expires = "2026-12-10"
		}
		auditOK := entry.Problem(today) == ""
		rendered := makeSecretsEntries([]config.Exception{entry})
		if len(rendered) != 1 || rendered[0].Category != tc.rendered {
			t.Fatalf("%s: rendered entries %+v, want category %q", tc.name, rendered, tc.rendered)
		}
		gateOK := rules.CategoryExpiryProblem(rules.ResolveCategory(rendered[0].Category, rendered[0].Reason),
			rendered[0].Entered, rendered[0].Expires, today) == ""
		if auditOK != tc.valid || gateOK != tc.valid {
			t.Errorf("%s: audit ok %v, gate ok %v, want both %v (audit: %q)", tc.name, auditOK, gateOK, tc.valid, entry.Problem(today))
		}
	}
}
