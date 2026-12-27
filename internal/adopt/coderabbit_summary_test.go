// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"strings"
	"testing"
)

// TestCodeRabbitSummaryPlacement preserves explicit choices and supplies only absent defaults.
func TestCodeRabbitSummaryPlacement(t *testing.T) {
	const key = "high_level_summary_in_walkthrough"
	const start = "inheritance: true\nreviews:\n  finishing_touches: {autofix: {enabled: false}}\n"
	for _, choice := range []string{"", "true", "false", "!!bool true", "!!bool false"} {
		initial, want := start, "  "+key+": true"
		if choice != "" {
			want = "  " + key + ": " + choice + " # user choice"
			initial += want + "\n"
		}
		got, err := mergeCodeRabbit(t.Context(), []byte(initial))
		if err != nil || !strings.HasPrefix(string(got), initial) || !strings.Contains(string(got), "\n"+want+"\n") || strings.Count(string(got), key) != 1 {
			t.Fatalf("summary placement %q: %s, %v", choice, got, err)
		}
		again, err := mergeCodeRabbit(t.Context(), got)
		if err != nil || string(again) != string(got) {
			t.Fatalf("summary placement changed on readoption: %s, %v", again, err)
		}
	}
}

// TestCodeRabbitInvalidSummaryPlacement refuses non-boolean choices instead of overwriting them.
func TestCodeRabbitInvalidSummaryPlacement(t *testing.T) {
	const key = "high_level_summary_in_walkthrough"
	const start = "reviews:\n"
	for _, invalid := range []string{"'false'", "null", "[]", "{}", "!!bool garbage", "!!bool 0"} {
		if _, err := mergeCodeRabbit(t.Context(), []byte(start+"  "+key+": "+invalid+"\n")); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("expected a summary placement error for %q, got %v", invalid, err)
		}
	}
}
