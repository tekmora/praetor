// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package ghworkflow

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// evalBase evaluates a "a || b != 'x' && 'y'" expression as GitHub does: || and && return an
// operand, && binds tighter, and an absent field is empty.
func evalBase(expression string, fields map[string]string) string {
	value := ""
	for _, alternative := range strings.Split(expression, " || ") {
		value = ""
		for _, term := range strings.Split(alternative, " && ") {
			left, right, compares := strings.Cut(term, " != ")
			switch {
			case compares && fields[left] == strings.Trim(right, "'"):
				value = ""
			case compares:
				value = "true"
			case strings.HasPrefix(term, "'"):
				value = strings.Trim(term, "'")
			default:
				value = fields[term]
			}
			if value == "" {
				break
			}
		}
		if value != "" {
			return value
		}
	}
	return value
}

// A gate that compares with a base commit gets the one of the pull request or of the merge group. When the
// event names none, it gets a word that is no revision; only a push leaves it empty.
func TestHostedGateBase_ByEvent(t *testing.T) {
	var env map[string]string
	if err := yaml.Unmarshal([]byte("          BASE: "+HostedGateBase+"\n"), &env); err != nil {
		t.Fatal(err)
	}
	expression, open := strings.CutPrefix(env["BASE"], "${{ ")
	expression, closed := strings.CutSuffix(expression, " }}")
	if !open || !closed || strings.Contains(expression, "\n") {
		t.Fatalf("no expression on one line: %q", env["BASE"])
	}
	for _, tc := range []struct {
		name   string
		fields map[string]string
		want   string
	}{
		{"pull request", map[string]string{"github.event_name": "pull_request", PullRequestBaseField: "aaa"}, "aaa"},
		{"merge group", map[string]string{"github.event_name": "merge_group", MergeGroupBaseField: "bbb"}, "bbb"},
		{"merge group without a base", map[string]string{"github.event_name": "merge_group"}, HostedGateNoBase},
		{"pull request without a base", map[string]string{"github.event_name": "pull_request"}, HostedGateNoBase},
		{"push", map[string]string{"github.event_name": "push", "github.event.before": "ccc"}, ""},
	} {
		if got := evalBase(expression, tc.fields); got != tc.want {
			t.Errorf("%s: base = %q, want %q from %s", tc.name, got, tc.want, expression)
		}
	}
	for _, line := range strings.Split(HostedGateBase, "\n") {
		if len(line) > 80 {
			t.Errorf("%d columns: %s", len(line), line)
		}
	}
}

// The word for a missing base is one git resolves to no commit. An empty one would read as a push.
func TestHostedGateNoBase_IsNoRevision(t *testing.T) {
	if HostedGateNoBase != "no-base-commit" {
		t.Fatalf("a missing base is %q", HostedGateNoBase)
	}
}
