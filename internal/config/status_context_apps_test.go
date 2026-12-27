// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// contextAppEntries spells count status_context_apps entries, each context at the length bound.
func contextAppEntries(count int) (string, StatusContextApps) {
	var text strings.Builder
	want := make(StatusContextApps, count)
	for i := 0; i < count; i++ {
		context := fmt.Sprintf("%03d", i) + strings.Repeat("界", MaxStatusContextCharacters-3)
		fmt.Fprintf(&text, "  %q: %d\n", context, i+1)
		want[context] = i + 1
	}
	return text.String(), want
}

// Positive: an App is a known slug or a plain positive number, block or flow style. Boundary: no
// entry, id 1, and the full bound of entries, each context at its length bound.
func TestStatusContextApps_PositiveAndBoundary(t *testing.T) {
	full, fullWant := contextAppEntries(MaxDeclaredStatusContexts)
	cases := []struct {
		name, value string
		want        StatusContextApps
	}{
		{"integration id", "\n  Secret scan: 123456\n", StatusContextApps{"Secret scan": 123456}},
		{"known slug", "\n  Secret scan: github-actions\n", StatusContextApps{"Secret scan": 15368}},
		{"slug and id", " {CI: github-actions, \"Leg (a, b)\": 7}\n", StatusContextApps{"CI": 15368, "Leg (a, b)": 7}},
		{"smallest id", "\n  CI: 1\n", StatusContextApps{"CI": 1}},
		{"no entry", " {}\n", StatusContextApps{}},
		{"every entry", "\n" + full, fullWant},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var policy BranchProtectionPolicy
			if err := yaml.Unmarshal([]byte("status_context_apps:"+tc.value), &policy); err != nil {
				t.Fatalf("valid entries rejected: %v", err)
			}
			if policy.StatusContextApps == nil || !maps.Equal(policy.StatusContextApps, tc.want) {
				t.Fatalf("entries = %v, want %v", policy.StatusContextApps, tc.want)
			}
		})
	}
}

// Negative: every other spelling is refused, naming the key, the context and the reason.
func TestStatusContextApps_Negative_NamedReasons(t *testing.T) {
	tooMany, _ := contextAppEntries(MaxDeclaredStatusContexts)
	cases := []struct {
		name, value string
		reasons     []string
	}{
		{"zero", " {CI: 0}", []string{`"CI"`, "positive"}},
		{"negative", " {CI: -1}", []string{`"CI"`, "positive"}},
		{"text number", ` {CI: "15368"}`, []string{`"CI"`, "without quotes"}},
		{"float", " {CI: 1.5}", []string{`"CI"`, "slug or a positive integration id"}},
		{"whole float", " {CI: 15368.0}", []string{`"CI"`, "slug or a positive integration id"}},
		{"hexadecimal", " {CI: 0x10}", []string{`"CI"`, "decimal"}},
		{"leading zero", " {CI: 017}", []string{`"CI"`, "decimal"}},
		{"grouped digits", " {CI: 15_368}", []string{`"CI"`, "decimal"}},
		{"past 64 bits", " {CI: 99999999999999999999}", []string{`"CI"`}},
		{"boolean", " {CI: true}", []string{`"CI"`, "slug or a positive integration id"}},
		{"null app", " {CI: }", []string{`"CI"`, "slug or a positive integration id"}},
		{"list app", " {CI: [1]}", []string{`"CI"`, "slug or a positive integration id"}},
		{"empty slug", ` {CI: ""}`, []string{`"CI"`, "empty"}},
		{"unknown slug", " {CI: other-app}", []string{`"CI"`, "github-actions", "the field id of GET apps/other-app"}},
		{"duplicate context", "\n  CI: 1\n  \"CI\": 1\n", []string{"duplicate", `"CI"`}},
		{"number context", " {42: 1}", []string{"entry 0", "string"}},
		{"merge key", " {<<: {CI: 1}}", []string{"entry 0", "string"}},
		{"empty context", ` {"": 1}`, []string{"empty"}},
		{"padded context", ` {" CI": 1}`, []string{"whitespace"}},
		{"control character", ` {"C\nI": 1}`, []string{"control"}},
		{"long context", ` {"` + strings.Repeat("x", 256) + `": 1}`, []string{"255 characters"}},
		{"one entry too many", "\n" + tooMany + "  last: 1\n", []string{"256 entries"}},
		{"null", " null", []string{"must map"}},
		{"text", " github-actions", []string{"must map"}},
		{"list", " [CI]", []string{"must map"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var policy BranchProtectionPolicy
			err := yaml.Unmarshal([]byte("status_context_apps:"+tc.value+"\n"), &policy)
			if err == nil {
				t.Fatalf("accepted as %v", policy.StatusContextApps)
			}
			for _, reason := range append(tc.reasons, "status_context_apps") {
				if !strings.Contains(err.Error(), reason) {
					t.Errorf("error lacks %q: %v", reason, err)
				}
			}
		})
	}
}

// The catalog declares no App for a check, an empty mapping included.
func TestStatusContextApps_Negative_RepositoryOnly(t *testing.T) {
	for _, value := range []string{"{}", "{CI: 7}"} {
		_, err := LoadEffectivePolicyContext(t.Context(), EffectiveOptions{
			Root: policyFixture(t, "branch_protection:\n  status_context_apps: "+value+"\n", "", ""),
		})
		if err == nil || !strings.Contains(err.Error(), "status_context_apps is a repository-only setting") {
			t.Fatalf("catalog declaration %s accepted or wrong reason: %v", value, err)
		}
	}
}

// The manifest reader takes the full bound of entries and refuses a wrong one, so no document
// bound before the section decoder cuts the list.
func TestStatusContextApps_ManifestReader(t *testing.T) {
	path := filepath.Join(t.TempDir(), ManifestFileName)
	load := func(entries string) (*Manifest, error) {
		text := "version: 1\nrepository: {owner: acme, name: widgets}\noverrides:\n  branch_protection:\n    status_context_apps:\n" + entries
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadManifest(path)
	}
	entries, want := contextAppEntries(MaxDeclaredStatusContexts)
	manifest, err := load(strings.ReplaceAll(entries, "  \"", "      \""))
	if err != nil || !maps.Equal(manifest.Overrides.BranchProtection.StatusContextApps, want) {
		t.Fatalf("the manifest reader lost entries: %v", err)
	}
	if _, err := load("      CI: 0\n"); err == nil || !strings.Contains(err.Error(), `status_context_apps context "CI"`) {
		t.Fatalf("the manifest reader accepted id 0 or names no context: %v", err)
	}
}

// Validate holds a policy a caller builds in Go to the bounds of the decoder.
func TestStatusContextApps_ValidateBuiltPolicy(t *testing.T) {
	excess := make(StatusContextApps, MaxDeclaredStatusContexts+1)
	for i := 0; i <= MaxDeclaredStatusContexts; i++ {
		excess[fmt.Sprint(i)] = 1
	}
	for reason, apps := range map[string]StatusContextApps{
		"must be positive": {"CI": 0}, "-4 must be positive": {"CI": -4}, "control": {"C\x00I": 1}, "256 entries": excess,
	} {
		err := BranchProtectionPolicy{StatusContextApps: apps}.Validate()
		if err == nil || !strings.Contains(err.Error(), "status_context_apps") || !strings.Contains(err.Error(), reason) {
			t.Errorf("want status_context_apps reason %q, got %v", reason, err)
		}
	}
	if err := (BranchProtectionPolicy{StatusContextApps: StatusContextApps{"CI": 1}}).Validate(); err != nil {
		t.Errorf("valid entry refused: %v", err)
	}
}

// The override reaches the policy as a copy, counts in Equal, and leaves the digest input of a
// repository that declares none as it was.
func TestStatusContextApps_CopiesEqualityAndDigest(t *testing.T) {
	input := StatusContextApps{"CI": 7}
	policy := DefaultPolicy()
	policy.ApplyOverrides(Overrides{BranchProtection: &BranchProtectionPolicy{StatusContextApps: input}})
	input["CI"] = 8
	if policy.BranchProtection.StatusContextApps["CI"] != 7 {
		t.Fatal("override lost, or the policy aliases it")
	}
	policy.ApplyOverrides(Overrides{BranchProtection: &BranchProtectionPolicy{MergeQueue: true}})
	if policy.BranchProtection.StatusContextApps["CI"] != 7 {
		t.Fatal("an override without the key dropped the declared one")
	}
	clone := clonePolicy(policy)
	if !policy.BranchProtection.Equal(clone.BranchProtection) {
		t.Fatal("a clone differs")
	}
	clone.BranchProtection.StatusContextApps["CI"] = 9
	if policy.BranchProtection.StatusContextApps["CI"] != 7 || policy.BranchProtection.Equal(clone.BranchProtection) {
		t.Fatal("the clone aliases the policy, or Equal ignores the entries")
	}
	for _, unset := range []BranchProtectionPolicy{{}, {StatusContextApps: StatusContextApps{}}} {
		encoded, err := json.Marshal(unset)
		if err != nil || strings.Contains(string(encoded), "StatusContextApps") {
			t.Fatalf("an unset key reaches the digest input: %s, %v", encoded, err)
		}
	}
}

// Positive: a context's own App wins, the default covers the rest. Negative: an unknown default
// slug resolves nothing. Boundary: nothing declared pins nothing.
func TestStatusCheckPins(t *testing.T) {
	own := StatusContextApps{"Secret scan": 7}
	cases := []struct {
		name                       string
		policy                     BranchProtectionPolicy
		declared                   bool
		scan, other                int
		describeScan, describeRest string
	}{
		{"own and default", BranchProtectionPolicy{StatusChecksApp: "github-actions", StatusContextApps: own}, true, 7, 15368, "7 (status_context_apps)", "15368 (github-actions)"},
		{"own alone", BranchProtectionPolicy{StatusContextApps: own}, true, 7, 0, "7 (status_context_apps)", "none"},
		{"default alone", BranchProtectionPolicy{StatusChecksApp: "github-actions"}, true, 15368, 15368, "15368 (github-actions)", "15368 (github-actions)"},
		{"none", BranchProtectionPolicy{}, false, 0, 0, "none", "none"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pins, err := tc.policy.StatusCheckPins()
			if err != nil || pins.Declared() != tc.declared {
				t.Fatalf("pins declared %t, want %t (%v)", pins.Declared(), tc.declared, err)
			}
			if scan, other := pins.IntegrationID("Secret scan"), pins.IntegrationID("CI"); scan != tc.scan || other != tc.other {
				t.Errorf("ids = %d, %d, want %d, %d", scan, other, tc.scan, tc.other)
			}
			if scan, rest := pins.Describe("Secret scan"), pins.Describe("CI"); scan != tc.describeScan || rest != tc.describeRest {
				t.Errorf("descriptions = %q, %q", scan, rest)
			}
		})
	}
	if _, err := (BranchProtectionPolicy{StatusChecksApp: "other", StatusContextApps: own}).StatusCheckPins(); err == nil {
		t.Error("an unknown default slug resolved")
	}
}

// Renamed binds the old name as the new one is declared and leaves its receiver alone; a new name
// without an entry changes nothing.
func TestStatusCheckPins_Renamed(t *testing.T) {
	pins, err := BranchProtectionPolicy{StatusChecksApp: "github-actions", StatusContextApps: StatusContextApps{"New": 7}}.StatusCheckPins()
	if err != nil {
		t.Fatal(err)
	}
	renamed := pins.Renamed("Old", "New")
	if renamed.IntegrationID("Old") != 7 || renamed.IntegrationID("New") != 7 || renamed.IntegrationID("CI") != 15368 {
		t.Errorf("renamed pins = %+v", renamed)
	}
	if pins.IntegrationID("Old") != 15368 {
		t.Error("Renamed changed its receiver")
	}
	if got := pins.Renamed("Old", "Unpinned").IntegrationID("Old"); got != 15368 {
		t.Errorf("a new name without an entry bound the old one to %d", got)
	}
}

func TestContextApps_UnrequiredAndWithout(t *testing.T) {
	policy := BranchProtectionPolicy{StatusContextApps: StatusContextApps{"b": 1, "a": 2, "c": 3}}
	if got := policy.UnrequiredContextApps([]string{"c", "other"}); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("unrequired = %q, want a and b in order", got)
	}
	if got := policy.UnrequiredContextApps([]string{"a", "b", "c"}); len(got) != 0 {
		t.Errorf("unrequired = %q, want none", got)
	}
	left := policy.WithoutContextApps([]string{"a", "absent"})
	if !maps.Equal(left.StatusContextApps, StatusContextApps{"b": 1, "c": 3}) || len(policy.StatusContextApps) != 3 {
		t.Errorf("without a = %v, receiver %v", left.StatusContextApps, policy.StatusContextApps)
	}
	if got := (BranchProtectionPolicy{}).WithoutContextApps([]string{"a"}); got.StatusContextApps != nil {
		t.Errorf("a policy without entries gained %v", got.StatusContextApps)
	}
}
