// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"fmt"
	"strings"
	"testing"
)

// TestRefusedLabelSchema requires the same record grammar in both settings sources.
func TestRefusedLabelSchema(t *testing.T) {
	var entries []string
	for i := 0; i < 65; i++ {
		entries = append(entries, fmt.Sprintf("{name: tag%d, reason: policy}", i))
	}
	for _, tc := range [...]struct {
		name, value string
		valid       bool
	}{
		{"default", "[]", true},
		{"scoped", "[{name: hold, reason: freeze, repo: o/r}]", true},
		{"at bound", "[" + strings.Join(entries[:64], ",") + "]", true},
		{"over bound", "[" + strings.Join(entries, ",") + "]", false},
		{"empty name", "[{name: ' ', reason: required}]", false},
		{"no reason", "[{name: hold}]", false},
		{"shape", "[hold]", false},
		{"invalid repo", "[{name: hold, reason: policy, repo: owner}]", false},
		{"duplicate", "[{name: hold, reason: policy}, {name: HOLD, reason: other}]", false},
		{"bad field", "[{name: hold, reason: policy, typo: bad}]", false},
		{"wrong type", "[{name: 42, reason: policy}]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := "hooks: {refused_labels: " + tc.value + "}\n"
			_, operatorErr := loadOperatorDocs(t, doc, "")
			_, manifestErr := ParseManifest("fixture", []byte("version: 1\n"+doc))
			if (operatorErr == nil) != tc.valid || (manifestErr == nil) != tc.valid {
				t.Fatalf("valid=%v, operator=%v, manifest=%v", tc.valid, operatorErr, manifestErr)
			}
		})
	}
}

// TestRefusedLabelLayers checks keyed overrides, empty defaults and independent copies.
func TestRefusedLabelLayers(t *testing.T) {
	const fleet = "hooks: {refused_labels: [{name: Hold, reason: first, repo: Example/Widget}, {name: pause, reason: global}]}"
	if len(DefaultOperatorSettings().Forge.RefusedLabels) != 0 {
		t.Fatal("default refuses labels")
	}
	for _, tc := range [...]struct{ later, reason string }{
		{"[]", "first"},
		{"[{repo: example/widget, name: hold, reason: second}]", "second"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			policy, err := loadOperatorDocs(t, fleet, "hooks: {refused_labels: "+tc.later+"}")
			if err != nil {
				t.Fatal(err)
			}
			rules := policy.OperatorSettings().Forge.RefusedLabels
			if len(rules) != 2 || rules[0].Reason != tc.reason || rules[1].Name != "pause" {
				t.Fatalf("merged rules = %+v", rules)
			}
			original := OperatorSetting{Path: "hooks.refused_labels", RefusedLabels: rules}
			cloned := cloneSetting(original)
			cloned.RefusedLabels[0].Name = "changed"
			if sameSetting(original, cloned) || rules[0].Name == "changed" {
				t.Fatal("copy aliased or equality ignored labels")
			}
		})
	}
}

// TestRefusedLabelFold requires all equivalent spellings to merge at the original position.
func TestRefusedLabelFold(t *testing.T) {
	for _, pair := range [][2]string{{"Hold", "hold"}, {"Σ", "ς"}, {"σ", "ς"}, {"Σ", "σ"}} {
		t.Run(pair[0]+pair[1], func(t *testing.T) {
			const doc = "hooks: {refused_labels: [{name: %s, reason: %s}]}"
			policy, err := loadOperatorDocs(t, fmt.Sprintf(doc, pair[0], "old"), fmt.Sprintf(doc, pair[1], "new"))
			if err != nil {
				t.Fatal(err)
			}
			rules := policy.OperatorSettings().Forge.RefusedLabels
			if len(rules) != 1 || rules[0].Reason != "new" {
				t.Errorf("merged rules = %+v", rules)
			}
		})
	}
}
