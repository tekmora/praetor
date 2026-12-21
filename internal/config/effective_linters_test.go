// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"slices"
	"testing"
)

// TestDeclaredLinters_Equivalents pins alternatives to a single declaring profile.
func TestDeclaredLinters_Equivalents(t *testing.T) {
	profile := PolicyArtifact{RelativePath: ".config/archetypes/gitops-infra.yaml", Content: []byte("id: gitops-infra\nname: GitOps\nlinters: [checkov]\n")}
	facet := PolicyArtifact{RelativePath: ".config/archetypes/facets/security.yaml", Content: []byte("id: security\nname: Security\nlinters: [checkov]\n")}
	want := []LinterEquivalent{{Program: "trivy", Mode: "config", Action: "aquasecurity/trivy-action", ModeInput: "scan-type", ExitCode: "1"}}
	for _, tc := range []struct {
		name      string
		artifacts []PolicyArtifact
		want      []LinterEquivalent
	}{
		{"profile", []PolicyArtifact{profile}, want},
		{"facet", []PolicyArtifact{facet}, nil},
		{"second declaration", []PolicyArtifact{profile, facet}, nil},
		{"repeated source", []PolicyArtifact{profile, profile}, want},
		{"policy only", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := &EffectivePolicy{CatalogArtifacts: tc.artifacts}
			policy.Policy.Linters = []string{"checkov"}
			got, err := policy.DeclaredLinters(t.Context())
			if err != nil || len(got) != 1 || got[0].Name != "checkov" || !slices.Equal(got[0].Equivalents, tc.want) {
				t.Fatalf("DeclaredLinters = %+v, %v, want checkov with %+v", got, err, tc.want)
			}
		})
	}
}
