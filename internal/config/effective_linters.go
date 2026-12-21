// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
)

// DeclaredLinter names one linter and the profile or facet that declared it.
type DeclaredLinter struct {
	Name   string
	Source string
	// Equivalents can satisfy this declaration. Name remains the exception key.
	Equivalents []LinterEquivalent
}

// LinterEquivalent names a program and the action input selecting the same scan mode.
type LinterEquivalent struct {
	Program, Mode, Action, ModeInput string
	// ExitCode is required on both the CLI flag and the action input.
	ExitCode string
}

type linterSource struct {
	kind, id string
}

// Each profile or facet defines alternatives for its own declarations.
var linterEquivalents = map[linterSource]map[string][]LinterEquivalent{
	{"profile", "gitops-infra"}: {
		"checkov": {{Program: "trivy", Mode: "config", Action: "aquasecurity/trivy-action", ModeInput: "scan-type", ExitCode: "1"}},
	},
}

// DeclaredLinters returns every linter declared by the profiles and facets retained in
// p.CatalogArtifacts, and where each was declared (e.g. `facet "security:high"` or `profile "framework"`).
// If no artifacts were retained but p.Policy.Linters is populated, each is reported with source "policy".
func (p *EffectivePolicy) DeclaredLinters(ctx context.Context) ([]DeclaredLinter, error) {
	if ctx == nil {
		return nil, errors.New("declared linters discovery requires a context")
	}
	if p == nil {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(p.CatalogArtifacts) == 0 {
		return defaultDeclaredLinters(p.Policy.Linters), nil
	}
	if len(p.CatalogArtifacts) > maxPolicyLayers {
		return nil, fmt.Errorf("policy retains more than %d catalog texts", maxPolicyLayers)
	}

	facetDir := path.Join(archetypeDirName, facetDirName)
	sources := make(map[string][]linterSource)

	for i := 0; i < len(p.CatalogArtifacts) && i < maxPolicyLayers; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		artifact := p.CatalogArtifacts[i]
		archetype, err := decodeArchetype(ctx, artifact.RelativePath, artifact.Content)
		if err != nil {
			return nil, err
		}
		source := artifactLinterSource(artifact.RelativePath, facetDir, archetype.ID)
		recordLinterSources(sources, archetype.Controls.Linters, source)
	}

	return formatDeclaredLinters(sources), nil
}

// artifactLinterSource distinguishes a facet from a profile with the same ID.
func artifactLinterSource(relPath, facetDir, id string) linterSource {
	kind := "profile"
	if path.Dir(relPath) == facetDir {
		kind = "facet"
	}
	return linterSource{kind, id}
}

// recordLinterSources counts repeated artifacts from the same source only once.
func recordLinterSources(sources map[string][]linterSource, linters []string, source linterSource) {
	for _, linter := range linters {
		if !slices.Contains(sources[linter], source) {
			sources[linter] = append(sources[linter], source)
		}
	}
}

// formatDeclaredLinters attaches alternatives only when one source owns the declaration.
func formatDeclaredLinters(sources map[string][]linterSource) []DeclaredLinter {
	result := make([]DeclaredLinter, 0, len(sources))
	for name, srcList := range sources {
		labels := make([]string, len(srcList))
		for i, source := range srcList {
			labels[i] = fmt.Sprintf("%s %q", source.kind, source.id)
		}
		linter := DeclaredLinter{Name: name, Source: strings.Join(labels, ", ")}
		// A second declaration may require the original tool explicitly.
		if len(srcList) == 1 {
			linter.Equivalents = slices.Clone(linterEquivalents[srcList[0]][name])
		}
		result = append(result, linter)
	}
	slices.SortFunc(result, func(a, b DeclaredLinter) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return result
}

func defaultDeclaredLinters(linters []string) []DeclaredLinter {
	if len(linters) == 0 {
		return nil
	}
	result := make([]DeclaredLinter, 0, len(linters))
	for _, name := range linters {
		result = append(result, DeclaredLinter{
			Name:   name,
			Source: "policy",
		})
	}
	slices.SortFunc(result, func(a, b DeclaredLinter) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return result
}
