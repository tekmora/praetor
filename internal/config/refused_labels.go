// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

// MaxRefusedLabels bounds both a single source and the merged operator list.
const MaxRefusedLabels = 64

// RepositoryHooks holds only the hook rules a repository manifest can add.
type RepositoryHooks struct {
	RefusedLabels []RefusedLabel `yaml:"refused_labels,omitempty"`
}

// RefusedLabel excludes one label from additions, optionally for a single repository.
type RefusedLabel struct {
	Name   string `yaml:"name" json:"name"`
	Reason string `yaml:"reason" json:"reason"`
	Repo   string `yaml:"repo,omitempty" json:"repo,omitzero"`
}

// key identifies the scope and name independently of display case.
func (r RefusedLabel) key() string { return FoldLabel(r.Repo + "\x00" + r.Name) }

// FoldLabel maps each Unicode simple-fold class to its smallest rune for merging and matching.
func FoldLabel(name string) string {
	return strings.Map(func(r rune) rune {
		for step := 0; step < unicode.MaxRune; step++ {
			next := unicode.SimpleFold(r)
			if next <= r {
				return next
			}
			r = next
		}
		return r
	}, name)
}

// UnmarshalYAML gives manifest records the same strict scalar checks as operator records.
func (r *RefusedLabel) UnmarshalYAML(node *yaml.Node) error {
	record, err := decodeRefusedLabel(node, "hooks.refused_labels")
	if err == nil {
		*r = record
	}
	return err
}

// decodeRefusedLabel rejects missing values, implicit number conversions and unknown fields.
func decodeRefusedLabel(node *yaml.Node, path string) (RefusedLabel, error) {
	var r RefusedLabel
	if err := requireKnownKeys(node, path, []string{"name", "reason", "repo"}); err != nil {
		return r, err
	}
	for _, field := range [...]struct {
		key  string
		dest *string
	}{{"name", &r.Name}, {"reason", &r.Reason}, {"repo", &r.Repo}} {
		value := policyMember(node, field.key)
		if value == nil && field.key == "repo" {
			continue
		}
		if value == nil {
			return r, fmt.Errorf("%s entry requires %s", path, field.key)
		}
		text, err := stringScalar(value, path+"."+field.key)
		if err != nil {
			return r, err
		}
		*field.dest = text
	}
	return r, nil
}

// validateManifestLabels applies the operator bounds to repository additions.
func validateManifestLabels(m *Manifest) error {
	if m.Hooks == nil {
		return nil
	}
	return validateRefusedLabels(m.Hooks.RefusedLabels)
}

// refusedLabelsSetting checks decoded, merged and programmatic operator records.
func refusedLabelsSetting(_ string, setting OperatorSetting) error {
	return validateRefusedLabels(setting.RefusedLabels)
}

// validateRefusedLabels keeps diagnostics single-line and rejects ambiguous policy keys.
func validateRefusedLabels(records []RefusedLabel) error {
	if len(records) > MaxRefusedLabels {
		return fmt.Errorf("hooks.refused_labels exceeds %d entries", MaxRefusedLabels)
	}
	seen := make(map[string]bool, len(records))
	for i := 0; i < len(records) && i < MaxRefusedLabels; i++ {
		r := records[i]
		if r.Repo != "" {
			if _, _, err := util.SplitGitHubRepository(r.Repo); err != nil {
				return fmt.Errorf("hooks.refused_labels[%d] invalid repo %q", i, r.Repo)
			}
		}
		if !validLabelText(r.Name) || !validLabelText(r.Reason) {
			return fmt.Errorf("hooks.refused_labels[%d] needs a literal name and reason", i)
		}
		if seen[r.key()] {
			return fmt.Errorf("hooks.refused_labels repeats %q for %q", r.Name, r.Repo)
		}
		seen[r.key()] = true
	}
	return nil
}

// validLabelText bounds the two values printed together in a denial.
func validLabelText(value string) bool {
	return value != "" && strings.TrimSpace(value) == value && util.LiteralString(value, 1024)
}
