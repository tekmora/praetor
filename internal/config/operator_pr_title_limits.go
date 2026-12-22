// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

// MaxPRTitleLimits bounds each layer and the merged repository title limits.
const MaxPRTitleLimits = 64

// PRTitleLimit caps explicit pull request titles in Unicode code points for Repo.
type PRTitleLimit struct {
	Repo string `json:"repo"`
	Max  int    `json:"max"`
}

// decodePRTitleLimit requires a repository string and integer max, refusing unknown keys.
func decodePRTitleLimit(node *yaml.Node, path string) (PRTitleLimit, error) {
	if node.Kind != yaml.MappingNode {
		return PRTitleLimit{}, fmt.Errorf("%s entry must be a mapping", path)
	}
	if err := requireKnownKeys(node, path, []string{"repo", "max"}); err != nil {
		return PRTitleLimit{}, err
	}
	repoNode, maxNode := policyMember(node, "repo"), policyMember(node, "max")
	if repoNode == nil || maxNode == nil {
		return PRTitleLimit{}, fmt.Errorf("%s entry requires repo and max", path)
	}
	repo, err := stringScalar(repoNode, path+".repo")
	if err != nil {
		return PRTitleLimit{}, err
	}
	maxText, err := intScalar(maxNode, path+".max")
	if err != nil {
		return PRTitleLimit{}, err
	}
	maximum, err := strconv.Atoi(maxText)
	if err != nil {
		return PRTitleLimit{}, fmt.Errorf("%s.max: %w", path, err)
	}
	return PRTitleLimit{Repo: repo, Max: maximum}, nil
}

// prTitleLimitsSetting validates decoded and programmatically supplied operator records.
func prTitleLimitsSetting(_ string, setting OperatorSetting) error {
	return ValidatePRTitleLimits(setting.PRTitleLimits)
}

// ValidatePRTitleLimits refuses malformed repositories, duplicate keys and invalid bounds.
func ValidatePRTitleLimits(limits []PRTitleLimit) error {
	if len(limits) > MaxPRTitleLimits {
		return fmt.Errorf("forge.pr_title_limits exceeds %d entries", MaxPRTitleLimits)
	}
	seen := make(map[string]bool, len(limits))
	for i := 0; i < len(limits) && i < MaxPRTitleLimits; i++ {
		limit := limits[i]
		if _, _, err := util.SplitGitHubRepository(limit.Repo); err != nil {
			return fmt.Errorf("forge.pr_title_limits repo: %w", err)
		}
		if limit.Max < 20 || limit.Max > 256 {
			return fmt.Errorf("forge.pr_title_limits max must be an integer from 20 to 256, got %d", limit.Max)
		}
		key := strings.ToLower(limit.Repo)
		if seen[key] {
			return fmt.Errorf("forge.pr_title_limits repeats repository %s", limit.Repo)
		}
		seen[key] = true
	}
	return nil
}
