// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// decodeRecords bounds a typed sequence before decoding any of its mappings.
func decodeRecords[T any](node *yaml.Node, path string, bound int, decode func(*yaml.Node, string) (T, error)) ([]T, error) {
	if node.Kind != yaml.SequenceNode || len(node.Content) > bound {
		return nil, fmt.Errorf("%s must be a list of at most %d records", path, bound)
	}
	records := make([]T, 0, len(node.Content))
	for i := 0; i < len(node.Content) && i < bound; i++ {
		record, err := decode(node.Content[i], path)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, nil
}

// mergeRecords preserves earlier records unless a later layer supplies the same key.
func (m *operatorMerge) mergeRecords(layer string, spec settingSpec, setting OperatorSetting) error {
	prior := m.values[setting.Path]
	if spec.kind == kindPRTitleLimits {
		setting.PRTitleLimits = overlayRecords(prior.PRTitleLimits, setting.PRTitleLimits, spec.maxItems, func(r PRTitleLimit) string { return strings.ToLower(r.Repo) })
	} else {
		setting.RefusedLabels = overlayRecords(prior.RefusedLabels, setting.RefusedLabels, spec.maxItems, RefusedLabel.key)
	}
	if err := spec.check(layer, setting); err != nil {
		return fmt.Errorf("merged %s: %w", setting.Path, err)
	}
	m.values[setting.Path] = cloneSetting(setting)
	m.contribute(setting.Path, layer)
	return nil
}

// overlayRecords keeps insertion order while replacing matching keys in place.
func overlayRecords[T any](base, updates []T, bound int, key func(T) string) []T {
	merged := slices.Clone(base)
	indices := make(map[string]int, len(merged))
	for i := 0; i < len(merged) && i < bound; i++ {
		indices[key(merged[i])] = i
	}
	for i := 0; i < len(updates) && i < bound; i++ {
		k := key(updates[i])
		if index, ok := indices[k]; ok {
			merged[index] = updates[i]
		} else {
			indices[k] = len(merged)
			merged = append(merged, updates[i])
		}
	}
	return merged
}
