package config

import (
	"context"
	"fmt"

	"go.yaml.in/yaml/v3"
)

// DedupeFingerprintLines returns the 1-based line of the fingerprint value of every HISS-19 entry of the manifest's
// exceptions list, read through the YAML structure: text that only looks like a fingerprint (inside a block scalar
// reason, a comment or another rule's entry) is never one of them. dedupe rekey rewrites these lines and no other.
func DedupeFingerprintLines(ctx context.Context, data []byte) (map[int]bool, error) {
	root, err := decodePolicyDocument(ctx, data)
	if err != nil {
		return nil, fmt.Errorf("decode manifest YAML: %w", err)
	}
	lines := map[int]bool{}
	entries := policyMember(root, "exceptions")
	if entries == nil {
		return lines, nil
	}
	if entries.Kind != yaml.SequenceNode || len(entries.Content) > MaxExceptions {
		return nil, fmt.Errorf("exceptions must be a sequence of at most %d entries", MaxExceptions)
	}
	for i := 0; i < len(entries.Content) && i < MaxExceptions; i++ {
		rule, value := policyMember(entries.Content[i], "rule"), policyMember(entries.Content[i], "fingerprint")
		if rule != nil && rule.Value == ExceptionRuleDedupe && value != nil && value.Kind == yaml.ScalarNode {
			lines[value.Line] = true
		}
	}
	return lines, nil
}
