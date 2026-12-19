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
	// An absent or null list (exceptions: or exceptions: ~) holds no entry, as the manifest loader reads it.
	if entries == nil || entries.Kind == yaml.ScalarNode && entries.Tag == "!!null" {
		return lines, nil
	}
	if entries.Kind != yaml.SequenceNode || len(entries.Content) > MaxExceptions {
		return nil, fmt.Errorf("exceptions must be a sequence of at most %d entries", MaxExceptions)
	}
	for i := 0; i < len(entries.Content) && i < MaxExceptions; i++ {
		if line := dedupeFingerprintLine(entries.Content[i]); line > 0 {
			lines[line] = true
		}
	}
	return lines, nil
}

// dedupeFingerprintLine is the line of entry's fingerprint value when entry is a HISS-19 entry with a scalar one, else 0.
func dedupeFingerprintLine(entry *yaml.Node) int {
	rule, value := policyMember(entry, "rule"), policyMember(entry, "fingerprint")
	if rule == nil || rule.Value != ExceptionRuleDedupe || value == nil || value.Kind != yaml.ScalarNode {
		return 0
	}
	return value.Line
}
