package config

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// yamlLineReplacer normalizes every line break yaml.v3 counts as a new line (CRLF, lone CR,
// NEL U+0085, LS U+2028, PS U+2029) to LF so 1-based YAML node line numbers index the slice.
var yamlLineReplacer = strings.NewReplacer(
	"\r\n", "\n",
	"\r", "\n",
	"\u0085", "\n",
	"\u2028", "\n",
	"\u2029", "\n",
)

// maxFingerprintScanLines bounds the manifest YAML lines DedupeFingerprintLines scans (HISS-02).
const maxFingerprintScanLines = 200_000

// DedupeFingerprintLines returns the 1-based line of the fingerprint value of every HISS-19 entry of the manifest's
// exceptions list, read through the YAML structure: text that only looks like a fingerprint (inside a block scalar
// reason, a comment or another rule's entry) is never one of them. dedupe rekey rewrites these lines and no other.
func DedupeFingerprintLines(ctx context.Context, data []byte) (map[int]bool, error) {
	root, err := decodePolicyDocument(ctx, data)
	if err != nil {
		return nil, fmt.Errorf("decode manifest YAML: %w", err)
	}
	nodes, err := exceptionSequenceNodes(root)
	if err != nil || len(nodes) == 0 {
		return map[int]bool{}, err
	}
	yamlLines := strings.Split(yamlLineReplacer.Replace(string(data)), "\n")
	if len(yamlLines) > maxFingerprintScanLines {
		return nil, fmt.Errorf("manifest has %d YAML lines, over the %d bound", len(yamlLines), maxFingerprintScanLines)
	}
	lines := make(map[int]bool, len(nodes))
	bound := min(len(nodes), MaxExceptions)
	for i := 0; i < bound; i++ {
		line, lineErr := dedupeFingerprintLine(yamlLines, nodes[i])
		if lineErr != nil {
			return nil, lineErr
		}
		if line > 0 {
			lines[line] = true
		}
	}
	return lines, nil
}

// exceptionSequenceNodes extracts the bounded exceptions sequence from root, treating absent or null as empty.
func exceptionSequenceNodes(root *yaml.Node) ([]*yaml.Node, error) {
	entries := policyMember(root, "exceptions")
	if entries == nil {
		return nil, nil
	}
	if entries.Kind == yaml.ScalarNode && entries.Tag == "!!null" {
		return nil, nil
	}
	if entries.Kind != yaml.SequenceNode || len(entries.Content) > MaxExceptions {
		return nil, fmt.Errorf("exceptions must be a sequence of at most %d entries", MaxExceptions)
	}
	return entries.Content, nil
}

// dedupeFingerprintScalar returns entry's fingerprint scalar node when entry is a non-null HISS-19 rule entry.
func dedupeFingerprintScalar(entry *yaml.Node) *yaml.Node {
	rule, value := policyMember(entry, "rule"), policyMember(entry, "fingerprint")
	if rule == nil || rule.Value != ExceptionRuleDedupe {
		return nil
	}
	if value == nil || value.Kind != yaml.ScalarNode || value.Tag == "!!null" {
		return nil
	}
	return value
}

// dedupeFingerprintLine returns the 1-based YAML content line of entry's fingerprint value when entry is a HISS-19
// entry with a set scalar one, else 0: an empty or null fingerprint (allowed for Go clone entries) names no group.
func dedupeFingerprintLine(yamlLines []string, entry *yaml.Node) (int, error) {
	value := dedupeFingerprintScalar(entry)
	if value == nil {
		return 0, nil
	}
	trimmed := strings.TrimSpace(value.Value)
	if trimmed == "" {
		return 0, nil
	}
	if strings.ContainsAny(trimmed, " \t\r\n\u0085\u2028\u2029") {
		return 0, fmt.Errorf("line %d: HISS-19 fingerprint spans multiple lines or tokens", value.Line)
	}
	if value.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 && strings.ContainsAny(trimmed, `"'#`) {
		return 0, fmt.Errorf("line %d: block-scalar HISS-19 fingerprint holds quote or comment delimiter", value.Line)
	}
	return scalarContentLine(yamlLines, value)
}

// scalarContentLine derives the 1-based YAML content line from the manifest text: starting at the node's line and
// column, it skips any YAML tag token and block-scalar indicator line, then takes the first non-blank line.
func scalarContentLine(yamlLines []string, value *yaml.Node) (int, error) {
	line, rest, ok := lineTailAtColumn(yamlLines, value.Line, value.Column)
	if !ok {
		return 0, fmt.Errorf("line %d: fingerprint column %d out of range", value.Line, value.Column)
	}
	line, rest, ok = nextYAMLToken(yamlLines, line, rest)
	if !ok {
		return 0, fmt.Errorf("line %d: fingerprint value missing", value.Line)
	}
	if strings.HasPrefix(rest, "!") {
		line, rest, ok = nextYAMLToken(yamlLines, line, trimYAMLTagToken(rest))
		if !ok {
			return 0, fmt.Errorf("line %d: tagged fingerprint value missing", value.Line)
		}
	}
	if value.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		if !strings.HasPrefix(rest, "|") && !strings.HasPrefix(rest, ">") {
			return 0, fmt.Errorf("line %d: expected block scalar indicator", line)
		}
		return firstNonBlankYAMLLine(yamlLines, line+1)
	}
	return line, nil
}

// lineTailAtColumn returns the suffix of 1-based line starting at 1-based rune column.
func lineTailAtColumn(yamlLines []string, line, column int) (int, string, bool) {
	if line < 1 || line > len(yamlLines) || column < 1 {
		return 0, "", false
	}
	text := yamlLines[line-1]
	offset := 0
	for col := 1; col < column && col <= len(text)+1; col++ {
		if offset >= len(text) {
			return 0, "", false
		}
		_, width := utf8.DecodeRuneInString(text[offset:])
		offset += width
	}
	return line, text[offset:], true
}

// trimYAMLTagToken drops a leading YAML tag token, which yaml.v3 always terminates at whitespace or line end.
func trimYAMLTagToken(rest string) string {
	if idx := strings.IndexAny(rest, " \t"); idx >= 0 {
		return rest[idx:]
	}
	return ""
}

// nextYAMLToken skips spaces, tabs, blank lines and comment lines from (line, rest) to the next YAML token.
func nextYAMLToken(yamlLines []string, line int, rest string) (int, string, bool) {
	trimmed := strings.TrimLeft(rest, " \t")
	if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
		return line, trimmed, true
	}
	for next := line + 1; next <= len(yamlLines) && next <= maxFingerprintScanLines; next++ {
		trimmed = strings.TrimLeft(yamlLines[next-1], " \t")
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			return next, trimmed, true
		}
	}
	return 0, "", false
}

// firstNonBlankYAMLLine returns the first 1-based line at or after start carrying non-whitespace content.
func firstNonBlankYAMLLine(yamlLines []string, start int) (int, error) {
	for line := start; line <= len(yamlLines) && line <= maxFingerprintScanLines; line++ {
		if strings.TrimSpace(yamlLines[line-1]) != "" {
			return line, nil
		}
	}
	return 0, fmt.Errorf("line %d: block scalar has no content line", start)
}
