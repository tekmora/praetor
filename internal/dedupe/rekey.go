package dedupe

import (
	"fmt"
	"regexp"
	"strings"
)

// maxRekeyLines bounds the manifest lines one rekey reads (HISS-02).
const maxRekeyLines = 200_000

// fingerprintLine matches one block-style exceptions entry fingerprint line of a manifest: indentation, the key
// (quoted or not), an optional !!str tag, the hex value with optional double or single quotes, and an optional
// trailing comment.
var fingerprintLine = regexp.MustCompile(`^(\s*(?:-\s+)?["']?fingerprint["']?:\s*(?:!!str\s+)?["']?)([0-9A-Fa-f]{8,64})(["']?\s*(?:#.*)?)$`)

// blockFingerprintLine matches the content line of a fingerprint written as a block scalar (fingerprint: |- with the
// value on the next line): indentation and the hex value alone. It is read only on a line the YAML structure names as
// a fingerprint field.
var blockFingerprintLine = regexp.MustCompile(`^(\s*)([0-9A-Fa-f]{8,64})(\s*)$`)

// Rekey records one exceptions entry fingerprint moved from a group's prior hash to its current hash.
type Rekey struct {
	Line int    `json:"line"`
	From string `json:"from"`
	To   string `json:"to"`
}

// RekeyFingerprints rewrites every manifest fingerprint that names a foreign group by its prior, position-bound hash
// so it names the same group by its current hash, at the same length. fields holds the lines of the HISS-19
// fingerprint values (config.DedupeFingerprintLines): only those lines change, and one rekey cannot read as a
// block-style line (a flow-style entry) is refused by line rather than left stale without a word. A fingerprint that already names a current hash
// stays; one naming no group stays for the stale-entry check to report; one naming several prior hashes is refused,
// since the entry cannot tell which group it excused (order engine-dedupe-fingerprint-lines-20261219).
func RekeyFingerprints(manifest string, groups []DuplicateGroup, fields map[int]bool) (string, []Rekey, error) {
	lines := strings.Split(manifest, "\n")
	if len(lines) > maxRekeyLines {
		return "", nil, fmt.Errorf("dedupe rekey: manifest has %d lines, over the %d bound", len(lines), maxRekeyLines)
	}
	var moved []Rekey
	reached := make(map[int]bool, len(fields))
	yamlLine := 1 // the line the YAML parser gives lines[i]
	for i := 0; i < len(lines); i++ {
		line := yamlLine
		yamlLine += 1 + yamlBreaks(lines[i])
		if !fields[line] {
			continue
		}
		reached[line] = true
		parts := fingerprintLine.FindStringSubmatch(lines[i])
		if parts == nil {
			parts = blockFingerprintLine.FindStringSubmatch(lines[i])
		}
		if parts == nil {
			return "", nil, fmt.Errorf("dedupe rekey: line %d: a fingerprint not written as one block-style line; write the entry in block style first", i+1)
		}
		to, err := rekeyTarget(strings.ToLower(parts[2]), groups)
		if err != nil {
			return "", nil, fmt.Errorf("dedupe rekey: line %d: %w", i+1, err)
		}
		if to == "" {
			continue
		}
		lines[i] = parts[1] + to + parts[3]
		moved = append(moved, Rekey{Line: i + 1, From: parts[2], To: to})
	}
	if line := unreachedField(fields, reached); line > 0 {
		return "", nil, fmt.Errorf("dedupe rekey: YAML line %d: a fingerprint that does not start a line of the file; write the entry in block style, one field per line, first", line)
	}
	return strings.Join(lines, "\n"), moved, nil
}

// unreachedField is the lowest field line no LF-split line of the manifest starts on (a field after a line break the
// YAML parser sees inside a line), or 0 when rekey reached every field.
func unreachedField(fields, reached map[int]bool) int {
	lowest := 0
	for line := range fields {
		if fields[line] && !reached[line] && (lowest == 0 || line < lowest) {
			lowest = line
		}
	}
	return lowest
}

// rekeyTarget returns the current hash prefix for a fingerprint naming exactly one group's prior hash, or "" when
// the fingerprint already names a current hash (checked over every group first) or names no prior hash. A
// fingerprint naming two groups' prior hashes is refused even when their current prefixes agree: the entry cannot
// tell which group it excused.
func rekeyTarget(fingerprint string, groups []DuplicateGroup) (string, error) {
	for i := 0; i < len(groups); i++ {
		if strings.HasPrefix(groups[i].Hash, fingerprint) {
			return "", nil
		}
	}
	matched := -1
	for i := 0; i < len(groups); i++ {
		if groups[i].PriorHash == "" || !strings.HasPrefix(groups[i].PriorHash, fingerprint) {
			continue
		}
		if matched >= 0 {
			return "", fmt.Errorf("fingerprint %s names more than one prior group hash; lengthen it from dedupe scan --json prior_hash first", fingerprint)
		}
		matched = i
	}
	if matched < 0 {
		return "", nil
	}
	return groups[matched].Hash[:len(fingerprint)], nil
}

// yamlBreaks counts the line breaks the YAML scanner sees inside one LF-split line: U+0085, U+2028, U+2029 and a
// carriage return that does not end the line (a CR before the LF is one CRLF break with it).
func yamlBreaks(line string) int {
	breaks := strings.Count(line, "\u0085") + strings.Count(line, "\u2028") + strings.Count(line, "\u2029")
	breaks += strings.Count(strings.TrimSuffix(line, "\r"), "\r")
	return breaks
}
