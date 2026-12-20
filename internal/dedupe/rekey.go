package dedupe

import (
	"fmt"
	"regexp"
	"strings"
)

// maxRekeyLines bounds the manifest lines one rekey reads (HISS-02).
const maxRekeyLines = 200_000

// fingerprintValueLines match one block-style fingerprint line (either key-and-value on one line or a standalone
// scalar content line below the key/tag/block indicator), enforcing balanced quotes and optional trailing comments.
var fingerprintValueLines = []*regexp.Regexp{
	regexp.MustCompile(`^([ \t]*(?:(?:-[ \t]+)?(?:fingerprint|"fingerprint"|'fingerprint'):[ \t]*)?(?:(?:!!str|!)[ \t]+)?")([0-9A-Fa-f]{8,64})("[ \t]*(?:#[^\r\n]*)?\r?)$`),
	regexp.MustCompile(`^([ \t]*(?:(?:-[ \t]+)?(?:fingerprint|"fingerprint"|'fingerprint'):[ \t]*)?(?:(?:!!str|!)[ \t]+)?')([0-9A-Fa-f]{8,64})('[ \t]*(?:#[^\r\n]*)?\r?)$`),
	regexp.MustCompile(`^([ \t]*(?:(?:-[ \t]+)?(?:fingerprint|"fingerprint"|'fingerprint'):[ \t]*)?(?:(?:!!str|!)[ \t]+)?)([0-9A-Fa-f]{8,64})((?:[ \t]+#[^\r\n]*|[ \t]*)\r?)$`),
}

// matchFingerprintLine matches one block-style fingerprint content line, returning prefix, hex and suffix submatches.
func matchFingerprintLine(line string) []string {
	for i := 0; i < len(fingerprintValueLines); i++ {
		if parts := fingerprintValueLines[i].FindStringSubmatch(line); parts != nil {
			return parts
		}
	}
	return nil
}

// Rekey records one exceptions entry fingerprint moved from a group's prior hash to its current hash.
type Rekey struct {
	Line int    `json:"line"`
	From string `json:"from"`
	To   string `json:"to"`
}

// RekeyFingerprints rewrites every manifest fingerprint that names a foreign group by its prior, position-bound hash
// so it names the same group by its current hash, at the same length. fields holds the lines of the HISS-19
// fingerprint values (config.DedupeFingerprintLines): only those lines change, and one rekey cannot read as a
// block-style line (a flow-style entry) is refused by line rather than left stale without a word. A fingerprint that
// already names a current hash without conflicting with another group's prior hash stays; one naming no group stays
// for the stale-entry check to report; one naming several prior hashes or both a prior group and a different current
// group is refused, since the entry cannot tell which group it excused (order engine-dedupe-fingerprint-lines-20261219).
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
		parts := matchFingerprintLine(lines[i])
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

// rekeyTarget returns the current hash prefix for a fingerprint naming one group's prior hash, or "" when the
// fingerprint names no prior hash or already matches that same group's current hash unambiguously. A fingerprint
// naming more than one prior hash, matching both a prior group and a different current group, or producing a
// replacement prefix that matches multiple current group hashes is refused.
func rekeyTarget(fingerprint string, groups []DuplicateGroup) (string, error) {
	fingerprint = strings.ToLower(fingerprint)
	matched, err := uniquePriorHashMatch(fingerprint, groups)
	if err != nil || matched < 0 {
		return "", err
	}
	if len(groups[matched].Hash) < len(fingerprint) {
		return "", fmt.Errorf("fingerprint %s exceeds current group hash %q", fingerprint, groups[matched].Hash)
	}
	if conflicting := conflictingCurrentHashes(fingerprint, groups[matched].Hash, groups); len(conflicting) > 0 {
		return "", fmt.Errorf("fingerprint %s has conflicting bindings: matches current group hash %s and prior group %s (current hash %s); lengthen it from dedupe scan --json first",
			fingerprint, strings.Join(conflicting, ", "), groups[matched].PriorHash, groups[matched].Hash)
	}
	target := strings.ToLower(groups[matched].Hash[:len(fingerprint)])
	if conflicts := matchingCurrentHashes(target, groups); len(conflicts) > 1 {
		return "", fmt.Errorf("replacement prefix %s for fingerprint %s matches multiple current group hashes (%s); lengthen the original fingerprint from dedupe scan --json prior_hash first",
			target, fingerprint, strings.Join(conflicts, ", "))
	}
	if target == fingerprint {
		return "", nil
	}
	return target, nil
}

// conflictingCurrentHashes returns every current group hash prefixed by prefix that differs from ownHash.
func conflictingCurrentHashes(prefix, ownHash string, groups []DuplicateGroup) []string {
	matches := matchingCurrentHashes(prefix, groups)
	var conflicts []string
	for i := 0; i < len(matches); i++ {
		if !strings.EqualFold(matches[i], ownHash) {
			conflicts = append(conflicts, matches[i])
		}
	}
	return conflicts
}

// matchingCurrentHashes returns every current group hash prefixed by prefix (case-insensitive).
func matchingCurrentHashes(prefix string, groups []DuplicateGroup) []string {
	var matches []string
	for i := 0; i < len(groups); i++ {
		if strings.HasPrefix(strings.ToLower(groups[i].Hash), prefix) {
			matches = append(matches, groups[i].Hash)
		}
	}
	return matches
}

// uniquePriorHashMatch returns the index of the single group whose PriorHash begins with fingerprint, or -1 when none does.
func uniquePriorHashMatch(fingerprint string, groups []DuplicateGroup) (int, error) {
	matched := -1
	for i := 0; i < len(groups); i++ {
		if groups[i].PriorHash == "" || !strings.HasPrefix(strings.ToLower(groups[i].PriorHash), fingerprint) {
			continue
		}
		if matched >= 0 {
			return -1, fmt.Errorf("fingerprint %s names more than one prior group hash; lengthen it from dedupe scan --json prior_hash first", fingerprint)
		}
		matched = i
	}
	return matched, nil
}

// yamlBreaks counts the line breaks the YAML scanner sees inside one LF-split line: U+0085, U+2028, U+2029 and a
// carriage return that does not end the line (a CR before the LF is one CRLF break with it).
func yamlBreaks(line string) int {
	breaks := strings.Count(line, "\u0085") + strings.Count(line, "\u2028") + strings.Count(line, "\u2029")
	breaks += strings.Count(strings.TrimSuffix(line, "\r"), "\r")
	return breaks
}
