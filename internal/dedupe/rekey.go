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
// already names a current or function-clone hash without conflicting with a foreign group's prior hash stays; one
// naming no group stays for the stale-entry check to report; one naming several prior hashes, matching both a prior
// foreign group and a function-clone or different current foreign group, or producing a replacement prefix that
// collides with another group's current or prior hash is refused (order engine-dedupe-fingerprint-lines-20261219).
func RekeyFingerprints(manifest string, groups []DuplicateGroup, fields map[int]bool, functionCloneHashes ...string) (string, []Rekey, error) {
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
		to, err := rekeyTarget(strings.ToLower(parts[2]), groups, functionCloneHashes...)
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

// DuplicateGroupHashes collects non-empty current hashes across one or more DuplicateGroup slices in order.
func DuplicateGroupHashes(groupSets ...[]DuplicateGroup) []string {
	var hashes []string
	for i := 0; i < len(groupSets); i++ {
		for j := 0; j < len(groupSets[i]); j++ {
			if h := groupSets[i][j].Hash; h != "" {
				hashes = append(hashes, h)
			}
		}
	}
	return hashes
}

// rekeyTarget returns the current hash prefix for a fingerprint naming one foreign group's prior hash, or "" when the
// fingerprint names no prior hash or already matches that same group's current hash unambiguously. It refuses prefixes
// that match both a prior foreign hash and a function-clone or different current foreign hash, match multiple prior
// hashes, or produce a replacement prefix colliding with multiple current hashes or another group's prior hash.
func rekeyTarget(fingerprint string, groups []DuplicateGroup, functionCloneHashes ...string) (string, error) {
	fingerprint = strings.ToLower(fingerprint)
	priorMatches := matchingPriorGroups(fingerprint, -1, groups)
	if len(priorMatches) == 0 {
		return "", nil
	}
	if funcConflicts := matchingHashPrefixes(fingerprint, functionCloneHashes); len(funcConflicts) > 0 {
		return "", fmt.Errorf("fingerprint %s has conflicting bindings: matches function-clone group hash %s and prior foreign group %s; lengthen it from dedupe scan --json first",
			fingerprint, strings.Join(funcConflicts, ", "), formatPriorGroups(priorMatches, groups))
	}
	if len(priorMatches) > 1 {
		return "", fmt.Errorf("fingerprint %s names more than one prior group hash; lengthen it from dedupe scan --json prior_hash first", fingerprint)
	}
	matched := priorMatches[0]
	if err := checkMatchedPriorBinding(fingerprint, matched, groups); err != nil {
		return "", err
	}
	return validatedReplacementPrefix(fingerprint, matched, groups)
}

// checkMatchedPriorBinding verifies the matched group's current hash covers fingerprint's length and that no different
// foreign group's current hash shares the fingerprint prefix.
func checkMatchedPriorBinding(fingerprint string, matched int, groups []DuplicateGroup) error {
	if len(groups[matched].Hash) < len(fingerprint) {
		return fmt.Errorf("fingerprint %s exceeds current group hash %q", fingerprint, groups[matched].Hash)
	}
	if conflicting := conflictingCurrentHashes(fingerprint, groups[matched].Hash, groups); len(conflicting) > 0 {
		return fmt.Errorf("fingerprint %s has conflicting bindings: matches current group hash %s and prior group %s (current hash %s); lengthen it from dedupe scan --json first",
			fingerprint, strings.Join(conflicting, ", "), groups[matched].PriorHash, groups[matched].Hash)
	}
	return nil
}

// validatedReplacementPrefix derives the replacement hash prefix for groups[matched] and refuses it if it matches
// multiple current group hashes or another group's prior hash (which would fail on a repeat rekey run).
func validatedReplacementPrefix(fingerprint string, matched int, groups []DuplicateGroup) (string, error) {
	target := strings.ToLower(groups[matched].Hash[:len(fingerprint)])
	if conflicts := matchingCurrentHashes(target, groups); len(conflicts) > 1 {
		return "", fmt.Errorf("replacement prefix %s for fingerprint %s matches multiple current group hashes (%s); lengthen the original fingerprint from dedupe scan --json prior_hash first",
			target, fingerprint, strings.Join(conflicts, ", "))
	}
	if priorConflicts := matchingPriorGroups(target, matched, groups); len(priorConflicts) > 0 {
		return "", fmt.Errorf("replacement prefix %s for fingerprint %s (current group hash %s) conflicts with prior group %s; lengthen the original fingerprint from dedupe scan --json prior_hash first",
			target, fingerprint, groups[matched].Hash, formatPriorGroups(priorConflicts, groups))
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
	return matchingHashPrefixes(prefix, DuplicateGroupHashes(groups))
}

// matchingHashPrefixes returns every non-empty hash in hashes prefixed by prefix (case-insensitive).
func matchingHashPrefixes(prefix string, hashes []string) []string {
	var matches []string
	for i := 0; i < len(hashes); i++ {
		if hashes[i] != "" && strings.HasPrefix(strings.ToLower(hashes[i]), prefix) {
			matches = append(matches, hashes[i])
		}
	}
	return matches
}

// matchingPriorGroups returns the indices of groups (excluding excludeIndex) whose PriorHash begins with prefix.
func matchingPriorGroups(prefix string, excludeIndex int, groups []DuplicateGroup) []int {
	var matches []int
	for i := 0; i < len(groups); i++ {
		if i == excludeIndex || groups[i].PriorHash == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(groups[i].PriorHash), prefix) {
			matches = append(matches, i)
		}
	}
	return matches
}

// formatPriorGroups renders matched prior groups with both their prior and current hashes for diagnostic messages.
func formatPriorGroups(indices []int, groups []DuplicateGroup) string {
	parts := make([]string, 0, len(indices))
	for i := 0; i < len(indices); i++ {
		g := groups[indices[i]]
		parts = append(parts, fmt.Sprintf("%s (current hash %s)", g.PriorHash, g.Hash))
	}
	return strings.Join(parts, ", ")
}

// yamlBreaks counts the line breaks the YAML scanner sees inside one LF-split line: U+0085, U+2028, U+2029 and a
// carriage return that does not end the line (a CR before the LF is one CRLF break with it).
func yamlBreaks(line string) int {
	breaks := strings.Count(line, "\u0085") + strings.Count(line, "\u2028") + strings.Count(line, "\u2029")
	breaks += strings.Count(strings.TrimSuffix(line, "\r"), "\r")
	return breaks
}
