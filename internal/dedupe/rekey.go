package dedupe

import (
	"fmt"
	"regexp"
	"strings"
)

// maxRekeyLines bounds the manifest lines one rekey reads (HISS-02).
const maxRekeyLines = 200_000

// fingerprintLine matches one exceptions entry fingerprint line of a manifest: indentation, the key, the hex value
// with optional quotes, and an optional trailing comment.
var fingerprintLine = regexp.MustCompile(`^(\s*(?:-\s+)?fingerprint:\s*"?)([0-9A-Fa-f]{8,64})("?\s*(?:#.*)?)$`)

// Rekey records one exceptions entry fingerprint moved from a group's prior hash to its current hash.
type Rekey struct {
	Line int    `json:"line"`
	From string `json:"from"`
	To   string `json:"to"`
}

// RekeyFingerprints rewrites every manifest fingerprint that names a foreign group by its prior, position-bound hash
// so it names the same group by its current hash, at the same length. A fingerprint that already names a current hash
// stays; one naming no group stays for the stale-entry check to report; one naming several prior hashes is refused,
// since the entry cannot tell which group it excused (order engine-dedupe-fingerprint-lines-20261219).
func RekeyFingerprints(manifest string, groups []DuplicateGroup) (string, []Rekey, error) {
	lines := strings.Split(manifest, "\n")
	if len(lines) > maxRekeyLines {
		return "", nil, fmt.Errorf("dedupe rekey: manifest has %d lines, over the %d bound", len(lines), maxRekeyLines)
	}
	var moved []Rekey
	for i := 0; i < len(lines); i++ {
		parts := fingerprintLine.FindStringSubmatch(lines[i])
		if parts == nil {
			continue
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
	return strings.Join(lines, "\n"), moved, nil
}

// rekeyTarget returns the current hash prefix for a fingerprint naming exactly one group's prior hash, or "" when
// the fingerprint already names a current hash or names no prior hash.
func rekeyTarget(fingerprint string, groups []DuplicateGroup) (string, error) {
	target := ""
	for i := 0; i < len(groups); i++ {
		if strings.HasPrefix(groups[i].Hash, fingerprint) {
			return "", nil
		}
		if groups[i].PriorHash == "" || !strings.HasPrefix(groups[i].PriorHash, fingerprint) {
			continue
		}
		next := groups[i].Hash[:len(fingerprint)]
		if target != "" && target != next {
			return "", fmt.Errorf("fingerprint %s names more than one prior group hash; lengthen it from dedupe scan --json prior_hash first", fingerprint)
		}
		target = next
	}
	return target, nil
}
