package dedupe

import (
	"strings"
	"testing"
)

// positionRoots maps the fixture root the jscpd pair helpers name.
var positionRoots = []rootMapping{{raw: "fixture", abs: "fixture"}}

// fragmentPair is one jscpd pair of fragment text between two files at the given starts.
func fragmentPair(fragment string, a string, startA int, b string, startB int, lines int) rawJscpdDuplicate {
	pair := endLinePair(a, startA, startA+lines-1, b, startB, startB+lines-1, lines)
	pair.Fragment = fragment
	pair.Tokens = 40
	return pair
}

// shifted moves every start and end of pairs by delta lines, as an edit above both copies would.
func shifted(pairs []rawJscpdDuplicate, delta int) []rawJscpdDuplicate {
	out := make([]rawJscpdDuplicate, len(pairs))
	for i := range pairs {
		out[i] = pairs[i]
		out[i].FirstFile.Start += delta
		out[i].FirstFile.End += delta
		out[i].SecondFile.Start += delta
		out[i].SecondFile.End += delta
	}
	return out
}

// groupHashes merges pairs into groups and returns their hashes in report order.
func groupHashes(pairs []rawJscpdDuplicate) []string {
	groups := mergeDuplicatePairs(pairs, positionRoots, "fixture", false)
	hashes := make([]string, 0, len(groups))
	for i := range groups {
		hashes = append(hashes, groups[i].Hash)
	}
	return hashes
}

// TestForeignHashIgnoresLineShift keeps every fingerprint when an edit shifts the copies (order
// engine-dedupe-fingerprint-lines-20261219), and moves only the prior, position-bound hash.
func TestForeignHashIgnoresLineShift(t *testing.T) {
	pairs := []rawJscpdDuplicate{
		fragmentPair("alpha body", "a.py", 10, "a.py", 40, 7),
		fragmentPair("beta body", "a.py", 70, "b.py", 5, 9),
	}
	for _, delta := range []int{1, 37} {
		before, after := groupHashes(pairs), groupHashes(shifted(pairs, delta))
		if strings.Join(before, ",") != strings.Join(after, ",") {
			t.Errorf("shift %d: hashes %v, want %v unchanged", delta, after, before)
		}
	}
	prior := mergeDuplicatePairs(pairs, positionRoots, "fixture", false)
	moved := mergeDuplicatePairs(shifted(pairs, 1), positionRoots, "fixture", false)
	if prior[0].PriorHash == moved[0].PriorHash {
		t.Errorf("prior hash %s must follow the line shift", prior[0].PriorHash)
	}
}

// TestForeignHashFollowsContent re-keys a group whose fragment, counts or files change.
func TestForeignHashFollowsContent(t *testing.T) {
	base := groupHashes([]rawJscpdDuplicate{fragmentPair("alpha body", "a.py", 10, "b.py", 40, 7)})
	cases := map[string]rawJscpdDuplicate{
		"fragment": fragmentPair("alpha body changed", "a.py", 10, "b.py", 40, 7),
		"lines":    fragmentPair("alpha body", "a.py", 10, "b.py", 40, 8),
		"file":     fragmentPair("alpha body", "a.py", 10, "c.py", 40, 7),
	}
	for name, pair := range cases {
		if got := groupHashes([]rawJscpdDuplicate{pair}); got[0] == base[0] {
			t.Errorf("%s change kept hash %s", name, got[0])
		}
	}
}

// TestForeignHashNumbersIdenticalGroups gives two identical clone groups two fingerprints, so one exceptions entry
// excuses one of them, and keeps both through a shift.
func TestForeignHashNumbersIdenticalGroups(t *testing.T) {
	pairs := []rawJscpdDuplicate{
		fragmentPair("same body", "a.py", 10, "b.py", 10, 6),
		fragmentPair("same body", "a.py", 200, "b.py", 200, 6),
	}
	hashes := groupHashes(pairs)
	if len(hashes) != 2 || hashes[0] == hashes[1] {
		t.Fatalf("identical groups hashes = %v, want two distinct", hashes)
	}
	if moved := groupHashes(shifted(pairs, 3)); strings.Join(moved, ",") != strings.Join(hashes, ",") {
		t.Errorf("identical groups after shift = %v, want %v", moved, hashes)
	}
	single := groupHashes(pairs[:1])
	if single[0] != hashes[0] && single[0] != hashes[1] {
		t.Errorf("first occurrence hash %s must match one of %v", single[0], hashes)
	}
}

// TestRekeyFingerprints moves prior fingerprints at their length and keeps every other line as written.
func TestRekeyFingerprints(t *testing.T) {
	groups := []DuplicateGroup{
		{Hash: strings.Repeat("a", 64), PriorHash: "1111" + strings.Repeat("0", 60)},
		{Hash: strings.Repeat("b", 64), PriorHash: "2222" + strings.Repeat("0", 60)},
	}
	manifest := strings.Join([]string{
		`  - rule: "HISS-19"`,
		`    fingerprint: "111100000000"`,
		`    fingerprint: 22220000 # kept comment`,
		`    fingerprint: "aaaaaaaaaaaa"`,
		`    fingerprint: "cccccccccccc"`,
		`    reason: "fingerprint: 111100000000 in prose stays"`,
	}, "\n")
	got, moved, err := RekeyFingerprints(manifest, groups)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		`  - rule: "HISS-19"`,
		`    fingerprint: "aaaaaaaaaaaa"`,
		`    fingerprint: bbbbbbbb # kept comment`,
		`    fingerprint: "aaaaaaaaaaaa"`,
		`    fingerprint: "cccccccccccc"`,
		`    reason: "fingerprint: 111100000000 in prose stays"`,
	}, "\n")
	if got != want {
		t.Errorf("rekeyed manifest:\n%s\nwant:\n%s", got, want)
	}
	if len(moved) != 2 || moved[0].Line != 2 || moved[1].Line != 3 {
		t.Errorf("moves = %+v, want lines 2 and 3", moved)
	}
}

// TestRekeyFingerprintsRefusals refuses a fingerprint naming two prior hashes and a manifest over the bound.
func TestRekeyFingerprintsRefusals(t *testing.T) {
	groups := []DuplicateGroup{
		{Hash: strings.Repeat("a", 64), PriorHash: "11110000" + strings.Repeat("1", 56)},
		{Hash: strings.Repeat("b", 64), PriorHash: "11110000" + strings.Repeat("2", 56)},
	}
	if _, _, err := RekeyFingerprints(`    fingerprint: "11110000"`, groups); err == nil || !strings.Contains(err.Error(), "more than one") {
		t.Errorf("ambiguous fingerprint error = %v, want refusal", err)
	}
	if _, _, err := RekeyFingerprints(strings.Repeat("\n", maxRekeyLines), groups); err == nil {
		t.Error("manifest over the line bound must be refused")
	}
	if _, moved, err := RekeyFingerprints(`    fingerprint: "11110000111"`, groups); err != nil || len(moved) != 1 {
		t.Errorf("longer fingerprint moves = %+v, %v; want one move", moved, err)
	}
	// A fingerprint already naming a current hash stays, even where it also prefixes another group's prior hash,
	// so a second rekey run moves nothing.
	again := []DuplicateGroup{
		{Hash: strings.Repeat("a", 64), PriorHash: strings.Repeat("1", 64)},
		{Hash: strings.Repeat("b", 64), PriorHash: strings.Repeat("a", 64)},
	}
	if out, moved, err := RekeyFingerprints(`    fingerprint: "aaaaaaaa"`, again); err != nil || len(moved) != 0 || !strings.Contains(out, "aaaaaaaa") {
		t.Errorf("current fingerprint moved: %q %+v %v", out, moved, err)
	}
}
