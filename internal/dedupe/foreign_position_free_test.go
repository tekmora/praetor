package dedupe

import (
	"context"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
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
	return DuplicateGroupHashes(mergeDuplicatePairs(pairs, positionRoots, "fixture", false))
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

// oneField names line 1 as the one fingerprint field of a one-line manifest.
var oneField = map[int]bool{1: true}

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
	got, moved, err := RekeyFingerprints(manifest, groups, map[int]bool{2: true, 3: true, 4: true, 5: true})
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
	if _, _, err := RekeyFingerprints(`    fingerprint: "11110000"`, groups, oneField); err == nil || !strings.Contains(err.Error(), "more than one") {
		t.Errorf("ambiguous fingerprint error = %v, want refusal", err)
	}
	if _, _, err := RekeyFingerprints(strings.Repeat("\n", maxRekeyLines), groups, oneField); err == nil {
		t.Error("manifest over the line bound must be refused")
	}
	if _, moved, err := RekeyFingerprints(`    fingerprint: "11110000111"`, groups, oneField); err != nil || len(moved) != 1 {
		t.Errorf("longer fingerprint moves = %+v, %v; want one move", moved, err)
	}
	// A fingerprint already naming a current hash stays on a second rekey run when no other group's prior hash matches it.
	migrated := []DuplicateGroup{
		{Hash: strings.Repeat("a", 64), PriorHash: strings.Repeat("1", 64)},
		{Hash: strings.Repeat("b", 64), PriorHash: strings.Repeat("2", 64)},
	}
	if out, moved, err := RekeyFingerprints(`    fingerprint: "aaaaaaaa"`, migrated, oneField); err != nil || len(moved) != 0 || !strings.Contains(out, "aaaaaaaa") {
		t.Errorf("current fingerprint moved: %q %+v %v", out, moved, err)
	}
}

// TestForeignHashOrdinalFollowsFileOrder gives the identical group that comes first in file order ordinal 0, the
// hash a lone copy of it gets, so the order of identical groups is pinned, not only their count.
func TestForeignHashOrdinalFollowsFileOrder(t *testing.T) {
	first := fragmentPair("same body", "a.py", 10, "b.py", 10, 6)
	later := fragmentPair("same body", "a.py", 200, "b.py", 200, 6)
	lone := groupHashes([]rawJscpdDuplicate{first})[0]
	for _, pairs := range [][]rawJscpdDuplicate{{first, later}, {later, first}} {
		groups := mergeDuplicatePairs(pairs, positionRoots, "fixture", false)
		for i := range groups {
			if (groups[i].Locations[0].Line == 10) != (groups[i].Hash == lone) {
				t.Errorf("group at line %d hash %s, lone hash %s", groups[i].Locations[0].Line, groups[i].Hash, lone)
			}
		}
	}
}

// TestForeignPriorHashIsTheReleasedHash pins prior_hash to the hash releases before the position-free hash gave
// the same group (computed with the code of main at a5aeab381), so rekey finds entries recorded under it.
func TestForeignPriorHashIsTheReleasedHash(t *testing.T) {
	pairs := unequalEndLinePairs()
	pairs[0].Fragment, pairs[0].Tokens = "alpha body", 40
	pairs[1].Fragment, pairs[1].Tokens = "alpha body", 40
	const released = "8752ea3e3491a069e41702e97530feb04a5f4832e8079f0fb3b795ce3261045b"
	if got := buildDuplicateGroup(pairs, positionRoots, "fixture", false).PriorHash; got != released {
		t.Errorf("prior hash = %s, want %s", got, released)
	}
}

// TestRekeyFingerprintForms moves uppercase and single-quoted fingerprints and refuses a flow-style one by line.
func TestRekeyFingerprintForms(t *testing.T) {
	groups := []DuplicateGroup{{Hash: strings.Repeat("a", 64), PriorHash: "1111abcd" + strings.Repeat("0", 56)}}
	for _, line := range []string{`    fingerprint: "1111ABCD"`, `    fingerprint: '1111abcd'`, `    "fingerprint": "1111abcd"`,
		`    fingerprint: !!str 1111abcd`, `  - 'fingerprint': !!str "1111abcd" # kept`} {
		got, moved, err := RekeyFingerprints(line, groups, oneField)
		if err != nil || len(moved) != 1 || !strings.Contains(got, "aaaaaaaa") {
			t.Errorf("%s: rekeyed %q %+v %v, want one move", line, got, moved, err)
		}
	}
	block := "    fingerprint: |-\n      1111abcd"
	if got, moved, err := RekeyFingerprints(block, groups, map[int]bool{2: true}); err != nil || len(moved) != 1 || !strings.HasSuffix(got, "      aaaaaaaa") {
		t.Errorf("block scalar fingerprint: rekeyed %q %+v %v, want the content line moved", got, moved, err)
	}
	flow := "  - {rule: \"HISS-19\", path: \"a.py\", fingerprint: \"1111abcd\"}"
	if _, _, err := RekeyFingerprints(flow, groups, oneField); err == nil || !strings.Contains(err.Error(), "block-style") {
		t.Errorf("flow-style fingerprint error = %v, want refusal", err)
	}
}

// TestRekeyTargetAmbiguity refuses a fingerprint naming two groups' prior hashes even when their current prefixes
// agree or another group's current hash also matches the prefix.
func TestRekeyTargetAmbiguity(t *testing.T) {
	twins := []DuplicateGroup{
		{Hash: "aaaaaaaa" + strings.Repeat("1", 56), PriorHash: "11110000" + strings.Repeat("1", 56)},
		{Hash: "aaaaaaaa" + strings.Repeat("2", 56), PriorHash: "11110000" + strings.Repeat("2", 56)},
	}
	if _, err := rekeyTarget("11110000", twins); err == nil || !strings.Contains(err.Error(), "more than one") {
		t.Errorf("two prior groups with one current prefix: %v, want refusal", err)
	}
	current := append([]DuplicateGroup{}, twins...)
	current = append(current, DuplicateGroup{Hash: "11110000" + strings.Repeat("3", 56)})
	if _, err := rekeyTarget("11110000", current); err == nil || !strings.Contains(err.Error(), "more than one") {
		t.Errorf("current hash alongside two prior matches: %v, want refusal", err)
	}
}

// TestRekeyFingerprintsOnlyTouchesFields leaves fingerprint-like text on a line that is no field as written.
func TestRekeyFingerprintsOnlyTouchesFields(t *testing.T) {
	groups := []DuplicateGroup{{Hash: strings.Repeat("a", 64), PriorHash: "1111" + strings.Repeat("0", 60)}}
	manifest := "    reason: |-\n      fingerprint: \"111100000000\"\n    fingerprint: \"111100000000\""
	got, moved, err := RekeyFingerprints(manifest, groups, map[int]bool{3: true})
	want := "    reason: |-\n      fingerprint: \"111100000000\"\n    fingerprint: \"aaaaaaaaaaaa\""
	if err != nil || got != want || len(moved) != 1 {
		t.Errorf("rekeyed %q %+v %v, want only line 3 moved", got, moved, err)
	}
}

// TestRekeyFingerprintsCountsLinesAsYAMLDoes resolves fields through config.DedupeFingerprintLines for CRLF, lone CR,
// NEL, LS and PS breaks, checking exact output and idempotence on a second pass.
func TestRekeyFingerprintsCountsLinesAsYAMLDoes(t *testing.T) {
	groups := []DuplicateGroup{{Hash: strings.Repeat("a", 64), PriorHash: "1111" + strings.Repeat("0", 60)}}
	crlf := "version: 1\r\nexceptions:\r\n  - rule: \"HISS-19\"\r\n    path: \"a.py\"\r\n    reason: \"crlf\"\r\n    fingerprint: \"111100000000\"\r\n"
	assertRekeyExactAndIdempotent(t, "CRLF-manifest", crlf, groups)
	breaks := []struct{ name, sep string }{
		{"CRLF", "\r\n"}, {"CR", "\r"}, {"NEL", "\u0085"}, {"LS", "\u2028"}, {"PS", "\u2029"}, {"PS+LS", "\u2029\u2028"},
	}
	for i := 0; i < len(breaks); i++ {
		tc := breaks[i]
		manifest := "exceptions:\n  - rule: \"HISS-19\"\n    reason: \"x" + tc.sep + "y\"\r\n    fingerprint: \"111100000000\"\n"
		assertRekeyExactAndIdempotent(t, tc.name, manifest, groups)
	}
	if yamlBreaks("plain\r") != 0 || yamlBreaks("a\rb") != 1 {
		t.Error("a CR before the LF is part of the CRLF break; a lone CR is one break")
	}
}

// assertRekeyExactAndIdempotent runs DedupeFingerprintLines and RekeyFingerprints twice, pinning exact rewrite and no-op repeat.
func assertRekeyExactAndIdempotent(t *testing.T, label, manifest string, groups []DuplicateGroup) {
	t.Helper()
	fields, err := config.DedupeFingerprintLines(context.Background(), []byte(manifest))
	if err != nil {
		t.Fatalf("%s fields: %v", label, err)
	}
	want := strings.Replace(manifest, `"111100000000"`, `"aaaaaaaaaaaa"`, 1)
	got, moved, err := RekeyFingerprints(manifest, groups, fields)
	if err != nil || len(moved) != 1 || got != want {
		t.Fatalf("%s first pass = %q, %+v, %v; want %q", label, got, moved, err, want)
	}
	repeatFields, err := config.DedupeFingerprintLines(context.Background(), []byte(got))
	if err != nil {
		t.Fatalf("%s repeat fields: %v", label, err)
	}
	again, secondMoved, err := RekeyFingerprints(got, groups, repeatFields)
	if err != nil || len(secondMoved) != 0 || again != want {
		t.Fatalf("%s second pass = %q, %+v, %v; want no-op", label, again, secondMoved, err)
	}
}

// TestRekeyFingerprintsRefusesAFieldInsideALine refuses a field the YAML parser places after a break inside an
// LF-split line, so the entry is not left stale without a word.
func TestRekeyFingerprintsRefusesAFieldInsideALine(t *testing.T) {
	groups := []DuplicateGroup{{Hash: strings.Repeat("a", 64), PriorHash: "1111" + strings.Repeat("0", 60)}}
	manifest := "    reason: \"x\"\u2028    fingerprint: \"111100000000\""
	if _, _, err := RekeyFingerprints(manifest, groups, map[int]bool{2: true}); err == nil || !strings.Contains(err.Error(), "YAML line 2") {
		t.Errorf("field inside a line: %v, want refusal naming YAML line 2", err)
	}
}

// TestRekeyTargetReplacementPrefixAmbiguity verifies unique replacement prefixes move, a replacement prefix
// colliding across two current group hashes is refused naming both, and repeat runs move nothing.
func TestRekeyTargetReplacementPrefixAmbiguity(t *testing.T) {
	firstHash := "aaaaaaaa1111" + strings.Repeat("0", 52)
	secondHash := "aaaaaaaa2222" + strings.Repeat("0", 52)
	groups := []DuplicateGroup{
		{Hash: firstHash, PriorHash: "11110000" + strings.Repeat("0", 56)},
		{Hash: secondHash, PriorHash: "22220000" + strings.Repeat("0", 56)},
	}
	_, _, err := RekeyFingerprints(`    fingerprint: "11110000"`, groups, oneField)
	if err == nil || !strings.Contains(err.Error(), firstHash) || !strings.Contains(err.Error(), secondHash) {
		t.Fatalf("ambiguous replacement error = %v, want both %s and %s named", err, firstHash, secondHash)
	}
	out, moved, err := RekeyFingerprints(`    fingerprint: "111100000000"`, groups, oneField)
	if err != nil || out != `    fingerprint: "aaaaaaaa1111"` {
		t.Fatalf("unique longer prefix: out=%q moved=%+v err=%v", out, moved, err)
	}
	again, secondMoved, repeatErr := RekeyFingerprints(out, groups, oneField)
	if repeatErr != nil || len(secondMoved) != 0 || again != out {
		t.Errorf("repeat run changed manifest: got %q moves=%+v err=%v", again, secondMoved, repeatErr)
	}
}

// TestRekeyFingerprintUnparsedFormsFailClosed refuses unbalanced or multiline quotes and moves standalone value lines.
func TestRekeyFingerprintUnparsedFormsFailClosed(t *testing.T) {
	groups := []DuplicateGroup{{Hash: strings.Repeat("a", 64), PriorHash: "1111abcd" + strings.Repeat("0", 56)}}
	for _, bad := range []string{`    fingerprint: "1111abcd`, `    fingerprint: "1111abcd'`, `    "fingerprint': "1111abcd"`} {
		if _, _, err := RekeyFingerprints(bad, groups, oneField); err == nil {
			t.Errorf("unbalanced form %q accepted, want fail-closed error", bad)
		}
	}
	for _, standalone := range []string{`      "1111abcd"`, `      '1111abcd'`, `      !!str "1111abcd"`} {
		got, moved, err := RekeyFingerprints(standalone, groups, oneField)
		if err != nil || len(moved) != 1 || !strings.Contains(got, "aaaaaaaa") {
			t.Errorf("standalone form %q: got=%q moved=%+v err=%v, want one move", standalone, got, moved, err)
		}
	}
}

// TestRekeyTargetConflictingCurrentAndPriorBinding refuses a prefix that matches a current group and also uniquely
// names a different legacy group, in either group order, naming both conflicting hashes.
func TestRekeyTargetConflictingCurrentAndPriorBinding(t *testing.T) {
	currentGroup := DuplicateGroup{Hash: "aaaaaaaa1111" + strings.Repeat("0", 52), PriorHash: "11110000" + strings.Repeat("0", 56)}
	legacyGroup := DuplicateGroup{Hash: "bbbbbbbb2222" + strings.Repeat("0", 52), PriorHash: "aaaaaaaa9999" + strings.Repeat("0", 52)}
	for _, order := range [][]DuplicateGroup{{currentGroup, legacyGroup}, {legacyGroup, currentGroup}} {
		_, _, err := RekeyFingerprints(`    fingerprint: "aaaaaaaa"`, order, oneField)
		assertRekeyErrorNamesBoth(t, "current-vs-different-legacy", err, currentGroup.Hash, legacyGroup.Hash)
	}
	ownShared := DuplicateGroup{Hash: "aaaaaaaa1111" + strings.Repeat("0", 52), PriorHash: "aaaaaaaa9999" + strings.Repeat("0", 52)}
	otherCurrent := DuplicateGroup{Hash: "aaaaaaaa2222" + strings.Repeat("0", 52), PriorHash: "22220000" + strings.Repeat("0", 56)}
	_, _, err := RekeyFingerprints(`    fingerprint: "aaaaaaaa"`, []DuplicateGroup{ownShared, otherCurrent}, oneField)
	assertRekeyErrorNamesBoth(t, "shared-prefix-plus-second-current", err, ownShared.Hash, otherCurrent.Hash)
}

// assertRekeyErrorNamesBoth verifies err is non-nil and names both conflicting group hashes.
func assertRekeyErrorNamesBoth(t *testing.T, label string, err error, firstHash, secondHash string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), firstHash) || !strings.Contains(err.Error(), secondHash) {
		t.Errorf("%s: err = %v, want refusal naming %s and %s", label, err, firstHash, secondHash)
	}
}

// TestRekeyTargetSameGroupUnchanged keeps a prefix unchanged across repeat runs when its current group equals its own
// legacy group.
func TestRekeyTargetSameGroupUnchanged(t *testing.T) {
	sameGroup := DuplicateGroup{Hash: "aaaaaaaa2222" + strings.Repeat("0", 52), PriorHash: "aaaaaaaa1111" + strings.Repeat("0", 52)}
	plainGroup := DuplicateGroup{Hash: "bbbbbbbb3333" + strings.Repeat("0", 52), PriorHash: "222200000000" + strings.Repeat("0", 52)}
	groups := []DuplicateGroup{sameGroup, plainGroup}
	const sameLine = `    fingerprint: "aaaaaaaa"`
	for pass := 1; pass <= 2; pass++ {
		got, moved, err := RekeyFingerprints(sameLine, groups, oneField)
		if err != nil || len(moved) != 0 || got != sameLine {
			t.Fatalf("same-group pass %d: got=%q moved=%+v err=%v, want unchanged", pass, got, moved, err)
		}
	}
}

// TestRekeyTargetPlainLegacyMove moves a plain legacy prefix to its current hash and leaves repeat runs unchanged.
func TestRekeyTargetPlainLegacyMove(t *testing.T) {
	sameGroup := DuplicateGroup{Hash: "aaaaaaaa2222" + strings.Repeat("0", 52), PriorHash: "aaaaaaaa1111" + strings.Repeat("0", 52)}
	plainGroup := DuplicateGroup{Hash: "bbbbbbbb3333" + strings.Repeat("0", 52), PriorHash: "222200000000" + strings.Repeat("0", 52)}
	groups := []DuplicateGroup{sameGroup, plainGroup}
	movedOut, moved, err := RekeyFingerprints(`    fingerprint: "22220000"`, groups, oneField)
	if err != nil || len(moved) != 1 || movedOut != `    fingerprint: "bbbbbbbb"` {
		t.Fatalf("plain legacy move: got=%q moved=%+v err=%v", movedOut, moved, err)
	}
	repeatOut, repeatMoved, err := RekeyFingerprints(movedOut, groups, oneField)
	if err != nil || len(repeatMoved) != 0 || repeatOut != movedOut {
		t.Errorf("plain legacy repeat: got=%q moved=%+v err=%v, want no-op", repeatOut, repeatMoved, err)
	}
}

// TestRekeyTargetReplacementPriorCollision refuses an initial move whose replacement prefix collides with another
// group's prior hash (which would fail on a repeat run), while allowing a lengthened unambiguous prefix cleanly.
func TestRekeyTargetReplacementPriorCollision(t *testing.T) {
	currentGroup := DuplicateGroup{Hash: "aaaaaaaa1111" + strings.Repeat("0", 52), PriorHash: "11110000" + strings.Repeat("0", 56)}
	legacyGroup := DuplicateGroup{Hash: "bbbbbbbb2222" + strings.Repeat("0", 52), PriorHash: "aaaaaaaa9999" + strings.Repeat("0", 52)}
	for _, order := range [][]DuplicateGroup{{currentGroup, legacyGroup}, {legacyGroup, currentGroup}} {
		_, _, err := RekeyFingerprints(`    fingerprint: "11110000"`, order, oneField)
		assertRekeyErrorNamesBoth(t, "replacement-vs-prior", err, currentGroup.Hash, legacyGroup.PriorHash)
	}
	groups := []DuplicateGroup{currentGroup, legacyGroup}
	movedOut, moved, err := RekeyFingerprints(`    fingerprint: "111100000000"`, groups, oneField)
	if err != nil || len(moved) != 1 || movedOut != `    fingerprint: "aaaaaaaa1111"` {
		t.Fatalf("lengthened prefix move: got=%q moved=%+v err=%v", movedOut, moved, err)
	}
	repeatOut, repeatMoved, repeatErr := RekeyFingerprints(movedOut, groups, oneField)
	if repeatErr != nil || len(repeatMoved) != 0 || repeatOut != movedOut {
		t.Errorf("lengthened prefix repeat: got=%q moved=%+v err=%v, want 0 moves", repeatOut, repeatMoved, repeatErr)
	}
}

// TestRekeyFingerprintsFunctionCloneCollision refuses a fingerprint prefixing both a foreign prior hash and a
// function-clone hash, moves a foreign-only prior prefix, and leaves a function-clone-only prefix untouched.
func TestRekeyFingerprintsFunctionCloneCollision(t *testing.T) {
	foreignGroup := DuplicateGroup{Hash: "aaaaaaaa1111" + strings.Repeat("0", 52), PriorHash: "111100002222" + strings.Repeat("0", 52)}
	secondForeign := DuplicateGroup{Hash: "cccccccc3333" + strings.Repeat("0", 52), PriorHash: "111100003333" + strings.Repeat("0", 52)}
	funcCloneHash := "111100009999" + strings.Repeat("0", 52)
	_, _, err := RekeyFingerprints(`    fingerprint: "11110000"`, []DuplicateGroup{foreignGroup}, oneField, funcCloneHash)
	assertRekeyErrorNamesBoth(t, "func-clone-vs-foreign-prior", err, funcCloneHash, foreignGroup.PriorHash)
	_, _, multiErr := RekeyFingerprints(`    fingerprint: "11110000"`, []DuplicateGroup{foreignGroup, secondForeign}, oneField, funcCloneHash)
	assertRekeyErrorNamesBoth(t, "func-clone-vs-two-foreign-priors", multiErr, funcCloneHash, secondForeign.PriorHash)

	movedOut, moved, moveErr := RekeyFingerprints(`    fingerprint: "111100002222"`, []DuplicateGroup{foreignGroup}, oneField, funcCloneHash)
	if moveErr != nil || len(moved) != 1 || movedOut != `    fingerprint: "aaaaaaaa1111"` {
		t.Fatalf("foreign-only prefix: got=%q moved=%+v err=%v", movedOut, moved, moveErr)
	}
	const funcOnly = `    fingerprint: "111100009999"`
	keptOut, keptMoved, keptErr := RekeyFingerprints(funcOnly, []DuplicateGroup{foreignGroup}, oneField, funcCloneHash)
	if keptErr != nil || len(keptMoved) != 0 || keptOut != funcOnly {
		t.Errorf("function-clone-only prefix: got=%q moved=%+v err=%v, want unchanged", keptOut, keptMoved, keptErr)
	}
}

// TestRekeyDuplicateGroupHashes_3D verifies positive multi-slice collection, negative empty-hash skipping, and nil/empty boundaries.
func TestRekeyDuplicateGroupHashes_3D(t *testing.T) {
	if got := DuplicateGroupHashes(); len(got) != 0 {
		t.Fatalf("empty call = %v, want empty", got)
	}
	if got := DuplicateGroupHashes(nil, []DuplicateGroup{{Hash: ""}}); len(got) != 0 {
		t.Fatalf("nil and blank hashes = %v, want empty", got)
	}
	got := DuplicateGroupHashes([]DuplicateGroup{{Hash: "aaaa"}, {}}, []DuplicateGroup{{Hash: "bbbb"}})
	if strings.Join(got, ",") != "aaaa,bbbb" {
		t.Errorf("DuplicateGroupHashes = %v, want [aaaa bbbb]", got)
	}
}

// TestForeignHashSharedFirstLocationDeterministicOrdinals verifies two groups sharing their base hash and first
// location receive deterministic ordinals across 50 runs in both input orders, plus later-location and EndLine ties.
func TestForeignHashSharedFirstLocationDeterministicOrdinals(t *testing.T) {
	pairEarly := fragmentPair("shared body", "b.py", 10, "a.py", 10, 10)
	pairLate := fragmentPair("shared body", "b.py", 50, "a.py", 10, 10)
	wantEarly := groupHashes([]rawJscpdDuplicate{pairEarly})[0]
	var wantLate string
	for run := 0; run < 50; run++ {
		pairs := []rawJscpdDuplicate{pairEarly, pairLate}
		if run%2 == 1 {
			pairs = []rawJscpdDuplicate{pairLate, pairEarly}
		}
		earlyHash, lateHash := secondLocationHashes(t, mergeDuplicatePairs(pairs, positionRoots, "fixture", false))
		if wantLate == "" {
			wantLate = lateHash
		}
		if earlyHash != wantEarly || lateHash != wantLate || earlyHash == lateHash {
			t.Fatalf("run %d: early=%s late=%s, want early=%s late=%s", run, earlyHash, lateHash, wantEarly, wantLate)
		}
	}
	assertLocationBeforeTieBreakers(t)
}

// secondLocationHashes extracts the hashes of the two groups keyed by their second location start line (10 vs 50).
func secondLocationHashes(t *testing.T, groups []DuplicateGroup) (earlyHash, lateHash string) {
	t.Helper()
	if len(groups) != 2 {
		t.Fatalf("groups = %d, want 2", len(groups))
	}
	for i := 0; i < len(groups); i++ {
		if len(groups[i].Locations) != 2 {
			t.Fatalf("group %d locations = %+v, want 2 locations", i, groups[i].Locations)
		}
		switch groups[i].Locations[1].Line {
		case 10:
			earlyHash = groups[i].Hash
		case 50:
			lateHash = groups[i].Hash
		default:
			t.Fatalf("unexpected second location line %d", groups[i].Locations[1].Line)
		}
	}
	return earlyHash, lateHash
}

// assertLocationBeforeTieBreakers checks EndLine, slice length and PriorHash tie-breakers when earlier fields match.
func assertLocationBeforeTieBreakers(t *testing.T) {
	t.Helper()
	truncatedEnd := []FileLocation{{Path: "a.py", Line: 10, EndLine: 18}, {Path: "b.py", Line: 20, EndLine: 28}}
	longEnd := []FileLocation{{Path: "a.py", Line: 10, EndLine: 19}, {Path: "b.py", Line: 20, EndLine: 28}}
	extraLoc := append(append([]FileLocation{}, truncatedEnd...), FileLocation{Path: "c.py", Line: 30, EndLine: 38})
	if !locationBefore(truncatedEnd, longEnd) || locationBefore(longEnd, truncatedEnd) {
		t.Error("locationBefore must order smaller EndLine before larger EndLine")
	}
	if !locationBefore(truncatedEnd, extraLoc) || locationBefore(extraLoc, truncatedEnd) {
		t.Error("locationBefore must order shorter prefix slice before longer slice")
	}
	groups := []DuplicateGroup{
		{Hash: "samebase", PriorHash: "ffff", Locations: truncatedEnd},
		{Hash: "samebase", PriorHash: "0000", Locations: truncatedEnd},
	}
	numberEqualGroups(groups)
	first := DuplicateGroup{Hash: "samebase", PriorHash: "0000", Locations: truncatedEnd}
	single := []DuplicateGroup{first}
	numberEqualGroups(single)
	if groups[1].Hash != single[0].Hash {
		t.Errorf("lower PriorHash group got %s, want ordinal-0 hash %s", groups[1].Hash, single[0].Hash)
	}
}

// TestForeignHashSwappedPairEndpoints gives the same position-free hash when jscpd swaps FirstFile and SecondFile,
// while keeping prior_hash unchanged.
func TestForeignHashSwappedPairEndpoints(t *testing.T) {
	forward := fragmentPair("swapped body", "a.py", 10, "b.py", 40, 8)
	swapped := fragmentPair("swapped body", "b.py", 40, "a.py", 10, 8)
	forwardGroup := mergeDuplicatePairs([]rawJscpdDuplicate{forward}, positionRoots, "fixture", false)[0]
	swappedGroup := mergeDuplicatePairs([]rawJscpdDuplicate{swapped}, positionRoots, "fixture", false)[0]
	if forwardGroup.Hash != swappedGroup.Hash {
		t.Errorf("swapped pair changed hash: forward=%s swapped=%s", forwardGroup.Hash, swappedGroup.Hash)
	}
	if forwardGroup.PriorHash == swappedGroup.PriorHash {
		t.Errorf("prior_hash must stay order-sensitive as released: both=%s", forwardGroup.PriorHash)
	}
}

// TestForeignHashCrossRootAcrossSpellings keeps cross-root group hashes and equal-group ordinals identical whether the
// main root is spelled "." (sorting before "/b/other") or "/c/main" (sorting after "/b/other").
func TestForeignHashCrossRootAcrossSpellings(t *testing.T) {
	const (
		mainAbs  = "/c/main"
		otherAbs = "/b/other"
	)
	rootsDot := []rootMapping{{raw: otherAbs, abs: otherAbs}, {raw: ".", abs: mainAbs}}
	rootsAbs := []rootMapping{{raw: otherAbs, abs: otherAbs}, {raw: mainAbs, abs: mainAbs}}
	rootsRel := []rootMapping{{raw: "../b/other", abs: otherAbs}, {raw: ".", abs: mainAbs}}

	single := []rawJscpdDuplicate{crossRootPair(mainAbs, "a.py", 10, otherAbs, "b.py", 10, 10)}
	dotHash := mergeDuplicatePairs(single, rootsDot, mainAbs, true)[0].Hash
	absHash := mergeDuplicatePairs(single, rootsAbs, mainAbs, true)[0].Hash
	relHash := mergeDuplicatePairs(single, rootsRel, mainAbs, true)[0].Hash
	if dotHash != absHash || dotHash != relHash {
		t.Fatalf("cross-root hash varied with root spelling: dot=%s abs=%s rel=%s", dotHash, absHash, relHash)
	}

	twins := []rawJscpdDuplicate{
		crossRootPair(mainAbs, "a.py", 10, otherAbs, "b.py", 50, 10),
		crossRootPair(mainAbs, "a.py", 50, otherAbs, "b.py", 10, 10),
	}
	dotGroups := mergeDuplicatePairs(twins, rootsDot, mainAbs, true)
	absGroups := mergeDuplicatePairs(twins, rootsAbs, mainAbs, true)
	if crossRootMainLine10Hash(t, dotGroups) != crossRootMainLine10Hash(t, absGroups) {
		t.Errorf("cross-root twin ordinal flipped across root spellings: dot=%+v abs=%+v", dotGroups, absGroups)
	}
}

// crossRootPair constructs one cross-root rawJscpdDuplicate with absolute paths under two roots.
func crossRootPair(rootA, relA string, startA int, rootB, relB string, startB, lines int) rawJscpdDuplicate {
	return rawJscpdDuplicate{
		Format:     "python",
		Lines:      lines,
		Tokens:     40,
		Fragment:   "cross root fragment",
		FirstFile:  rawJscpdFile{Name: rootA + "/" + relA, Start: startA, End: startA + lines - 1},
		SecondFile: rawJscpdFile{Name: rootB + "/" + relB, Start: startB, End: startB + lines - 1},
	}
}

// crossRootMainLine10Hash returns the hash of the cross-root group whose a.py location starts at line 10.
func crossRootMainLine10Hash(t *testing.T, groups []DuplicateGroup) string {
	t.Helper()
	for i := 0; i < len(groups); i++ {
		for j := 0; j < len(groups[i].Locations); j++ {
			loc := groups[i].Locations[j]
			if loc.Path == "a.py" && loc.Line == 10 {
				return groups[i].Hash
			}
		}
	}
	t.Fatalf("no a.py:10 group in %+v", groups)
	return ""
}
