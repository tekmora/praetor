package config

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestDedupeFingerprintLines names the fingerprint value lines of HISS-19 entries only: not text in a block scalar
// reason, not another rule's fingerprint; a flow-style entry's value line is named for rekey to refuse.
func TestDedupeFingerprintLines(t *testing.T) {
	manifest := []byte(`version: 1
exceptions:
  - rule: "HISS-19"
    path: "a.py"
    fingerprint: "111100000000"
    reason: |-
      fingerprint: "222200000000"
  - rule: "HISS-12"
    path: "b.go"
    fingerprint: "333300000000"
  - {rule: "HISS-19", path: "c.py", fingerprint: "444400000000"}
  - rule: "HISS-19"
    path: "d.py"
    fingerprint: ["555500000000"]
  - rule: "HISS-19"
    path: "e.go"
    fingerprint: ""
  - rule: "HISS-19"
    path: "f.go"
    fingerprint: ~
  - rule: "HISS-19"
    path: "g.py"
    fingerprint: |-

      666600000000
`)
	lines, err := DedupeFingerprintLines(context.Background(), manifest)
	if err != nil {
		t.Fatal(err)
	}
	// The sequence-valued fingerprint of d.py is no scalar field: rekey leaves it to the manifest loader to refuse.
	// The block scalar of g.py names its content line, two lines below the key after one blank line.
	if want := map[int]bool{5: true, 11: true, 25: true}; !reflect.DeepEqual(lines, want) {
		t.Errorf("lines = %v, want %v", lines, want)
	}
	for _, empty := range []string{"version: 1\n", "exceptions:\n", "exceptions: ~\n", "exceptions: []\n"} {
		if lines, err := DedupeFingerprintLines(context.Background(), []byte(empty)); err != nil || len(lines) != 0 {
			t.Errorf("%q = %v, %v; want no field", empty, lines, err)
		}
	}
	// A U+2028 in a quoted reason is a line break to the YAML parser: the field line follows it.
	odd := []byte("exceptions:\n  - rule: \"HISS-19\"\n    reason: \"a\u2028b\"\n    fingerprint: \"111100000000\"\n")
	if lines, err := DedupeFingerprintLines(context.Background(), odd); err != nil || !lines[5] {
		t.Errorf("U+2028 manifest lines = %v, %v; want line 5", lines, err)
	}
	if _, err := DedupeFingerprintLines(context.Background(), []byte("exceptions: {a: b}\n")); err == nil {
		t.Error("exceptions that is no sequence must be refused")
	}
	if _, err := DedupeFingerprintLines(context.Background(), []byte("- a\n- b\n")); err == nil {
		t.Error("a manifest that is no mapping must be refused")
	}
}

// TestDedupeFingerprintLinesScalarForms derives the content line for tags on their own line, inline tags,
// block scalars with blank lines, plain scalars and quoted scalars, while refusing multiline values.
func TestDedupeFingerprintLinesScalarForms(t *testing.T) {
	manifest := []byte(`version: 1
exceptions:
  - rule: "HISS-19"
    path: "tag_own_block.py"
    fingerprint:
      !!str
      |-
      111100000000
  - rule: "HISS-19"
    path: "tag_own_quoted.py"
    fingerprint:
      !!str
      "222200000000"
  - rule: "HISS-19"
    path: "tag_inline_block.py"
    fingerprint: !!str |-

      333300000000
  - rule: "HISS-19"
    path: "tag_inline_plain.py"
    fingerprint: !!str 444400000000
  - rule: "HISS-19"
    path: "plain_next_line.py"
    fingerprint:
      555500000000
  - rule: "HISS-19"
    path: "quoted_next_line.py"
    fingerprint:
      '666600000000'
`)
	lines, err := DedupeFingerprintLines(context.Background(), manifest)
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]bool{8: true, 13: true, 18: true, 21: true, 25: true, 29: true}
	if !reflect.DeepEqual(lines, want) {
		t.Errorf("lines = %v, want %v", lines, want)
	}
	for _, multiline := range []string{
		"exceptions:\n  - rule: \"HISS-19\"\n    fingerprint: |-\n      11110000\n      22220000\n",
		"exceptions:\n  - rule: \"HISS-19\"\n    fingerprint: 11110000\n      22220000\n",
	} {
		if _, err := DedupeFingerprintLines(context.Background(), []byte(multiline)); err == nil {
			t.Errorf("multiline scalar %q accepted, want fail-closed error", multiline)
		}
	}
}

// TestDedupeFingerprintLinesLineBreaks pins every yamlLineReplacer break (CRLF, lone CR, NEL, LS, PS) plus a
// full Windows CRLF manifest with even-line and block-scalar HISS-19 fingerprints.
func TestDedupeFingerprintLinesLineBreaks(t *testing.T) {
	crlfManifest := []byte("version: 1\r\n" +
		"exceptions:\r\n" +
		"  - rule: \"HISS-19\"\r\n" +
		"    path: \"a.py\"\r\n" +
		"    reason: \"crlf entry\"\r\n" +
		"    fingerprint: \"111100000000\"\r\n" +
		"  - rule: \"HISS-19\"\r\n" +
		"    path: \"b.py\"\r\n" +
		"    fingerprint: |-\r\n" +
		"\r\n" +
		"      222200000000\r\n")
	lines, err := DedupeFingerprintLines(context.Background(), crlfManifest)
	if err != nil || !reflect.DeepEqual(lines, map[int]bool{6: true, 11: true}) {
		t.Fatalf("CRLF manifest lines = %v, %v; want {6, 11}", lines, err)
	}
	breaks := []struct{ name, sep string }{
		{"CRLF", "\r\n"}, {"CR", "\r"}, {"NEL", "\u0085"}, {"LS", "\u2028"}, {"PS", "\u2029"},
	}
	for i := 0; i < len(breaks); i++ {
		tc := breaks[i]
		t.Run(tc.name, func(t *testing.T) {
			doc := []byte("exceptions:\n  - rule: \"HISS-19\"\n    reason: \"a" + tc.sep + "b\"\n    fingerprint: \"111100000000\"\n")
			got, breakErr := DedupeFingerprintLines(context.Background(), doc)
			if breakErr != nil || !reflect.DeepEqual(got, map[int]bool{5: true}) {
				t.Fatalf("%s lines = %v, %v; want {5}", tc.name, got, breakErr)
			}
		})
	}
}

// manifestWithYAMLLines builds a manifest of lineCount YAML lines whose block-scalar fingerprint sits on the last line.
func manifestWithYAMLLines(lineCount int) []byte {
	const header = "exceptions:\n  - rule: \"HISS-19\"\n    path: \"a.py\"\n    fingerprint: |-\n"
	return []byte(header + strings.Repeat("\n", lineCount-5) + "      111100000000")
}

// TestDedupeFingerprintLinesScanBound pins the 200,000-line HISS-02 scan bound at limit-1, limit and limit+1.
func TestDedupeFingerprintLinesScanBound(t *testing.T) {
	const limit = 200_000
	for _, total := range []int{limit - 1, limit} {
		got, err := DedupeFingerprintLines(context.Background(), manifestWithYAMLLines(total))
		if err != nil || !reflect.DeepEqual(got, map[int]bool{total: true}) {
			t.Fatalf("%d lines = %v, %v; want {%d}", total, got, err, total)
		}
	}
	_, err := DedupeFingerprintLines(context.Background(), manifestWithYAMLLines(limit+1))
	if err == nil || !strings.Contains(err.Error(), "200001 YAML lines, over the 200000 bound") {
		t.Fatalf("%d lines error = %v, want bound refusal", limit+1, err)
	}
}

// TestDedupeFingerprintLinesRefusesYAMLAliases refuses YAML aliases on exceptions, an exception entry, rule or
// fingerprint with a field-specific alias error, both on decoded YAML nodes and through DedupeFingerprintLines.
func TestDedupeFingerprintLinesRefusesYAMLAliases(t *testing.T) {
	cases := []struct {
		name  string
		field string
		doc   string
	}{
		{
			name:  "fingerprint_alias",
			field: "fingerprint",
			doc: "version: 1\nexceptions:\n" +
				"  - rule: \"HISS-19\"\n    path: \"a.py\"\n    fingerprint: &fp \"111100000000\"\n    category: \"D\"\n    reason: \"category D: first\"\n    entered: \"2026-12-01\"\n    expires: \"2027-03-01\"\n" +
				"  - rule: \"HISS-19\"\n    path: \"b.py\"\n    fingerprint: *fp\n    category: \"D\"\n    reason: \"category D: second\"\n    entered: \"2026-12-01\"\n    expires: \"2027-03-01\"\n",
		},
		{
			name:  "rule_alias",
			field: "rule",
			doc: "version: 1\nexceptions:\n" +
				"  - rule: &r \"HISS-19\"\n    path: \"a.py\"\n    fingerprint: \"111100000000\"\n    category: \"D\"\n    reason: \"category D: first\"\n    entered: \"2026-12-01\"\n    expires: \"2027-03-01\"\n" +
				"  - rule: *r\n    path: \"b.py\"\n    fingerprint: \"222200000000\"\n    category: \"D\"\n    reason: \"category D: second\"\n    entered: \"2026-12-01\"\n    expires: \"2027-03-01\"\n",
		},
		{
			name:  "entry_alias",
			field: "entry",
			doc: "version: 1\nexceptions:\n" +
				"  - &e\n    rule: \"HISS-19\"\n    path: \"a.py\"\n    fingerprint: \"111100000000\"\n" +
				"  - *e\n",
		},
		{
			name:  "merge_entry_alias",
			field: "entry",
			doc: "version: 1\nexceptions:\n" +
				"  - &e\n    rule: \"HISS-19\"\n    category: \"D\"\n    reason: \"category D: shared\"\n    entered: \"2026-12-01\"\n    expires: \"2027-03-01\"\n" +
				"  - <<: *e\n    path: \"b.py\"\n    fingerprint: \"111100000000\"\n",
		},
		{
			name:  "exceptions_alias",
			field: "exceptions",
			doc:   "version: 1\nx_anchored: &excs\n  - rule: \"HISS-19\"\n    path: \"a.py\"\n    fingerprint: \"111100000000\"\nexceptions: *excs\n",
		},
	}
	for i := 0; i < len(cases); i++ {
		tc := cases[i]
		t.Run(tc.name, func(t *testing.T) {
			if tc.field == "fingerprint" || tc.field == "rule" {
				if _, parseErr := ParseManifest(".standards.yaml", []byte(tc.doc)); parseErr != nil {
					t.Fatalf("ParseManifest rejected valid YAML alias fixture: %v", parseErr)
				}
			}
			if tc.field != "exceptions" {
				assertEntryNodeAliasRefused(t, tc.doc, tc.field)
			}
			_, err := DedupeFingerprintLines(context.Background(), []byte(tc.doc))
			if !errors.Is(err, ErrDedupeFingerprintAlias) || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("DedupeFingerprintLines(%s) err = %v, want ErrDedupeFingerprintAlias naming %s", tc.name, err, tc.field)
			}
		})
	}
	assertDedupeFingerprintContextAndNilBoundaries(t)
}

// assertEntryNodeAliasRefused verifies dedupeFingerprintLine refuses the second exceptions entry's YAML alias node.
func assertEntryNodeAliasRefused(t *testing.T, docText, field string) {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(docText), &doc); err != nil {
		t.Fatalf("unmarshal alias fixture: %v", err)
	}
	entries := policyMember(doc.Content[0], "exceptions")
	yamlLines := strings.Split(yamlLineReplacer.Replace(docText), "\n")
	if _, err := dedupeFingerprintLine(yamlLines, entries.Content[1]); !errors.Is(err, ErrDedupeFingerprintAlias) || !strings.Contains(err.Error(), field) {
		t.Errorf("dedupeFingerprintLine(%s) err = %v, want ErrDedupeFingerprintAlias naming %s", field, err, field)
	}
}

// assertDedupeFingerprintContextAndNilBoundaries covers nil/cancelled contexts and nil YAML entry boundaries.
func assertDedupeFingerprintContextAndNilBoundaries(t *testing.T) {
	t.Helper()
	//nolint:staticcheck // SA1012: intentionally verifying fail-closed nil context guard.
	if _, err := DedupeFingerprintLines(nil, []byte("version: 1\n")); err == nil {
		t.Error("nil context accepted, want error")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := DedupeFingerprintLines(ctx, []byte("version: 1\n")); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled context err = %v, want context.Canceled", err)
	}
	if line, err := dedupeFingerprintLine(nil, nil); err != nil || line != 0 {
		t.Errorf("nil entry node = (%d, %v), want (0, nil)", line, err)
	}
}
