package config

import (
	"context"
	"reflect"
	"testing"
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
