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
`)
	lines, err := DedupeFingerprintLines(context.Background(), manifest)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[int]bool{5: true, 11: true}; !reflect.DeepEqual(lines, want) {
		t.Errorf("lines = %v, want %v", lines, want)
	}
	if lines, err := DedupeFingerprintLines(context.Background(), []byte("version: 1\n")); err != nil || len(lines) != 0 {
		t.Errorf("no exceptions = %v, %v; want none", lines, err)
	}
	if _, err := DedupeFingerprintLines(context.Background(), []byte("exceptions: {a: b}\n")); err == nil {
		t.Error("exceptions that is no sequence must be refused")
	}
	if _, err := DedupeFingerprintLines(context.Background(), []byte("- a\n- b\n")); err == nil {
		t.Error("a manifest that is no mapping must be refused")
	}
}
