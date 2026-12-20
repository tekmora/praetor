package util

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestStatConfined describes a file inside root, refuses a name that leaves root and reports a missing one.
func TestStatConfined(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "manifest.yaml"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := StatConfined(root, "manifest.yaml")
	if err != nil || info.Size() != 1 {
		t.Fatalf("StatConfined = %v, %v; want the one-byte file", info, err)
	}
	outside := filepath.Join(other, "outside.yaml")
	if err := os.WriteFile(outside, []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	escape, err := filepath.Rel(root, outside)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := StatConfined(root, escape); err == nil {
		t.Error("a name leaving root must be refused")
	}
	if _, err := StatConfined(root, "missing.yaml"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file error = %v, want fs.ErrNotExist", err)
	}
	if _, err := StatConfined(filepath.Join(root, "no-such-dir"), "manifest.yaml"); err == nil {
		t.Error("a missing root must be refused")
	}
}
