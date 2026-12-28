package util

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestReadFileTail: the last limit bytes come back and a cut is reported (positive); a file no
// longer than the limit comes back whole and uncut, at the limit and below it (boundary); a
// missing file, a directory and a limit of zero are refused (negative).
func TestReadFileTail(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "log")
	if err := os.WriteFile(path, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		limit int64
		want  string
		cut   bool
	}{{4, "6789", true}, {9, "123456789", true}, {10, "0123456789", false}, {11, "0123456789", false}} {
		data, cut, err := ReadFileTail(path, tc.limit)
		if err != nil || string(data) != tc.want || cut != tc.cut {
			t.Errorf("limit %d: %q cut=%t err=%v, want %q cut=%t", tc.limit, data, cut, err, tc.want, tc.cut)
		}
	}
	if _, _, err := ReadFileTail(filepath.Join(dir, "missing"), 4); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
	if _, _, err := ReadFileTail(dir, 4); !errors.Is(err, ErrNotRegularFile) {
		t.Errorf("directory: %v", err)
	}
	if _, _, err := ReadFileTail(path, 0); !errors.Is(err, ErrInvalidReadLimit) {
		t.Errorf("zero limit: %v", err)
	}
}
