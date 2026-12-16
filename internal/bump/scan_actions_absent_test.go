package bump

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestScanWorkflowActionsCanceledMissingDirectory(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err := ScanWorkflowActions(ctx, t.TempDir())
	if !errors.Is(err, context.Canceled) || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing workflow directory under cancellation: %v", err)
	}
}

func TestScanWorkflowActionsCanceledEmptyDirectory(t *testing.T) {
	repo := t.TempDir()
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(filepath.Join(repo, ".github", "workflows"), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := ScanWorkflowActions(ctx, repo); !errors.Is(err, context.Canceled) {
		t.Fatalf("scan of empty workflow directory returned %v, want cancellation", err)
	}
}

// TestScanWorkflowActionsDistinguishesAbsentFromMisplaced covers both sides of treating a
// missing workflow directory as "no workflows". On Windows, reading a directory whose path is
// a regular file reports not-exist, so a misplaced .github/workflows file used to be read as an
// empty scan there while POSIX refused it.
func TestScanWorkflowActionsDistinguishesAbsentFromMisplaced(t *testing.T) {
	absent := t.TempDir()
	if got, warnings, err := ScanWorkflowActions(t.Context(), absent); err != nil || len(got) != 0 || len(warnings) != 0 {
		t.Fatalf("absent workflow directory was not an empty scan: %v %v %v", got, warnings, err)
	}
	for _, file := range []string{".github", filepath.Join(".github", "workflows")} {
		repo := t.TempDir()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(repo, file)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, file), []byte("not a directory"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ScanWorkflowActions(t.Context(), repo); err == nil {
			t.Fatalf("a regular file at %s was read as an empty workflow directory", file)
		}
	}
}
