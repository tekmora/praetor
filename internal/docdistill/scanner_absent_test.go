// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package docdistill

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
	_, err := scanWorkflowActions(ctx, t.TempDir())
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
	if _, err := scanWorkflowActions(ctx, repo); !errors.Is(err, context.Canceled) {
		t.Fatalf("scan of empty workflow directory returned %v, want cancellation", err)
	}
}

// TestScanWorkflowActionsDistinguishesAbsentFromMisplaced: an absent workflow directory yields
// no references, while a regular file where the directory belongs is an error on every host.
func TestScanWorkflowActionsDistinguishesAbsentFromMisplaced(t *testing.T) {
	if refs, err := scanWorkflowActions(t.Context(), t.TempDir()); err != nil || len(refs) != 0 {
		t.Fatalf("absent workflow directory was not an empty scan: %v %v", refs, err)
	}
	for _, file := range []string{".github", filepath.Join(".github", "workflows")} {
		repo := t.TempDir()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(repo, file)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, file), []byte("not a directory"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := scanWorkflowActions(t.Context(), repo); err == nil {
			t.Fatalf("a regular file at %s was read as an empty workflow directory", file)
		}
	}
}
