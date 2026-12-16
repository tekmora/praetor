// SPDX-License-Identifier: EUPL-1.2

package gomanifest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
)

func TestDiscoverGoModulesCheckedJoinedMissingWork(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.org/root\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if dirs, err := DiscoverGoModulesChecked(t.Context(), root); err != nil || len(dirs) != 1 {
		t.Fatalf("absent workspace: dirs=%v err=%v", dirs, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	dirs, err := DiscoverGoModulesChecked(testsupport.MissingCancellation{Context: ctx}, root)
	if dirs != nil || !errors.Is(err, os.ErrNotExist) || !errors.Is(err, context.Canceled) {
		t.Fatalf("lost workspace failure: dirs=%v err=%v", dirs, err)
	}
}
