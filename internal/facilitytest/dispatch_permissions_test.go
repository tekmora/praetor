// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package facilitytest

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// TestRunnerOutputPermissionsAndCollision checks private creation and preserves the
// previous output when a second invocation encounters the same directory.
func TestRunnerOutputPermissionsAndCollision(t *testing.T) {
	root := t.TempDir()
	output := filepath.Join(root, "output")
	// With a PATHEXT extension, Windows skips the lookup and the failure surfaces
	// as a not-exist OS error; an extensionless path yields exec.ErrNotFound.
	runner := filepath.Join(root, "missing-runner.exe")
	run := func() error {
		return runDispatchRunner(t.Context(), runner, "", root, output, io.Discard, io.Discard)
	}
	if err := run(); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing runner: %v", err)
	}
	t.Run("private directory", func(t *testing.T) {
		testsupport.SkipIfDirectoryModeUnenforced(t)
		info, err := os.Stat(output)
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode&0o077 != 0 || mode&0o100 == 0 {
			t.Fatalf("output mode %o: want owner traversal and no group or other access", mode)
		}
	})
	marker := filepath.Join(output, "previous")
	if err := os.WriteFile(marker, []byte("retained"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("preexisting output: %v", err)
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "retained" {
		t.Fatalf("previous output: %q, %v", data, err)
	}
}
