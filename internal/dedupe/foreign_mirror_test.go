// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package dedupe_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/dedupe"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	mirrorModeEnv = "PRAETOR_TEST_JSCPD_MIRROR_MODE"
	mirrorRecord  = "mirror-input"
	mirrorTimeout = 30 * time.Second
)

// recordMirrorInput runs in the fake scanner. Resolve its sole input while the
// mirror exists, then publish the path atomically in the fixture repository.
func recordMirrorInput(mode string) int {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "-s" {
		return 2
	}
	input, err := filepath.EvalSymlinks(os.Args[len(os.Args)-1])
	if err != nil {
		return 2
	}
	if err := util.WriteFileAtomic(mirrorRecord, []byte(input), util.SecureFilePerm); err != nil {
		return 2
	}
	switch mode {
	case "exit_1":
		return 1
	case "cancel":
		time.Sleep(2 * mirrorTimeout) // The parent cancels once the record appears.
		return 2
	default:
		return 0
	}
}

// TestJscpdLicenceMirror checks confinement and cleanup on success, failure and cancellation.
func TestJscpdLicenceMirror(t *testing.T) {
	for _, mode := range []string{"success", "exit_1", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			root, tmp := t.TempDir(), t.TempDir()
			writeFile(t, root, "licensed.c", reuseNotice+"int value;\n")
			t.Setenv("TMPDIR", tmp)
			t.Setenv("TMP", tmp) // Windows uses TMP before TEMP.
			t.Setenv(mirrorModeEnv, mode)
			testsupport.UseFakeJscpd(t, "jscpd "+dedupe.JscpdVersion)

			ctx, cancel := context.WithTimeout(t.Context(), mirrorTimeout)
			var watcher sync.WaitGroup
			defer watcher.Wait()
			defer cancel()
			if mode == "cancel" {
				watcher.Go(func() { cancelOnMirrorRecord(t, ctx, cancel, root) })
			}
			_, err := dedupe.ScanRepoContext(ctx, root)
			checkMirrorExit(t, mode, err)
			checkMirrorCleanup(t, root, tmp)
		})
	}
}

// cancelOnMirrorRecord waits for the scanner to observe the staged file before cancelling.
func cancelOnMirrorRecord(t *testing.T, ctx context.Context, cancel context.CancelFunc, root string) {
	t.Helper()
	const interval = 10 * time.Millisecond
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for i := 0; i < int(mirrorTimeout/interval); i++ {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		_, err := os.Stat(filepath.Join(root, mirrorRecord))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Errorf("wait for jscpd input record: %v", err)
		}
		cancel()
		return
	}
}

// checkMirrorExit distinguishes the requested exit from fixture errors and timeouts.
func checkMirrorExit(t *testing.T, mode string, err error) {
	t.Helper()
	switch mode {
	case "exit_1":
		if exit, ok := errors.AsType[*exec.ExitError](err); !ok || exit.ExitCode() != 1 {
			t.Errorf("scan error = %v, want jscpd exit 1", err)
		}
	case "cancel":
		if !errors.Is(err, context.Canceled) {
			t.Errorf("scan error = %v, want context cancellation", err)
		}
	default:
		if err != nil {
			t.Errorf("scan failed: %v", err)
		}
	}
}

// checkMirrorCleanup also requires evidence that jscpd received a staged input.
func checkMirrorCleanup(t *testing.T, root, tmp string) {
	t.Helper()
	entries, err := os.ReadDir(tmp)
	if err != nil || len(entries) != 0 {
		t.Errorf("TMPDIR after scan = %q, err = %v, want empty", entries, err)
	}
	input, err := util.ReadConfinedLimited(root, mirrorRecord, 1<<16)
	if err != nil {
		t.Fatalf("read jscpd input record: %v", err)
	}
	rel, under, err := testsupport.PathUnder(tmp, string(input))
	if err != nil || !under || filepath.Base(rel) != "licensed.c" {
		t.Errorf("jscpd input %q, want licensed.c under TMPDIR %q (err = %v)", input, tmp, err)
	}
}
