// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// TestLocalQueueCompletionPriority exercises class selection through the admit CLI.
func TestLocalQueueCompletionPriority(t *testing.T) {
	for _, tc := range []struct {
		name, products, earlierClass, flag, env string
		wantRun                                 bool
	}{
		{"configured product overtakes plain", "org/product", "plain", "--completion", "", true},
		{"configured product matches origin case-insensitively", "Org/PRODUCT", "plain", "--completion", "", true},
		{"older completion goes first", "org/product", "completion", "--completion", "", false},
		{"without configuration uses FIFO", "", "plain", "--completion", "", false},
		{"non-product completion stays plain", "org/another", "plain", "--completion", "", false},
		{"environment default selects completion", "org/product", "plain", "", "true", true},
		{"flag overrides environment", "org/product", "plain", "--completion=false", "true", false},
		{"true flag overrides malformed environment", "org/product", "plain", "--completion", "invalid", true},
		{"false flag overrides malformed environment", "org/product", "plain", "--completion=false", "invalid", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PRAETOR_ADMIT_PRODUCT_REPOS", tc.products)
			t.Setenv("PRAETOR_ADMIT_COMPLETION", tc.env)
			localBuilderFixture(t, "3")
			prepareLocalQueueWithoutRuntimeDir(t)
			plantCLIQueueWaiter(t, tc.earlierClass)
			args := localBuilderArgs("500ms", "sh", "-c", "echo ran")
			if tc.flag != "" {
				args = append([]string{tc.flag}, args...)
			}
			out, log, code := runAdmitCaptured(t, args...)
			if tc.wantRun {
				if code != 0 || out != "ran\n" {
					t.Fatalf("completion did not run: exit %d, stdout %q, stderr %q", code, out, log)
				}
			} else if code == 0 || out != "" || !strings.Contains(log, "queue position 2/2") {
				t.Fatalf("older waiter was bypassed: exit %d, stdout %q, stderr %q", code, out, log)
			}
			assertOnlyEarlierQueueWaiter(t)
		})
	}
}

// TestLocalQueueRejectsMalformedCompletionDefault checks the path that needs the environment value.
func TestLocalQueueRejectsMalformedCompletionDefault(t *testing.T) {
	localBuilderFixture(t, "3")
	t.Setenv(admitCompletionEnv, "invalid")
	out, log, code := runAdmitCaptured(t, localBuilderArgs("500ms", "sh", "-c", "echo ran")...)
	if code == 0 || out != "" || !strings.Contains(log, admitCompletionEnv+" requires a boolean") {
		t.Fatalf("malformed default: exit %d, stdout %q, stderr %q", code, out, log)
	}
}

// TestLocalQueueNestedIgnoresMalformedCompletionDefault runs a nested step on its inherited lease.
func TestLocalQueueNestedIgnoresMalformedCompletionDefault(t *testing.T) {
	localBuilderFixture(t, "1")
	t.Setenv(admitCompletionEnv, "false")
	inner := localBuilderArgs("2s", "sh", "-c", "echo nested-ran")
	command := localBuilderCLI(t, inner[1:])
	outer := append([]string{"sh", "-ec", `PRAETOR_ADMIT_COMPLETION=invalid "$@"`, "nested"}, command...)
	out, log, code := runAdmitCaptured(t, localBuilderArgs("2s", outer...)...)
	if code != 0 || !strings.Contains(out, "nested-ran\n") || strings.Count(log, "planted scope limits") != 1 {
		t.Fatalf("nested step: exit %d, stdout %q, stderr %q", code, out, log)
	}
}

// TestRemoteAdmitIgnoresMalformedCompletionDefault runs a remote step with an invalid local default.
func TestRemoteAdmitIgnoresMalformedCompletionDefault(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventory(t, "best")
	t.Setenv(admitCompletionEnv, "invalid")
	out, log, code := runAdmitCaptured(t, "--", "sh", "-c", "echo ran")
	if code != 0 || out != "ran\n" {
		t.Fatalf("remote step: exit %d, stdout %q, stderr %q", code, out, log)
	}
}

// TestRemoteAdmitRejectsMalformedFallbackCompletionDefault refuses before starting a remote step.
func TestRemoteAdmitRejectsMalformedFallbackCompletionDefault(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventory(t, "best")
	t.Setenv(admitCompletionEnv, "invalid")
	out, log, code := runAdmitCaptured(t, "--fallback", "local", "--", "sh", "-c", "echo ran")
	if code == 0 || out != "" || strings.Contains(log, " admitted ") ||
		!strings.Contains(log, admitCompletionEnv+" requires a boolean") {
		t.Fatalf("malformed fallback default: exit %d, stdout %q, stderr %q", code, out, log)
	}
}

// TestLocalQueueRuntimeDirectoryRestored checks that the fixture only unsets the variable for its subtest.
func TestLocalQueueRuntimeDirectoryRestored(t *testing.T) {
	runtimeDir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	t.Run("without runtime directory", func(t *testing.T) {
		prepareLocalQueueWithoutRuntimeDir(t)
		if _, present := os.LookupEnv("XDG_RUNTIME_DIR"); present {
			t.Fatal("fixture did not unset XDG_RUNTIME_DIR")
		}
	})
	if got := os.Getenv("XDG_RUNTIME_DIR"); got != runtimeDir {
		t.Fatalf("XDG_RUNTIME_DIR after fixture = %q, want %q", got, runtimeDir)
	}
}

// prepareLocalQueueWithoutRuntimeDir clears the runtime directory and enters a checkout's subdirectory.
func prepareLocalQueueWithoutRuntimeDir(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_RUNTIME_DIR", "")
	if err := os.Unsetenv("XDG_RUNTIME_DIR"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	admitFixtureGit(t, dir, "init", "--quiet", "--template=")
	admitFixtureGit(t, dir, "remote", "add", "origin", "git@example.test:org/product.git")
	t.Chdir(filepath.Dir(writeFixtureFile(t, dir, "sub/file", "")))
}

// plantCLIQueueWaiter represents an older live process independently of the flag under test.
func plantCLIQueueWaiter(t *testing.T, class string) {
	t.Helper()
	pid := os.Getpid()
	tick, err := util.ProcStartTick("/proc", pid)
	if err != nil {
		t.Fatal(err)
	}
	bootID, err := util.ReadFileLimited("/proc/sys/kernel/random/boot_id", 64)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.Abs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{
		"pid": pid, "identity": fmt.Sprintf("%d %d", pid, tick),
		"created": time.Now().Add(-time.Minute), "class": class, "label": "older", "directory": dir,
		"schedule": map[string]any{"boot_id": strings.TrimSpace(string(bootID)), "order": 1, "until": int64(math.MaxInt64), "limit": 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	queue := cliQueueFixtureDir()
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the fixture queue needs owner search access
	if err := os.Mkdir(queue, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, queue, fmt.Sprintf("pending-%d-fixture.json", pid), string(data))
}

// assertOnlyEarlierQueueWaiter checks admission and timeout both remove the caller's record.
func assertOnlyEarlierQueueWaiter(t *testing.T) {
	t.Helper()
	pending, err := filepath.Glob(filepath.Join(cliQueueFixtureDir(), "pending-*.json"))
	if err != nil || len(pending) != 1 || !strings.HasSuffix(pending[0], "-fixture.json") {
		t.Fatalf("pending records after caller finished: %v, %v", pending, err)
	}
}

// cliQueueFixtureDir names the fixture's queue independently of its lease directories.
func cliQueueFixtureDir() string {
	return filepath.Join(os.Getenv("ADMIT_FIXTURE_TEMP_ROOT"), fmt.Sprintf("praetor-admit-queue-%d", os.Getuid()))
}
