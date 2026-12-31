// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/admission"
	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

const admitHoldLeaseEnv = "ADMIT_TEST_HOLD_EXECUTOR_LEASE"

const (
	admitRemoteCancelMarkerPoll  = 10 * time.Millisecond
	admitRemoteCancelMarkerWait  = 30 * time.Second
	admitRemoteCancelAfterCancel = 8 * time.Second
)

// TestRunAdmit_FallbackBudgetAfterLongRemoteStep proves that a remote step which ran longer than
// --wait (but within --timeout) before the executor was lost still gets a fresh local admission
// budget, and runs locally exactly once.
func TestRunAdmit_FallbackBudgetAfterLongRemoteStep(t *testing.T) {
	needShell(t)
	if runtime.GOOS != "linux" {
		t.Skipf("local fallback needs linux, have %s", runtime.GOOS)
	}
	// Configure the marker before newAdmitFixture snapshots the child environment.
	ran := filepath.Join(t.TempDir(), "remote-ran")
	t.Setenv("ADMIT_TEST_REMOTE_RAN", ran)
	t.Setenv(admitBuilderLimitEnv, "3")
	f := newAdmitFixture(t)
	f.inventory(t, "late-evict")
	start := time.Now()
	t.Setenv(admission.LandingEnv, "") // a landing step stays one when it comes back
	out, log, code := f.automatic(t, `echo "planted-local $PRAETOR_ADMIT_LANDING"`, "--landing", "--wait", "1s", "--timeout", "1m", "--poll", "10ms",
		"--fallback", "local", "--min-available-gib", "0", "--min-swap-free-gib", "0", "--max-load", "0")
	elapsed := time.Since(start)
	if _, err := os.Stat(ran); err != nil {
		t.Fatalf("remote step never started: %v (exit %d, elapsed %s, stdout %q, log %q)", err, code, elapsed, out, log)
	}
	// The stub sleeps 2s before disconnecting; the loss must happen after --wait (1s) has elapsed.
	if elapsed < 1900*time.Millisecond {
		t.Fatalf("remote loss was not delayed past --wait: elapsed %s (exit %d, stdout %q, log %q)", elapsed, code, out, log)
	}
	if code != 0 || out != "planted-local 1\n" || strings.Count(log, "admission fallback: running on local") != 1 ||
		!strings.Contains(log, "admission fallback: running on local after executor late-evict lost the step mid-run") {
		t.Fatalf("fallback after a remote step longer than --wait: %d %q %q", code, out, log)
	}
	f.assertClean(t)
}

// needShell skips a test whose step is a POSIX shell command where no sh is on PATH (a Windows
// runner without Git's usr/bin); the admission logic itself is covered by internal/admission.
func needShell(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skipf("no sh on PATH on %s: %v", runtime.GOOS, err)
	}
}

// Positive: the flags set the policy, the limits and the bounds; the label defaults to the
// command's name.
func TestParseAdmit_Positive_FlagsAndDefaults(t *testing.T) {
	opts, err := parseAdmit([]string{"--memory-high", "8G", "--memory-max", "12G", "--memory-swap-max", "0", "--min-available-gib", "20",
		"--wait", "1m", "--", "make", "verify-all"})
	if err != nil {
		t.Fatal(err)
	}
	if opts.label != "make" || opts.policy.MinAvailableBytes != 20<<30 || opts.limits.MemorySwapMax != "0" || opts.wait != time.Minute ||
		strings.Join(opts.argv, " ") != "make verify-all" {
		t.Fatalf("options %+v", opts)
	}
	// Past `--` a word that looks like a flag of admit belongs to the command.
	opts, err = parseAdmit([]string{"--label", "build", "--", "make", "--wait", "-j4"})
	if err != nil || opts.wait != 6*time.Hour || strings.Join(opts.argv, " ") != "make --wait -j4" {
		t.Fatalf("command flags after --: %+v, %v", opts, err)
	}
}

// Negative: no command, a non-positive bound, a threshold past the bound and a limit systemd
// would misread are each refused before anything runs.
func TestParseAdmit_Negative_Refused(t *testing.T) {
	for _, args := range [][]string{
		{"--label", "x"},
		{"--wait", "0s", "--", "true"},
		{"--min-available-gib", "99999999", "--", "true"},
		{"--memory-max", "1.5G", "--", "true"},
		{"--memory-swap-max", "lots", "--", "true"},
		{"--min-workspace-free-gib", "1048577", "--", "true"},
		{"--min-workspace-free-gib", "17179869184", "--", "true"}, // 2^34 GiB wraps to 0 bytes, which would judge nothing
		{"--min-workspace-free-gib", "-1", "--", "true"},
	} {
		if _, err := parseAdmit(args); err == nil {
			t.Errorf("parseAdmit(%q) accepted", args)
		}
	}
	for value, want := range map[string]uint64{"0": 0, "1048576": 1 << 50} {
		opts, err := parseAdmit([]string{"--min-workspace-free-gib", value, "--", "true"})
		if err != nil || opts.policy.MinWorkspaceFreeBytes != want {
			t.Errorf("--min-workspace-free-gib %s: %d %v, want %d", value, opts.policy.MinWorkspaceFreeBytes, err, want)
		}
	}
}

// TestRunAdmit_Negative_UnderThresholdRefused checks that a spent local wait returns 75 without starting the step.
func TestRunAdmit_Negative_UnderThresholdRefused(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local admission requires Linux")
	}
	needShell(t)
	admitStubTools(t)
	stats, readErr := admission.HostReader(".")(t.Context())
	out, err := captureStdout(t, func() error {
		return runAdmit([]string{"--local", "--min-available-gib", "1000000", "--wait", "1s", "--poll", "200ms", "--", "sh", "-c", "echo step-ran"})
	})
	if readErr == nil && stats.RAMTotalBytes == 0 {
		if err != nil || !strings.Contains(out, "step-ran") {
			t.Fatalf("on %s memory is not measurable and the step is admitted unjudged: %v, output %q", runtime.GOOS, err, out)
		}
		return
	}
	if exitCodeOf(err) != 75 || !strings.Contains(err.Error(), "still held") || strings.Contains(out, "step-ran") {
		t.Fatalf("an under-threshold step was not refused: %v, output %q", err, out)
	}
}

// Boundary: the step's own exit status comes back as praetorctl's, and a passing step returns nil.
func TestRunAdmit_Boundary_ExitStatusPassesThrough(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local admission requires Linux")
	}
	needShell(t)
	admitStubTools(t)
	err := runAdmit([]string{"--local", "--min-available-gib", "0", "--min-swap-free-gib", "0", "--max-load", "0", "--wait", "10s", "--",
		"sh", "-c", "exit 3"})
	var status exitStatusError
	if !errors.As(err, &status) || status.code != 3 {
		t.Fatalf("exit 3 came back as %v", err)
	}
	if err := runAdmit([]string{"--local", "--min-available-gib", "0", "--min-swap-free-gib", "0", "--max-load", "0", "--", "sh", "-c", "exit 0"}); err != nil {
		t.Fatalf("a passing step: %v", err)
	}
}

// TestRunAdmit_RemoteHeadroomAndGateStatus proves that remote admission selects the executor with the greatest headroom and preserves child exit codes.
func TestRunAdmit_RemoteHeadroomAndGateStatus(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventory(t, "adequate", "best", "busy", "down")
	for _, status := range []int{0, 3, 255} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			out, log, code := runAdmitCaptured(t, "--remote", "--label", "gate-fixture", "--", "sh", "-ec", `
test "$(git rev-parse HEAD)" = "$1"
test "$(git write-tree)" = "$2"
test "$(cat file)" = staged
test ! -e untracked
test "$4" = "argument with 'quotes' and \$literal"
printf 'planted gate stdout %s\n' "$ADMIT_STUB_HOST"
printf 'planted gate stderr\n' >&2
exit "$3"`, "gate", f.head, f.tree, fmt.Sprint(status), "argument with 'quotes' and $literal")
			if code != status || !strings.Contains(out, "planted gate stdout best") {
				t.Fatalf("wanted best executor with exit %d, got %d, stdout %q, stderr %q", status, code, out, log)
			}
			for _, want := range []string{"admitted gate-fixture on best", "busy held: pod cpu pressure 60.0%", "down skipped: probe failed", "planted gate stderr", "GOMAXPROCS="} {
				if !strings.Contains(log, want) {
					t.Errorf("stderr lacks %q: %q", want, log)
				}
			}
			f.assertClean(t)
		})
	}
}

// TestRunAdmit_RemoteTieUsesLoadPerCore proves that tie-breaking between executors with equal headroom chooses the executor with lower load per core.
func TestRunAdmit_RemoteTieUsesLoadPerCore(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventory(t, "tie-small", "tie-large")
	out, log, code := runAdmitCaptured(t, "--remote", "--", "sh", "-c", `printf '%s' "$ADMIT_STUB_HOST"`)
	if code != 0 || out != "tie-large" || !strings.Contains(log, "on tie-large") {
		t.Fatalf("tie result: %d %q %q", code, out, log)
	}
	f.assertClean(t)
}

// TestRunAdmit_EmptyLocalCap reaches the remote step and validates the cap only on local fallback.
func TestRunAdmit_EmptyLocalCap(t *testing.T) {
	f := newAdmitFixture(t)
	t.Setenv(admitLocalLeaseEnv, "")
	t.Setenv(admitBuilderLimitEnv, "")
	f.inventory(t, "best")
	out, log, code := runAdmitCaptured(t, "--remote", "--", "true")
	if code != 0 || out != "" || !strings.Contains(log, "admitted true on best") {
		t.Fatalf("remote selection: exit %d, stdout %q, stderr %q", code, out, log)
	}
	f.assertClean(t)
	f.inventory(t, "evict")
	out, log, code = f.automatic(t, "true", "--fallback=local")
	if code == 0 || out != "" || !strings.Contains(log, "admission fallback") {
		t.Fatalf("remote loss: exit %d, stdout %q, stderr %q", code, out, log)
	}
	if runtime.GOOS == "linux" && !strings.Contains(log, admitBuilderLimitEnv) {
		t.Fatalf("local fallback accepted the empty cap: %s", log)
	}
	f.assertClean(t)
}

// TestRunAdmit_RemoteRefusesDownAndHeldByName proves that unresponsive or overloaded executors are refused with status 75 when wait timeout expires.
func TestRunAdmit_RemoteRefusesDownAndHeldByName(t *testing.T) {
	for _, name := range []string{"down", "busy", "incomplete", "slow"} {
		t.Run(name, func(t *testing.T) {
			f := newAdmitFixture(t)
			f.inventory(t, name)
			out, log, code := runAdmitCaptured(t, "--remote", "--wait", "150ms", "--", "sh", "-c", "echo ran")
			if code != 75 || out != "" || !strings.Contains(log, name) || !strings.Contains(log, "no remote executor admitted") {
				t.Fatalf("refusal for %s: %d %q %q", name, code, out, log)
			}
			f.assertClean(t)
		})
	}
}

// TestRunAdmit_RemoteSlowExecutorDoesNotBlockHealthy proves that slow executor probes run concurrently and do not delay admission on healthy executors.
func TestRunAdmit_RemoteSlowExecutorDoesNotBlockHealthy(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventory(t, "slow", "best")
	start := time.Now()
	out, log, code := runAdmitCaptured(t, "--remote", "--wait", "20s", "--", "sh", "-c", `printf '%s' "$ADMIT_STUB_HOST"`)
	if code != 0 || out != "best" || !strings.Contains(log, "slow skipped: probe failed") || time.Since(start) >= 14*time.Second {
		t.Fatalf("slow executor blocked a healthy peer: %d %q %q", code, out, log)
	}
	f.assertClean(t)
}

// TestRunAdmit_RemoteUnfitExecutorRefused refuses with status 69, at the first reading, where no listed executor has what a
// step starts with: no step runs, and no status reads as the step's. An executor that has it takes the step.
func TestRunAdmit_RemoteUnfitExecutorRefused(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventory(t, "bare")
	out, log, code := runAdmitCaptured(t, "--remote", "--wait", "5s", "--poll", "10ms", "--", "sh", "-c", "echo ran")
	if code != 69 || out != "" || !strings.Contains(log, "REFUSED: the executor lacks a program every step needs: bare skipped") ||
		!strings.Contains(log, "setsid (util-linux)") {
		t.Fatalf("unfit executor: %d %q %q", code, out, log)
	}
	f.inventory(t, "bare", "best")
	out, log, code = runAdmitCaptured(t, "--remote", "--", "sh", "-c", "echo ran")
	if code != 0 || out != "ran\n" || !strings.Contains(log, "on best") {
		t.Fatalf("a fit executor beside it: %d %q %q", code, out, log)
	}
	f.assertClean(t)
}

// TestRunAdmit_RemoteTimeoutCleansWorkspace proves that steps exceeding the admission timeout are killed with status 124 and their workspace is removed.
func TestRunAdmit_RemoteTimeoutCleansWorkspace(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventory(t, "best")
	countLimitFromReady(t, f.bin, filepath.Join(t.TempDir(), "ready"))
	out, log, code := runAdmitCaptured(t, "--remote", "--timeout", "150ms", "--", "sh", "-c", `echo started; : >>"$FIXTURE_READY"; sleep 15`)
	if code != 124 || out != "started\n" {
		t.Fatalf("timeout: %d %q %q", code, out, log)
	}
	f.assertClean(t)
}

// countLimitFromReady puts the stand-in for bash into bin: the limit of a remote step then counts from the moment the file
// ready exists, which the step makes itself, however slowly a busy host starts it. The step gets the environment the
// fixture captured for admit, so the two names go in there. PATH must not hold an earlier stand-in: one test, one call.
func countLimitFromReady(t *testing.T, bin, ready string) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skipf("fake executor requires bash: %v", err)
	}
	writeAdmitExecutable(t, bin, "bash", testsupport.ReadyWatcherBash)
	for name, value := range map[string]string{"FIXTURE_BASH": bash, "FIXTURE_READY": ready} {
		if rootCtx, err = util.WithCommandEnvironmentEntry(rootCtx, name, value); err != nil {
			t.Fatal(err)
		}
	}
}

// TestRunAdmit_RemoteBuildParallelism proves that build parallelism dynamically scales with concurrent executor leases and stale locks are pruned.
func TestRunAdmit_RemoteBuildParallelism(t *testing.T) {
	if runAdmitSubprocessLeaseHolder(t) {
		return
	}
	f := newAdmitFixture(t)
	f.inventory(t, "home")
	leaseDir := filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "praetor-admit-leases", "home")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a lease directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(leaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(leaseDir, "999999-stale.lock")
	if err := os.WriteFile(stale, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, log, code := runAdmitCaptured(t, "--remote", "--", "sh", "-c", `printf "%s %s %s\n" "$(nproc)" "$MAKEFLAGS" "$GOMAXPROCS"`)
	if code != 0 || out != "30 -j12 12\n" || !strings.Contains(log, "cores 12 from list and pod cpu.max; 1 concurrent step(s); -j12 GOMAXPROCS=12") {
		t.Fatalf("one step parallelism: %d %q %q", code, out, log)
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale lock file was not removed: %v", err)
	}
	assertNoAdmitLeaseFiles(t, leaseDir)
	stopOther := startAdmitSubprocessLeaseHolder(t, "home")
	out, log, code = runAdmitCaptured(t, "--remote", "--", "sh", "-c", `printf "%s %s %s\n" "$(nproc)" "$MAKEFLAGS" "$GOMAXPROCS"`)
	if code != 0 || out != "30 -j6 6\n" || !strings.Contains(log, "cores 12 from list and pod cpu.max; 2 concurrent step(s); -j6 GOMAXPROCS=6") {
		t.Fatalf("two concurrent parallelism across processes: %d %q %q", code, out, log)
	}
	stopOther()
	assertNoAdmitLeaseFiles(t, leaseDir)
	f.assertClean(t)
}

// TestRunAdmit_RemoteUnreadableLeaseDirectoryRefused proves that an unreadable lease directory fails closed with an informative error.
func TestRunAdmit_RemoteUnreadableLeaseDirectoryRefused(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("unreadable directory permission check requires non-root user")
	}
	f := newAdmitFixture(t)
	f.inventory(t, "home")
	leaseDir := filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "praetor-admit-leases", "home")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a lease directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(leaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(leaseDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Remove(leaseDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Error(err)
		}
	})
	out, log, code := runAdmitCaptured(t, "--remote", "--", "sh", "-c", "echo ran")
	if code != 1 || out != "" || !strings.Contains(log, "executor home: lease directory") {
		t.Fatalf("unreadable lease directory: %d %q %q", code, out, log)
	}
	f.assertClean(t)
}

// TestRunAdmit_RemoteLeaseCapRefused proves that exceeding the executor lease scan cap refuses admission by name without running the step.
func TestRunAdmit_RemoteLeaseCapRefused(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventory(t, "home")
	leaseDir := filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "praetor-admit-leases", "home")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a lease directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(leaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// One more than the cap: the count of the waiter removes stale leases only in a directory within it.
	for i := range 257 {
		if err := os.WriteFile(filepath.Join(leaseDir, fmt.Sprintf("%d-stale.lock", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, log, code := runAdmitCaptured(t, "--remote", "--", "sh", "-c", "echo ran")
	if code != 1 || out != "" || strings.Contains(log, "admitted ") ||
		!strings.Contains(log, "executor home: lease directory exceeds lock file limit") {
		t.Fatalf("lease cap refusal: %d %q %q", code, out, log)
	}
	f.assertClean(t)
}

// assertNoAdmitLeaseFiles asserts that no lingering lease files exist in the specified directory.
func assertNoAdmitLeaseFiles(t *testing.T, leaseDir string) {
	t.Helper()
	entries, err := os.ReadDir(leaseDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("lease files remained after step end: %v %v", entries, err)
	}
}

// runAdmitSubprocessLeaseHolder acquires and holds an executor lease in a subprocess until standard input closes.
func runAdmitSubprocessLeaseHolder(t *testing.T) bool {
	t.Helper()
	name := os.Getenv(admitHoldLeaseEnv)
	if name == "" {
		return false
	}
	_, release, err := admission.AdmitExecutorLease(t.Context(), name, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stdout.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	return true
}

// startAdmitSubprocessLeaseHolder spawns a subprocess holding an executor lease and returns a cleanup function to release it.
func startAdmitSubprocessLeaseHolder(t *testing.T, executor string) func() {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	readyR, readyW := io.Pipe()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	var stderr bytes.Buffer
	done := make(chan error, 1)
	go func() {
		runErr := util.RunCommandPassthrough(ctx, "", "env", stdinR, readyW, &stderr,
			admitHoldLeaseEnv+"="+executor, self, "-test.run=^TestRunAdmit_RemoteBuildParallelism$")
		if closeErr := readyW.CloseWithError(runErr); closeErr != nil {
			runErr = errors.Join(runErr, closeErr)
		}
		done <- runErr
	}()
	var ack [1]byte
	if _, err := io.ReadFull(readyR, ack[:]); err != nil {
		cancel()
		t.Fatalf("subprocess lease holder failed to start: %v (%s)", errors.Join(err, stdinW.Close(), stdinR.Close()), stderr.String())
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			defer cancel()
			closeErr := stdinW.Close()
			_, drainErr := io.Copy(io.Discard, readyR)
			if err := errors.Join(closeErr, drainErr, <-done, stdinR.Close(), readyR.Close()); err != nil {
				t.Fatalf("subprocess lease holder: %v (%s)", err, stderr.String())
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// completeProbeWait is the --wait of a refusal whose text comes from a finished probe. The probe starts the stub
// ssh, which took longer than 150 ms on a host at load 40 and turned the refusal into a timeout (2026-12-22).
// It leaves a probe of the stub ssh, which reads no folder, far more time than it takes.
const completeProbeWait = "6s"

// TestRunAdmit_RemoteNoCoresRefused proves that executors lacking both configured core counts and cgroup quotas are refused.
func TestRunAdmit_RemoteNoCoresRefused(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventoryRaw(t, `{"name":"no-cores","ssh_host":"no-cores","ssh_user":"fixture","workspace_root":"`+f.root+`","memory_gib":64,"class":"cpu-offload"}`)
	out, log, code := runAdmitCaptured(t, "--remote", "--wait", completeProbeWait, "--", "sh", "-c", "echo ran")
	if code != 75 || out != "" || !strings.Contains(log, "executor no-cores: no core count (list cores missing, cpu.max unlimited)") {
		t.Fatalf("no cores: %d %q %q", code, out, log)
	}
}

// TestRunAdmit_RemoteBadMemoryRefused proves that remote executors with missing, unreadable, or mismatched cgroup memory limits are refused.
func TestRunAdmit_RemoteBadMemoryRefused(t *testing.T) {
	for _, tc := range []struct{ host, want string }{
		{"max-mem", "executor max-mem: pod memory.max max is not the step MemoryMax 25769803776"},
		{"bad-mem", "executor bad-mem: pod memory.max 99999999 is not the step MemoryMax 25769803776"},
		{"large-mem", "executor large-mem: pod memory.max 34359738368 is not the step MemoryMax 25769803776"},
		{"missing-mem", "executor missing-mem: pod memory.max unreadable is not the step MemoryMax 25769803776"},
	} {
		t.Run(tc.host, func(t *testing.T) {
			f := newAdmitFixture(t)
			f.inventory(t, tc.host)
			out, log, code := runAdmitCaptured(t, "--remote", "--poll", "10ms", "--", "sh", "-c", "echo ran")
			if code != 1 || out != "" || !strings.Contains(log, tc.want) {
				t.Fatalf("bad memory (%s): %d %q %q", tc.host, code, out, log)
			}
			f.assertClean(t)
		})
	}
}

// TestRunAdmit_RemoteEvictionAndFallback proves that unexpected remote disconnections and marker-less
// wrapper terminations fail closed unless local fallback is enabled, while completed 143 steps keep 143.
func TestRunAdmit_RemoteEvictionAndFallback(t *testing.T) {
	needShell(t)
	for _, host := range []string{"evict", "term-evict"} {
		t.Run(host, func(t *testing.T) {
			assertEvictionAndLocalFallback(t, host)
		})
	}
	f := newAdmitFixture(t)
	f.inventory(t, "best")
	out, log, code := f.automatic(t, "exit 143", "--fallback", "local")
	if code != 143 || out != "" || strings.Contains(log, "lost the step mid-run") || strings.Contains(log, "admission fallback") {
		t.Fatalf("completed step 143: %d %q %q", code, out, log)
	}
	f.assertClean(t)
}

// assertEvictionAndLocalFallback verifies that host fails as lost without --fallback and reruns locally with --fallback local.
func assertEvictionAndLocalFallback(t *testing.T, host string) {
	t.Helper()
	f := newAdmitFixture(t)
	f.inventory(t, host)
	out, log, code := runAdmitCaptured(t, "--remote", "--", "sh", "-c", "echo ran")
	lost := "executor " + host + " lost the step mid-run (evicted or unreachable): machine lost, nothing about the step was judged"
	if code != 74 || !strings.Contains(log, lost) || strings.Contains(out, "ran") {
		t.Fatalf("eviction (%s) without fallback: %d %q %q", host, code, out, log)
	}
	out, log, code = f.automatic(t, "echo planted-local", "--fallback", "local", "--min-available-gib", "0", "--min-swap-free-gib", "0", "--max-load", "0")
	if runtime.GOOS != "linux" {
		assertLocalPlatformRefusal(t, out, log, code)
		return
	}
	if code != 0 || out != "planted-local\n" || !strings.Contains(log, "admission fallback: running on local after executor "+host+" lost the step mid-run") {
		t.Fatalf("eviction (%s) with fallback: %d %q %q", host, code, out, log)
	}
}

// TestRunAdmit_RemoteHeadroomUsesPodCgroup proves that available memory is capped by pod cgroup limits and unreadable cgroups are skipped.
func TestRunAdmit_RemoteHeadroomUsesPodCgroup(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventory(t, "headroom", "unreadable-cgroup")
	out, log, code := runAdmitCaptured(t, "--remote", "--wait", completeProbeWait, "--", "sh", "-c", "echo ran")
	if code != 75 || out != "" || !strings.Contains(log, "headroom held: available 6.0 GiB < 12.0 GiB") ||
		!strings.Contains(log, "unreadable-cgroup skipped: probe failed: \"executor unreadable-cgroup: pod cgroup counters unreadable\"") {
		t.Fatalf("pod headroom hold: %d %q %q", code, out, log)
	}
	_ = f
}

// workspaceEntry declares one executor whose work folder has the given limit, none when it is 0.
func (f admitFixture) workspaceEntry(name string, limitGiB int) string {
	return fmt.Sprintf(`{"name":%q,"ssh_host":%q,"ssh_user":"fixture","workspace_root":%q,"cores":8,"memory_gib":64,"class":"cpu-offload","workspace_gib":%d}`,
		name, name, f.root, limitGiB)
}

// TestRunAdmit_RemoteWorkspaceFloor holds a full work folder although its disk has room, names the figures and the next
// step, and admits it under a lower floor. An unread use holds by name where a limit is declared and nowhere else, and a
// limit below the floor refuses at once.
func TestRunAdmit_RemoteWorkspaceFloor(t *testing.T) {
	f := newAdmitFixture(t)
	for _, tc := range []struct {
		name, host string
		limit      int
		flags      []string
		code       int
		out, want  string
	}{
		{"full folder", "disk-full", 20, []string{"--wait", completeProbeWait}, 75, "", "disk-full held: workspace room 3.0 GiB < 6.0 GiB floor " +
			"(used 17.0 GiB of 20.0 GiB limit, read 0s ago, 50.0 GiB free on its disk, 0.0 GiB reserved for 0 running step(s), 0 without a reading); " +
			"next: if no " +
			`step runs there, remove what a killed session left or trim the caches; largest folders: ".cache" (cache) 14.0 GiB, changed ` +
			`5m0s ago, "praetor-admit.dead" (run folder) 2.0 GiB, changed 13h0m0s ago`},
		{"floor of 3 GiB", "disk-full", 20, []string{"--min-workspace-free-gib", "3"}, 0, "ran\n", "workspace room 3.0 GiB, floor 3.0 GiB"},
		{"unread use", "disk-unread", 20, []string{"--wait", completeProbeWait}, 75, "", "disk-unread held: workspace use unread: " +
			"du over its 300s bound; next: if no step runs there, remove what a killed session left"},
		{"du still reading", "disk-reading", 20, []string{"--wait", completeProbeWait}, 75, "", "disk-reading held: workspace use unread: " +
			"du is still reading the folder; next: wait, a later reading takes what du writes"},
		{"reading too old", "disk-stale", 20, []string{"--wait", completeProbeWait}, 75, "", "its last reading is 1h0m"},
		{"no limit declared", "disk-unread", 0, nil, 0, "ran\n", "(limit undeclared, 50.0 GiB free on its disk"},
		{"limit equal to the floor", "disk-full", 6, []string{"--wait", completeProbeWait}, 1, "", "disk-full held: workspace limit 6.0 GiB " +
			"is not above the 6.0 GiB floor"},
	} {
		f.inventoryRaw(t, f.workspaceEntry(tc.host, tc.limit))
		out, log, code := runAdmitCaptured(t, append(append([]string{"--remote"}, tc.flags...), "--", "sh", "-c", "echo ran")...)
		if code != tc.code || out != tc.out || !strings.Contains(log, tc.want) {
			t.Errorf("%s: %d %q %q", tc.name, code, out, log)
		}
	}
	f.assertClean(t)
}

// TestRunAdmit_RemoteStatusSurvivesLostConnection runs the real workspace script behind a connection that drops after it:
// the status the script reported stands, red or green; without its line the machine is lost; and a step's own 74 or 75 is
// told apart from a lost machine and a refusal of admission.
func TestRunAdmit_RemoteStatusSurvivesLostConnection(t *testing.T) {
	f := newAdmitFixture(t)
	const lost, own = "machine lost, nothing about the step was judged", "status 75 is the step's own"
	const ownLost = "status 74 is the step's own"
	for _, tc := range []struct {
		name, host, step string
		code             int
		want             string
	}{
		{"red step, then the connection gone", "tail-lost", "echo FAIL; exit 1", 1, ""},
		{"green step, then the connection gone", "tail-lost", "echo ok", 0, ""},
		{"the step exits 75", "best", "exit 75", 75, own},
		{"the step exits 74", "best", "exit 74", 74, ownLost},
		{"the connection gone before the line", "no-line", "echo FAIL; exit 1", 74, lost},
		{"red step, then ssh killed", "tail-killed", "echo FAIL; exit 3", 3, ""},
		{"green step, then ssh killed", "tail-killed", "echo ok", 0, ""},
		{"red step, ssh ends with 0", "tail-zero", "echo FAIL; exit 1", 1, ""},
	} {
		f.inventory(t, tc.host)
		_, log, code := runAdmitCaptured(t, "--remote", "--", "sh", "-c", tc.step)
		if code != tc.code || !strings.Contains(log, tc.want) || tc.want != lost && strings.Contains(log, "lost the step") {
			t.Errorf("%s: %d %q", tc.name, code, log)
		}
	}
	f.inventory(t, "tail-lost")
	if _, log, code := f.automatic(t, "exit 0"); code != 0 || strings.Contains(log, "lost the step") {
		t.Errorf("green step that must not write, then the connection gone: %d %q", code, log)
	}
	f.assertClean(t)
}

// TestRunAdmit_RemoteUnlistedNote says that nothing written into the checkout comes back where a green step sent with
// --remote loses its connection, and says it nowhere else: the listing of a step sent without being asked ran before
// its status.
func TestRunAdmit_RemoteUnlistedNote(t *testing.T) {
	f := newAdmitFixture(t)
	const unlisted = "perhaps before it said what the step wrote into the checkout"
	for _, tc := range []struct {
		host, step string
		noted      bool
	}{{"tail-lost", "echo ok", true}, {"tail-lost", "echo FAIL; exit 1", false}, {"best", "echo ok", false}} {
		f.inventory(t, tc.host)
		if _, log, _ := runAdmitCaptured(t, "--remote", "--", "sh", "-c", tc.step); strings.Contains(log, unlisted) != tc.noted {
			t.Errorf("%s on %s: want noted %v: %q", tc.step, tc.host, tc.noted, log)
		}
	}
	f.inventory(t, "tail-lost")
	if _, log, code := f.automatic(t, "exit 0"); code != 0 || strings.Contains(log, unlisted) {
		t.Errorf("green step that must not write: %d %q", code, log)
	}
	f.assertClean(t)
}

// TestRunAdmit_RemoteForeignEndLine plants, in a step, the end line of another run at the same commit, as a nested run
// writes it, and one that names the commit: neither counts where the line of this run never arrives. The step finds the
// word of its own run neither in the words of the session nor in its environment.
func TestRunAdmit_RemoteForeignEndLine(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventory(t, "best")
	out, log, code := runAdmitCaptured(t, "--remote", "--", "sh", "-c", `tr '\000' ' ' </proc/$PPID/cmdline; env`)
	line := regexp.MustCompile(`praetor-admit-step-complete (\S+) 0`).FindStringSubmatch(log)
	if code != 0 || line == nil || !strings.Contains(out, "praetor-admit-step-complete %s %s") || strings.Contains(out, line[1]) {
		t.Fatalf("the word of a run, seen from its step: %d %q", code, log)
	}
	f.inventory(t, "nested")
	step := fmt.Sprintf(`echo '%s' >&2; echo "praetor-admit-step-complete $(git rev-parse HEAD) 0" >&2`, line[0])
	_, log, code = runAdmitCaptured(t, "--remote", "--", "sh", "-c", step)
	if code != 74 || !strings.Contains(log, "machine lost, nothing about the step was judged") || !strings.Contains(log, line[0]) {
		t.Errorf("another run's green line, then the connection gone: %d %q", code, log)
	}
	f.assertClean(t)
}

// TestRunAdmit_RemoteCleanupFailureStaysRed runs the real workspace script for steps that leave folders nobody may
// write: the run folder goes and a green step stays green. Where it cannot be removed at all, admit ends with 1 although
// the script had reported 0.
func TestRunAdmit_RemoteCleanupFailureStaysRed(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventory(t, "best")
	for _, step := range []string{"mkdir d && echo x >d/f && chmod 000 d", "mkdir -p e/m && echo x >e/m/f && chmod 555 e/m"} {
		if _, log, code := runAdmitCaptured(t, "--remote", "--", "sh", "-c", step); code != 0 {
			t.Errorf("%q: %d %q", step, code, log)
		}
		f.assertClean(t)
	}
	remove, err := exec.LookPath("rm")
	if err != nil {
		t.Skipf("requires rm: %v", err)
	}
	// The stand-in keeps the run folder and removes everything else, as the workspace script and git ask.
	writeAdmitExecutable(t, f.bin, "rm", "#!/bin/sh\ncase \"$*\" in *praetor-admit.*) exit 1 ;; esac\nexec "+
		util.QuotePOSIXShellArg(remove)+" \"$@\"\n")
	_, log, code := runAdmitCaptured(t, "--remote", "--", "sh", "-c", "true")
	if code != 1 || strings.Contains(log, "lost the step") {
		t.Errorf("a run folder that stays: %d %q", code, log)
	}
	if left, err := os.ReadDir(f.root); err != nil || len(left) != 1 {
		t.Errorf("left in the root: %v %v", left, err)
	}
}

// TestRunAdmit_RemoteWorkspaceTwoSteps has room for one more step, not for two: the first is admitted, and while it
// holds its lease the second waits.
func TestRunAdmit_RemoteWorkspaceTwoSteps(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventoryRaw(t, f.workspaceEntry("home", 7))
	out, log, code := runAdmitCaptured(t, "--remote", "--", "sh", "-c", "echo ran")
	if code != 0 || out != "ran\n" || !strings.Contains(log, "workspace room 6.0 GiB, floor 6.0 GiB") {
		t.Fatalf("first step: %d %q %q", code, out, log)
	}
	stop := startAdmitSubprocessLeaseHolder(t, "home")
	out, log, code = runAdmitCaptured(t, "--remote", "--wait", completeProbeWait, "--", "sh", "-c", "echo ran")
	if code != 75 || out != "" || !strings.Contains(log, "home held: workspace room 5.0 GiB < 6.0 GiB floor") ||
		!strings.Contains(log, "1.0 GiB reserved for 1 running step(s), 1 without a reading") {
		t.Fatalf("second step beside the first: %d %q %q", code, out, log)
	}
	stop()
	f.assertClean(t)
}

type remoteCancelPoll struct {
	sawMarker  bool
	canceledAt time.Time
}

// pollRemoteCancelMarker waits for marker, then calls cancel even if the wait expires.
func pollRemoteCancelMarker(marker string, cancel context.CancelFunc, pause func(time.Duration)) remoteCancelPoll {
	const maxPolls = int(admitRemoteCancelMarkerWait / admitRemoteCancelMarkerPoll)
	deadline := time.Now().Add(admitRemoteCancelMarkerWait)
	for attempt := 0; attempt < maxPolls && time.Now().Before(deadline); attempt++ {
		if _, err := os.Stat(marker); err == nil {
			cancel()
			return remoteCancelPoll{sawMarker: true, canceledAt: time.Now()}
		}
		pause(admitRemoteCancelMarkerPoll)
	}
	cancel()
	return remoteCancelPoll{canceledAt: time.Now()}
}

// assertRemoteCancelOutcome checks cancel reached the remote step and finished within admitRemoteCancelAfterCancel of cancel.
func assertRemoteCancelOutcome(t *testing.T, executor string, poll remoteCancelPoll, code int, out, log string) {
	t.Helper()
	if !poll.sawMarker {
		t.Fatalf("remote step never wrote start marker within %s", admitRemoteCancelMarkerWait)
	}
	wantSSH := "executor " + executor + ": SSH run"
	if code != 1 || !strings.Contains(log, wantSSH) {
		t.Fatalf("cancellation: %d %q %q", code, out, log)
	}
	if since := time.Since(poll.canceledAt); since >= admitRemoteCancelAfterCancel {
		t.Fatalf("cancellation took %s after cancel, want < %s", since, admitRemoteCancelAfterCancel)
	}
}

// runRemoteCancellationCase runs admit with cancel-on-marker and asserts workspace cleanup.
func runRemoteCancellationCase(t *testing.T, f *admitFixture, executor string) {
	t.Helper()
	f.inventory(t, executor)
	ctx, cancel := context.WithCancel(rootCtx)
	defer cancel()
	rootCtx = ctx
	marker := filepath.Join(t.TempDir(), "started")
	done := make(chan remoteCancelPoll, 1)
	go func() { done <- pollRemoteCancelMarker(marker, cancel, time.Sleep) }()
	out, log, code := runAdmitCaptured(t, "--remote", "--", "sh", "-c", `: > "$1"; exec sleep 15`, "step", marker)
	assertRemoteCancelOutcome(t, executor, <-done, code, out, log)
	f.assertClean(t)
}

// TestRunAdmit_RemoteCancellationCleansWorkspace proves that cancelling root context aborts the remote execution and removes the remote workspace.
func TestRunAdmit_RemoteCancellationCleansWorkspace(t *testing.T) {
	f := newAdmitFixture(t)
	runRemoteCancellationCase(t, &f, "best")
	t.Run("LateStart", func(t *testing.T) {
		late := newAdmitFixture(t)
		// Planted: the late-start stub host sleeps 6 s before the step runs, after the old 500×10ms poll gave
		// up and inside admitRemoteCancelMarkerWait.
		runRemoteCancellationCase(t, &late, "late-start")
	})
}

// TestPollRemoteCancelMarkerIterationCap exhausts the polls before the wall-time limit.
func TestPollRemoteCancelMarkerIterationCap(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "absent")
	const want = int(admitRemoteCancelMarkerWait / admitRemoteCancelMarkerPoll)
	var attempts int
	canceled := false
	poll := pollRemoteCancelMarker(marker, func() { canceled = true }, func(time.Duration) {
		attempts++
		if attempts > want {
			t.Fatalf("marker poll exceeded %d attempts", want)
		}
	})
	if attempts != want || !canceled || poll.sawMarker {
		t.Fatalf("marker poll: attempts=%d, canceled=%t, found=%t", attempts, canceled, poll.sawMarker)
	}
}

const admitSignalMarkerEnv = "ADMIT_TEST_SSH_READY"

// TestRunAdmit_RemoteSignalClosesLease sends SIGTERM to the CLI after SSH starts reading.
func TestRunAdmit_RemoteSignalClosesLease(t *testing.T) {
	if os.Getenv(admitSignalMarkerEnv) != "" {
		ctx := admission.WithLocalLeaseTempRoot(t.Context(), os.Getenv("ADMIT_FIXTURE_TEMP_ROOT"))
		if err := dispatchCommandFrom(ctx, "admit", []string{"--remote", "--", "true"}); err != nil {
			os.Exit(commandExitCode(os.Stderr, err))
		}
		t.Fatal("signalled admit returned success")
	}
	assertRemoteSignalClosesLease(t, newAdmitFixture(t))
}

// assertRemoteSignalClosesLease runs the remote signal scenario with the supplied fixture environment.
func assertRemoteSignalClosesLease(t *testing.T, f admitFixture) {
	t.Helper()
	f.inventory(t, "lease-eof")
	marker := filepath.Join(t.TempDir(), "ssh-ready")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), admitRemoteCancelMarkerWait+admitRemoteCancelAfterCancel)
	defer cancel()
	//nolint:forbidigo,nolintlint // the fixture sends a real process signal to the CLI
	child := exec.CommandContext(ctx, self, "-test.run=^TestRunAdmit_RemoteSignalClosesLease$")
	child.Env = append(admitFixtureEnvironment(), admitSignalMarkerEnv+"="+marker)
	var log bytes.Buffer
	child.Stderr = &log
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	var signalErr error
	poll := pollRemoteCancelMarker(marker, func() { signalErr = child.Process.Signal(syscall.SIGTERM) }, time.Sleep)
	var exit *exec.ExitError
	if err := child.Wait(); !errors.As(err, &exit) || exit.ExitCode() != 143 || !poll.sawMarker || signalErr != nil {
		t.Fatalf("admit signal: ready=%t, signal=%v, wait=%v, stderr %q", poll.sawMarker, signalErr, err, log.String())
	}
	if elapsed := time.Since(poll.canceledAt); elapsed >= admitRemoteCancelAfterCancel ||
		!strings.Contains(log.String(), "remote cleanup complete") || !strings.Contains(log.String(), "interrupted by terminated") {
		t.Fatalf("admit signal after %s: stderr %q", elapsed, log.String())
	}
	f.assertClean(t)
}

// TestRunAdmit_CyclomaticLimit checks the entry point against the HISS-04 cap.
func TestRunAdmit_CyclomaticLimit(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "admit.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, unit := range hiss.MeasureFile(fset, file) {
		if unit.Name == "runAdmit" {
			count := unit.Metrics.Cyclomatic
			t.Logf("runAdmit cyclomatic complexity = %d, limit %d", count, hiss.DefaultMaxCyclomatic)
			if count > hiss.DefaultMaxCyclomatic {
				t.Fail()
			}
			return
		}
	}
	t.Fatal("runAdmit declaration missing")
}

// TestRunAdmit_ExecutorModeIsExplicit checks the inventory requirement for forced remote runs and both local selectors.
func TestRunAdmit_ExecutorModeIsExplicit(t *testing.T) {
	admitStubTools(t)
	t.Setenv(admitExecutorEnv, "")
	t.Setenv(admitExecutorsEnv, "")
	step := []string{"--min-available-gib", "0", "--min-swap-free-gib", "0", "--max-load", "0", "--", "sh", "-c", "echo planted-local"}
	out, log, code := runAdmitCaptured(t, append([]string{"--remote"}, step...)...)
	if code != 1 || out != "" || !strings.Contains(log, admitExecutorsEnv) {
		t.Fatalf("missing list: %d %q %q", code, out, log)
	}
	missing := filepath.Join(t.TempDir(), "unreadable.json")
	t.Setenv(admitExecutorsEnv, missing)
	out, log, code = runAdmitCaptured(t, append([]string{"--remote"}, step...)...)
	if code != 1 || out != "" || !strings.Contains(log, missing) {
		t.Fatalf("unreadable list: %d %q %q", code, out, log)
	}
	assertNamedLocal(t, append([]string{"--local"}, step...))
	t.Setenv(admitExecutorEnv, "local")
	assertNamedLocal(t, step)
}

// assertNamedLocal asserts that running admit with the given arguments executes locally with named status output.
func assertNamedLocal(t *testing.T, args []string) {
	t.Helper()
	out, log, code := runAdmitCaptured(t, args...)
	if runtime.GOOS != "linux" {
		assertLocalPlatformRefusal(t, out, log, code)
		return
	}
	if code != 0 || out != "planted-local\n" || !strings.Contains(log, "on local (named)") {
		t.Fatalf("named local: %d %q %q", code, out, log)
	}
}

// assertLocalPlatformRefusal requires the local refusal to name the unsupported host.
func assertLocalPlatformRefusal(t *testing.T, out, log string, code int) {
	t.Helper()
	if code == 0 || out != "" || !strings.Contains(log, runtime.GOOS) {
		t.Fatalf("local admission on %s: exit %d, stdout %q, stderr %q", runtime.GOOS, code, out, log)
	}
}

// runAdmitCaptured dispatches the admit command with the provided arguments and captures stdout, stderr, and the resulting exit code.
func runAdmitCaptured(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	var captureErr error
	stderr, captureErr = captureStderr(t, func() error {
		var runErr error
		stdout, runErr = captureStdout(t, func() error {
			return dispatchCommandFrom(t.Context(), "admit", args)
		})
		if runErr != nil {
			code = commandExitCode(os.Stderr, runErr)
		}
		return nil
	})
	if captureErr != nil {
		t.Fatal(captureErr)
	}
	return stdout, stderr, code
}

type admitFixture struct {
	root, head, tree, bin string
}

// automatic stages the fixture's edits, installs body as cargo and runs "cargo test", a step admission sends without --remote.
func (f admitFixture) automatic(t *testing.T, body string, flags ...string) (string, string, int) {
	t.Helper()
	writeAdmitExecutable(t, f.bin, "cargo", "#!/bin/sh\n"+body+"\n")
	admitFixtureGit(t, ".", "add", "--all", ":/")
	return runAdmitCaptured(t, append(flags, "--", "cargo", "test")...)
}

// newAdmitFixture sets up a temporary Git repository and mock environment for testing remote admission workflows.
func newAdmitFixture(t *testing.T) admitFixture {
	t.Helper()
	clearToolVariables(t)
	bin := admitStubTools(t)
	for _, tool := range []string{"git", "timeout", "head", "mktemp", "setsid"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("fake executor requires %s: %v", tool, err)
		}
	}
	t.Setenv(admitExecutorEnv, "")
	t.Setenv(admitLocalLeaseEnv, "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir()) // the excludes file of whoever runs the test would hide files of a fixture
	root := filepath.Join(t.TempDir(), "remote 'workspace'")
	writeFixtureFile(t, os.Getenv("ADMIT_STUB_CGROUPS"), ".root", root)
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a directory the test writes files into needs the owner execute bit; 0o700 is least privilege
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	repo := t.TempDir()
	work := filepath.Join(repo, "sub dir")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a directory the test writes files into needs the owner execute bit; 0o700 is least privilege
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string { return admitFixtureGit(t, repo, args...) }
	git("init", "-q", "--template=")
	writeFixtureFile(t, work, "file", "committed\n")
	git("add", ".")
	git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgSign=false",
		"-c", "maintenance.auto=false", "commit", "-qm", "fixture")
	head := git("rev-parse", "HEAD")
	writeFixtureFile(t, work, "file", "staged\n")
	git("add", ".")
	tree := git("write-tree")
	writeFixtureFile(t, work, "file", "unstaged\n")
	writeFixtureFile(t, work, "untracked", "untracked\n")
	t.Chdir(work)
	return admitFixture{root: root, head: head, tree: tree, bin: bin}
}

// admitFixtureGit executes a Git command within the fixture directory using an isolated environment.
func admitFixtureGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ctx, err := util.WithCommandEnvironment(ctx, admitFixtureEnvironment())
	if err != nil {
		t.Fatal(err)
	}
	out, err := util.RunGit(ctx, dir, args...)
	if err != nil {
		t.Fatalf("fixture git %v: %v", args, err)
	}
	return out
}

// admitFixtureEnvironment drops inherited admission selectors, marks and Git variables, and isolates Git config.
func admitFixtureEnvironment() []string {
	env := util.FilterEnvironment(os.Environ(), func(name string) bool {
		return name == admitLocalLeaseEnv || name == admitExecutorEnv || name == admission.LandingEnv || name == admission.PushLabelEnv || strings.HasPrefix(strings.ToUpper(name), "GIT_")
	})
	return append(env, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "PRAETOR_ADMIT_GOCACHE_KIB=0") // no test trims the Go cache of the host
}

// admitStubTools installs mock executables for SSH, systemd, and system tools into the test environment's PATH.
func admitStubTools(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake SSH and systemd-run require POSIX execution")
	}
	bin := t.TempDir()
	writeAdmitExecutable(t, bin, "ssh", admitFakeSSH)
	writeAdmitExecutable(t, bin, "systemd-run", admitFakeScope)
	writeAdmitExecutable(t, bin, "systemctl", admitFakeSystemctl)
	writeAdmitExecutable(t, bin, "nproc", "#!/bin/sh\necho 30\n")
	t.Setenv("ADMIT_STUB_SCOPES", t.TempDir())
	t.Setenv("ADMIT_STUB_CGROUPS", t.TempDir())
	fixtureTmp := t.TempDir()
	t.Setenv("ADMIT_FIXTURE_TEMP_ROOT", fixtureTmp)
	runtimeDir := filepath.Join(fixtureTmp, fmt.Sprintf("praetor-admit-%d", os.Getuid()))
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the fixture runtime directory requires owner search access
	if err := os.Mkdir(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	ctx, err := util.WithCommandEnvironment(t.Context(), admitFixtureEnvironment())
	if err != nil {
		t.Fatal(err)
	}
	previous := rootCtx
	t.Cleanup(func() { rootCtx = previous })
	rootCtx = admission.WithLocalLeaseTempRoot(ctx, fixtureTmp)
	return bin
}

// writeAdmitExecutable writes an executable script into the specified directory with 0700 permissions.
func writeAdmitExecutable(t *testing.T, dir, name, body string) {
	t.Helper()
	file := writeFixtureFile(t, dir, name, body)
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a stub run through PATH needs the owner execute bit
	if err := os.Chmod(file, 0o700); err != nil {
		t.Fatal(err)
	}
}

// inventory generates an executors.json file containing standard definitions for the specified executor names.
func (f admitFixture) inventory(t *testing.T, names ...string) {
	t.Helper()
	var entries []string
	for _, name := range names {
		cores := 8
		switch name {
		case "tie-large":
			cores = 16
		case "home":
			cores = 30
		}
		entries = append(entries, fmt.Sprintf(`{"name":%q,"ssh_host":%q,"ssh_user":"fixture","workspace_root":%q,"cores":%d,"memory_gib":64,"class":"cpu-offload"}`,
			name, name, f.root, cores))
	}
	file := writeFixtureFile(t, t.TempDir(), "executors.json", "["+strings.Join(entries, ",")+"]")
	t.Setenv(admitExecutorsEnv, file)
}

// inventoryRaw writes verbatim executor JSON entries into the fixture's executors.json configuration file.
func (f admitFixture) inventoryRaw(t *testing.T, entries ...string) {
	t.Helper()
	file := writeFixtureFile(t, t.TempDir(), "executors.json", "["+strings.Join(entries, ",")+"]")
	t.Setenv(admitExecutorsEnv, file)
}

// assertClean asserts that all workspace directories created during remote execution were cleaned up.
func (f admitFixture) assertClean(t *testing.T) {
	t.Helper()
	if files, err := os.ReadDir(f.root); err != nil || len(files) != 0 {
		t.Fatalf("workspace was not cleaned: %v %v", files, err)
	}
}

const admitMemoryMaxBytes = "25769803776"

const admitFakeSSH = `#!/bin/sh
set -eu
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24; do
    if [ "$1" = -- ]; then shift; break; fi
    shift
done
host=$1 command=$2
cgroup="$ADMIT_STUB_CGROUPS/$host"
mkdir -p "$cgroup"
export PRAETOR_ADMIT_CGROUP_DIR="$cgroup"
write_cgroups() {
    memmax=$1; memcur=$2; cpumax=$3; stall=${4:-0.00}
    if [ "$memmax" = __UNREADABLE__ ]; then
        rm -f "$cgroup/memory.max"
    else
        printf '%s\n' "$memmax" > "$cgroup/memory.max"
    fi
    printf '%s\n' "$memcur" > "$cgroup/memory.current"
    printf '%s\n' "$cpumax" > "$cgroup/cpu.max"
    printf 'some avg10=%s avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n' "$stall" > "$cgroup/cpu.pressure"
}
stub_probe() {
    load=$1; available=$2; memmax=$3; memcur=$4; cpumax=$5; stall=$6
    write_cgroups "$memmax" "$memcur" "$cpumax" "$stall"
    printf '%s 0 0 1/10 123\n' "$load"
    printf '__PRAETOR_CGROUP_END__\n'
    printf 'MemTotal: 67108864 kB\nMemAvailable: %s kB\nSwapTotal: 33554432 kB\nSwapFree: 33554432 kB\n' "$available"
    printf '__PRAETOR_CGROUP_END__\n'
    for f in "$cgroup/memory.max" "$cgroup/memory.current" "$cgroup/cpu.max" "$cgroup/cpu.pressure" "$cgroup/memory.stat"; do
        cat "$f" 2>/dev/null || echo __MISSING__
        printf '__PRAETOR_CGROUP_END__\n'
    done
    case "$host" in bare) echo 'setsid (util-linux)' ;; *) echo ;; esac
    printf '__PRAETOR_CGROUP_END__\n'
    printf '      Avail\n53687091200\nrc=0\n__PRAETOR_CGROUP_END__\n'
    printf '__PRAETOR_CGROUP_END__\n'
    root=$(cat "$ADMIT_STUB_CGROUPS/.root") now=$(date +%s)
    case "$host" in
        disk-reading) printf '%s\n' "$now" ;;
        disk-stale) printf '%s\n%s\nrc=0\n\n1073741824 1000000000 %s\000' "$now" "$((now - 3600))" "$root" ;;
        disk-unread) printf '%s\n%s\nrc=124\n\n' "$now" "$now" ;;
        disk-full)
            printf '%s\n%s\nrc=0\n\n18253611008 1000000000 %s\000' "$now" "$now" "$root"
            printf '15032385536 %s %s/.cache\000' "$((now - 300))" "$root"
            printf '2147483648 %s %s/praetor-admit.dead\000' "$((now - 46800))" "$root" ;;
        *) printf '%s\n%s\nrc=0\n\n1073741824 1000000000 %s\000' "$now" "$now" "$root" ;;
    esac
    printf '__PRAETOR_CGROUP_END__\n'
}
case "$command" in
    *'for f in /proc/loadavg'*)
        load=1 available=16777216 memmax=` + admitMemoryMaxBytes + ` memcur=0 cpumax="max 100000" stall=0.00
        case "$host" in
            adequate) ;;
            best) available=33554432; cpumax="1200000 100000" ;;
            busy) available=50331648; load=11; stall=60.00; cpumax="1200000 100000" ;;
            tie-small) load=2 ;;
            tie-large) load=3 ;;
            home) cpumax="1200000 100000" ;;
            no-cores) cpumax="max 100000" ;;
            down) echo 'fixture connection refused' >&2; exit 255 ;;
            incomplete) printf '1 0 0\n__PRAETOR_CGROUP_END__\n'; exit 0 ;;
            slow) exec sleep 15 ;;
            headroom) available=20971520; memmax=17179869184; memcur=10737418240 ;;
            unreadable-cgroup) memmax=__UNREADABLE__ ;;
            late-start|lease-eof) available=33554432; cpumax="1200000 100000" ;;
            bare) available=33554432; cpumax="1200000 100000" ;;
            evict|term-evict|late-evict|bad-mem|max-mem|large-mem|missing-mem) cpumax="1200000 100000" ;;
            disk-full|disk-unread|disk-reading|disk-stale|tail-lost|tail-killed|tail-zero|no-line|nested) cpumax="1200000 100000" ;;
            *) exit 99 ;;
        esac
        stub_probe "$load" "$available" "$memmax" "$memcur" "$cpumax" "$stall"
        ;;
    *)
        memmax=` + admitMemoryMaxBytes + `
        case "$host" in
            max-mem) memmax=max ;;
            bad-mem) memmax=99999999 ;;
            large-mem) memmax=34359738368 ;;
            missing-mem) memmax=__UNREADABLE__ ;;
            evict) echo 'fixture mid-run disconnect' >&2; exit 255 ;;
            term-evict) echo 'fixture wrapper sigterm' >&2; exit 143 ;;
            late-evict) : > "${ADMIT_TEST_REMOTE_RAN:?ADMIT_TEST_REMOTE_RAN missing from fixture command environment}"; sleep 2; echo 'fixture late disconnect' >&2; exit 255 ;;
            late-start) sleep 6 ;;
            lease-eof)
                trap 'echo "fixture SSH got TERM" >&2; exit 143' TERM
                : > "$ADMIT_TEST_SSH_READY"
                cat >/dev/null
                echo 'remote cleanup complete' >&2
                exit 143
                ;;
        esac
        write_cgroups "$memmax" 0 "1200000 100000"
        export ADMIT_STUB_HOST="$host"
        case "$host" in
            tail-lost) sh -c "exec $command" || :; exit 255 ;;
            tail-killed) sh -c "exec $command" || :; kill -KILL $$ ;;
            tail-zero) sh -c "exec $command" || :; exit 0 ;;
            no-line) { sh -c "exec $command" 2>&1 1>&3 | grep -v praetor-admit-step-complete >&2; } 3>&1 || :; exit 255 ;;
            nested) { sh -c "exec $command" 2>&1 1>&3 | awk '/^praetor-admit-step-complete /{ if (held != "") print held; held = $0; next } { print }' >&2; } 3>&1 || :; exit 255 ;;
        esac
        exec sh -c "exec $command"
        ;;
esac
`

const admitFakeScope = `#!/bin/sh
set -eu
high= max= swap= unit=
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do
    case "$1" in
        --property=MemoryHigh=16G) high=yes ;;
        --property=MemoryMax=24G) max=yes ;;
        --property=MemorySwapMax=4G) swap=yes ;;
        --unit=*) unit=${1#--unit=} ;;
        --) shift; break ;;
        true) exit 0 ;;
    esac
    shift
done
test "$high$max$swap" = yesyesyes
printf '%s\n' "$$" > "$ADMIT_STUB_SCOPES/$unit.scope"
echo 'planted scope limits' >&2
exec "$@"
`

const admitFakeSystemctl = `#!/bin/sh
set -eu
test "$1" = --user && test "$2" = stop
pid=$(cat "$ADMIT_STUB_SCOPES/$3")
kill -KILL "-$pid" 2>/dev/null || :
echo 'planted scope stopped' >&2
`

// TestRunRemoteAdmit_RemainingWaitBudget proves the remote wait gets only what the inherited-lease check left of
// --wait: a spent budget refuses before any executor is read, and a short remainder ends a held wait long before the
// full --wait would.
func TestRunRemoteAdmit_RemainingWaitBudget(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventory(t, "busy")
	opts, err := parseAdmit([]string{"--wait", "30s", "--", "true"})
	if err != nil {
		t.Fatal(err)
	}
	spent, cancel := context.WithCancel(rootContext())
	cancel()
	if err := runRemoteAdmit(rootContext(), spent, opts, os.Getenv(admitExecutorsEnv)); exitCodeOf(err) != 75 || !strings.Contains(err.Error(), "--wait budget spent") {
		t.Fatalf("spent budget: got %v, want status 75 naming the spent --wait budget", err)
	}
	short, cancelShort := context.WithTimeout(rootContext(), 300*time.Millisecond)
	defer cancelShort()
	start := time.Now()
	err = runRemoteAdmit(rootContext(), short, opts, os.Getenv(admitExecutorsEnv))
	if elapsed := time.Since(start); exitCodeOf(err) != 75 || elapsed > 10*time.Second {
		t.Fatalf("remainder of 300ms: got %v after %s, want status 75 well before the 30s --wait", err, elapsed)
	}
	f.assertClean(t)
}

// exitCodeOf returns the admit exit status carried by err, 0 when none.
func exitCodeOf(err error) int {
	var status exitStatusError
	if errors.As(err, &status) {
		return status.code
	}
	return 0
}

// TestRunRemoteAdmit_SlowInventoryNoLateSuccess plants an executor list read that outlasts the --wait budget: a healthy
// executor must not be admitted afterwards, the step must not run, and the refusal keeps status 75.
func TestRunRemoteAdmit_SlowInventoryNoLateSuccess(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventory(t, "best")
	prev := readExecutorList
	readExecutorList = func(path string) ([]admission.Executor, error) {
		time.Sleep(400 * time.Millisecond)
		return prev(path)
	}
	t.Cleanup(func() { readExecutorList = prev })
	opts, err := parseAdmit([]string{"--wait", "30s", "--", "sh", "-c", "echo late-ran"})
	if err != nil {
		t.Fatal(err)
	}
	waitCtx, cancel := context.WithTimeout(rootContext(), 300*time.Millisecond)
	defer cancel()
	out, captureErr := captureStdout(t, func() error {
		return runRemoteAdmit(rootContext(), waitCtx, opts, os.Getenv(admitExecutorsEnv))
	})
	if exitCodeOf(captureErr) != 75 || strings.Contains(out, "late-ran") {
		t.Fatalf("slow list read past --wait: got %v, stdout %q, want status 75 and no step", captureErr, out)
	}
	f.assertClean(t)
}

// staleDeadline is a context whose deadline has passed while Err still reports nil, as between the deadline and the
// timer that marks a context done.
type staleDeadline struct {
	context.Context
	at time.Time
}

// Deadline reports the planted deadline.
func (s staleDeadline) Deadline() (time.Time, bool) { return s.at, true }

// Err reports nothing yet.
func (s staleDeadline) Err() error { return nil }

// TestRemainingWait_Boundaries: a positive remainder passes; a deadline already past (before the timer fires) and a
// context without a deadline refuse by name instead of reaching the waiter as a zero or negative budget.
func TestRemainingWait_Boundaries(t *testing.T) {
	live, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if got, err := remainingWait(live); err != nil || got <= 0 || got > time.Minute {
		t.Fatalf("live budget: got (%s, %v)", got, err)
	}
	past := staleDeadline{Context: context.Background(), at: time.Now().Add(-time.Millisecond)}
	if got, err := remainingWait(past); !errors.Is(err, context.DeadlineExceeded) || got != 0 {
		t.Fatalf("deadline passed before the timer: got (%s, %v), want the spent-budget refusal", got, err)
	}
	if _, err := remainingWait(context.Background()); err == nil {
		t.Fatal("a context without a deadline passed")
	}
}

// reservationDeadline lets the reservation stub expire a wait context by canceling it.
type reservationDeadline struct {
	context.Context
	expiredAt time.Time
}

// Deadline reports the planted past deadline once the stub cancels the context.
func (r reservationDeadline) Deadline() (time.Time, bool) {
	if errors.Is(r.Context.Err(), context.Canceled) {
		return r.expiredAt, true
	}
	return r.Context.Deadline()
}

// Err reports cancellation by the reservation stub as deadline expiry.
func (r reservationDeadline) Err() error {
	err := r.Context.Err()
	if errors.Is(err, context.Canceled) {
		return context.DeadlineExceeded
	}
	return err
}

// TestRunAdmittedRemoteStep_BudgetSpentDuringReservation checks that expiry after reservation releases the lease
// and refuses with status 75. A reservation error passes through with the wait budget intact. Neither case starts the step.
func TestRunAdmittedRemoteStep_BudgetSpentDuringReservation(t *testing.T) {
	cases := []struct {
		name         string
		limit        int
		wantStatus   int
		wantReleased bool
		wantWaitErr  error
	}{
		{name: "lease acquired", wantStatus: 75, wantReleased: true, wantWaitErr: context.DeadlineExceeded},
		{name: "reservation failed", limit: -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAdmitFixture(t)
			f.inventory(t, "best")
			opts, err := parseAdmit([]string{"--wait", "30s", "--", "sh", "-c", "echo reserved-ran"})
			if err != nil {
				t.Fatal(err)
			}
			ctx, expire := context.WithTimeout(rootContext(), opts.wait)
			defer expire()
			waitCtx := reservationDeadline{Context: ctx, expiredAt: time.Now()}
			released := false
			wantErr := context.DeadlineExceeded
			prev := admitExecutorLease
			admitExecutorLease = func(ctx context.Context, name string, _ int) (int, func() error, error) {
				concurrent, release, err := prev(ctx, name, tc.limit)
				if err != nil {
					wantErr = err
					return concurrent, release, err
				}
				expire()
				return concurrent, func() error { released = true; return release() }, nil
			}
			t.Cleanup(func() { admitExecutorLease = prev })
			out, runErr := captureStdout(t, func() error {
				return runRemoteAdmit(rootContext(), waitCtx, opts, os.Getenv(admitExecutorsEnv))
			})
			if status := exitCodeOf(runErr); status != tc.wantStatus || !errors.Is(runErr, wantErr) || out != "" || released != tc.wantReleased {
				t.Fatalf("got status %d, error %v, stdout %q, released %v; want status %d, error %v, no step, released %v",
					status, runErr, out, released, tc.wantStatus, wantErr, tc.wantReleased)
			}
			if err := waitCtx.Err(); !errors.Is(err, tc.wantWaitErr) {
				t.Fatalf("wait context ended with %v, want %v", err, tc.wantWaitErr)
			}
			f.assertClean(t)
		})
	}
}

// TestRemoteWaiter_CallerDeadlineKeepsBothCauses: a caller deadline shorter than MaxWait refuses with ErrNoExecutor
// and keeps context.DeadlineExceeded in the chain.
func TestRemoteWaiter_CallerDeadlineKeepsBothCauses(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventory(t, "busy")
	executors, err := admission.ReadExecutors(os.Getenv(admitExecutorsEnv))
	if err != nil {
		t.Fatal(err)
	}
	opts, err := parseAdmit([]string{"--", "true"})
	if err != nil {
		t.Fatal(err)
	}
	waiter := admission.RemoteWaiter{Executors: executors, Policy: opts.policy, MaxWait: 30 * time.Second, Poll: 20 * time.Millisecond,
		DefaultLoad: true, Log: io.Discard}
	ctx, cancel := context.WithTimeout(rootContext(), 200*time.Millisecond)
	defer cancel()
	_, _, _, err = waiter.Wait(ctx, "caller-deadline")
	if !errors.Is(err, admission.ErrNoExecutor) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("caller deadline: got %v, want both ErrNoExecutor and context.DeadlineExceeded", err)
	}
	f.assertClean(t)
}

// TestParseAdmitStepWorkspace accepts a positive whole number of GiB and names the flag on every refusal.
func TestParseAdmitStepWorkspace(t *testing.T) {
	for _, value := range []string{"0", "-1", "1048577", "1.5"} {
		_, err := parseAdmit([]string{"--step-workspace-gib", value, "--", "true"})
		if err == nil || !strings.Contains(err.Error(), "step-workspace-gib") {
			t.Errorf("size %s: %v", value, err)
		}
	}
	for _, value := range []string{"1", "20", "1048576"} {
		if _, err := parseAdmit([]string{"--step-workspace-gib", value, "--", "true"}); err != nil {
			t.Errorf("size %s: %v", value, err)
		}
	}
}

// TestRunAdmitStepWorkspace checks the size and folder published for a live step using the real workspace shell.
func TestRunAdmitStepWorkspace(t *testing.T) {
	f := newAdmitFixture(t)
	entry := f.workspaceEntry("home", 30)
	configured := strings.TrimSuffix(entry, "}") + `,"step_workspace_gib":4}`
	for _, tc := range []struct {
		entry, want string
		flags       []string
	}{
		{entry, "1", nil},
		{configured, "4", nil},
		{configured, "20", []string{"--step-workspace-gib", "20"}},
	} {
		f.inventoryRaw(t, tc.entry)
		const check = `set -eu
set -- "$XDG_RUNTIME_DIR"/praetor-admit-leases/home/*.lock
test "$#" = 1
cat "$1"
printf ' %s' "$(basename "$(dirname "$PWD")")"`
		args := append([]string{"--remote"}, tc.flags...)
		out, log, code := runAdmitCaptured(t, append(args, "--", "sh", "-c", check)...)
		fields := strings.Fields(out)
		if code != 0 || len(fields) != 3 || fields[0] != tc.want || fields[1] != fields[2] || !strings.HasPrefix(fields[1], "praetor-admit.") {
			t.Errorf("want %s GiB with matching folder, got %d %q %q", tc.want, code, out, log)
		}
		f.assertClean(t)
	}
}
