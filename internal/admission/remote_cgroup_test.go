// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/sentinel"
	"github.com/cordanaLLM/praetor/internal/util"
)

const holdExecutorLeaseEnv = "PRAETOR_TEST_HOLD_EXECUTOR_LEASE"

// listCores returns a pointer to the provided integer for testing optional core configuration.
func listCores(n int) *int { return &n }

// TestMeasuredExecutorCores_Positive_ListAndCgroup proves that core count resolves to the lower of list cores and cgroup quota.
func TestMeasuredExecutorCores_Positive_ListAndCgroup(t *testing.T) {
	got, source, err := measuredExecutorCores("home", listCores(30), []byte("1200000 100000"))
	if err != nil || got != 12 || source != "list and pod cpu.max" {
		t.Fatalf("cores = %d source %q err %v", got, source, err)
	}
}

// TestMeasuredExecutorCores_Negative_NoListAndUnlimitedCPU proves that missing list cores with unlimited cgroup CPU fails closed.
func TestMeasuredExecutorCores_Negative_NoListAndUnlimitedCPU(t *testing.T) {
	for _, raw := range []string{"max", "max 100000"} {
		_, _, err := measuredExecutorCores("home", nil, []byte(raw))
		if err == nil || err.Error() != "executor home: no core count (list cores missing, cpu.max unlimited)" {
			t.Fatalf("unlimited (%q) missing list: %v", raw, err)
		}
	}
}

// TestMeasuredExecutorCores_Boundary_SingleSource proves fallback to list cores or cgroup quotas when only one source is present.
func TestMeasuredExecutorCores_Boundary_SingleSource(t *testing.T) {
	got, source, err := measuredExecutorCores("home", listCores(8), []byte("max 100000"))
	if err != nil || got != 8 || source != "list cores" {
		t.Fatalf("list only = %d %q %v", got, source, err)
	}
	got, source, err = measuredExecutorCores("home", nil, []byte("1200000 100000"))
	if err != nil || got != 12 || source != "pod cpu.max" {
		t.Fatalf("cgroup only = %d %q %v", got, source, err)
	}
	got, source, err = measuredExecutorCores("home", nil, []byte("50000 100000"))
	if err != nil || got != 1 || source != "pod cpu.max" {
		t.Fatalf("fractional cgroup floors to 1 = %d %q %v", got, source, err)
	}
}

// TestRemoteExecutorHeadroom_Positive_CgroupCapsMemAvailable proves that cgroup memory limits cap available host RAM headroom.
func TestRemoteExecutorHeadroom_Positive_CgroupCapsMemAvailable(t *testing.T) {
	stats := sentinel.HostStats{RAMFreeBytes: 20 * gib}
	maxBytes := []byte(strconv.FormatUint(16*gib, 10))
	cur := []byte(strconv.FormatUint(10*gib, 10))
	got, err := remoteExecutorHeadroom("home", stats, maxBytes, cur, nil)
	if err != nil || got != 6*gib {
		t.Fatalf("headroom = %d err %v", got, err)
	}
}

// TestRemoteExecutorHeadroom_FileCacheIsFree takes the counters of an idle executor that refused every step on 2026-12-17:
// 12.7 of 24 GiB in use, 47 MiB of it by processes. What the kernel holds is the rest of memory.current.
func TestRemoteExecutorHeadroom_FileCacheIsFree(t *testing.T) {
	const limit, current, inactive = 25769803776, 13655150592, 12636270592
	idle := "anon 49500160\nfile 12757032960\nkernel 848617472\nsock 0\ninactive_file 12636270592\nactive_file 120762368\nworkingset_refault_file 7\n"
	for _, tc := range []struct {
		name, stat string
		want       uint64
	}{
		{"warm cache", idle, limit - current + inactive},
		{"compressed swap is in the kernel's part", idle + "zswap 4096\n", limit - current + inactive},
		{"hugetlb pages are in memory.current alone", strings.Replace(idle, "kernel 848617472", "kernel 48617472", 1) + "hugetlb 800000000\n", limit - current + inactive},
		{"the sum grew after memory.current was read", strings.Replace(idle, "anon 49500160", "anon 1049500160", 1), limit - current + inactive - 1000000000},
		{"more cache than anything holds", strings.Replace(idle, "inactive_file 12636270592", "inactive_file 99999999999999", 1), limit},
		{"no counter of the kernel", strings.Replace(idle, "kernel 848617472\n", "", 1), limit - current},
		{"only another counter of that end", strings.Replace(idle, "\ninactive_file", "\nworkingset_inactive_file", 1), limit - current},
		{"unreadable file", "__MISSING__\n", limit - current},
		{"malformed counter", strings.Replace(idle, "sock 0", "sock -1", 1), limit - current},
		{"counter no pod can hold", strings.Replace(idle, "anon 49500160", "anon 18446744073709551615", 1), limit - current},
		{"empty", "", limit - current},
	} {
		stats := sentinel.HostStats{RAMFreeBytes: 60 * gib}
		got, err := remoteExecutorHeadroom("home", stats, []byte("25769803776\n"), []byte("13655150592\n"), []byte(tc.stat))
		if err != nil || got != tc.want {
			t.Errorf("%s: headroom %d, want %d (%v)", tc.name, got, tc.want, err)
		}
	}
}

// plantCache puts a cat in front of the real one that moves the inactive file cache of the pod once, after the nth
// read of memory.current or memory.stat. A negative nth never moves it.
func plantCache(t *testing.T, used, from, to uint64, nth int) {
	t.Helper()
	real, err := exec.LookPath("cat")
	if err != nil {
		t.Skipf("requires cat: %v", err)
	}
	cgroup, next, bin := t.TempDir(), t.TempDir(), t.TempDir()
	for dir, inactive := range map[string]uint64{cgroup: from, next: to} {
		for name, text := range map[string]string{
			"memory.max": strconv.FormatUint(16*gib, 10), "memory.current": strconv.FormatUint(used+inactive, 10),
			"memory.stat": fmt.Sprintf("anon %d\nfile %d\nkernel 0\nsock 0\ninactive_file %d", used, inactive, inactive), "cpu.max": "400000 100000",
			"cpu.pressure": "some avg10=0.00 avg60=0.00 avg300=0.00 total=0",
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	quoted := util.QuotePOSIXShellArg
	script := "#!/bin/sh\ncase $1 in\n/proc/loadavg) echo '1 0 0 1/10 1' ;;\n" +
		"/proc/meminfo) printf 'MemTotal: 67108864 kB\\nMemAvailable: 33554432 kB\\nSwapTotal: 0 kB\\nSwapFree: 0 kB\\n' ;;\n" +
		"*) " + quoted(real) + " \"$@\" || exit\n    case $1 in */memory.current | */memory.stat)\n        echo x >> " + quoted(filepath.Join(bin, "reads")) +
		"\n        if [ \"$(wc -l < " + quoted(filepath.Join(bin, "reads")) + ")\" -eq " + strconv.Itoa(nth) + " ]; then cp " +
		quoted(next) + "/* " + quoted(cgroup) + "/; fi ;;\n    esac ;;\nesac\n"
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a stub run through PATH needs the owner execute bit
	if err := os.WriteFile(filepath.Join(bin, "cat"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("PRAETOR_ADMIT_CGROUP_DIR", cgroup)
}

// probedHeadroom runs the probe an executor runs and reads its answer as admission does.
func probedHeadroom(t *testing.T) uint64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	out, err := util.RunCommandBytes(ctx, "", "sh", 64<<10, "-c", remoteProbeCommand(Executor{WorkspaceRoot: t.TempDir()}, 0))
	if err != nil {
		t.Fatalf("probe: %v %s", err, out.Stderr)
	}
	sections, err := parseRemoteProbeSections(out.Stdout)
	if err != nil {
		t.Fatal(err)
	}
	reading := readingFromSections(Executor{Name: "home", Cores: listCores(4)}, sections)
	if reading.err != nil {
		t.Fatal(reading.err)
	}
	return reading.stats.RAMFreeBytes
}

// TestRemoteProbe_CacheMovesBetweenReads holds 4.25 GiB of a 16 GiB pod by processes while the file cache grows or
// shrinks by half a GiB between two reads of the probe. Neither may show more room than the processes leave, and a cache
// that stands still is credited in full.
func TestRemoteProbe_CacheMovesBetweenReads(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the probe runs in the Linux pod of an executor")
	}
	const used, half = 17 * gib / 4, gib / 2
	for _, move := range []struct {
		name     string
		from, to uint64
	}{{"grows", 0, half}, {"shrinks", half, 0}, {"stands", half, half}} {
		for nth := 1; nth <= 3; nth++ {
			t.Run(move.name+" after read "+strconv.Itoa(nth), func(t *testing.T) {
				plantCache(t, used, move.from, move.to, nth)
				if got := probedHeadroom(t); got > 16*gib-used || got < 16*gib-used-half || (move.from == move.to && got != 16*gib-used) {
					t.Errorf("headroom %d, the pod has %d", got, uint64(16*gib-used))
				}
			})
		}
	}
}

// TestRemoteExecutorHeadroom_Negative_UnreadableCgroup proves that missing or unlimited cgroup memory values produce an error.
func TestRemoteExecutorHeadroom_Negative_UnreadableCgroup(t *testing.T) {
	stats := sentinel.HostStats{RAMFreeBytes: 20 * gib}
	if _, err := remoteExecutorHeadroom("home", stats, []byte("__MISSING__"), []byte("0"), nil); err == nil {
		t.Fatal("unreadable memory.max accepted")
	}
	if _, err := remoteExecutorHeadroom("home", stats, []byte("max"), []byte("max"), nil); err == nil {
		t.Fatal("unlimited memory.current accepted")
	}
}

// TestLimitsMemoryMaxBytes_Boundary_StepDefault proves parsing of standard memory limits into exact byte quantities.
func TestLimitsMemoryMaxBytes_Boundary_StepDefault(t *testing.T) {
	got, err := LimitsMemoryMaxBytes(Limits{MemoryHigh: "16G", MemoryMax: "24G", MemorySwapMax: "4G"})
	if err != nil || got != 24*gib {
		t.Fatalf("bytes = %d err %v", got, err)
	}
}

// TestStepParallelismJobs_Positive_TwoConcurrent proves that job slots divide evenly among concurrent admitted steps.
func TestStepParallelismJobs_Positive_TwoConcurrent(t *testing.T) {
	if got := StepParallelismJobs(12, 2); got != 6 {
		t.Fatalf("jobs = %d", got)
	}
	if got := StepParallelismJobs(12, 1); got != 12 {
		t.Fatalf("one step jobs = %d", got)
	}
}

// exitCodeError runs a shell command exiting with status to produce a real exec.ExitError.
func exitCodeError(t *testing.T, status int) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := util.RunCommand(ctx, "", "sh", "-c", "exit "+strconv.Itoa(status))
	return err
}

// stepStderrWithMarker returns a remoteStepStderr after writing the end line of its run with status.
func stepStderrWithMarker(t *testing.T, status int) *remoteStepStderr {
	t.Helper()
	w := newRemoteStepStderr(nil, "head")
	if _, err := w.Write([]byte("praetor-admit-step-complete head ")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(strconv.Itoa(status) + "\n")); err != nil {
		t.Fatal(err)
	}
	return w
}

// TestRemoteRunFailure_Boundary_StepExit255NotLost proves that a step exiting 255 with an exit marker is reported as a step failure rather than an eviction.
func TestRemoteRunFailure_Boundary_StepExit255NotLost(t *testing.T) {
	w := stepStderrWithMarker(t, 255)
	code, ferr := remoteRunFailure(context.Background(), "home", w, exitCodeError(t, 255))
	if ferr != nil || code != 255 {
		t.Fatalf("step 255 = %d %v", code, ferr)
	}
}

// lostStepMessage is what a step whose machine was lost says.
const lostStepMessage = "executor home lost the step mid-run (evicted or unreachable): machine lost, nothing about the step was judged"

// TestRemoteRunFailure_Negative_SSH255WithoutMarker proves that an SSH exit code of 255 without an exit marker is
// reported as a lost machine, with a status of its own.
func TestRemoteRunFailure_Negative_SSH255WithoutMarker(t *testing.T) {
	code, ferr := remoteRunFailure(context.Background(), "home", &remoteStepStderr{}, exitCodeError(t, 255))
	if code != 74 || ferr == nil || ferr.Error() != lostStepMessage {
		t.Fatalf("eviction = %d %v", code, ferr)
	}
}

// TestRemoteRunFailure_FailedStepIsNeverMachineLost proves that a step that reported its status keeps it, so a
// failed check and a lost machine never end alike.
func TestRemoteRunFailure_FailedStepIsNeverMachineLost(t *testing.T) {
	for _, status := range []int{1, 2, 137, 255} {
		w := stepStderrWithMarker(t, status)
		code, ferr := remoteRunFailure(context.Background(), "home", w, exitCodeError(t, status))
		if ferr != nil || code != status || code == ExitMachineLost {
			t.Errorf("failed step %d = (%d, %v)", status, code, ferr)
		}
	}
}

// TestRemoteRunFailure_EndLineDecides proves that the status the end line names is the step's, whatever SSH ended with:
// a red step and then a lost connection stays red, a green one stays green, and a step's own 74 or 75 is told apart.
func TestRemoteRunFailure_EndLineDecides(t *testing.T) {
	for _, tc := range []struct {
		name            string
		line, ssh, want int
		own             bool
	}{
		{"red step, connection gone", 1, 255, 1, false},
		{"green step, connection gone", 0, 255, 0, false},
		{"green step, wrapper stopped after it", 0, 143, 0, false},
		{"green line, the script ends red after it", 0, 1, 1, false},
		{"red line, another status after it", 2, 1, 2, false},
		{"the step exits 75", 75, 75, 75, true},
		{"the step exits 75, connection gone", 75, 255, 75, true},
		{"the step exits 74", 74, 74, 74, true},
		{"the step exits 74, connection gone", 74, 255, 74, true},
	} {
		code, err := remoteRunFailure(context.Background(), "home", stepStderrWithMarker(t, tc.line), exitCodeError(t, tc.ssh))
		if code != tc.want || errors.Is(err, ErrExecutorLost) || (err != nil) != tc.own ||
			tc.own && !strings.Contains(err.Error(), fmt.Sprintf("status %d is the step's own", tc.want)) {
			t.Errorf("%s: (%d, %v), want status %d", tc.name, code, err, tc.want)
		}
	}
	if code, err := remoteRunFailure(context.Background(), "home", &remoteStepStderr{}, exitCodeError(t, 75)); code != 75 || err == nil {
		t.Errorf("75 without an end line: (%d, %v), want the status with its own line", code, err)
	}
}

// TestRemoteStepStderr_EndLine reads the end line of this run alone, however the writes split it, and none that was cut.
func TestRemoteStepStderr_EndLine(t *testing.T) {
	head := strings.Repeat("a", 40)
	line := "praetor-admit-step-complete " + head
	for _, tc := range []struct {
		name     string
		writes   []string
		finished bool
		status   int
	}{
		{"whole", []string{"out\n" + line + " 1\n"}, true, 1},
		{"printed by the step before the real one", []string{line + " 0\n" + line + " 1\n"}, true, 1},
		{"one byte at a time", strings.Split("out\n"+line+" 127\nmore\n", ""), true, 127},
		{"cut before its newline", []string{line + " 1"}, false, 0},
		{"another run", []string{"praetor-admit-step-complete " + strings.Repeat("b", 40) + " 0\n"}, false, 0},
		{"no commit", []string{"praetor-admit-step-complete 0\n"}, false, 0},
		{"no number", []string{line + " ok\n"}, false, 0},
	} {
		w := newRemoteStepStderr(nil, head)
		for _, part := range tc.writes {
			if _, err := w.Write([]byte(part)); err != nil {
				t.Fatal(err)
			}
		}
		if w.stepFinished != tc.finished || w.status != tc.status {
			t.Errorf("%s: finished %v status %d", tc.name, w.stepFinished, w.status)
		}
	}
}

// TestRemoteRunFailure_WrapperTerminationAndCompletedStatuses proves that statuses 129, 130 and 143
// without the completion marker are classified as executor loss, while completed steps keep their status.
func TestRemoteRunFailure_WrapperTerminationAndCompletedStatuses(t *testing.T) {
	for _, status := range []int{143, 130, 129} {
		assertMarkerlessExecutorLoss(t, status)
		assertCompletedWithMarker(t, status)
	}
	w0 := stepStderrWithMarker(t, 0)
	if code, ferr := remoteRunFailure(context.Background(), "home", w0, nil); ferr != nil || code != 0 || !w0.stepFinished {
		t.Fatalf("completed 0 with marker = (%d, %v, finished=%v)", code, ferr, w0.stepFinished)
	}
	if code, ferr := remoteRunFailure(context.Background(), "home", &remoteStepStderr{}, exitCodeError(t, 1)); ferr != nil || code != 1 {
		t.Fatalf("marker-less setup exit 1 = (%d, %v), want (1, nil)", code, ferr)
	}
}

// assertMarkerlessExecutorLoss verifies that a signal-trap or SSH exit status without a marker reports ErrExecutorLost.
func assertMarkerlessExecutorLoss(t *testing.T, status int) {
	t.Helper()
	code, ferr := remoteRunFailure(context.Background(), "home", &remoteStepStderr{}, exitCodeError(t, status))
	if !errors.Is(ferr, ErrExecutorLost) || code != ExitMachineLost || ferr.Error() != lostStepMessage {
		t.Fatalf("marker-less %d = (%d, %v), want executor loss", status, code, ferr)
	}
}

// assertCompletedWithMarker verifies that an exit status accompanied by the completion marker returns that status cleanly.
func assertCompletedWithMarker(t *testing.T, status int) {
	t.Helper()
	w := stepStderrWithMarker(t, status)
	code, ferr := remoteRunFailure(context.Background(), "home", w, exitCodeError(t, status))
	if ferr != nil || code != status {
		t.Fatalf("completed %d with marker = (%d, %v), want (%d, nil)", status, code, ferr, status)
	}
}

// Negative (mutant): a naive nproc=30 reading must not become build parallelism when cpu.max caps at 12.
func TestAdmitExecutorLease_Positive_TwoConcurrentSteps(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("remote executor leases require Unix advisory file locks")
	}
	if runSubprocessLeaseHolder(t) {
		return
	}
	runtimeDir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	leaseDir, stale := plantStaleExecutorLease(t, runtimeDir, "home")
	stopOther := startSubprocessLeaseHolder(t, "home", "TestAdmitExecutorLease_Positive_TwoConcurrentSteps")
	concurrent, release, err := AdmitExecutorLease(t.Context(), "home", 0)
	if err != nil {
		t.Fatal(err)
	}
	if concurrent != 2 || StepParallelismJobs(12, concurrent) != 6 {
		t.Fatalf("two concurrent steps across processes: concurrent=%d jobs=%d", concurrent, StepParallelismJobs(12, concurrent))
	}
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale lock file was not removed: %v", err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	stopOther()
	assertSingleStepAfterRelease(t, leaseDir)
}

// plantStaleExecutorLease writes an unheld lock file to simulate an orphaned executor lease in tests.
func plantStaleExecutorLease(t *testing.T, runtimeDir, executor string) (string, string) {
	t.Helper()
	leaseDir := filepath.Join(runtimeDir, "praetor-admit-leases", executor)
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a lease directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(leaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(leaseDir, "999999-stale.lock")
	if err := os.WriteFile(stale, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return leaseDir, stale
}

// assertSingleStepAfterRelease verifies that releasing a lease leaves the directory clean and permits subsequent acquisition.
func assertSingleStepAfterRelease(t *testing.T, leaseDir string) {
	t.Helper()
	assertNoLeaseFiles(t, leaseDir)
	assertSingleLeaseRound(t)
	assertNoLeaseFiles(t, leaseDir)
}

// assertSingleLeaseRound acquires and immediately releases an executor lease to verify clean state.
func assertSingleLeaseRound(t *testing.T) {
	t.Helper()
	concurrent, release, err := AdmitExecutorLease(t.Context(), "home", 0)
	if err != nil || concurrent != 1 || StepParallelismJobs(12, concurrent) != 12 {
		t.Fatalf("single step lease round: concurrent=%d err=%v", concurrent, err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
}

// TestAdmitExecutorLease_Negative_UnreadableLeaseDirectoryRefused proves that an unreadable lease directory is refused with an informative error.
func TestAdmitExecutorLease_Negative_UnreadableLeaseDirectoryRefused(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("unreadable directory permission check requires non-root Unix")
	}
	runtimeDir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	leaseDir := filepath.Join(runtimeDir, "praetor-admit-leases", "home")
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
	_, release, err := AdmitExecutorLease(t.Context(), "home", 0)
	if release != nil {
		if closeErr := release(); closeErr != nil {
			t.Error(closeErr)
		}
	}
	if err == nil || !strings.Contains(err.Error(), "executor home: lease directory") {
		t.Fatalf("unreadable lease directory did not refuse by name: %v", err)
	}
}

// assertNoLeaseFiles asserts that no lease lock files remain in the specified directory.
func assertNoLeaseFiles(t *testing.T, leaseDir string) {
	t.Helper()
	entries, err := os.ReadDir(leaseDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("lease files remained after step end: %v %v", entries, err)
	}
}

// runSubprocessLeaseHolder runs the lease-holding loop when invoked as a subprocess holder.
func runSubprocessLeaseHolder(t *testing.T) bool {
	t.Helper()
	name := os.Getenv(holdExecutorLeaseEnv)
	if name == "" {
		return false
	}
	_, release, err := AdmitExecutorLease(t.Context(), name, 0)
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

// startSubprocessLeaseHolder launches a background subprocess holding a lease and returns a stopper function.
func startSubprocessLeaseHolder(t *testing.T, executor, testName string) func() {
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
			holdExecutorLeaseEnv+"="+executor, self, "-test.run=^"+testName+"$")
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

// TestAdmitExecutorLease_Boundary_TempDirFallbackAndExactCap proves fallback to temporary directory
// leases and exact counting up to maxExecutorLeaseFiles total lock files.
func TestAdmitExecutorLease_Boundary_TempDirFallbackAndExactCap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("remote executor leases require Unix advisory file locks")
	}
	if runSubprocessLeaseHolder(t) {
		return
	}
	t.Setenv("XDG_RUNTIME_DIR", "")
	tmpDir := t.TempDir()
	t.Setenv("TMPDIR", tmpDir)
	assertSingleLeaseRound(t)
	leaseDir := filepath.Join(tmpDir, "praetor-admit-"+strconv.Itoa(os.Getuid()), executorLeasesDir, "home")
	stopOther := startSubprocessLeaseHolder(t, "home", "TestAdmitExecutorLease_Boundary_TempDirFallbackAndExactCap")
	plantStaleLockCount(t, leaseDir, maxExecutorLeaseFiles-2)
	concurrent, release, err := AdmitExecutorLease(t.Context(), "home", 0)
	if err != nil || concurrent != 2 {
		t.Fatalf("at 256 lock files: concurrent=%d err=%v, want 2 nil", concurrent, err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	stopOther()
	assertNoLeaseFiles(t, leaseDir)
}

// TestAdmitExecutorLease_Negative_PastCapRefused proves that 257 lock files refuse admission by executor name without
// returning a partial count or leaving the caller's lock file behind. With 256 the stale ones go before the caller's own
// lock file is written, so a folder that is full of them admits again.
func TestAdmitExecutorLease_Negative_PastCapRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("remote executor leases require Unix advisory file locks")
	}
	if runSubprocessLeaseHolder(t) {
		return
	}
	runtimeDir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	stopOther := startSubprocessLeaseHolder(t, "home", "TestAdmitExecutorLease_Negative_PastCapRefused")
	defer stopOther()
	leaseDir := filepath.Join(runtimeDir, executorLeasesDir, "home")
	plantStaleLockCount(t, leaseDir, maxExecutorLeaseFiles-1)
	concurrent, release, err := AdmitExecutorLease(t.Context(), "home", 0)
	if err != nil || concurrent != 2 {
		t.Fatalf("a full folder of stale lock files: concurrent=%d err=%v, want 2 nil", concurrent, err)
	}
	if entries, readErr := os.ReadDir(leaseDir); readErr != nil || len(entries) != 2 {
		t.Fatalf("stale lock files stay: %d files (%v), want the lock files of the holder and the caller", len(entries), readErr)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	plantStaleLockCount(t, leaseDir, maxExecutorLeaseFiles)
	assertRefusedAtLeaseCap(t, leaseDir, maxExecutorLeaseFiles+1)
}

// TestAdmitExecutorLease_FullOfLiveLeases refuses one lease more than a later count reads, without a cap on the steps too,
// so the leases stay countable; one that ends makes room.
func TestAdmitExecutorLease_FullOfLiveLeases(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("remote executor leases require Unix advisory file locks")
	}
	runtimeDir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	releaseFirst := holdUncappedLease(t, 1)
	for i := 2; i <= maxExecutorLeaseFiles; i++ {
		t.Cleanup(holdUncappedLease(t, i))
	}
	assertRefusedAtLeaseCap(t, filepath.Join(runtimeDir, executorLeasesDir, "home"), maxExecutorLeaseFiles)
	if count, err := runningExecutorSteps(t.Context(), "home"); err != nil || count != maxExecutorLeaseFiles {
		t.Fatalf("a full folder is no longer countable: %d, %v", count, err)
	}
	releaseFirst()
	t.Cleanup(holdUncappedLease(t, maxExecutorLeaseFiles))
}

// holdUncappedLease takes a lease without a cap that is the live one number want, and returns what ends it.
func holdUncappedLease(t *testing.T, want int) (release func()) {
	t.Helper()
	count, end, err := AdmitExecutorLease(t.Context(), "home", 0)
	if err != nil || count != want {
		t.Fatalf("lease %d: count %d, %v", want, count, err)
	}
	return func() {
		if err := end(); err != nil {
			t.Error(err)
		}
	}
}

// assertRefusedAtLeaseCap verifies that AdmitExecutorLease refuses with ErrExecutorLeaseCap and removes its own lock file.
func assertRefusedAtLeaseCap(t *testing.T, leaseDir string, wantRemaining int) {
	t.Helper()
	concurrent, release, err := AdmitExecutorLease(t.Context(), "home", 0)
	if !errors.Is(err, ErrExecutorLeaseCap) || !strings.Contains(err.Error(), "executor home:") ||
		concurrent != 0 || release != nil {
		t.Fatalf("past cap (%d existing): concurrent=%d release=%v err=%v", wantRemaining, concurrent, release != nil, err)
	}
	entries, readErr := os.ReadDir(leaseDir)
	if readErr != nil || len(entries) != wantRemaining {
		t.Fatalf("own lock file was not cleaned up on refusal: got %d files, want %d (%v)", len(entries), wantRemaining, readErr)
	}
}

// plantStaleLockCount writes n unheld .lock files into leaseDir for cap boundary tests.
func plantStaleLockCount(t *testing.T, leaseDir string, n int) {
	t.Helper()
	for i := range n {
		if err := os.WriteFile(filepath.Join(leaseDir, strconv.Itoa(i)+"-stale.lock"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestMeasuredExecutorCores_Negative_NprocMutant proves that unconstrained nproc values are not mistakenly used over cgroup limits.
func TestMeasuredExecutorCores_Negative_NprocMutant(t *testing.T) {
	got, _, err := measuredExecutorCores("home", listCores(30), []byte("1200000 100000"))
	if err != nil || got == 30 {
		t.Fatalf("nproc-style cores = %d, err %v", got, err)
	}
}
