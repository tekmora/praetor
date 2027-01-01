// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// heldFolder is a work folder that holds used GiB, on a disk with free GiB, with running steps on the executor.
func heldFolder(used, free uint64, running int) workspaceReading {
	disk := workspaceReading{used: used * gib, free: free * gib}
	for range running {
		disk.reserveStep(stepWorkspaceBytes, "")
	}
	return disk
}

// TestWorkspaceGate holds a work folder without room and admits one with it. df answers for the whole disk, so its
// free space never stands for the limit of the folder. Each unmeasured step reserves 1 GiB by default.
func TestWorkspaceGate(t *testing.T) {
	const floor = 6 * gib
	for _, tc := range []struct {
		name  string
		limit uint64
		disk  workspaceReading
		admit bool
		want  string
	}{
		{"full folder on a disk with room", 20, heldFolder(17, 50, 0), false, "workspace room 3.0 GiB < 6.0 GiB floor " +
			"(used 17.0 GiB of 20.0 GiB limit, read 0s ago, 50.0 GiB free on its disk, 0.0 GiB reserved for 0 running step(s), 0 without a reading)"},
		{"free folder", 20, heldFolder(8, 50, 0), true, "workspace room 12.0 GiB, floor 6.0 GiB (used 8.0 GiB of 20.0 GiB limit"},
		{"exactly the floor", 20, heldFolder(14, 50, 0), true, "workspace room 6.0 GiB, floor 6.0 GiB"},
		{"limit smaller than the use", 20, heldFolder(25, 50, 0), false, "workspace room 0.0 GiB < 6.0 GiB floor (used 25.0 GiB of 20.0 GiB limit"},
		{"disk with less than the folder may take", 20, heldFolder(1, 4, 0), false, "workspace room 4.0 GiB < 6.0 GiB floor"},
		{"no limit declared, room on the disk", 0, heldFolder(17, 50, 0), true, "workspace room 50.0 GiB, floor 6.0 GiB (limit undeclared, 50.0 GiB free on its disk"},
		{"no limit declared, disk full", 0, heldFolder(1, 5, 0), false, "(limit undeclared, 5.0 GiB free on its disk"},
		{"running steps leave the floor", 20, heldFolder(12, 50, 2), true, "2.0 GiB reserved for 2 running step(s)"},
		{"running steps take the room", 20, heldFolder(14, 50, 3), false, "workspace room 3.0 GiB < 6.0 GiB floor"},
		{"limit below the floor", 4, heldFolder(0, 50, 0), false, "workspace limit 4.0 GiB is not above the 6.0 GiB floor, so no " +
			"step ever fits; next: raise workspaceGiB in the inventory or lower --min-workspace-free-gib"},
		{"limit equal to the floor", 6, heldFolder(0, 50, 0), false, "workspace limit 6.0 GiB is not above the 6.0 GiB floor"},
		{"limit just above the floor", 7, heldFolder(0, 50, 0), true, "workspace room 7.0 GiB"},
		{"more held back than there is", 20, heldFolder(17, 50, 4), false, "workspace room 0.0 GiB"},
	} {
		admit, text := workspaceGate(tc.limit, tc.disk, floor)
		if admit != tc.admit || !strings.Contains(text, tc.want) {
			t.Errorf("%s: admit %v %q, want %v %q", tc.name, admit, text, tc.admit, tc.want)
		}
	}
}

// TestWorkspaceGate_Unread proves that an unread figure holds by name, that the use counts only where a limit is
// declared, and that a floor of 0 judges nothing.
func TestWorkspaceGate_Unread(t *testing.T) {
	noUse, noFree := heldFolder(0, 50, 0), heldFolder(1, 0, 0)
	noUse.usedErr = fmt.Errorf("du %w", errScanBound)
	full, taken, enough, sealed := heldFolder(0, 1, 0), heldFolder(0, 7, 2), heldFolder(0, 8, 2), heldFolder(0, 1, 0)
	full.usedErr, taken.usedErr, enough.usedErr = errStillReading, errStillReading, errStillReading
	sealed.usedErr = errors.New("du ended with status 1: Permission denied")
	noFree.freeErr = errors.New("df ended with status 1")
	blind, aged, unpublished := noFree, full, full
	blind.usedErr = errStillReading
	aged.folders = []folderUse{{".cache", 14 * gib, 5 * time.Minute}}
	unpublished.publishedErr = errors.New("not a number")
	for _, tc := range []struct {
		name  string
		limit uint64
		disk  workspaceReading
		floor uint64
		admit bool
		want  string
	}{
		{"use unread", 20, noUse, 6 * gib, false, "workspace use unread: du over its 300s bound"},
		{"use unread, no limit declared", 0, noUse, 6 * gib, true, "limit undeclared"},
		{"free space unread", 20, noFree, 6 * gib, false, "workspace free space unread: df ended with status 1; next: check that"},
		{"free space unread, no limit declared", 0, noFree, 6 * gib, false, "workspace free space unread"},
		{"floor 0", 20, noFree, 0, true, "workspace not judged (floor 0)"},
		{"no reading on a full disk", 20, full, 6 * gib, false, "workspace room at most 1.0 GiB < 6.0 GiB floor (limit 20.0 GiB, " +
			"1.0 GiB free on its disk, 0.0 GiB reserved for 0 running step(s), 0 without a reading, " +
			"use unread: du is still reading the folder); next: if no step runs there, remove"},
		{"an old reading on a full disk", 20, aged, 6 * gib, false, `or trim the caches; largest folders: ".cache" (cache) 14.0 GiB, changed 5m0s ago`},
		{"no reading on a full disk, no limit declared", 0, full, 6 * gib, false, "workspace room 1.0 GiB < 6.0 GiB floor (limit undeclared, 1.0 GiB free"},
		{"no reading of use or free space", 20, blind, 6 * gib, false, "workspace free space unread: df ended with status 1"},
		{"no reading and a bad published limit", 20, unpublished, 6 * gib, false, "published workspace limit unread: not a number"},
		{"no reading, running steps take the disk", 20, taken, 6 * gib, false, "workspace room at most 5.0 GiB < 6.0 GiB floor"},
		{"no reading, just enough on the disk", 20, enough, 6 * gib, false, "workspace use unread: du is still reading the folder; next: wait"},
		{"another fault on a full disk", 20, sealed, 6 * gib, false, "Permission denied; next: chmod"},
	} {
		admit, text := workspaceGate(tc.limit, tc.disk, tc.floor)
		if admit != tc.admit || !strings.Contains(text, tc.want) {
			t.Errorf("%s: admit %v %q, want %v %q", tc.name, admit, text, tc.admit, tc.want)
		}
	}
}

// TestWorkspaceGate_NextStep proves that a hold names the next step and the largest folders with size, kind and age:
// removing what a killed session left only where no step of this host runs there, waiting where one does or where du has
// not said yet.
func TestWorkspaceGate_NextStep(t *testing.T) {
	left := heldFolder(17, 50, 0)
	left.folders = []folderUse{{".cache", 14 * gib, 5 * time.Minute}, {"praetor-admit.dead", 2 * gib, 13 * time.Hour}, {"go", gib, time.Hour}}
	named := `largest folders: ".cache" (cache) 14.0 GiB, changed 5m0s ago, "praetor-admit.dead" (run folder) 2.0 GiB, changed 13h0m0s ago, "go" (folder) 1.0 GiB, changed 1h0m0s ago`
	leftover := "next: if no step runs there, remove what a killed session left or trim the caches; "
	slow, sealed, odd, reading := left, left, left, left
	slow.usedErr = fmt.Errorf("du %w", errScanBound)
	sealed.usedErr = errors.New("du ended with status 1: cannot read directory '/workspace/x/sealed': Permission denied")
	odd.usedErr = errors.New("du ended with status 2")
	reading.usedErr, reading.folders = errStillReading, nil
	busy, busySlow := left, slow
	busy.running, busySlow.running = 3, 3
	wait := "next: wait for the 3 running step(s), whose folders are in use there; " + named
	for _, tc := range []struct {
		name string
		disk workspaceReading
		want []string
	}{
		{"no room", left, []string{leftover + named}},
		{"no room, steps running", busy, []string{wait}},
		{"du past its bound", slow, []string{leftover + named}},
		{"du past its bound, steps running", busySlow, []string{wait}},
		{"du still reading", reading, []string{"next: wait, a later reading takes what du writes; no folder was read"}},
		{"mode 000", sealed, []string{"/workspace/x/sealed", "next: chmod u+rwx or remove the folder du names", named}},
		{"another fault", odd, []string{"next: check the work folder on the executor; " + named}},
	} {
		admit, text := workspaceGate(20, tc.disk, 6*gib)
		for _, want := range tc.want {
			if admit || !strings.Contains(text, want) || tc.disk.running > 0 && strings.Contains(text, "remove") {
				t.Errorf("%s: admit %v %q, want %q", tc.name, admit, text, want)
			}
		}
	}
}

// TestProbedBytes reads the section df writes, and leaves every other answer unread with its reason.
func TestProbedBytes(t *testing.T) {
	for _, tc := range []struct {
		name, section string
		want          uint64
		fault         string
	}{
		{"df", "      Avail\n53687091200\nrc=0\n", 53687091200, ""},
		{"a complaint beside the figure", "df: x: Permission denied\n12\nrc=0\n", 0, "Permission denied"},
		{"another status", "      Avail\n12\nrc=1\n", 0, "df ended with status 1"},
		{"no figure", "rc=0\n", 0, "df ended with status 0"},
		{"no number", "much\nrc=0\n", 0, "status 0"},
		{"cut before the status", "12\n", 0, "no status"},
		{"empty", "", 0, "no status"},
	} {
		got, err := probedBytes("df", []byte(tc.section))
		if got != tc.want || (err == nil) != (tc.fault == "") || err != nil && !strings.Contains(err.Error(), tc.fault) {
			t.Errorf("%s: %d %v, want %d %q", tc.name, got, err, tc.want, tc.fault)
		}
	}
}

// probedWorkspace runs the probe an executor runs against root, which declares a limit of 20 GiB, and reads its three
// work folder sections. No published limit of the host that runs the test reaches it unless the test names one.
func probedWorkspace(t *testing.T, root string) workspaceReading {
	t.Helper()
	if os.Getenv("PRAETOR_ADMIT_LIMIT_FILE") == "" {
		t.Setenv("PRAETOR_ADMIT_LIMIT_FILE", filepath.Join(t.TempDir(), "none"))
	}
	return probeExecutorFolder(t, Executor{WorkspaceRoot: root, WorkspaceGiB: 20})
}

// randomBytes returns size random bytes, so a compressing file system keeps their size.
func randomBytes(t *testing.T, size int) []byte {
	t.Helper()
	payload := make([]byte, size)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

// plantWorkFolder makes a work folder that holds 4 MiB, under a name a shell would take apart.
func plantWorkFolder(t *testing.T) (string, string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the probe runs in the Linux pod of an executor")
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "work 'folder' $HOME")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a directory the test writes into needs the owner execute bit; 0o700 is least privilege
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "payload"), randomBytes(t, 4<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, root
}

// TestRemoteProbe_Workspace runs the probe with the real df and du: the folder reads as what it holds, also when its
// path is a link to it, and an absent folder reads as unread.
func TestRemoteProbe_Workspace(t *testing.T) {
	dir, root := plantWorkFolder(t)
	_, other := plantWorkFolder(t)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(other, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{root, link} {
		got := probedWorkspace(t, path)
		if got.freeErr != nil || got.usedErr != nil || got.used < 4<<20 || got.used > 64<<20 || got.free == 0 {
			t.Errorf("%q: %+v", path, got)
		}
	}
	if missing := probedWorkspace(t, filepath.Join(dir, "absent")); missing.freeErr == nil || missing.usedErr == nil {
		t.Errorf("an absent folder was read: %+v", missing)
	}
}

// TestRemoteProbe_WorkspaceUse plants a du: one that may not read a folder or gives no total leaves the use unread, one
// that only lost files while it read or stays on its file system gives the figure. The free space is read in each case.
func TestRemoteProbe_WorkspaceUse(t *testing.T) {
	for _, tc := range []struct {
		name, du, fault string
		want            uint64
	}{
		{"a folder it may not read", "echo \"du: cannot read directory 'x': Permission denied\" >&2; " + total(12) + "; exit 1", "Permission denied", 0},
		{"no total", "exit 0", "du gave no total", 0},
		{"only its own file system", `case " $* " in *" -xD "*) ` + total(12) + ` ;; *) ` + total(99) + ` ;; esac`, "", 12},
		{"files vanished", `for i in 1 2 3 4 5 6 7 8 9; do echo "du: cannot access 'f$i': No such file or directory" >&2; done; ` + total(12) + "; exit 1", "", 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, root := plantWorkFolder(t)
			plantDu(t, tc.du)
			got := probedWorkspace(t, root)
			if got.used != tc.want || (got.usedErr == nil) != (tc.fault == "") || got.usedErr != nil && !strings.Contains(got.usedErr.Error(), tc.fault) {
				t.Errorf("used %d %v, want %d %q", got.used, got.usedErr, tc.want, tc.fault)
			}
			if got.freeErr != nil || got.free == 0 {
				t.Errorf("free space %d %v", got.free, got.freeErr)
			}
		})
	}
}

// leaseSteps takes steps leases on each executor and returns their releases.
func leaseSteps(t *testing.T, executors []Executor, steps int) []func() error {
	t.Helper()
	var releases []func() error
	for i := range steps * len(executors) {
		_, release, err := AdmitExecutorLease(t.Context(), executors[i%len(executors)].Name, 0)
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
	}
	return releases
}

// TestCountRunningSteps counts the steps that hold a lease on each executor, and none after their end.
func TestCountRunningSteps(t *testing.T) {
	skipWithoutUnixRuntime(t)
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	w := RemoteWaiter{Executors: []Executor{{Name: "home"}, {Name: "away"}}, Policy: DefaultPolicy()}
	releases := leaseSteps(t, w.Executors, 2)
	readings := make([]executorReading, 2)
	err := w.countRunningSteps(t.Context(), readings)
	if err != nil || readings[0].disk.running != 2 || readings[1].disk.running != 2 {
		t.Errorf("two steps on each: %v %+v", err, readings)
	}
	for _, release := range releases {
		if err := release(); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.countRunningSteps(t.Context(), readings); err != nil || readings[0].disk.running != 0 {
		t.Errorf("after the steps ended: %v %+v", err, readings)
	}
}

// probeStub puts an ssh on PATH that answers every probe with one idle executor whose work folder holds 1 GiB; before
// is what the stub does first.
func probeStub(t *testing.T, before string) {
	t.Helper()
	skipUnlessWorkspaceHost(t)
	bin := t.TempDir()
	script := "#!/bin/sh\n" + before + `
e() { echo __PRAETOR_CGROUP_END__; }
echo '1 0 0 1/1 1'; e
printf 'MemTotal: 67108864 kB\nMemAvailable: 33554432 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n'; e
echo 25769803776; e
echo 0; e
echo '1200000 100000'; e
echo 'some avg10=0.00 avg60=0.00 avg300=0.00 total=0'; e
printf 'anon 0\nfile 0\nkernel 0\nsock 0\ninactive_file 0\n'; e
echo; e
printf '      Avail\n53687091200\nrc=0\n'; e
e
now=$(date +%s); printf '%s\n%s\nrc=0\n\n1073741824 1000000000 /workspace\000' "$now" "$now"; e
`
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a stub run through PATH needs the owner execute bit
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
}

// firstHold keeps the first wait line and ends the wait with it.
type firstHold struct {
	lines  strings.Builder
	cancel context.CancelFunc
}

// Write records the wait line and cancels the wait.
func (h *firstHold) Write(p []byte) (int, error) {
	h.cancel()
	return h.lines.Write(p)
}

// waitOnce runs one remote wait over executors of the given limits until it admits or first holds, and returns the
// admitted name, the wait lines and the error.
func waitOnce(t *testing.T, floor uint64, executors map[string]uint64, order ...string) (string, string, error) {
	t.Helper()
	policy := DefaultPolicy()
	policy.MinWorkspaceFreeBytes = floor
	var list []Executor
	for _, name := range order {
		list = append(list, Executor{Name: name, SSHHost: "192.0.2.9", SSHUser: "u", WorkspaceRoot: "/workspace", MemoryGiB: 24,
			Class: "cpu-offload", WorkspaceGiB: executors[name]})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	log := &firstHold{cancel: cancel}
	w := RemoteWaiter{Executors: list, Policy: policy, DefaultLoad: true, MaxWait: 20 * time.Second, Poll: 10 * time.Second, Log: log}
	selected, _, _, err := w.Wait(ctx, "x")
	return selected.Name, log.lines.String(), err
}

// TestRemoteWait_SlowProbeIsRead admits an executor whose probe takes three seconds, as a full work folder does.
func TestRemoteWait_SlowProbeIsRead(t *testing.T) {
	probeStub(t, "sleep 3")
	if name, log, err := waitOnce(t, workspaceFloorBytes, map[string]uint64{"home": 20}, "home"); err != nil || name != "home" {
		t.Fatalf("slow probe: %q %q %v", name, log, err)
	}
}

// TestRemoteWait_CountsStepsAdmittedDuringProbe takes a lease while the probe runs: that step counts, so the room that
// was enough for one is not enough beside it.
func TestRemoteWait_CountsStepsAdmittedDuringProbe(t *testing.T) {
	dir := t.TempDir()
	probing, leased := filepath.Join(dir, "probing"), filepath.Join(dir, "leased")
	probeStub(t, ": > "+util.QuotePOSIXShellArg(probing)+"\ni=0; while [ ! -e "+util.QuotePOSIXShellArg(leased)+
		" ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i + 1)); done")
	done := make(chan func() error, 1)
	go func() {
		for range 400 {
			if _, err := os.Stat(probing); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		_, release, err := AdmitExecutorLease(context.Background(), "home", 0)
		if err != nil {
			t.Error(err)
		}
		if err := os.WriteFile(leased, nil, 0o600); err != nil {
			t.Error(err)
		}
		done <- release
	}()
	name, log, err := waitOnce(t, workspaceFloorBytes, map[string]uint64{"home": 7}, "home")
	release := <-done
	if release != nil {
		defer func() {
			if err := release(); err != nil {
				t.Error(err)
			}
		}()
	}
	if name != "" || !errors.Is(err, ErrNoExecutor) || !strings.Contains(log, "reserved for 1 running step(s)") {
		t.Fatalf("a step admitted during the probe: %q %q %v", name, log, err)
	}
}

// badLeaseCount answers every probe and gives executor "bad" a lease file that nobody may read.
func badLeaseCount(t *testing.T) map[string]uint64 {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("unreadable lock file check requires a non-root user")
	}
	probeStub(t, "")
	bad := filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), executorLeasesDir, "bad")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a lease directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(bad, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, "1-x.lock"), nil, 0o000); err != nil {
		t.Fatal(err)
	}
	return map[string]uint64{"bad": 20, "good": 20}
}

// TestRemoteWait_LeaseCountFailure skips the one executor whose lease count fails and uses its healthy peer. A floor of
// 0 counts nothing.
func TestRemoteWait_LeaseCountFailure(t *testing.T) {
	limits := badLeaseCount(t)
	name, log, err := waitOnce(t, workspaceFloorBytes, limits, "bad", "good")
	if err != nil || name != "good" || !strings.Contains(log, `bad skipped: lease count failed: "executor bad:`) {
		t.Errorf("one bad count: %q %q %v", name, log, err)
	}
	if name, log, err = waitOnce(t, 0, limits, "bad", "good"); err != nil || name != "bad" {
		t.Errorf("floor 0 counts nothing: %q %q %v", name, log, err)
	}
}

// TestRemoteWait_EveryLeaseCountFails ends the wait with the count error, as the reservation would.
func TestRemoteWait_EveryLeaseCountFails(t *testing.T) {
	name, log, err := waitOnce(t, workspaceFloorBytes, badLeaseCount(t), "bad")
	if name != "" || err == nil || errors.Is(err, ErrNoExecutor) || !strings.Contains(err.Error(), "executor bad:") {
		t.Errorf("every count bad: %q %q %v", name, log, err)
	}
}

// TestRemoteWait_LimitBelowFloor refuses at once, without a probe, where no executor could ever take a step, and skips
// such an executor beside one that can.
func TestRemoteWait_LimitBelowFloor(t *testing.T) {
	probed := filepath.Join(t.TempDir(), "probed")
	probeStub(t, ": > "+util.QuotePOSIXShellArg(probed))
	limits := map[string]uint64{"small": 4, "even": 6, "large": 20}
	name, _, err := waitOnce(t, workspaceFloorBytes, limits, "small", "even")
	if name != "" || err == nil || errors.Is(err, ErrNoExecutor) ||
		!strings.Contains(err.Error(), "small held: workspace limit 4.0 GiB is not above the 6.0 GiB floor") ||
		!strings.Contains(err.Error(), "even held: workspace limit 6.0 GiB") {
		t.Errorf("no executor fits: %q %v", name, err)
	}
	if _, err := os.Stat(probed); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an executor was probed for a wait no reading can end: %v", err)
	}
	name, log, err := waitOnce(t, workspaceFloorBytes, limits, "small", "large")
	if err != nil || name != "large" || !strings.Contains(log, "small held: workspace limit 4.0 GiB") {
		t.Errorf("one executor fits: %q %q %v", name, log, err)
	}
}

// TestRemoteProbe_WorkspaceNeeds runs df and du only as far as the floor and a declared or published limit need them.
func TestRemoteProbe_WorkspaceNeeds(t *testing.T) {
	ran, bin := t.TempDir(), t.TempDir()
	for name, body := range map[string]string{"df": "", "du": "for root; do :; done\nprintf '5\\t%s\\000' \"$root\"", "stat": "echo 1"} {
		script := "#!/bin/sh\n: > " + util.QuotePOSIXShellArg(filepath.Join(ran, name)) + "\n" + body + "\n"
		// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a stub run through PATH needs the owner execute bit
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	published := filepath.Join(t.TempDir(), "workspace-gib")
	if err := os.WriteFile(published, []byte("20\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		limit, floor uint64
		published    string
		want         string
	}{{20, 0, published, ""}, {0, 6 * gib, "none", "df"}, {20, 6 * gib, "none", "df du stat"}, {0, 6 * gib, published, "df du stat"}} {
		_, root := plantWorkFolder(t)
		t.Setenv("PRAETOR_ADMIT_LIMIT_FILE", tc.published)
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		out, err := util.RunCommandBytes(ctx, "", "sh", 64<<10, "-c", remoteProbeCommand(Executor{WorkspaceRoot: root, WorkspaceGiB: tc.limit}, tc.floor))
		cancel()
		if _, parseErr := parseRemoteProbeSections(out.Stdout); err != nil || parseErr != nil {
			t.Fatalf("probe: %v %v", err, parseErr)
		}
		awaitRefresh(t, root)
		var names []string
		for _, name := range []string{"df", "du", "stat"} {
			if err := os.Remove(filepath.Join(ran, name)); err == nil {
				names = append(names, name)
			}
		}
		if got := strings.Join(names, " "); got != tc.want {
			t.Errorf("limit %d floor %d published %q: ran %q, want %q", tc.limit, tc.floor, tc.published, got, tc.want)
		}
	}
}

// plantAged makes a directory that was last changed age ago.
func plantAged(t *testing.T, path string, age time.Duration) {
	t.Helper()
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a directory needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, time.Now().Add(-age), time.Now().Add(-age)); err != nil {
		t.Fatal(err)
	}
}

// TestRemoteProbe_Mode000 holds on a folder du may not read, names it as du does and says what to do.
func TestRemoteProbe_Mode000(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a folder of mode 000")
	}
	_, root := plantWorkFolder(t)
	sealed := filepath.Join(root, "sealed")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(filepath.Join(sealed, "in"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sealed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the test folder gets its owner bits back so it can be removed
		if err := os.Chmod(sealed, 0o700); err != nil {
			t.Error(err)
		}
	})
	admit, text := workspaceGate(20, probedWorkspace(t, root), workspaceFloorBytes)
	if admit || !strings.Contains(text, "/sealed") || !strings.Contains(text, "next: chmod u+rwx or remove") {
		t.Errorf("mode 000: admit %v %q", admit, text)
	}
}

// TestCountRunningSteps_StaleLeases counts two live steps among 60 stale lease files twelve times at once: each count
// says two, although each removes the stale files it finds.
func TestCountRunningSteps_StaleLeases(t *testing.T) {
	skipWithoutUnixRuntime(t)
	runtimeDir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	releases := leaseSteps(t, []Executor{{Name: "home"}}, 2)
	for round := range 10 {
		plantStaleLockCount(t, filepath.Join(runtimeDir, executorLeasesDir, "home"), 60)
		counts := countAtOnce(t, "home", 12)
		if slices.ContainsFunc(counts, func(n int) bool { return n != 2 }) {
			t.Fatalf("round %d: %v, want two live steps in every count", round, counts)
		}
	}
	for _, release := range releases {
		if err := release(); err != nil {
			t.Fatal(err)
		}
	}
}

// countAtOnce counts the running steps of an executor from several goroutines at once.
func countAtOnce(t *testing.T, name string, counters int) []int {
	t.Helper()
	var wait sync.WaitGroup
	counts := make([]int, counters)
	for i := range counts {
		wait.Go(func() {
			count, err := runningExecutorSteps(context.Background(), name)
			if err != nil {
				t.Error(err)
			}
			counts[i] = count
		})
	}
	wait.Wait()
	return counts
}

// plantLeases writes the records of running steps into live locks of one executor.
func plantLeases(t *testing.T, records []string) RemoteWaiter {
	t.Helper()
	skipWithoutUnixRuntime(t)
	dir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", dir)
	w := RemoteWaiter{Executors: []Executor{{Name: "home"}}, Policy: DefaultPolicy()}
	for _, release := range leaseSteps(t, w.Executors, len(records)) {
		t.Cleanup(func() {
			if err := release(); err != nil {
				t.Error(err)
			}
		})
	}
	locks, err := filepath.Glob(filepath.Join(dir, executorLeasesDir, "home", "*.lock"))
	if err != nil || len(locks) != len(records) {
		t.Fatalf("locks %v: %v", locks, err)
	}
	for i, path := range locks {
		if err := os.WriteFile(path, []byte(records[i]), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

// measuredRoom judges planted leases with the waiter's normal count and gate.
func measuredRoom(t *testing.T, disk workspaceReading, records []string) (bool, string) {
	t.Helper()
	w := plantLeases(t, records)
	readings := []executorReading{{disk: disk}}
	if err := w.countRunningSteps(t.Context(), readings); err != nil {
		t.Fatal(err)
	}
	return workspaceGate(30, readings[0].disk, workspaceFloorBytes)
}

// TestCountRunningSteps_Negative_InvalidLease refuses a size out of range. The first record has a time in front, as one draft wrote it.
func TestCountRunningSteps_Negative_InvalidLease(t *testing.T) {
	for _, record := range []string{"1798735000 1 praetor-admit.ABCDEFGHIJ", "1048577 praetor-admit.ABCDEFGHIJ", "0 praetor-admit.ABCDEFGHIJ", "praetor-admit.ABCDEFGHIJ"} {
		t.Run(record, func(t *testing.T) {
			w := plantLeases(t, []string{record})
			err := w.countRunningSteps(t.Context(), make([]executorReading, 1))
			if err == nil || !strings.Contains(err.Error(), "invalid step workspace lease") {
				t.Errorf("counted a lease with %q: %v", record, err)
			}
		})
	}
}

// TestMeasuredRoom matches only the folder of the live lease, even beside much larger caches and abandoned runs.
func TestMeasuredRoom(t *testing.T) {
	const head = "1000\n940\nrc=0\n\n17287243366 900 /w\x00"
	const run = "praetor-admit.ABCDEFGHIJ"
	const record = "1 " + run
	for _, tc := range []struct {
		name, lease, entry, want string
		admit                    bool
	}{
		{"heavy", "20 " + run, "536870912 900 /w/" + run, "19.5 GiB reserved for 1 running step(s), 0 without a reading", false},
		{"unreadable", record, "bad 900 /w/" + run, "1.0 GiB reserved for 1 running step(s), 1 without a reading", true},
		{"above expected", record, "2147483648 900 /w/" + run, "0.0 GiB reserved for 1 running step(s), 0 without a reading", true},
		{"old lease", "", "536870912 900 /w/" + run, "1.0 GiB reserved for 1 running step(s), 1 without a reading", true},
		{"half written", record, "536870912 900 /w/" + run, "0.5 GiB reserved for 1 running step(s), 0 without a reading", true},
		{"absent", record, "536870912 900 /w/praetor-admit.other", "1.0 GiB reserved for 1 running step(s), 1 without a reading", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			disk := readWorkspace("/w", []byte("53687091200\nrc=0"), nil, []byte(head+tc.entry+"\x00"))
			if admit, text := measuredRoom(t, disk, []string{tc.lease}); admit != tc.admit || !strings.Contains(text, tc.want) {
				t.Errorf("admit %v: %s, want %v %q", admit, text, tc.admit, tc.want)
			}
		})
	}
}

// TestMeasuredRoomElevenSteps runs the refresh script with one du reading. Only the caches make the top three.
func TestMeasuredRoomElevenSteps(t *testing.T) {
	_, root := plantWorkFolder(t)
	var leases []string
	var du strings.Builder
	du.WriteString(`printf '17287243366\t%s\000' "$root"` + "\n")
	for i := range 3 {
		fmt.Fprintf(&du, "printf '3221225472\\t%%s/cache%d\\000' \"$root\"\n", i)
	}
	for i := range 11 {
		name := fmt.Sprintf("praetor-admit.ABCDEFGH%02d", i)
		leases = append(leases, "1 "+name)
		fmt.Fprintf(&du, "printf '402653184\\t%%s/%s\\000' \"$root\"\n", name)
	}
	runs := plantDu(t, du.String())
	disk := probedWorkspace(t, root)
	disk.free = 50 * gib
	admit, text := measuredRoom(t, disk, leases)
	if !admit || !strings.Contains(text, "workspace room 7.0 GiB") ||
		!strings.Contains(text, "6.9 GiB reserved for 11 running step(s), 0 without a reading") {
		t.Errorf("admit %v: %s", admit, text)
	}
	if len(disk.folders) != 3 || duRuns(t, runs) != 1 {
		t.Errorf("largest folders %+v, du runs %d", disk.folders, duRuns(t, runs))
	}
}

// TestRecordRunFolderOwner refuses both missing and ambiguous leases, without writing either of two locks.
func TestRecordRunFolderOwner(t *testing.T) {
	skipWithoutUnixRuntime(t)
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	e := Executor{Name: "home"}
	if err := e.RecordRunFolder(t.Context()); err == nil {
		t.Fatal("recorded a run without a lease")
	}
	t.Cleanup(holdUncappedLease(t, 1))
	t.Cleanup(holdUncappedLease(t, 2))
	if err := e.RecordRunFolder(t.Context()); err == nil {
		t.Fatal("recorded a run with two possible leases")
	}
	var disk workspaceReading
	if err := disk.measureSteps(t.Context(), e.Name); err != nil || disk.unmeasured != 2 || disk.reserved != 2*gib {
		t.Fatalf("ambiguous owner: %+v %v", disk, err)
	}
}

// TestRecordedWorkspace tracks a real run below the three largest folders, from lease publication to a later hold.
func TestRecordedWorkspace(t *testing.T) {
	_, root := plantWorkFolder(t)
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	size := uint64(20)
	e := Executor{Name: "home", StepWorkspaceGiB: &size}
	t.Cleanup(holdUncappedLease(t, 1))
	if err := e.RecordRunFolder(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"cache", "old", "praetor-admit.dead"} {
		plantFilled(t, filepath.Join(root, name), 2<<20)
	}
	plantFilled(t, filepath.Join(root, e.runFolder), 1<<20)
	disk := probedWorkspace(t, root)
	if err := disk.measureSteps(t.Context(), e.Name); err != nil {
		t.Fatal(err)
	}
	held := disk.runs[e.runFolder]
	if held < 1<<20 || held >= 2<<20 || disk.reserved != size*gib-held || disk.unmeasured != 0 {
		t.Fatalf("run folder %q, reading %+v", e.runFolder, disk)
	}
	disk.free = 50 * gib
	if admit, text := workspaceGate(24, disk, workspaceFloorBytes); admit || !strings.Contains(text, "20.0 GiB reserved for 1") {
		t.Errorf("heavy step: %v %q", admit, text)
	}
}

// TestRunFolderNames keeps shell syntax and forged records in a name out of the measured runs.
func TestRunFolderNames(t *testing.T) {
	_, root := plantWorkFolder(t)
	t.Chdir(t.TempDir())
	const name = "praetor-admit.$(touch marker)\nrun 123 praetor-admit.ABCDEFGHIJ"
	plantAged(t, filepath.Join(root, name), time.Hour)
	disk := probedWorkspace(t, root)
	if _, err := os.Stat("marker"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("folder name interpreted by shell: %v", err)
	}
	if _, found := disk.runs["praetor-admit.ABCDEFGHIJ"]; found || disk.usedErr != nil || len(disk.folders) != 1 || disk.folders[0].name != name {
		t.Fatalf("folder name damaged the reading: %+v", disk)
	}
}

// TestMeasuredRoomMixed proves that an oversized run cannot cancel another step's reserve.
func TestMeasuredRoomMixed(t *testing.T) {
	const use = "1000\n940\nrc=0\n\n17287243366 900 /w\x00run 4294967296 praetor-admit.ABCDEFGHIJ\x00run 1 praetor-admit.KLMNOPQRST"
	disk := readWorkspace("/w", []byte("53687091200\nrc=0"), nil, []byte(use))
	records := []string{"1 praetor-admit.ABCDEFGHIJ", "8 praetor-admit.KLMNOPQRST", ""}
	admit, text := measuredRoom(t, disk, records)
	if admit || !strings.Contains(text, "9.0 GiB reserved for 3 running step(s), 2 without a reading") {
		t.Errorf("mixed reserve with truncated record: %v %s", admit, text)
	}
}
