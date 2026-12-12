// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cordanaLLM/praetor/internal/admission"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/sentinel"
	"github.com/cordanaLLM/praetor/internal/util"
)

// TestLocalBuilderCap_MixedLaunchEnvironments holds three independent CLIs with XDG
// set, then attempts a fourth admission with XDG absent and a different temporary root.
func TestLocalBuilderCap_MixedLaunchEnvironments(t *testing.T) {
	localBuilderFixture(t, "3")
	// The three child CLIs must see an XDG path distinct from the UID-derived path.
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	launch, err := util.WithCommandEnvironment(rootContext(), admitFixtureEnvironment())
	if err != nil {
		t.Fatal(err)
	}
	previous := rootCtx
	rootCtx = launch
	defer func() { rootCtx = previous }()
	defer holdLocalBuilder(t)()
	defer holdLocalBuilder(t)()
	defer holdLocalBuilder(t)()
	t.Setenv("TMPDIR", t.TempDir())
	if err := os.Unsetenv("XDG_RUNTIME_DIR"); err != nil {
		t.Fatal(err)
	}
	assertLocalQueueFull(t, localBusyMessage)
}

// localFixtureRelease releases a fixture resource once, including on test failure.
func localFixtureRelease(t *testing.T, release func() error) func() {
	t.Helper()
	stop := sync.OnceFunc(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(stop)
	return stop
}

// lockLocalFixtureDirectory holds the reservation lock until the test opens it.
func lockLocalFixtureDirectory(t *testing.T, ctx context.Context) (string, func()) {
	t.Helper()
	dir := filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "praetor-admit-leases", "local")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the private fixture directory needs owner search access
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir, lockLocalFixturePath(t, ctx, dir)
}

// lockLocalFixturePath holds a pinned directory lock until the test opens it.
func lockLocalFixturePath(t *testing.T, ctx context.Context, dir string) func() {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	localFixtureRelease(t, root.Close)
	unlock, err := contextopt.LockDirectory(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	return localFixtureRelease(t, unlock)
}

// markLocalFixtureParent installs a locked lease with the real parent's process identity.
func markLocalFixtureParent(t *testing.T) {
	t.Helper()
	parent := os.Getppid()
	tick, err := util.ProcStartTick("/proc", parent)
	if err != nil {
		t.Fatal(err)
	}
	owner := strconv.Itoa(parent)
	path := writeFixtureFile(t, os.Getenv("XDG_RUNTIME_DIR"), "praetor-admit-leases/local/"+owner+"-live.lock",
		owner+" "+strconv.FormatUint(tick, 10))
	lockLocalFixturePeer(t, path)
	t.Setenv(localMarkerSetting, owner)
}

// TestLocalBuilderCap_VerificationSharesWait spends 800 ms verifying a live parent
// before polling a held host. The nested call must refuse at the original one-second deadline.
func TestLocalBuilderCap_VerificationSharesWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		localBuilderFixture(t, "1")
		markLocalFixtureParent(t)
		ctx, cancel := context.WithTimeout(rootContext(), 2*time.Second)
		defer cancel()
		_, unlock := lockLocalFixtureDirectory(t, ctx)
		time.AfterFunc(800*time.Millisecond, unlock)
		start := time.Now()
		err := runAdmit([]string{"--min-available-gib=1048576", "--wait=1s", "--poll=100ms", "--", "true"})
		if err == nil || !strings.Contains(err.Error(), "available") || time.Since(start) != time.Second {
			t.Fatalf("nested refusal at %s: %v", time.Since(start), err)
		}
	})
}

const localGuestArg = "local-admit-guest"
const localGuestMeminfo = "/fixture-meminfo"

// runLocalFixtureGuest runs one test with private meminfo, real process ancestry and only sh in /bin.
func runLocalFixtureGuest(t *testing.T) {
	t.Helper()
	bwrap, err := exec.LookPath("bwrap")
	if errors.Is(err, exec.ErrNotFound) {
		t.Skip("fixture mount namespace requires bwrap")
	}
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	meminfo := writeFixtureFile(t, dir, "meminfo", "MemTotal: 2097152 kB\nMemAvailable: 1024 kB\n")
	args := []string{"--die-with-parent", "--unshare-pid", "--dev", "/dev", "--proc", "/proc",
		"--ro-bind", meminfo, "/proc/meminfo", "--bind", meminfo, localGuestMeminfo, "--tmpfs", "/tmp", "--chdir", "/tmp",
		"--setenv", "TMPDIR", "/tmp", "--setenv", "PATH", "/bin", "--ro-bind", "/bin/sh", "/bin/sh"}
	for _, lib := range []string{"/lib", "/lib64", "/usr/lib", "/usr/lib64"} {
		args = append(args, "--ro-bind-try", lib, lib)
	}
	args = append(args, "--ro-bind", self, "/fixture", "--", "/fixture", "-test.v", "-test.run=^"+t.Name()+"$", "--", localGuestArg)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	ctx, err = util.WithCommandEnvironment(ctx, admitFixtureEnvironment())
	if err != nil {
		t.Fatal(err)
	}
	out, err := util.RunCommandBytes(ctx, "", bwrap, 64<<10, args...)
	if err != nil {
		msg := string(out.Stderr)
		if localNamespaceUnavailable(msg) {
			t.Skipf("fixture mount namespace unavailable: %s", msg)
		}
		t.Fatalf("fixture mount namespace: %v\n%s%s", err, out.Stdout, out.Stderr)
	}
	if !strings.Contains(string(out.Stdout), "--- PASS: "+t.Name()+" (") {
		t.Fatalf("guest did not run %s: %s%s", t.Name(), out.Stdout, out.Stderr)
	}
}

// localNamespaceUnavailable identifies bubblewrap's setup refusal before the guest starts.
func localNamespaceUnavailable(msg string) bool {
	return strings.HasPrefix(msg, "bwrap:") && strings.Contains(strings.ToLower(msg), "namespace") &&
		(strings.Contains(msg, "No permissions") || strings.Contains(msg, "Operation not permitted"))
}

// TestLocalBuilderCap_NestedWithoutPS runs the cap-one shell fixture without either route to ps.
func TestLocalBuilderCap_NestedWithoutPS(t *testing.T) {
	if flag.Arg(0) != localGuestArg {
		runLocalFixtureGuest(t)
		return
	}
	if _, err := os.Stat("/bin/ps"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected /bin/ps to be absent: %v", err)
	}
	if path, err := exec.LookPath("ps"); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("expected PATH without ps: %q, %v", path, err)
	}
	assertNestedLocalBuilder(t)
}

// TestLocalBuilderCap_HeadroomAfterDeadline clears memory pressure at 1.4 s and records any step entry.
func TestLocalBuilderCap_HeadroomAfterDeadline(t *testing.T) {
	if flag.Arg(0) != localGuestArg {
		runLocalFixtureGuest(t)
		return
	}
	step := filepath.Join(t.TempDir(), "ran")
	args := []string{"--wait=1s", "--poll=250ms", "--min-available-gib=1", "--min-swap-free-gib=0",
		"--max-load=0", "--", "/bin/sh", "-ec", `echo ran > "$1"`, "step", step}
	synctest.Test(t, func(t *testing.T) {
		localBuilderFixture(t, "1")
		markLocalFixtureParent(t)
		_, unlock := lockLocalFixtureDirectory(t, rootContext())
		cleared := make(chan error, 1)
		go func() {
			time.Sleep(800 * time.Millisecond)
			unlock()
			time.Sleep(600 * time.Millisecond)
			cleared <- clearLocalFixtureHeadroom()
		}()
		start := time.Now()
		err := runAdmit(args)
		elapsed := time.Since(start)
		if clearErr := <-cleared; clearErr != nil {
			t.Fatal(clearErr)
		}
		if err == nil || !strings.Contains(err.Error(), "available") || elapsed != time.Second {
			t.Errorf("nested refusal after %s: %v", elapsed, err)
		}
		if _, err := os.Stat(step); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("step after deadline: stat error = %v", err)
		}
		if err := runAdmit(args); err != nil {
			t.Fatalf("fresh caller after headroom cleared: %v", err)
		}
	})
	if got := readFixtureFile(t, filepath.Dir(step), filepath.Base(step)); got != "ran\n" {
		t.Fatalf("fresh step wrote %q", got)
	}
}

// clearLocalFixtureHeadroom updates only the private file mounted as the guest's memory reading.
func clearLocalFixtureHeadroom() error {
	meminfo, err := os.Stat("/proc/meminfo")
	if err != nil {
		return fmt.Errorf("identify guest memory reading: %w", err)
	}
	fixture, err := os.Stat(localGuestMeminfo)
	if err != nil {
		return fmt.Errorf("identify writable fixture: %w", err)
	}
	if !os.SameFile(meminfo, fixture) {
		return errors.New("meminfo is outside the fixture")
	}
	if err := os.WriteFile(localGuestMeminfo, []byte("MemTotal: 2097152 kB\nMemAvailable: 2097152 kB\n"), 0o600); err != nil {
		return fmt.Errorf("clear fixture memory pressure: %w", err)
	}
	return nil
}

// readyLocalWaiter keeps host readings admissible so only the reservation can block.
func readyLocalWaiter(wait time.Duration) admission.Waiter {
	return admission.Waiter{MaxWait: wait, Poll: time.Millisecond, Log: io.Discard, Sleep: admission.SleepContext,
		Read: func() (sentinel.HostStats, error) { return sentinel.HostStats{RAMTotalBytes: 1, RAMFreeBytes: 1}, nil }}
}

// TestLocalBuilderCap_LockDeadline requires acquisition to stop at the earlier bound,
// while the directory remains locked for longer than either wait budget.
func TestLocalBuilderCap_LockDeadline(t *testing.T) {
	for _, tc := range []struct {
		name         string
		caller, wait time.Duration
	}{
		{"waiter", 2 * time.Second, 500 * time.Millisecond},
		{"caller", 500 * time.Millisecond, 2 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				localBuilderFixture(t, "1")
				ctx, cancel := context.WithTimeout(rootContext(), tc.caller)
				defer cancel()
				dir, unlock := lockLocalFixtureDirectory(t, ctx)
				opened := make(chan struct{})
				time.AfterFunc(1500*time.Millisecond, func() {
					unlock()
					close(opened)
				})
				start := time.Now()
				v, release, err := readyLocalWaiter(tc.wait).WaitLocal(ctx, "lock", 1)
				if release != nil {
					localFixtureRelease(t, release)
				}
				if v.Admit || release != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != min(tc.caller, tc.wait) {
					t.Fatalf("reservation at %s: %+v, lease %t, err %v", time.Since(start), v, release != nil, err)
				}
				<-opened
				assertNoAdmitLeaseFiles(t, dir)
				reserveLocalFixtureSlot(t, rootContext(), 1)()
				assertNoAdmitLeaseFiles(t, dir)
			})
		})
	}
}

// reserveLocalFixtureSlot requires a live reservation and arranges its bounded fixture's cleanup.
func reserveLocalFixtureSlot(t *testing.T, ctx context.Context, limit int) func() {
	t.Helper()
	v, drop, err := readyLocalWaiter(time.Second).WaitLocal(ctx, "holder", limit)
	if err != nil || !v.Admit || drop == nil {
		t.Fatalf("initial reservation: %+v, %v", v, err)
	}
	return localFixtureRelease(t, drop)
}

// localSlotResult records whether a contender received the slot and when its wait ended.
type localSlotResult struct {
	verdict admission.Verdict
	release func()
	err     error
	at      time.Time
}

// contendForLastLocalSlot starts both callers together and waits for one reservation and one held poll.
func contendForLastLocalSlot(t *testing.T, ctx context.Context) (func(), <-chan localSlotResult) {
	t.Helper()
	for range 2 {
		reserveLocalFixtureSlot(t, ctx, 3)
	}
	waiting := make(chan struct{}, 1)
	results := make(chan localSlotResult, 2)
	for range 2 {
		go func() {
			w := readyLocalWaiter(500 * time.Millisecond)
			w.Sleep = func(ctx context.Context, d time.Duration) error {
				select {
				case waiting <- struct{}{}:
				default:
				}
				return admission.SleepContext(ctx, d)
			}
			v, drop, err := w.WaitLocal(ctx, "contender", 3)
			r := localSlotResult{verdict: v, err: err, at: time.Now()}
			if drop != nil {
				r.release = localFixtureRelease(t, drop)
			}
			results <- r
		}()
	}
	winner := <-results
	if !winner.verdict.Admit || winner.release == nil || winner.err != nil {
		t.Fatalf("last-slot winner: %+v, %v", winner.verdict, winner.err)
	}
	select {
	case <-waiting:
	case second := <-results:
		t.Fatalf("other contender returned before a held poll: %+v, %v", second.verdict, second.err)
	}
	return winner.release, results
}

// TestLocalBuilderCap_ContendedLastSlot requires one winner and admits the second only within its budget.
func TestLocalBuilderCap_ContendedLastSlot(t *testing.T) {
	t.Run("release within budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			localBuilderFixture(t, "3")
			ctx, cancel := context.WithTimeout(rootContext(), time.Second)
			defer cancel()
			release, pending := contendForLastLocalSlot(t, ctx)
			release()
			second := <-pending
			if !second.verdict.Admit || second.release == nil || second.err != nil {
				t.Fatalf("second contender after release: %+v, %v", second.verdict, second.err)
			}
		})
	})
	t.Run("release after budget", func(t *testing.T) {
		synctest.Test(t, assertContenderTimeoutCleanup)
	})
}

// assertContenderTimeoutCleanup holds the scan lock beyond the loser's deadline.
func assertContenderTimeoutCleanup(t *testing.T) {
	t.Helper()
	localBuilderFixture(t, "3")
	ctx, cancel := context.WithTimeout(rootContext(), 2*time.Second)
	defer cancel()
	start := time.Now()
	release, pending := contendForLastLocalSlot(t, ctx)
	dir := cliQueueFixtureDir()
	unlock := lockLocalFixturePath(t, ctx, dir)
	const held = 1500 * time.Millisecond
	time.Sleep(held)
	synctest.Wait()
	if len(pending) != 0 {
		t.Fatal("late contender returned before its queue cleanup could take the lock")
	}
	release()
	unlock()
	second := <-pending
	if second.verdict.Admit || second.release != nil || !errors.Is(second.err, context.DeadlineExceeded) {
		t.Fatalf("late contender: %+v, %v", second.verdict, second.err)
	}
	if elapsed := second.at.Sub(start); elapsed != held {
		t.Fatalf("late contender returned after %s", elapsed)
	}
	if records, err := filepath.Glob(filepath.Join(dir, "pending-*.json")); err != nil || len(records) != 0 {
		t.Fatalf("pending records after timeout cleanup: %v, %v", records, err)
	}
}

// assertLocalQueueFull requires the waiter to report occupancy and withhold the step.
func assertLocalQueueFull(t *testing.T, reason string) {
	t.Helper()
	start := time.Now()
	out, log, code := runAdmitCaptured(t, localBuilderArgs("500ms", "sh", "-c", "echo ran")...)
	if code == 0 || out != "" || !strings.Contains(log, "admission wait") || !strings.Contains(log, reason) {
		t.Fatalf("local queue: exit %d, stdout %q, stderr %q", code, out, log)
	}
	if elapsed := time.Since(start); elapsed < 500*time.Millisecond {
		t.Fatalf("refused before wait expired: %s", elapsed)
	}
}

// lockLocalFixturePeer takes the temporary flock that a stale-file scan would hold.
func lockLocalFixturePeer(t *testing.T, path string) {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	unlock, busy, lockErr := util.LockPrivateFile(root, filepath.Base(path), os.O_RDONLY, "local peer fixture")
	if unlock != nil {
		t.Cleanup(func() {
			if err := unlock(); err != nil {
				t.Error(err)
			}
		})
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	if lockErr != nil || busy || unlock == nil {
		t.Fatalf("fixture lock: busy %t, err %v", busy, lockErr)
	}
}

// TestLocalBuilderCap_RecycledAncestor plants an old process identity under the
// current parent's PID and holds its flock from an unrelated process (the test).
func TestLocalBuilderCap_RecycledAncestor(t *testing.T) {
	localBuilderFixture(t, "1")
	owner := strconv.Itoa(os.Getppid())
	stale := writeFixtureFile(t, os.Getenv("XDG_RUNTIME_DIR"),
		"praetor-admit-leases/local/"+owner+"-old.lock", owner+" 18446744073709551615")
	lockLocalFixturePeer(t, stale)
	t.Setenv(localMarkerSetting, owner)
	assertLocalQueueFull(t, "admit: local builders 1 of 1 busy")
}

// TestLocalBuilderCap_ScanBoundary exercises the final scan slot with every flock
// stale, then with every flock held. Both fixtures start with exactly 256 files.
func TestLocalBuilderCap_ScanBoundary(t *testing.T) {
	for _, state := range []string{"stale", "held"} {
		t.Run(state, func(t *testing.T) {
			localBuilderFixture(t, "256")
			dir := filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "praetor-admit-leases", "local")
			for i := range 256 {
				path := writeFixtureFile(t, dir, strconv.Itoa(i)+"-peer.lock", "")
				if state == "held" {
					lockLocalFixturePeer(t, path)
				}
			}
			if state == "held" {
				assertLocalQueueFull(t, "admit: local builders 256 of 256 busy")
				return
			}
			out, log, code := runAdmitCaptured(t, localBuilderArgs("2s", "sh", "-c", "echo ran")...)
			if code != 0 || out != "ran\n" {
				t.Fatalf("reclaim: exit %d, stdout %q, stderr %q", code, out, log)
			}
			assertNoAdmitLeaseFiles(t, dir)
		})
	}
}

// TestLocalBuilderCap_UnsupportedLimit rejects the first value beyond the scan.
func TestLocalBuilderCap_UnsupportedLimit(t *testing.T) {
	localBuilderFixture(t, "257")
	step := localBuilderArgs("3s", "true")
	for _, args := range [][]string{step, append([]string{"--max-local-builders=257"}, step...)} {
		if err := runAdmit(args); err == nil || !strings.Contains(err.Error(), "256") {
			t.Errorf("cap above scan bound accepted or unexplained: %v", err)
		}
	}
	if err := runAdmit(append([]string{"--max-local-builders=256"}, step...)); err != nil {
		t.Fatalf("maximum cap: %v", err)
	}
}

// localContender is one independent CLI admission racing for a slot.
type localContender struct {
	output *localBuilderOutput
	won    *localBuilderOutput
	done   chan struct{}
	err    error
	stdin  *os.File
}

// startLocalContender starts a CLI admission that waits at the barrier, then runs a step that prints "won" and holds
// its slot until stdin closes.
func startLocalContender(t *testing.T, ctx context.Context, barrier string) *localContender {
	t.Helper()
	ctx, err := util.WithCommandEnvironmentEntry(ctx, fixtureBarrierSetting, barrier)
	if err != nil {
		t.Fatal(err)
	}
	command := localBuilderCLI(t, localBuilderArgs("2s", "sh", "-ec", "echo won; cat >/dev/null"))
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	c := &localContender{output: &localBuilderOutput{match: "barrier-ready", seen: make(chan struct{})},
		won: &localBuilderOutput{match: "won", seen: make(chan struct{})}, done: make(chan struct{}), stdin: writer}
	go func() {
		defer close(c.done)
		c.err = util.RunCommandPassthrough(ctx, "", command[0], reader, c.won, c.output, command[1:]...)
	}()
	t.Cleanup(func() {
		closeErr := writer.Close()
		<-c.done
		if err := errors.Join(closeErr, reader.Close()); err != nil {
			t.Error(err)
		}
	})
	return c
}

// TestLocalBuilderCap_TwoProcessesLastSlot races four independent CLI processes, released together from a shared
// barrier, for the last of three slots while two holders keep the others. This test process holds the lease
// directory's lock for the first 300 ms: only the interprocess flock can keep the other processes out then, so no
// contender may win before the release; afterwards exactly one wins and the others are refused as busy.
func TestLocalBuilderCap_TwoProcessesLastSlot(t *testing.T) {
	localBuilderFixture(t, "3")
	defer holdLocalBuilder(t)()
	defer holdLocalBuilder(t)()
	barrier := filepath.Join(t.TempDir(), "open")
	ctx, cancel := context.WithTimeout(rootContext(), 30*time.Second)
	defer cancel()
	contenders := make([]*localContender, 0, 4)
	for range 4 {
		contenders = append(contenders, startLocalContender(t, ctx, barrier))
	}
	awaitContendersAtBarrier(t, ctx, contenders)
	_, unlock := lockLocalFixtureDirectory(t, ctx)
	if err := os.WriteFile(barrier, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for range 30 {
		time.Sleep(10 * time.Millisecond)
		if wonEarly(contenders) {
			t.Fatal("a contender was admitted while another process held the lease directory lock")
		}
	}
	unlock()
	winners, refused := tallyContenders(t, ctx, contenders)
	if winners != 1 || refused != len(contenders)-1 {
		t.Fatalf("last slot among %d processes: %d winners, %d refused while queued, want 1 and %d", len(contenders), winners, refused, len(contenders)-1)
	}
}

// awaitContendersAtBarrier waits until every contender announced itself at the barrier.
func awaitContendersAtBarrier(t *testing.T, ctx context.Context, contenders []*localContender) {
	t.Helper()
	for _, c := range contenders {
		select {
		case <-c.output.seen:
		case <-ctx.Done():
			t.Fatalf("contender never reached the barrier: %s", c.output.log.String())
		}
	}
}

// tallyContenders counts the steps that ran and the callers held by queue order or capacity.
func tallyContenders(t *testing.T, ctx context.Context, contenders []*localContender) (winners, refused int) {
	t.Helper()
	for _, c := range contenders {
		select {
		case <-c.won.seen:
			winners++
		case <-c.done:
			log := c.output.log.String()
			if c.err != nil && strings.Contains(log, "queue position") &&
				(strings.Contains(log, localBusyMessage) || strings.Contains(log, "waiting for the head")) {
				refused++
			}
		case <-ctx.Done():
			t.Fatal("contender neither won nor was refused")
		}
	}
	return winners, refused
}

// wonEarly reports whether any contender has printed its step's line.
func wonEarly(contenders []*localContender) bool {
	for _, c := range contenders {
		select {
		case <-c.won.seen:
			return true
		default:
		}
	}
	return false
}

// TestRunAdmit_RemoteMarkerTimeoutKeepsStatus: on the remote-default path, a marker check that runs out of --wait
// while the local lease directory is locked refuses with status 75, as any other spent wait budget does, not 1.
func TestRunAdmit_RemoteMarkerTimeoutKeepsStatus(t *testing.T) {
	f := newAdmitFixture(t)
	f.inventory(t, "best")
	t.Setenv(localMarkerSetting, strconv.Itoa(os.Getppid()))
	ctx, cancel := context.WithTimeout(rootContext(), 10*time.Second)
	defer cancel()
	_, unlock := lockLocalFixtureDirectory(t, ctx)
	defer unlock()
	out, log, code := runAdmitCaptured(t, "--wait", "200ms", "--", "sh", "-c", "echo remote-ran")
	if code != 75 || strings.Contains(out, "remote-ran") {
		t.Fatalf("marker check past --wait on the remote path: exit %d, stdout %q, stderr %q; want 75 and no step", code, out, log)
	}
}

// TestRunAdmit_RemoteMarkerInspectionTimeout holds the inspection lock past its own deadline while --wait remains live.
func TestRunAdmit_RemoteMarkerInspectionTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		localBuilderFixture(t, "1")
		markLocalFixtureParent(t)
		_, unlock := lockLocalFixtureDirectory(t, rootContext())
		defer unlock()
		start := time.Now()
		err := runAdmit([]string{"--wait=1h", "--", "true"})
		var log strings.Builder
		if code := commandExitCode(&log, err); code != 1 || !errors.Is(err, context.DeadlineExceeded) ||
			!strings.Contains(log.String(), "inspect local lease owner") || time.Since(start) != 5*time.Second {
			t.Fatalf("inspection at %s: exit %d, error %v, stderr %q", time.Since(start), code, err, log.String())
		}
	})
}

// TestRunAdmit_RemoteSignalClosesLeaseWithInheritedMarker plants a live ancestor marker at both fixture boundaries.
func TestRunAdmit_RemoteSignalClosesLeaseWithInheritedMarker(t *testing.T) {
	t.Setenv(admitLocalLeaseEnv, strconv.Itoa(os.Getppid()))
	f := newAdmitFixture(t)
	if marker := os.Getenv(admitLocalLeaseEnv); marker != "" {
		t.Errorf("new fixture retained inherited marker %q", marker)
	}
	markLocalFixtureParent(t)
	ctx, cancel := context.WithTimeout(rootContext(), time.Second)
	defer cancel()
	if nested, err := admission.InheritedLocalLease(ctx, os.Getenv(admitLocalLeaseEnv)); err != nil || !nested {
		t.Fatalf("planted marker must resolve to a live ancestor: nested=%t, err=%v", nested, err)
	}
	assertRemoteSignalClosesLease(t, f)
}
