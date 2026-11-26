// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"os"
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
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	localFixtureRelease(t, root.Close)
	unlock, err := contextopt.LockDirectory(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	return dir, localFixtureRelease(t, unlock)
}

// TestLocalBuilderCap_VerificationSharesWait spends 800 ms verifying a live parent
// before polling a held host. The nested call must refuse at the original one-second deadline.
func TestLocalBuilderCap_VerificationSharesWait(t *testing.T) {
	localBuilderFixture(t, "1")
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
	synctest.Test(t, func(t *testing.T) {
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

// readyLocalWaiter keeps host readings admissible so only the reservation can block.
func readyLocalWaiter(wait time.Duration) admission.Waiter {
	return admission.Waiter{MaxWait: wait, Poll: time.Millisecond, Log: io.Discard, Sleep: admission.SleepContext,
		Read: func() (sentinel.HostStats, error) { return sentinel.HostStats{RAMTotalBytes: 1, RAMFreeBytes: 1}, nil }}
}

// TestLocalBuilderCap_LockDeadline requires acquisition to stop at the earlier bound,
// while the directory remains locked until 150 ms.
func TestLocalBuilderCap_LockDeadline(t *testing.T) {
	localBuilderFixture(t, "1")
	for _, tc := range []struct {
		name         string
		caller, wait time.Duration
	}{
		{"waiter", time.Second, 50 * time.Millisecond},
		{"caller", 50 * time.Millisecond, time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(rootContext(), tc.caller)
				defer cancel()
				dir, unlock := lockLocalFixtureDirectory(t, ctx)
				time.AfterFunc(150*time.Millisecond, unlock)
				start := time.Now()
				v, release, err := readyLocalWaiter(tc.wait).WaitLocal(ctx, "lock", 1)
				if release != nil {
					localFixtureRelease(t, release)
				}
				if v.Admit || release != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != min(tc.caller, tc.wait) {
					t.Fatalf("reservation at %s: %+v, lease %t, err %v", time.Since(start), v, release != nil, err)
				}
				assertNoAdmitLeaseFiles(t, dir)
			})
		})
	}
}

// TestLocalBuilderCap_ContendedLastSlot queues two builders at the same directory
// lock with two slots occupied. The second admission must wait for the first to release.
func TestLocalBuilderCap_ContendedLastSlot(t *testing.T) {
	localBuilderFixture(t, "3")
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(rootContext(), time.Second)
		defer cancel()
		waiter := readyLocalWaiter(time.Second)
		for range 2 {
			_, drop, err := waiter.WaitLocal(ctx, "holder", 3)
			if err != nil || drop == nil {
				t.Fatalf("initial reservation: %v", err)
			}
			localFixtureRelease(t, drop)
		}
		_, unlock := lockLocalFixtureDirectory(t, ctx)
		type result struct {
			drop func() error
			err  error
		}
		results := make(chan result, 2)
		for range 2 {
			go func() {
				_, drop, err := waiter.WaitLocal(ctx, "contender", 3)
				results <- result{drop, err}
			}()
		}
		synctest.Wait()
		before := len(results)
		unlock()
		synctest.Wait()
		if before != 0 || len(results) != 1 {
			t.Errorf("admissions while locked = %d, after opening the last slot = %d", before, len(results))
		}
		for range 2 {
			r := <-results
			if r.err != nil || r.drop == nil {
				t.Errorf("contending builder: %v", r.err)
			} else {
				localFixtureRelease(t, r.drop)()
			}
		}
	})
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
