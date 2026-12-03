// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package admission

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/sentinel"
)

// queueFixture supplies the real per-UID store in an isolated temporary root.
func queueFixture(t *testing.T) (context.Context, string) {
	t.Helper()
	ctx := WithLocalLeaseTempRoot(t.Context(), t.TempDir())
	dirs, err := localLeaseDirs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return ctx, dirs[0]
}

// plantQueueWaiter writes a record as a process that has already joined the queue would.
func plantQueueWaiter(t *testing.T, dir string, pid int, identity string, created time.Time) string {
	t.Helper()
	name := filepath.Join(dir, fmt.Sprintf("pending-%d-fixture.json", pid))
	data, err := json.Marshal(map[string]any{
		"pid": pid, "identity": identity, "created": created, "class": "plain",
		"label": "older", "directory": dir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

// queueFixtureWaiter supplies passing host readings to isolate queue and slot policy.
func queueFixtureWaiter() Waiter {
	return Waiter{MaxWait: 10 * time.Second, Poll: time.Millisecond, Log: io.Discard,
		Sleep: SleepContext, Read: func() (sentinel.HostStats, error) {
			return host(20, 50, 0), nil
		}}
}

// TestLocalQueueOldestWaiter leaves a free slot while a live older process is queued.
func TestLocalQueueOldestWaiter(t *testing.T) {
	ctx, dir := queueFixture(t)
	identity, err := localProcessIdentity(ctx, os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	old := plantQueueWaiter(t, dir, os.Getpid(), identity, time.Now().Add(-time.Minute))
	w := queueFixtureWaiter()
	held := errors.New("stop after held reading")
	w.Sleep = func(context.Context, time.Duration) error { return held }
	v, drop, err := w.WaitLocal(ctx, "late", 3)
	assertQueueRelease(t, drop)
	if v.Admit || drop != nil || !errors.Is(err, held) ||
		!strings.Contains(v.Reason, "queue position 2/2") || !strings.Contains(v.Reason, "oldest wait 1m") {
		t.Fatalf("late waiter: verdict %+v, lease %t, error %v", v, drop != nil, err)
	}
	assertQueueFiles(t, dir, filepath.Base(old))
}

// TestLocalQueueReapsStaleWaiters covers an exited PID and a PID reused by a different process.
func TestLocalQueueReapsStaleWaiters(t *testing.T) {
	ctx, dir := queueFixture(t)
	pid := os.Getpid()
	gone := plantQueueWaiter(t, dir, 2147483647, "2147483647 1", time.Now().Add(-time.Hour))
	reused := plantQueueWaiter(t, dir, pid, fmt.Sprintf("%d 18446744073709551615", pid), time.Now().Add(-time.Minute))
	v, drop, err := queueFixtureWaiter().WaitLocal(ctx, "live", 3)
	assertQueueRelease(t, drop)
	if err != nil || !v.Admit || drop == nil {
		t.Fatalf("live waiter: verdict %+v, lease %t, error %v", v, drop != nil, err)
	}
	for _, path := range []string{gone, reused} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stale entry %s: %v", path, err)
		}
	}
	assertQueueFiles(t, dir)
}

// TestLocalQueueRejectsInvalidFiles proves corrupt and oversized records fail closed.
func TestLocalQueueRejectsInvalidFiles(t *testing.T) {
	for _, tc := range []struct{ name, data, reason string }{
		{"malformed", "{", "malformed"},
		{"oversized", strings.Repeat("x", 64<<10), "read limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, dir := queueFixture(t)
			const file = "pending-1-fixture.json"
			if err := os.WriteFile(filepath.Join(dir, file), []byte(tc.data), 0o600); err != nil {
				t.Fatal(err)
			}
			v, drop, err := queueFixtureWaiter().WaitLocal(ctx, "invalid queue", 3)
			assertQueueRelease(t, drop)
			if v.Admit || drop != nil || err == nil ||
				!strings.Contains(err.Error(), file) || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("invalid record: verdict %+v, lease %t, error %v", v, drop != nil, err)
			}
			assertQueueFiles(t, dir, file)
		})
	}
}

// TestLocalQueueCleansUpCancelledWaiter inspects the published record before cancelling.
func TestLocalQueueCleansUpCancelledWaiter(t *testing.T) {
	ctx, dir := queueFixture(t)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	w := queueFixtureWaiter()
	w.Policy = policy
	w.Read = func() (sentinel.HostStats, error) { return host(1, 50, 0), nil }
	w.Sleep = func(ctx context.Context, _ time.Duration) error {
		pending, err := filepath.Glob(filepath.Join(dir, "pending-*.json"))
		if err != nil || len(pending) != 1 {
			t.Fatalf("held waiter records: %v, %v", pending, err)
		}
		cancel()
		return ctx.Err()
	}
	v, drop, err := w.WaitLocal(ctx, "cancelled", 3)
	assertQueueRelease(t, drop)
	if v.Admit || drop != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled waiter: verdict %+v, lease %t, error %v", v, drop != nil, err)
	}
	assertQueueFiles(t, dir)
}

// assertQueueRelease releases any returned lease, including one admitted unexpectedly.
func assertQueueRelease(t *testing.T, drop func() error) {
	t.Helper()
	if drop != nil {
		if err := drop(); err != nil {
			t.Error(err)
		}
	}
}

// assertQueueFiles verifies exactly the expected pending records remain.
func assertQueueFiles(t *testing.T, dir string, want ...string) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "pending-*.json"))
	if err != nil || len(files) != len(want) {
		t.Fatalf("pending files %v, want %v: %v", files, want, err)
	}
	for i, file := range files {
		if filepath.Base(file) != want[i] {
			t.Fatalf("pending file %s, want %s", file, want[i])
		}
	}
}

// queueResult carries the outcome of one concurrent reservation.
type queueResult struct {
	drop func() error
	err  error
}

// queueContender allows a test to advance one poll without depending on goroutine scheduling.
type queueContender struct {
	held, next chan struct{}
	result     chan queueResult
}

// startQueueContender parks a waiter behind a synthetic memory gate after it enters the queue.
func startQueueContender(t *testing.T, ctx context.Context, label string) queueContender {
	t.Helper()
	c := queueContender{make(chan struct{}, 1), make(chan struct{}, 1), make(chan queueResult, 1)}
	w := queueFixtureWaiter()
	first := true
	w.Policy = policy
	w.Read = func() (sentinel.HostStats, error) {
		if first {
			first = false
			return host(1, 50, 0), nil
		}
		return host(20, 50, 0), nil
	}
	w.Sleep = c.sleep
	go func() {
		_, drop, err := w.WaitLocal(ctx, label, 3)
		c.result <- queueResult{drop, err}
	}()
	c.expectHeld(t, ctx)
	return c
}

// sleep announces a held reading and waits for permission to poll again.
func (c queueContender) sleep(ctx context.Context, _ time.Duration) error {
	c.held <- struct{}{}
	select {
	case <-c.next:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// expectHeld requires the next reading to hold, and cleans up an unexpected lease.
func (c queueContender) expectHeld(t *testing.T, ctx context.Context) {
	t.Helper()
	select {
	case <-c.held:
	case result := <-c.result:
		assertQueueRelease(t, result.drop)
		t.Fatalf("waiter did not stay held: lease %t, error %v", result.drop != nil, result.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

// take requires the next reading to reserve a slot.
func (c queueContender) take(t *testing.T, ctx context.Context) func() error {
	t.Helper()
	c.next <- struct{}{}
	select {
	case result := <-c.result:
		if result.err != nil || result.drop == nil {
			t.Fatalf("head did not reserve a slot: %v", result.err)
		}
		t.Cleanup(func() { assertQueueRelease(t, result.drop) })
		return result.drop
	case <-c.held:
		t.Fatal("head was held with a slot free")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	return nil
}

// TestLocalQueueCapWith25Waiters keeps 25 requests pending, advances them in
// order, and probes the cap before freeing each slot.
func TestLocalQueueCapWith25Waiters(t *testing.T) {
	ctx, dir := queueFixture(t)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	const count, slots = 25, 3
	var waiters [count]queueContender
	for i := range count {
		waiters[i] = startQueueContender(t, ctx, fmt.Sprint(i))
	}
	waiters[count-1].next <- struct{}{}
	waiters[count-1].expectHeld(t, ctx)
	var live [slots]func() error
	for i := range count {
		if previous := live[i%slots]; previous != nil {
			waiters[i].next <- struct{}{}
			waiters[i].expectHeld(t, ctx)
			assertQueueRelease(t, previous)
		}
		live[i%slots] = waiters[i].take(t, ctx)
		files, err := filepath.Glob(filepath.Join(dir, "*.lock"))
		if err != nil || len(files) != min(i+1, slots) {
			t.Fatalf("after admission %d: leases %v, error %v", i, files, err)
		}
	}
	for _, drop := range live {
		assertQueueRelease(t, drop)
	}
	assertQueueFiles(t, dir)
}
