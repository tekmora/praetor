// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/sentinel"
	"github.com/cordanaLLM/praetor/internal/util"
)

// queueFixture supplies the real per-UID store in an isolated temporary root.
func queueFixture(t *testing.T) (context.Context, string) {
	t.Helper()
	ctx := WithLocalLeaseTempRoot(t.Context(), t.TempDir())
	dirs, err := localQueueDirs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return ctx, dirs[0]
}

// plantQueueWaiter writes a record as a process that has already joined the queue would.
func plantQueueWaiter(t *testing.T, dir string, pid int, identity string, created time.Time) string {
	t.Helper()
	record := pendingLocalWaiter{PID: pid, Identity: identity, Created: created,
		Class: queuePlain, Label: "older", Directory: dir}
	return writeQueueRecord(t, dir, fmt.Sprintf("pending-%d-fixture.json", pid), record)
}

// writeQueueRecord writes a private disk fixture without passing through publication validation.
func writeQueueRecord(t *testing.T, dir, name string, record pendingLocalWaiter) string {
	t.Helper()
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if record.SessionHash != "" {
		if err := os.WriteFile(filepath.Join(dir, sessionSidecar(name)), []byte(record.SessionHash), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// fixtureQueueTicket registers a real waiter with the maximum wait deadline it would use in production.
func fixtureQueueTicket(t *testing.T, ctx context.Context, w Waiter, limit int) *localQueueTicket {
	t.Helper()
	waitCtx, cancel := context.WithTimeout(ctx, w.MaxWait)
	t.Cleanup(cancel)
	ticket, err := w.joinLocalQueue(waitCtx, "fixture", limit)
	t.Cleanup(func() {
		if err := ticket.close(ctx); err != nil {
			t.Error(err)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	return &ticket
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
	bootID := fixtureQueueBootID(t, ctx)
	old := writeQueueRecord(t, dir, fmt.Sprintf("pending-%d-fixture.json", os.Getpid()), pendingLocalWaiter{
		PID: os.Getpid(), Identity: identity, Created: time.Now().Add(-time.Minute),
		Class: queuePlain, Label: "older", Directory: dir,
		Schedule: &localWaitSchedule{BootID: bootID, Order: 1, Until: math.MaxInt64, Limit: 3},
	})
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

// TestLocalQueueReapsStaleWaiters covers exited and reused PIDs with an invalid current-boot schedule.
func TestLocalQueueReapsStaleWaiters(t *testing.T) {
	ctx, dir := queueFixture(t)
	pid := os.Getpid()
	future := time.Now().Add(48 * time.Hour)
	bootID := fixtureQueueBootID(t, ctx)
	const dead = 2147483647
	for _, owner := range []struct {
		pid  int
		tick uint64
	}{{dead, 1}, {pid, math.MaxUint64}} {
		writeQueueRecord(t, dir, fmt.Sprintf("pending-%d-fixture.json", owner.pid), pendingLocalWaiter{
			PID: owner.pid, Identity: fmt.Sprintf("%d %d", owner.pid, owner.tick), Created: future,
			Class: queuePlain, Label: "stale", Directory: dir,
			Schedule: &localWaitSchedule{BootID: bootID, Until: math.MaxInt64, Limit: 3},
		})
	}
	v, drop, err := queueFixtureWaiter().WaitLocal(ctx, "live", 3)
	assertQueueRelease(t, drop)
	if err != nil || !v.Admit || drop == nil {
		t.Fatalf("live waiter: verdict %+v, lease %t, error %v", v, drop != nil, err)
	}
	assertQueueFiles(t, dir)
}

// TestLocalQueueReapsForeignBoot removes an old clock's record even when its process identity matches.
func TestLocalQueueReapsForeignBoot(t *testing.T) {
	ctx, dir := queueFixture(t)
	ticket := fixtureQueueTicket(t, ctx, queueFixtureWaiter(), 3)
	boot := fixtureQueueBootID(t, ctx)
	now, err := localQueueClock()
	if err != nil {
		t.Fatal(err)
	}
	stored, live, err := readLocalWaiter(ctx, *ticket, boot, now)
	if err != nil || !live {
		t.Fatalf("published record: live %t, %v", live, err)
	}
	if stored.Schedule == nil || stored.Schedule.BootID != boot {
		t.Fatalf("published schedule lacks current boot ID: %+v", stored.Schedule)
	}
	if err := ticket.retire(ctx); err != nil {
		t.Fatal(err)
	}
	ticket.record.Schedule.BootID = "00000000-0000-0000-0000-000000000000"
	ticket.record.Schedule.Order = math.MaxInt64 - 1
	ticket.record.Schedule.Until = math.MaxInt64
	writeQueueRecord(t, dir, ticket.name, ticket.record)
	verdict, drop, err := queueFixtureWaiter().WaitLocal(ctx, "current boot", 3)
	assertQueueRelease(t, drop)
	if err != nil || !verdict.Admit || drop == nil {
		t.Fatalf("after foreign boot: verdict %+v, lease %t, error %v", verdict, drop != nil, err)
	}
	assertQueueFiles(t, dir)
}

// TestLocalQueueSkipsLegacyCompletions keeps older records visible without granting them queue priority.
func TestLocalQueueSkipsLegacyCompletions(t *testing.T) {
	for _, withSchedule := range []bool{false, true} {
		t.Run(fmt.Sprintf("schedule=%t", withSchedule), func(t *testing.T) {
			ctx, dir := queueFixture(t)
			old := fixtureQueueTicket(t, ctx, queueFixtureWaiter(), 3)
			if err := old.retire(ctx); err != nil {
				t.Fatal(err)
			}
			old.record.Class = queueCompletion
			if withSchedule {
				old.record.Schedule.BootID = ""
			} else {
				old.record.Schedule = nil
			}
			writeQueueRecord(t, dir, old.name, old.record)
			w := queueFixtureWaiter()
			w.Sleep = func(context.Context, time.Duration) error { return errors.New("legacy record held the queue") }
			verdict, drop, err := w.WaitLocal(ctx, "plain", 3)
			assertQueueRelease(t, drop)
			if err != nil || !verdict.Admit || drop == nil {
				t.Fatalf("after legacy completion: verdict %+v, lease %t, error %v", verdict, drop != nil, err)
			}
			assertQueueFiles(t, dir, old.name)
		})
	}
}

// TestLocalQueueRejectsInvalidFiles proves corrupt and oversized records fail closed.
func TestLocalQueueRejectsInvalidFiles(t *testing.T) {
	for _, tc := range []struct{ name, data, reason string }{
		{"malformed", "{", "malformed"},
		{"oversized", strings.Repeat("x", 16<<10+1), "util: file exceeds the read limit (16384 bytes)"},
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

// TestLocalQueueQueueCapacity accepts 256 waiters and distinguishes join refusal from an oversized queue on disk.
func TestLocalQueueQueueCapacity(t *testing.T) {
	ctx, dir := queueFixture(t)
	first := fixtureQueueTicket(t, ctx, queueFixtureWaiter(), 3)
	const maxWaiters = 256
	for i := 1; i < maxWaiters; i++ {
		name := fmt.Sprintf("pending-%d-%03d.json", first.record.PID, i)
		writeQueueRecord(t, dir, name, first.record)
	}
	w := queueFixtureWaiter()
	_, drop, err := w.WaitLocal(ctx, "queue full", 3)
	assertQueueRelease(t, drop)
	if err == nil || !strings.Contains(err.Error(), "local admission queue is full (256 waiters)") {
		t.Fatalf("257th waiter: %v", err)
	}
	writeQueueRecord(t, dir, fmt.Sprintf("pending-%d-extra.json", first.record.PID), first.record)
	_, drop, err = w.WaitLocal(ctx, "oversized store", 3)
	assertQueueRelease(t, drop)
	if err == nil || !strings.Contains(err.Error(), "more than 256 waiters") {
		t.Fatalf("oversized on-disk queue: %v", err)
	}
}

// TestLocalQueueReapsStagingBeforeEntryCap fills both local listings with abandoned stages.
func TestLocalQueueReapsStagingBeforeEntryCap(t *testing.T) {
	ctx, dir := queueFixture(t)
	dirs, err := localLeaseDirs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, dirs[0]} {
		plantQueueStages(t, path, maxExecutorLeaseDirEntries+1)
		writeQueueStage(t, path, ".praetor-fresh.pending", time.Now())
	}
	v, drop, err := queueFixtureWaiter().WaitLocal(ctx, "live", 3)
	assertQueueRelease(t, drop)
	if err != nil || !v.Admit || drop == nil {
		t.Fatalf("admission with stale stages: verdict %+v, lease %t, error %v", v, drop != nil, err)
	}
	for _, path := range []string{dir, dirs[0]} {
		stages, err := filepath.Glob(filepath.Join(path, ".praetor-*.pending"))
		if err != nil || len(stages) != 1 || filepath.Base(stages[0]) != ".praetor-fresh.pending" {
			t.Fatalf("remaining stages in %s: %v, %v", path, stages, err)
		}
	}
}

// TestLocalQueueReapsTwoFullStageBatches verifies the listing after both reap passes hit the read cap.
func TestLocalQueueReapsTwoFullStageBatches(t *testing.T) {
	ctx, dir := queueFixture(t)
	plantQueueStages(t, dir, 2*(maxExecutorLeaseDirEntries+1))
	root := openQueueFixtureRoot(t, dir)
	entries, err := readExecutorLeaseEntries(ctx, localExecutor, root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("scan after two full batches: %d entries, %v", len(entries), err)
	}
}

// plantQueueStages fills the directory with count expired snapshot stages.
func plantQueueStages(t *testing.T, dir string, count int) {
	t.Helper()
	stale := time.Now().Add(-time.Hour)
	for i := range count {
		writeQueueStage(t, dir, fmt.Sprintf(".praetor-%d.pending", i), stale)
	}
}

// writeQueueStage plants a private stage with the timestamp the reaper reads.
func writeQueueStage(t *testing.T, dir, name string, modified time.Time) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, modified, modified); err != nil {
		t.Fatal(err)
	}
}

// TestLocalQueueRecordByteBoundary checks the last valid size and the first refused size in both directions.
func TestLocalQueueRecordByteBoundary(t *testing.T) {
	ctx, dir := queueFixture(t)
	ticket := fixtureQueueTicket(t, ctx, queueFixtureWaiter(), 3)
	data, err := json.Marshal(ticket.record)
	if err != nil {
		t.Fatal(err)
	}
	if err := ticket.retire(ctx); err != nil {
		t.Fatal(err)
	}
	root := openQueueFixtureRoot(t, dir)
	ticket.record.Label += strings.Repeat("a", (16<<10)-len(data))
	if err := ticket.publish(ctx, root); err != nil {
		t.Fatal(err)
	}
	assertQueueRecordRanked(t, ctx, *ticket)
	if err := ticket.retire(ctx); err != nil {
		t.Fatal(err)
	}
	ticket.record.Label += "a"
	if err := ticket.publish(ctx, root); err == nil || !strings.Contains(err.Error(), "exceeds 16384 bytes") {
		t.Fatalf("16 KiB plus one publication: %v", err)
	}
	assertQueueFiles(t, dir)
	writeQueueRecord(t, dir, ticket.name, ticket.record)
	now, err := localQueueClock()
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = readLocalWaiter(ctx, localQueueTicket{name: ticket.name, root: root}, fixtureQueueBootID(t, ctx), now)
	if !errors.Is(err, util.ErrFileTooLarge) {
		t.Fatalf("16 KiB plus one read: %v", err)
	}
}

// openQueueFixtureRoot pins a directory until the test ends.
func openQueueFixtureRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

// assertQueueRecordRanked requires the record to participate in the queue order.
func assertQueueRecordRanked(t *testing.T, ctx context.Context, ticket localQueueTicket) {
	t.Helper()
	now, err := localQueueClock()
	if err != nil {
		t.Fatal(err)
	}
	queue, err := readLocalQueue(ctx, ticket.root, fixtureQueueBootID(t, ctx), now)
	if err != nil {
		t.Fatal(err)
	}
	position, _, skipped, _, err := localQueuePosition(queue, ticket.name, nil)
	if err != nil || position != 1 || skipped != "" {
		t.Fatalf("16 KiB record: position %d, skipped %q, err %v", position, skipped, err)
	}
}

// fixtureQueueBootID reads the same kernel identity used for new records.
func fixtureQueueBootID(t *testing.T, ctx context.Context) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	id, err := localQueueBootID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestLocalQueueRejectsInvalidFields rejects ambiguous owners and skips invalid live display fields.
func TestLocalQueueRejectsInvalidFields(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(*pendingLocalWaiter, *string)
		refuse bool
	}{
		{"nonpositive pid", func(r *pendingLocalWaiter, name *string) {
			r.PID, r.Identity, *name = 0, "0 1", "pending-0-fixture.json"
		}, true},
		{"non-numeric tick", func(r *pendingLocalWaiter, _ *string) { r.Identity = fmt.Sprintf("%d bad", r.PID) }, true},
		{"identity pid differs", func(r *pendingLocalWaiter, _ *string) { r.Identity = "1 1" }, true},
		{"filename pid differs", func(_ *pendingLocalWaiter, name *string) { *name = "pending-1-fixture.json" }, true},
		{"no created time", func(r *pendingLocalWaiter, _ *string) { r.Created = time.Time{} }, false},
		{"relative directory", func(r *pendingLocalWaiter, _ *string) { r.Directory = "relative" }, false},
		{"unknown class", func(r *pendingLocalWaiter, _ *string) { r.Class = "urgent" }, false},
		{"empty label", func(r *pendingLocalWaiter, _ *string) { r.Label = "" }, false},
		{"unhashed session key", func(r *pendingLocalWaiter, _ *string) { r.SessionHash = "raw-session-id" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, dir := queueFixture(t)
			w := queueFixtureWaiter()
			w.Sleep = func(context.Context, time.Duration) error { return errors.New("invalid record held the queue") }
			ticket := fixtureQueueTicket(t, ctx, w, 3)
			if err := ticket.retire(ctx); err != nil {
				t.Fatal(err)
			}
			record, name := ticket.record, ticket.name
			tc.edit(&record, &name)
			path := writeQueueRecord(t, dir, name, record)
			v, drop, err := w.WaitLocal(ctx, "invalid field", 3)
			assertQueueRelease(t, drop)
			if tc.refuse {
				if err == nil || !strings.Contains(err.Error(), path+": malformed record fields") {
					t.Fatalf("invalid owner: %v", err)
				}
			} else if err != nil || !v.Admit || drop == nil || !strings.Contains(v.Reason, "invalid schedules skipped (1)") {
				t.Fatalf("invalid live record: verdict %+v, lease %t, error %v", v, drop != nil, err)
			}
			assertQueueFiles(t, dir, name)
		})
	}
}

// TestLocalQueueChecksOwnerBeforeSchedule reaps dead or foreign owners and counts invalid live schedules.
func TestLocalQueueChecksOwnerBeforeSchedule(t *testing.T) {
	for _, schedule := range []struct{ name, json string }{
		{"wrong limit type", `{"boot_id":%q,"limit":"3"}`},
		{"null limit", `{"boot_id":%q,"limit":null}`},
		{"non-object schedule", `[%q]`},
		{"duplicate limit", `{"boot_id":%q,"limit":3,"limit":3}`},
	} {
		t.Run(schedule.name, func(t *testing.T) {
			ctx, dir := queueFixture(t)
			boot := fixtureQueueBootID(t, ctx)
			live := plantMalformedQueueSchedule(t, ctx, dir, os.Getpid(), "live", fmt.Sprintf(schedule.json, boot))
			plantMalformedQueueSchedule(t, ctx, dir, 2147483647, "dead", fmt.Sprintf(schedule.json, boot))
			plantMalformedQueueSchedule(t, ctx, dir, os.Getpid(), "foreign",
				`{"boot_id":"00000000-0000-0000-0000-000000000000","limit":"3"}`)
			v, drop, err := queueFixtureWaiter().WaitLocal(ctx, "live", 3)
			assertQueueRelease(t, drop)
			if err != nil || !v.Admit || drop == nil || !strings.Contains(v.Reason, "invalid schedules skipped (1)") {
				t.Fatalf("admission with malformed schedules: verdict %+v, lease %t, error %v", v, drop != nil, err)
			}
			assertQueueFiles(t, dir, live)
		})
	}
}

// plantMalformedQueueSchedule attaches a raw schedule to a record with a known owner.
func plantMalformedQueueSchedule(t *testing.T, ctx context.Context, dir string, pid int, tag, schedule string) string {
	t.Helper()
	identity := fmt.Sprintf("%d 1", pid)
	if pid == os.Getpid() {
		var err error
		identity, err = localProcessIdentity(ctx, pid)
		if err != nil {
			t.Fatal(err)
		}
	}
	name := fmt.Sprintf("pending-%d-%s.json", pid, tag)
	record := struct {
		pendingLocalWaiter
		Schedule json.RawMessage `json:"schedule"`
	}{
		pendingLocalWaiter: pendingLocalWaiter{PID: pid, Identity: identity, Created: time.Now(),
			Class: queueCompletion, Label: tag, Directory: dir},
		Schedule: json.RawMessage(schedule),
	}
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

// TestLocalQueueSkipsInvalidSchedules keeps invalid live records out of the head selection.
func TestLocalQueueSkipsInvalidSchedules(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*localWaitSchedule)
	}{
		{"nonpositive order", func(s *localWaitSchedule) { s.Order = 0 }},
		{"future order", func(s *localWaitSchedule) { s.Order = s.Until - 1 }},
		{"expiry precedes entry", func(s *localWaitSchedule) { s.Until = s.Order - 1 }},
		{"nonpositive builder cap", func(s *localWaitSchedule) { s.Limit = 0 }},
		{"oversized builder cap", func(s *localWaitSchedule) { s.Limit = 257 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, dir := queueFixture(t)
			w := queueFixtureWaiter()
			w.Sleep = func(context.Context, time.Duration) error { return errors.New("invalid schedule held the queue") }
			old := fixtureQueueTicket(t, ctx, w, 3)
			if err := old.retire(ctx); err != nil {
				t.Fatal(err)
			}
			old.record.Class = queueCompletion
			tc.edit(old.record.Schedule)
			writeQueueRecord(t, dir, old.name, old.record)
			v, drop, err := w.WaitLocal(ctx, "plain", 3)
			assertQueueRelease(t, drop)
			if err != nil || !v.Admit || drop == nil || !strings.Contains(v.Reason, "invalid schedule") {
				t.Fatalf("after invalid schedule: verdict %+v, lease %t, error %v", v, drop != nil, err)
			}
			assertQueueFiles(t, dir, old.name)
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

// TestLocalQueueCleansUpRefusedWaiter checks that a failed host reading leaves no queue entry.
func TestLocalQueueCleansUpRefusedWaiter(t *testing.T) {
	ctx, dir := queueFixture(t)
	w := queueFixtureWaiter()
	refused := errors.New("fixture host reading failed")
	w.Read = func() (sentinel.HostStats, error) {
		pending, err := filepath.Glob(filepath.Join(dir, "pending-*.json"))
		if err != nil || len(pending) != 1 {
			t.Fatalf("record before refusal: %v, %v", pending, err)
		}
		return sentinel.HostStats{}, refused
	}
	v, drop, err := w.WaitLocal(ctx, "refused", 3)
	assertQueueRelease(t, drop)
	if v.Admit || drop != nil || !errors.Is(err, refused) {
		t.Fatalf("refused waiter: verdict %+v, lease %t, error %v", v, drop != nil, err)
	}
	assertQueueFiles(t, dir)
}

// TestLocalQueueCleansUpTimedOutWaiter checks the real wait deadline after the record is published.
func TestLocalQueueCleansUpTimedOutWaiter(t *testing.T) {
	ctx, dir := queueFixture(t)
	w := queueFixtureWaiter()
	w.MaxWait = 500 * time.Millisecond
	w.Policy = policy
	w.Read = func() (sentinel.HostStats, error) { return host(1, 50, 0), nil }
	w.Sleep = func(ctx context.Context, _ time.Duration) error {
		pending, err := filepath.Glob(filepath.Join(dir, "pending-*.json"))
		if err != nil || len(pending) != 1 {
			t.Fatalf("record before deadline: %v, %v", pending, err)
		}
		<-ctx.Done()
		return ctx.Err()
	}
	v, drop, err := w.WaitLocal(ctx, "timed out", 3)
	assertQueueRelease(t, drop)
	if v.Admit || drop != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timed-out waiter: verdict %+v, lease %t, error %v", v, drop != nil, err)
	}
	assertQueueFiles(t, dir)
}

// TestLocalQueueReapsStoppedWaiterAtDeadline keeps a live entry until its published deadline passes.
func TestLocalQueueReapsStoppedWaiterAtDeadline(t *testing.T) {
	ctx, dir := queueFixture(t)
	ticket := fixtureQueueTicket(t, ctx, queueFixtureWaiter(), 3)
	now, err := localQueueClock()
	if err != nil {
		t.Fatal(err)
	}
	if ticket.record.Schedule.Until-now <= leaseIOTimeout {
		t.Fatal("queue expiry did not retain the full wait budget")
	}
	schedule := ticket.record.Schedule
	_, live, err := readLocalWaiter(ctx, *ticket, schedule.BootID, schedule.Until-1)
	if !live || err != nil {
		t.Fatalf("before deadline: live %v, %v", live, err)
	}
	if _, live, err := readLocalWaiter(ctx, *ticket, schedule.BootID, schedule.Until); live || err != nil {
		t.Fatalf("at deadline: live %v, %v", live, err)
	}
	assertQueueFiles(t, dir)
}

// TestLocalQueueMaximumWait keeps a maximum-duration wait representable on the monotonic clock.
func TestLocalQueueMaximumWait(t *testing.T) {
	ctx, _ := queueFixture(t)
	w := queueFixtureWaiter()
	w.MaxWait = math.MaxInt64
	ticket := fixtureQueueTicket(t, ctx, w, 3)
	if ticket.record.Schedule.Until != math.MaxInt64 {
		t.Fatalf("maximum wait expires at %s", ticket.record.Schedule.Until)
	}
	assertQueuePoll(t, ctx, ticket, host(20, 50, 0), true)
}

// TestLocalQueueReapsDeadProcessStates exercises /proc stat with an unreaped process of the same identity.
func TestLocalQueueReapsDeadProcessStates(t *testing.T) {
	for _, state := range []string{"Z", "X", "x"} {
		t.Run(state, func(t *testing.T) {
			proc, _ := useProcFixture(t)
			ctx, dir := queueFixture(t)
			const dead = 999999990
			writeProcStat(t, proc, os.Getpid(), statWithParent(os.Getpid(), 1))
			stat := strings.Replace(statWithParent(dead, 1), ") S ", ") "+state+" ", 1)
			writeProcStat(t, proc, dead, stat)
			plantQueueWaiter(t, dir, dead, fmt.Sprintf("%d 0", dead), time.Now())
			v, drop, err := queueFixtureWaiter().WaitLocal(ctx, "live", 3)
			assertQueueRelease(t, drop)
			if err != nil || !v.Admit || drop == nil {
				t.Fatalf("after %s-state process: verdict %+v, lease %t, error %v", state, v, drop != nil, err)
			}
			assertQueueFiles(t, dir)
		})
	}
}

// TestLocalQueueCleanupSharesScanLock prevents a cancelled owner from unlinking during a scan.
func TestLocalQueueCleanupSharesScanLock(t *testing.T) {
	ctx, dir := queueFixture(t)
	ticket := fixtureQueueTicket(t, ctx, queueFixtureWaiter(), 3)
	unlock, err := contextopt.LockDirectory(ctx, ticket.root)
	if err != nil {
		t.Fatal(err)
	}
	pinned := ticket.root
	refused := closeDuringQueueScan(t, ctx, ticket)
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	if refused == nil || !strings.Contains(refused.Error(), "snapshot directory busy") {
		t.Fatalf("cleanup while the scan owns the lock: %v", refused)
	}
	if ticket.root != pinned {
		t.Fatal("failed cleanup lost its pinned directory")
	}
	assertQueueFiles(t, dir, ticket.name)
	if err := ticket.close(ctx); err != nil {
		t.Fatal(err)
	}
	assertQueueFiles(t, dir)
}

// TestLocalQueueKeepsPinnedRootAfterUnlinkFailure retries cleanup after a failed unlink.
func TestLocalQueueKeepsPinnedRootAfterUnlinkFailure(t *testing.T) {
	ctx, dir := queueFixture(t)
	ticket := fixtureQueueTicket(t, ctx, queueFixtureWaiter(), 3)
	pinned := ticket.root
	path := filepath.Join(dir, ticket.name)
	if err := os.Rename(path, path+".saved"); err != nil {
		t.Fatal(err)
	}
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the fixture directory needs owner search access
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "child"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ticket.close(ctx); !errors.Is(err, syscall.ENOTEMPTY) || ticket.root != pinned {
		t.Fatalf("cleanup with nonempty directory: retained handle %t, error %v", ticket.root == pinned, err)
	}
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	if err := errors.Join(pinned.RemoveAll(ticket.name), pinned.Rename(ticket.name+".saved", ticket.name)); err != nil {
		t.Fatal(err)
	}
	if err := ticket.close(ctx); err != nil || ticket.root != nil {
		t.Fatalf("cleanup retry: retained handle %t, error %v", ticket.root != nil, err)
	}
	assertQueueFiles(t, dir)
}

// TestLocalQueueFailedCleanupReapedAtDeadline exercises recovery when the owner cannot take the cleanup lock.
func TestLocalQueueFailedCleanupReapedAtDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, dir := queueFixture(t)
		ticket := fixtureQueueTicket(t, ctx, queueFixtureWaiter(), 3)
		unlock, err := contextopt.LockDirectory(ctx, ticket.root)
		if err != nil {
			t.Fatal(err)
		}
		before := time.Now()
		refused := ticket.close(ctx)
		if err := unlock(); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(refused, context.DeadlineExceeded) || time.Since(before) != leaseIOTimeout {
			t.Fatalf("cleanup with the scan lock held took %s: %v", time.Since(before), refused)
		}
		schedule := ticket.record.Schedule
		queue, err := readLocalQueue(ctx, ticket.root, schedule.BootID, schedule.Until)
		if err != nil || len(queue) != 0 {
			t.Fatalf("expired record still in queue: %v, %v", queue, err)
		}
		assertQueueFiles(t, dir)
	})
}

// closeDuringQueueScan attempts one lock acquisition after the waiter has been cancelled.
func closeDuringQueueScan(t *testing.T, ctx context.Context, ticket *localQueueTicket) error {
	t.Helper()
	ctx, err := contextopt.WithDirectoryLockBudget(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	return ticket.close(ctx)
}

// TestLocalQueueKeepsHeadAfterRootReplacement polls the younger waiter first with a slot free.
func TestLocalQueueKeepsHeadAfterRootReplacement(t *testing.T) {
	ctx, _ := queueFixture(t)
	w := queueFixtureWaiter()
	older := fixtureQueueTicket(t, ctx, w, 1)
	younger := fixtureQueueTicket(t, ctx, w, 1)
	dirs, err := localLeaseDirs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dirs[0], dirs[0]+"-old"); err != nil {
		t.Fatal(err)
	}
	stats := host(20, 50, 0)
	v, drop, err := younger.poll(ctx, stats)
	assertQueueRelease(t, drop)
	if err != nil || v.Admit || drop != nil || !strings.Contains(v.Reason, "queue position 2/2") {
		t.Fatalf("younger waiter after lease root replacement: verdict %+v, lease %t, error %v", v, drop != nil, err)
	}
	assertQueueRelease(t, assertQueuePoll(t, ctx, older, stats, true))
	assertQueuePoll(t, ctx, younger, stats, true)
}

// TestLocalQueueSharesOrderWhenRuntimeAppears keeps an older temporary ticket ahead of a runtime ticket.
func TestLocalQueueSharesOrderWhenRuntimeAppears(t *testing.T) {
	ctx, _, runBase := localRootsFixture(t, false)
	w := queueFixtureWaiter()
	older := fixtureQueueTicket(t, ctx, w, 1)
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the private fixture needs owner search access
	if err := os.Mkdir(filepath.Dir(runBase), 0o700); err != nil {
		t.Fatal(err)
	}
	younger := fixtureQueueTicket(t, ctx, w, 1)
	if dirs := filepath.Dir(runBase); !strings.HasPrefix(younger.root.Name(), dirs+string(os.PathSeparator)) {
		t.Fatalf("new ticket stored in %q, want it under %q", younger.root.Name(), dirs)
	}
	stats := host(20, 50, 0)
	assertQueuePoll(t, ctx, younger, stats, false)
	assertQueueRelease(t, assertQueuePoll(t, ctx, older, stats, true))
	assertQueuePoll(t, ctx, younger, stats, true)
}

// TestLocalQueueHostRecoveryWithLockedLease keeps polling while headroom holds the head.
func TestLocalQueueHostRecoveryWithLockedLease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, _ := queueFixture(t)
		dirs, err := localLeaseDirs(ctx)
		if err != nil {
			t.Fatal(err)
		}
		unlock, err := contextopt.LockDirectory(ctx, openQueueFixtureRoot(t, dirs[0]))
		if err != nil {
			t.Fatal(err)
		}
		release := sync.OnceValue(unlock)
		t.Cleanup(func() {
			if err := release(); err != nil {
				t.Error(err)
			}
		})
		w := queueFixtureWaiter()
		w.Policy.MinAvailableBytes = 12 * gib
		w.Poll = 2 * time.Second
		start := time.Now()
		w.Read = func() (sentinel.HostStats, error) {
			if time.Since(start) < 6*time.Second {
				return host(1, 50, 0), nil
			}
			return host(20, 50, 0), release()
		}
		v, drop, err := w.WaitLocal(ctx, "recovery", 3)
		assertQueueRelease(t, drop)
		if !v.Admit || drop == nil || err != nil || time.Since(start) != 6*time.Second {
			t.Fatalf("recovery at %s: verdict %+v, lease %t, error %v", time.Since(start), v, drop != nil, err)
		}
	})
}

// TestLocalQueueMonotonicOrder keeps an earlier waiter ahead when wall time steps back.
func TestLocalQueueMonotonicOrder(t *testing.T) {
	ctx, dir := queueFixture(t)
	w := queueFixtureWaiter()
	first := fixtureQueueTicket(t, ctx, w, 3)
	later := fixtureQueueTicket(t, ctx, w, 3)
	later.record.Created = first.record.Created.Add(-time.Hour)
	writeQueueRecord(t, dir, later.name, later.record)
	stats := host(20, 50, 0)
	assertQueuePoll(t, ctx, later, stats, false)
	assertQueuePoll(t, ctx, first, stats, true)
}

// TestLocalQueueWaitsForHead keeps a plain waiter behind a completion held by its threshold or cap.
func TestLocalQueueWaitsForHead(t *testing.T) {
	for _, rule := range []string{"host threshold", "builder cap"} {
		t.Run(rule, func(t *testing.T) {
			ctx, dir := queueFixture(t)
			plain := queueFixtureWaiter()
			plain.Policy.MinAvailableBytes = 12 * gib
			w := plain
			reading := host(20, 50, 0)
			unblock := func() {}
			limit := 3
			if rule == "host threshold" {
				w.Policy.MinAvailableBytes = 32 * gib
			} else {
				limit = 1
				holder := fixtureQueueTicket(t, ctx, w, 3)
				release := assertQueuePoll(t, ctx, holder, reading, true)
				unblock = func() { assertQueueRelease(t, release) }
			}
			follower := fixtureQueueTicket(t, ctx, plain, 3)
			head := fixtureQueueTicket(t, ctx, w, limit)
			head.record.Class = queueCompletion
			writeQueueRecord(t, dir, head.name, head.record)
			assertQueuePoll(t, ctx, head, reading, false)
			assertQueuePoll(t, ctx, follower, reading, false)
			unblock()

			reading = host(40, 50, 0)
			assertQueuePoll(t, ctx, follower, reading, false)
			assertQueuePoll(t, ctx, head, reading, true)
			assertQueuePoll(t, ctx, follower, reading, true)
		})
	}
}

// TestLocalQueueBreaksOrderTiesByPID puts lexically earlier pending-10 behind pending-9.
func TestLocalQueueBreaksOrderTiesByPID(t *testing.T) {
	proc, _ := useProcFixture(t)
	ctx, dir := queueFixture(t)
	root := openQueueFixtureRoot(t, dir)
	bootID := fixtureQueueBootID(t, ctx)
	now, err := localQueueClock()
	if err != nil {
		t.Fatal(err)
	}
	for _, pid := range []int{9, 10} {
		writeProcStat(t, proc, pid, statWithParent(pid, 1))
		writeQueueRecord(t, dir, fmt.Sprintf("pending-%d-fixture.json", pid), pendingLocalWaiter{
			PID: pid, Identity: fmt.Sprintf("%d 0", pid), Created: time.Now(),
			Class: queueCompletion, Label: "completion", Directory: dir,
			Schedule: &localWaitSchedule{BootID: bootID, Order: now, Until: now + time.Minute, Limit: 3},
		})
	}
	queue, err := readLocalQueue(ctx, root, bootID, now)
	if err != nil || len(queue) != 2 {
		t.Fatalf("want two live waiters: got %d, error %v", len(queue), err)
	}
	const first, second = "pending-9-fixture.json", "pending-10-fixture.json"
	if compareLocalWaiters(queue[first], first, queue[second], second) >= 0 ||
		compareLocalWaiters(queue[second], second, queue[first], first) <= 0 {
		t.Fatal("PID 9 must precede PID 10 at the same class and order")
	}
}

// assertQueuePoll checks one poll and keeps the returned lease available to the test.
func assertQueuePoll(t *testing.T, ctx context.Context, ticket *localQueueTicket, stats sentinel.HostStats, admit bool) func() error {
	t.Helper()
	v, drop, err := ticket.poll(ctx, stats)
	t.Cleanup(func() { assertQueueRelease(t, drop) })
	if err != nil || v.Admit != admit || (drop != nil) != admit {
		t.Fatalf("want admitted %v: verdict %+v, lease %t, error %v", admit, v, drop != nil, err)
	}
	return drop
}

// TestLocalQueueDirectoryDeadlineKeepsReadError preserves ENOENT when the reply and deadline are both ready.
func TestLocalQueueDirectoryDeadlineKeepsReadError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		worker := newQueueDirectoryWorker()
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		worker.slot <- struct{}{}
		reply := worker.start(func() (string, error) { return "", syscall.ENOENT })
		synctest.Wait()
		<-ctx.Done()
		dir, err := waitQueueDirectory(ctx, reply)
		if dir != "" || !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, syscall.ENOENT) {
			t.Fatalf("cwd error at deadline: %q, %v", dir, err)
		}
	})
}

// TestLocalQueueDirectoryDeadline checks caller deadlines, goroutine count, and worker reuse.
func TestLocalQueueDirectoryDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		before := runtime.NumGoroutine()
		worker := newQueueDirectoryWorker()
		const stall = 2 * queueDirectoryTimeout
		defer time.Sleep(stall)
		read := func() (string, error) {
			time.Sleep(stall)
			return "/fixture", nil
		}
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		dir, err := worker.workingDirectory(ctx, read)
		cancel()
		if dir != "" || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Millisecond {
			t.Fatalf("stalled directory read took %s: %q, %v", time.Since(start), dir, err)
		}
		start = time.Now()
		var refused [8]error
		for i := range refused {
			ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
			_, refused[i] = worker.workingDirectory(ctx, read)
			cancel()
		}
		synctest.Wait()
		if after := runtime.NumGoroutine(); after > before+1 {
			t.Fatalf("repeated expired reads grew goroutines from %d to %d", before, after)
		}
		assertDirectoryReadsRefused(t, refused[:], time.Since(start))
		time.Sleep(stall)
		synctest.Wait()
		dir, err = worker.workingDirectory(t.Context(), func() (string, error) { return "/fixture", nil })
		if dir != "/fixture" || err != nil {
			t.Fatalf("directory after stalled read completed: %q, %v", dir, err)
		}
	})
}

// assertDirectoryReadsRefused checks that each caller stops waiting for the worker at its own deadline.
func assertDirectoryReadsRefused(t *testing.T, refused []error, elapsed time.Duration) {
	t.Helper()
	for i, err := range refused {
		if !errors.Is(err, context.DeadlineExceeded) || elapsed != time.Duration(len(refused))*time.Millisecond {
			t.Fatalf("read %d while busy: %v, total elapsed %s", i, err, elapsed)
		}
	}
}

// TestLocalQueueDirectoryCancellation returns even when the canceled caller's read is still running.
func TestLocalQueueDirectoryCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		worker := newQueueDirectoryWorker()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		release := make(chan struct{})
		defer close(release)
		start := time.Now()
		dir, err := worker.workingDirectory(ctx, func() (string, error) {
			cancel()
			<-release
			return "/fixture", nil
		})
		if dir != "" || !errors.Is(err, context.Canceled) || time.Since(start) != 0 {
			t.Fatalf("canceled directory read took %s: %q, %v", time.Since(start), dir, err)
		}
	})
}

// TestLocalQueueDirectoryOverlappingReads admits both callers after their overlapping cwd waits.
func TestLocalQueueDirectoryOverlappingReads(t *testing.T) {
	previousRead, previousWorker := readLocalWorkingDirectory, queueDirectoryReader
	t.Cleanup(func() { readLocalWorkingDirectory, queueDirectoryReader = previousRead, previousWorker })
	synctest.Test(t, func(t *testing.T) {
		ctx, dir := queueFixture(t)
		queueDirectoryReader = newQueueDirectoryWorker()
		started := make(chan struct{})
		allow := make(chan struct{})
		var firstRead sync.Once
		readLocalWorkingDirectory = func() (string, error) {
			firstRead.Do(func() {
				close(started)
				<-allow
			})
			return dir, nil
		}
		w := queueFixtureWaiter()
		w.MaxWait = 2 * time.Second
		type result struct {
			verdict Verdict
			release func() error
			err     error
		}
		first := make(chan result, 1)
		go func() {
			v, release, err := w.WaitLocal(ctx, "first", 2)
			first <- result{verdict: v, release: release, err: err}
		}()
		<-started
		time.AfterFunc(50*time.Millisecond, func() { close(allow) })
		v, release, err := w.WaitLocal(ctx, "second", 2)
		earlier := <-first
		assertQueueRelease(t, earlier.release)
		assertQueueRelease(t, release)
		if !earlier.verdict.Admit || !v.Admit || earlier.release == nil || release == nil || earlier.err != nil || err != nil {
			t.Fatalf("overlapping cwd reads: first %+v, %v; second %+v, %v", earlier.verdict, earlier.err, v, err)
		}
	})
}

// TestLocalQueueSnapshotDeadline abandons a blocked registration and reaps a late publication.
func TestLocalQueueSnapshotDeadline(t *testing.T) {
	previous := createLocalQueueSnapshot
	t.Cleanup(func() { createLocalQueueSnapshot = previous })
	synctest.Test(t, func(t *testing.T) {
		ctx, dir := queueFixture(t)
		const wait, stall = 100 * time.Millisecond, 500 * time.Millisecond
		createLocalQueueSnapshot = func(ctx context.Context, root *os.Root, name string, data []byte, mode os.FileMode) (bool, error) {
			time.Sleep(stall)
			// Model a link finishing late before control returns to the transaction.
			late, cancel := context.WithTimeout(context.WithoutCancel(ctx), leaseIOTimeout)
			defer cancel()
			return previous(late, root, name, data, mode)
		}
		w := queueFixtureWaiter()
		w.MaxWait = wait
		start := time.Now()
		v, drop, err := w.WaitLocal(ctx, "stalled snapshot", 3)
		assertQueueRelease(t, drop)
		if v.Admit || drop != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != wait {
			t.Errorf("registration at %s: verdict %+v, lease %t, error %v", time.Since(start), v, drop != nil, err)
		}
		checkQueueSnapshotLock(t, ctx, dir)
		time.Sleep(stall)
		synctest.Wait()
		assertQueueFiles(t, dir)
	})
}

// checkQueueSnapshotLock checks that the worker owns the queue lock after the caller leaves.
func checkQueueSnapshotLock(t *testing.T, ctx context.Context, dir string) {
	t.Helper()
	ctx, err := contextopt.WithDirectoryLockBudget(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := contextopt.LockDirectory(ctx, openQueueFixtureRoot(t, dir))
	if unlock != nil {
		if err := unlock(); err != nil {
			t.Error(err)
		}
	}
	if err == nil || !strings.Contains(err.Error(), "snapshot directory busy") {
		t.Errorf("queue lock after caller left: %v", err)
	}
}

// TestLocalQueueInheritedOriginStaysPlain injects a product origin at Git's command scope.
func TestLocalQueueInheritedOriginStaysPlain(t *testing.T) {
	repo, search := t.TempDir(), t.TempDir()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(git, filepath.Join(search, "real-git")); err != nil {
		t.Fatal(err)
	}
	wrapper := "#!/bin/sh\nexec \"${0%/*}/real-git\" -c remote.origin.url=https://example.test/org/product.git \"$@\"\n"
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission, go_file-permissions_rule-fileperm -- the private fixture must execute this script
	if err := os.WriteFile(filepath.Join(search, "git"), []byte(wrapper), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", search+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv(productReposEnv, "org/product")
	env := util.FilterEnvironment(os.Environ(), func(name string) bool { return strings.HasPrefix(name, "GIT_") })
	ctx, err := util.WithCommandEnvironment(t.Context(), append(env, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := util.RunGit(ctx, repo, "init", "--quiet", "--template="); err != nil {
		t.Fatal(err)
	}
	class, err := localQueueClass(ctx, repo, true, io.Discard)
	if err != nil || class != queuePlain {
		t.Fatalf("checkout with inherited product origin: class %q, error %v", class, err)
	}
}

// TestLocalQueueOriginFailureUsesPlain gives the origin read its own budget and prints the fallback.
func TestLocalQueueOriginFailureUsesPlain(t *testing.T) {
	t.Run("read failure", func(t *testing.T) {
		assertOriginFailureUsesPlain(t, func(context.Context) error { return errors.New("fixture Git failure") })
	})
	t.Run("deadline elapsed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			assertOriginFailureUsesPlain(t, func(ctx context.Context) error {
				<-ctx.Done()
				return nil
			})
		})
	})
}

// assertOriginFailureUsesPlain exercises classification and registration after a failed or late origin read.
func assertOriginFailureUsesPlain(t *testing.T, read func(context.Context) error) {
	t.Helper()
	ctx, dir := queueFixture(t)
	t.Setenv(productReposEnv, "org/product")
	prev := readLocalOrigin
	t.Cleanup(func() { readLocalOrigin = prev })
	readLocalOrigin = func(ctx context.Context, _ string) (util.GitRemote, error) {
		deadline, ok := ctx.Deadline()
		if budget := time.Until(deadline); !ok || budget <= leaseIOTimeout || budget > originTimeout {
			t.Fatalf("origin budget = %s, expected its own %s timeout", budget, originTimeout)
		}
		return util.GitRemote{Path: "org/product"}, read(ctx)
	}
	w := queueFixtureWaiter()
	var log bytes.Buffer
	w.Log, w.LocalCompletion = &log, true
	ticket := fixtureQueueTicket(t, ctx, w, 3)
	if ticket.record.Class != queuePlain || !strings.Contains(log.String(), "origin read failed; using plain class") {
		t.Fatalf("origin failure: class %s, log %q", ticket.record.Class, log.String())
	}
	assertQueuePoll(t, ctx, ticket, host(20, 50, 0), true)
	assertQueueFiles(t, dir)
}

// TestLocalQueueProductBounds isolates repository-count and configuration-byte limits.
func TestLocalQueueProductBounds(t *testing.T) {
	for _, tc := range []struct{ config, reason string }{
		{strings.Repeat("o/r,", 255) + "o/r", ""},
		{strings.Repeat("o/r,", 256) + "o/r", "exceeds 256 repositories"},
		{"o/" + strings.Repeat("r", (16<<10)-2), ""},
		{"o/" + strings.Repeat("r", (16<<10)-1), "exceeds 16384 bytes"},
	} {
		_, err := localProductRepos(tc.config)
		if tc.reason == "" && err != nil || tc.reason != "" && (err == nil || !strings.Contains(err.Error(), tc.reason)) {
			t.Errorf("product list of %d bytes: %v, want %q", len(tc.config), err, tc.reason)
		}
	}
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
	dirs, err := localLeaseDirs(ctx)
	if err != nil {
		t.Fatal(err)
	}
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
		files, err := filepath.Glob(filepath.Join(dirs[0], "*.lock"))
		if err != nil || len(files) != min(i+1, slots) {
			t.Fatalf("after admission %d: leases %v, error %v", i, files, err)
		}
	}
	for _, drop := range live {
		assertQueueRelease(t, drop)
	}
	assertQueueFiles(t, dir)
}
