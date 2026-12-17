// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package admission

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/sentinel"
)

// TestIsShortLocalStep_Boundary checks positive, negative, and boundary durations against LocalShortStepMaxTimeout.
func TestIsShortLocalStep_Boundary(t *testing.T) {
	cases := []struct {
		timeout time.Duration
		want    bool
	}{
		{-time.Second, false},
		{0, false},
		{time.Millisecond, true},
		{10 * time.Minute, true},
		{LocalShortStepMaxTimeout, true},
		{LocalShortStepMaxTimeout + time.Nanosecond, false},
		{20 * time.Minute, false},
		{6 * time.Hour, false},
	}
	for _, tc := range cases {
		if got := IsShortLocalStep(tc.timeout); got != tc.want {
			t.Errorf("IsShortLocalStep(%s) = %v, want %v", tc.timeout, got, tc.want)
		}
	}
}

// turnTicket builds a queue ticket in createWaitTicket's name format for the pure turn rule: request time at, short or long.
func turnTicket(at int64, short bool) *localTicket {
	base := fmt.Sprintf("%020d-%d-%s", at, 1, "aabbccdd")
	if short {
		base += shortTicketTag
	}
	return &localTicket{base: base, short: short}
}

// TestChooseLocalSlotTurn_WithinLimit plants the turn rule of order engine-short-slot-within-limit-20261213:
// total occupancy never exceeds the limit, queued short steps take free slots first and oldest first, and long
// steps hold at most limit-1 slots while a short step is queued. Mutants named in the commit turn rows red.
func TestChooseLocalSlotTurn_WithinLimit(t *testing.T) {
	long1, long2, long3, long4 := turnTicket(1, false), turnTicket(2, false), turnTicket(3, false), turnTicket(4, false)
	short1, short2 := turnTicket(5, true), turnTicket(6, true)
	queue := func(tickets ...*localTicket) []string {
		names := make([]string, 0, len(tickets))
		for _, ticket := range tickets {
			names = append(names, ticket.name())
		}
		return names
	}
	cases := []struct {
		name                string
		waiting             []string
		ticket              *localTicket
		limit, busy         int
		wantSuffix          string
		wantAhead, wantHeld int
	}{
		{"three busy, short queued: no fourth slot", queue(short1), short1, 3, 3, "", 0, 0},
		{"two busy: short takes the free slot", queue(long1, short1), short1, 3, 2, shortLeaseSuffix, 0, 0},
		{"two busy: older long waiter held for the short", queue(long1, short1), long1, 3, 2, "", 0, 1},
		{"no short queued: long takes the last slot", queue(long1), long1, 3, 2, ordinaryLeaseSuffix, 0, 0},
		{"empty host: three long waiters all start", queue(long1, long2, long3), long3, 3, 0, ordinaryLeaseSuffix, 2, 0},
		{"empty host: a fourth long waiter waits", queue(long1, long2, long3, long4), long4, 3, 0, "", 3, 0},
		{"short queued: long steps stop at limit-1", queue(long1, long2, short1), long2, 3, 1, "", 1, 1},
		{"short queued, room left: oldest long still starts", queue(long1, short1), long1, 3, 0, ordinaryLeaseSuffix, 0, 1},
		{"full host: long waits", queue(long1), long1, 3, 3, "", 0, 0},
		{"two shorts, one free slot: the oldest short wins", queue(short1, short2), short2, 3, 2, "", 1, 0},
		{"two shorts, one free slot: oldest short", queue(short1, short2), short1, 3, 2, shortLeaseSuffix, 0, 0},
		{"limit one: long never starts while a short waits", queue(long1, short1), long1, 1, 0, "", 0, 1},
		{"limit one: the short starts on the free slot", queue(long1, short1), short1, 1, 0, shortLeaseSuffix, 0, 0},
		{"limit one, occupied: the short waits", queue(short1), short1, 1, 1, "", 0, 0},
	}
	for _, tc := range cases {
		got := chooseLocalSlotTurn(tc.waiting, tc.ticket, tc.limit, tc.busy)
		want := localTurnChoice{leaseSuffix: tc.wantSuffix, ahead: tc.wantAhead, heldShort: tc.wantHeld}
		if got != want {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, want)
		}
	}
}

// TestChooseLocalSlotTurn_NeverExceedsLimit checks the grants for a mixed queue at every occupancy up to the limit.
func TestChooseLocalSlotTurn_NeverExceedsLimit(t *testing.T) {
	const limit = 3
	tickets := []*localTicket{turnTicket(1, false), turnTicket(2, true), turnTicket(3, false)}
	waiting := []string{tickets[0].name(), tickets[1].name(), tickets[2].name()}
	for busy := 0; busy <= limit; busy++ {
		granted := 0
		for _, ticket := range tickets {
			if chooseLocalSlotTurn(waiting, ticket, limit, busy).leaseSuffix != "" {
				granted++
			}
		}
		if busy+granted > limit {
			t.Errorf("%d busy: %d grants exceed limit %d", busy, granted, limit)
		}
	}
}

// shortPollingWaiter builds an admissible local waiter classified as a short step.
func shortPollingWaiter(poll, maxWait time.Duration) Waiter {
	w := pollingWaiter(poll)
	w.MaxWait = maxWait
	w.StepTimeout = 10 * time.Minute
	return w
}

// cleanupLease registers a test cleanup that releases a lease and fails the test on a release error.
func cleanupLease(t *testing.T, release func() error) {
	t.Helper()
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
}

// holdReleaseableLease reserves one ordinary local slot under limit and returns an idempotent release closure.
func holdReleaseableLease(t *testing.T, ctx context.Context, limit int) func() {
	t.Helper()
	_, release, err := AdmitExecutorLease(ctx, localExecutor, limit)
	if err != nil || release == nil {
		t.Fatalf("holdReleaseableLease: %v", err)
	}
	stop := sync.OnceFunc(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(stop)
	return stop
}

// TestWaitLocal_ThreeLongPlusShortNeverFour holds three long leases, then proves a short step waits (never a fourth
// lease) and takes the slot the moment one long step ends, with a -short.lock lease every binary counts.
func TestWaitLocal_ThreeLongPlusShortNeverFour(t *testing.T) {
	ctx, tmpBase, _ := localRootsFixture(t, false)
	first := holdReleaseableLease(t, ctx, 3)
	holdLease(t, ctx, 2)
	holdLease(t, ctx, 3)
	var log bytes.Buffer
	blocked := shortPollingWaiter(5*time.Millisecond, 40*time.Millisecond)
	blocked.Log = &log
	if _, drop, err := blocked.WaitLocal(ctx, "short-behind-three", 3); err == nil || drop != nil {
		t.Fatalf("short step behind three long builders: drop=%v err=%v; want refused at its wait bound", drop != nil, err)
	}
	if got := ownLeases(t, localLeaseDirUnder(tmpBase)); got != 3 {
		t.Fatalf("leases while three long steps run and a short waits: %d, want 3", got)
	}
	if !strings.Contains(log.String(), "admit: local builders 3 of 3 busy; short step") {
		t.Fatalf("short wait line %q", log.String())
	}
	first()
	_, release, err := shortPollingWaiter(5*time.Millisecond, time.Second).WaitLocal(ctx, "short-after-one-ends", 3)
	if err != nil || release == nil {
		t.Fatalf("short step after one long ended: %v", err)
	}
	cleanupLease(t, release)
	if got := ownLeases(t, localLeaseDirUnder(tmpBase)); got != 3 {
		t.Fatalf("leases after the short step started: %d, want 3", got)
	}
	assertOneShortLease(t, localLeaseDirUnder(tmpBase))
}

// TestWaitLocal_ShortLeaseSessionKey checks both session sidecars and the short-only scan under one builder cap.
func TestWaitLocal_ShortLeaseSessionKey(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, true)
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	t.Setenv(praetorSessionEnv, "long-holder")
	holdLease(t, ctx, 1)
	t.Setenv(praetorSessionEnv, "short-holder")
	_, release, err := shortPollingWaiter(time.Millisecond, time.Second).WaitLocal(ctx, "short-holder", 2)
	if err != nil || release == nil {
		t.Fatalf("short lease: %v", err)
	}
	cleanupLease(t, release)

	err = withLockedLeaseRoots(ctx, localExecutor, func(roots []*os.Root) error {
		for _, tc := range []struct {
			suffix string
			want   int
		}{{ordinaryLeaseSuffix, 2}, {shortLeaseSuffix, 1}} {
			sessions := make(map[string]bool)
			count, err := countLeaseRootsWithSuffix(ctx, localExecutor, "", tc.suffix, roots, sessions)
			if err != nil {
				return err
			}
			if count != tc.want || len(sessions) != tc.want || !sessions[hashSessionKey("short-holder")] ||
				sessions[hashSessionKey("long-holder")] != (tc.want == 2) {
				t.Errorf("suffix %q: %d holders, sessions %v, want %d distinct keyed holders including short", tc.suffix, count, sessions, tc.want)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// assertOneShortLease requires exactly one lease file named with the short-step suffix in dir.
func assertOneShortLease(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	shorts := 0
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), shortLeaseSuffix) {
			shorts++
		}
	}
	if shorts != 1 {
		t.Fatalf("short-step leases in %s: %d, want 1", dir, shorts)
	}
}

// queueShortWaiter joins one short-step queue ticket at request timestamp at and registers cleanup.
func queueShortWaiter(t *testing.T, ctx context.Context, at int64) *localTicket {
	t.Helper()
	ticket, err := joinLocalQueue(ctx, time.Unix(0, at), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ticket.leave(); err != nil {
			t.Errorf("leave %s: %v", ticket.name(), err)
		}
	})
	return ticket
}

// TestLocalQueue_ShortStepGoesBeforeOlderLongWaiter holds two long leases under a limit of three, queues an older long
// waiter and a newer short waiter, and checks the wait line counts the short waiter once before it takes the slot.
func TestLocalQueue_ShortStepGoesBeforeOlderLongWaiter(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, true)
	holdLease(t, ctx, 1)
	holdLease(t, ctx, 2)
	olderLong := queueWaiters(t, ctx, 1)[0]
	newerShort := queueShortWaiter(t, ctx, 2)
	var release func() error
	verdict, err := pollingWaiter(time.Millisecond).localRead(3, olderLong, &release)(ctx)
	if release != nil {
		cleanupLease(t, release)
		t.Fatal("older long waiter took the short step's slot")
	}
	const want = "admit: local builders 2 of 3 busy; long step held for 1 queued short steps"
	if err != nil || verdict.Admit || verdict.Reason != want {
		t.Fatalf("older long waiter: %+v, err %v, want %q", verdict, err, want)
	}
	if granted, ahead := pollInTurn(t, ctx, 3, newerShort); !granted || ahead != 0 {
		t.Fatalf("newer short waiter: granted %v, ahead %d; want the free slot", granted, ahead)
	}
	if granted, _ := pollInTurn(t, ctx, 3, olderLong); granted {
		t.Fatal("long waiter took a fourth slot after the short step started")
	}
}

// runShort runs one synchronized short-step WaitLocal poller for the short FIFO test.
func (p turnPoll) runShort(t *testing.T, ctx context.Context, name string, interval time.Duration, limit int, admitted chan<- string) {
	t.Helper()
	w := shortPollingWaiter(interval, 10*time.Second)
	w.Sleep = p.sleep
	_, release, err := w.WaitLocal(ctx, name, limit)
	if err != nil || release == nil {
		admitted <- name + " refused: " + errString(err)
		return
	}
	admitted <- name
	if err := release(); err != nil {
		t.Errorf("release %s: %v", name, err)
	}
}

// TestWaitLocal_ShortWaitersKeepFIFOForFreedSlot proves a fast-polling short newcomer yields a freed slot to an older
// slow-polling short waiter while the host is full.
func TestWaitLocal_ShortWaitersKeepFIFOForFreedSlot(t *testing.T) {
	ctx, tmpBase, _ := localRootsFixture(t, true)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	holdLease(t, ctx, 1)
	holdLease(t, ctx, 2)
	_, releaseHolder, err := shortPollingWaiter(time.Millisecond, time.Second).WaitLocal(ctx, "short-holder", 3)
	if err != nil || releaseHolder == nil {
		t.Fatalf("short holder on the third slot: %v", err)
	}
	cleanupLease(t, releaseHolder)

	var waiters sync.WaitGroup
	t.Cleanup(waiters.Wait)
	admitted := make(chan string, 2)
	slow, fast := newTurnPoll(), newTurnPoll()
	waiters.Go(func() { slow.runShort(t, ctx, "short-slow", 400*time.Millisecond, 3, admitted) })
	waitForFirstTicket(t, ctx, localLeaseDirUnder(tmpBase))
	slow.awaitHeld(t, ctx, admitted)
	waiters.Go(func() { fast.runShort(t, ctx, "short-fast", 10*time.Millisecond, 3, admitted) })
	fast.awaitHeld(t, ctx, admitted)
	if err := releaseHolder(); err != nil {
		t.Fatal(err)
	}
	fast.pollOnce(t, ctx, admitted)
	close(slow.resume)
	close(fast.resume)
	requireAdmissionOrder(t, ctx, admitted, "short-slow", "short-fast")
}

// TestInheritedLocalLease_ShortLeaseAcrossRoots proves a short-step lease in a secondary root counts against the
// limit across roots and is recognized as the owner's lease for nested steps.
func TestInheritedLocalLease_ShortLeaseAcrossRoots(t *testing.T) {
	ctx, tmpBase, _ := localRootsFixture(t, true)
	restore := foreignOwner(t, tmpBase)
	releaseLong := holdReleaseableLease(t, ctx, 2)
	_, short, err := shortPollingWaiter(time.Millisecond, time.Second).WaitLocal(ctx, "short-run-user", 2)
	if err != nil || short == nil {
		t.Fatalf("short lease in run-user root: %v", err)
	}
	cleanupLease(t, short)
	restore()

	var log bytes.Buffer
	second := shortPollingWaiter(5*time.Millisecond, 25*time.Millisecond)
	second.Log = &log
	if _, drop, err := second.WaitLocal(ctx, "short-contender", 2); err == nil || drop != nil ||
		!strings.Contains(log.String(), "admit: local builders 2 of 2 busy") {
		t.Fatalf("second short step across roots: drop=%v, err=%v, log %q", drop != nil, err, log.String())
	}

	// Only the short lease may satisfy the owner lookup for this PID.
	releaseLong()
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	identity, err := localProcessIdentity(ctx, os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if live, err := localOwnerHasLease(ctx, os.Getpid(), identity); !live || err != nil {
		t.Fatalf("owner lookup for a short lease across roots: (%v, %v)", live, err)
	}
}

// assertLogNames fails the test for each wanted reading the wait log does not name.
func assertLogNames(t *testing.T, log string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(log, want) {
			t.Errorf("short wait log %q missing %q", log, want)
		}
	}
}

// TestWaitLocal_ShortStepRespectsHostThresholdsAndParks proves memory, swap, and load bounds hold and park short steps.
func TestWaitLocal_ShortStepRespectsHostThresholdsAndParks(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, true)
	var log bytes.Buffer
	readings := []sentinel.HostStats{host(8, 50, 10), host(20, 4, 10), host(20, 50, 60), host(20, 50, 10)}
	w, calls := waiter(readings, nil, time.Second, &log)
	w.StepTimeout = 10 * time.Minute
	verdict, release, err := w.WaitLocal(ctx, "short-judge", 1)
	if err != nil || !verdict.Admit || release == nil || *calls != 4 {
		t.Fatalf("short host thresholds: verdict %+v, release %v, calls %d, err %v", verdict, release != nil, *calls, err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	assertLogNames(t, log.String(), "available 8.0 GiB < 12.0 GiB", "swap free 4.0 GiB < 15.0 GiB", "load 60.0 > 40.0")
	holdLease(t, ctx, 1)
	olderShort := queueShortWaiter(t, ctx, 1)
	if err := olderShort.setParked(true); err != nil {
		t.Fatal(err)
	}
	newerShort := queueShortWaiter(t, ctx, 2)
	if granted, ahead := pollInTurn(t, ctx, 2, newerShort); !granted || ahead != 0 {
		t.Fatalf("short waiter behind a parked short ticket: granted %v, ahead %d", granted, ahead)
	}
}
