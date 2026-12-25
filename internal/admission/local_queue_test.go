// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package admission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cordanaLLM/praetor/internal/sentinel"
)

// TestJoinLocalQueue_CleansUpAfterRootCloseFailure requires a failed join to leave its ticket and return none.
func TestJoinLocalQueue_CleansUpAfterRootCloseFailure(t *testing.T) {
	ctx, tmpBase, _ := localRootsFixture(t, false)
	closeErr := errors.New("planted root close failure")
	closeRoot := closeLeaseRoot
	t.Cleanup(func() { closeLeaseRoot = closeRoot })
	closeLeaseRoot = func(root *os.Root) error {
		return errors.Join(closeRoot(root), closeErr)
	}
	ticket, err := joinLocalQueue(ctx, time.Now(), queueTestLimit, false)
	if ticket != nil {
		t.Cleanup(func() {
			if err := ticket.leave(); err != nil {
				t.Error(err)
			}
		})
	}
	if left := tickets(t, localLeaseDirUnder(tmpBase)); len(left) != 0 {
		t.Errorf("tickets after root close failure: %v", left)
	}
	if ticket != nil || !errors.Is(err, closeErr) {
		t.Fatalf("join handed over a ticket: %v, error: %v; want only root close failure", ticket != nil, err)
	}
}

// TestLocalQueue_ReclaimsOverflowWhileBuildersBusy requires stale tickets past the entry cap to be reclaimed while
// every builder slot is busy, and the slot to be granted once it frees.
func TestLocalQueue_ReclaimsOverflowWhileBuildersBusy(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, true)
	_, busy, err := AdmitExecutorLease(ctx, localExecutor, 1)
	if err != nil || busy == nil {
		t.Fatalf("fixture lease: %v", err)
	}
	t.Cleanup(func() {
		if err := busy(); err != nil {
			t.Error(err)
		}
	})
	ticket := queueWaiters(t, ctx, 2)[0]
	plantStaleQueueTickets(t, ticket.dir)
	if granted, _ := pollInTurn(t, ctx, 1, ticket); granted {
		t.Fatal("an occupied slot was granted")
	}
	if left := tickets(t, ticket.dir); len(left) != 1 || left[0] != ticket.name() {
		t.Fatalf("tickets after polling a full root: %v, want the live ticket only", left)
	}
	if err := busy(); err != nil {
		t.Fatal(err)
	}
	if granted, ahead := pollInTurn(t, ctx, 1, ticket); !granted || ahead != 0 {
		t.Fatalf("poll after the lease was released: granted %v, ahead %d", granted, ahead)
	}
}

// plantStaleQueueTickets fills dir with unlocked waiting and parked tickets past the lease root's entry cap.
func plantStaleQueueTickets(t *testing.T, dir string) {
	t.Helper()
	for i := range maxExecutorLeaseDirEntries + 1 {
		suffix := waitTicketSuffix
		if i%2 == 0 {
			suffix = heldTicketSuffix
		}
		dead := filepath.Join(dir, fmt.Sprintf("%020d-1-dead%s", i, suffix))
		if err := os.WriteFile(dead, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestLocalOwner_ReclaimsParkedTicketOverflow verifies that stale parked tickets cannot hide the inherited owner.
func TestLocalOwner_ReclaimsParkedTicketOverflow(t *testing.T) {
	ctx, dir, identity := localOwnerQueueFixture(t)
	liveTicket := plantParkedQueueOverflow(t, dir, false)

	found, err := localOwnerHasLease(ctx, os.Getpid(), identity)
	if !found || err != nil {
		t.Errorf("inherited lease: found %v, error %v; want a live owner", found, err)
	}
	if left := tickets(t, dir); len(left) != 1 || left[0] != liveTicket {
		t.Fatalf("parked tickets after owner lookup: %d; want only %s", len(left), liveTicket)
	}
}

// TestLocalOwner_RefusesLiveTicketOverflow verifies that locked parked tickets still count toward the cap.
func TestLocalOwner_RefusesLiveTicketOverflow(t *testing.T) {
	ctx, dir, identity := localOwnerQueueFixture(t)
	plantParkedQueueOverflow(t, dir, true)

	found, err := localOwnerHasLease(ctx, os.Getpid(), identity)
	if found || !errors.Is(err, ErrExecutorLeaseCap) {
		t.Fatalf("inherited lease: found %v, error %v; want lease cap error", found, err)
	}
	if left := len(tickets(t, dir)); left != maxExecutorLeaseDirEntries+2 {
		t.Fatalf("parked tickets after refused lookup: %d; want %d", left, maxExecutorLeaseDirEntries+2)
	}
}

// localOwnerQueueFixture publishes one live lease in an isolated root and returns its owner's identity.
func localOwnerQueueFixture(t *testing.T) (context.Context, string, string) {
	t.Helper()
	ctx, tmpBase, _ := localRootsFixture(t, false)
	_, release, err := AdmitExecutorLease(ctx, localExecutor, 1)
	if err != nil || release == nil {
		t.Fatalf("fixture lease: %v", err)
	}
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
	identity, err := localProcessIdentity(ctx, os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	return ctx, localLeaseDirUnder(tmpBase), identity
}

// plantParkedQueueOverflow parks tickets beyond the root's cap and returns the first ticket's name.
// The first ticket always stays locked. With allLive, every ticket stays locked.
func plantParkedQueueOverflow(t *testing.T, dir string, allLive bool) string {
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
	first := parkFixtureTicket(t, root, 0)
	for i := 1; i <= maxExecutorLeaseDirEntries+1; i++ {
		ticket := parkFixtureTicket(t, root, i)
		if !allLive {
			if err := ticket.unlock(); err != nil {
				t.Fatal(err)
			}
		}
	}
	return first.name()
}

// parkFixtureTicket creates a locked parked ticket whose file and lock are cleaned up when the test ends.
func parkFixtureTicket(t *testing.T, root *os.Root, at int) *localTicket {
	t.Helper()
	ticket, err := createWaitTicket(root, time.Unix(0, int64(at)), queueTestLimit, "", false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ticket.leave(); err != nil {
			t.Error(err)
		}
	})
	if err := ticket.setParked(true); err != nil {
		t.Fatal(err)
	}
	return ticket
}

// TestLocalQueue_CountsOlderWaitersAcrossRoots requires a ticket in a former primary root to keep its turn.
func TestLocalQueue_CountsOlderWaitersAcrossRoots(t *testing.T) {
	ctx, tmpBase, runBase := localRootsFixture(t, true)
	restore := foreignOwner(t, tmpBase)
	older := queueWaiters(t, ctx, 1)[0]
	restore()
	newer := queueWaiters(t, ctx, 2)[0]
	if older.dir != localLeaseDirUnder(runBase) || newer.dir != localLeaseDirUnder(tmpBase) {
		t.Fatalf("tickets joined in unexpected roots: %q, %q", older.dir, newer.dir)
	}
	if granted, ahead := pollInTurn(t, ctx, 1, newer); granted || ahead != 1 {
		t.Fatalf("the newer waiter: granted %v, ahead %d; want held behind 1", granted, ahead)
	}
	if granted, ahead := pollInTurn(t, ctx, 1, older); !granted || ahead != 0 {
		t.Fatalf("the older waiter: granted %v, ahead %d; want granted first", granted, ahead)
	}
}

// TestWaitLocal_KeepsGrantedLeaseAfterTicketUnlockFailure requires a granted lease to survive a ticket unlock error.
func TestWaitLocal_KeepsGrantedLeaseAfterTicketUnlockFailure(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, false)
	ticket := queueWaiters(t, ctx, 1)[0]
	unlockErr := errors.New("planted ticket unlock failure")
	unlock := ticket.unlock
	ticket.unlock = func() error { return errors.Join(unlock(), unlockErr) }
	t.Cleanup(func() { ticket.unlock = unlock })
	var log bytes.Buffer
	w := pollingWaiter(time.Millisecond)
	w.Log = &log
	verdict, release, err := w.waitLocalInQueue(ctx, "cleanup", 1, ticket)
	if err != nil || !verdict.Admit || release == nil {
		t.Fatalf("admission: admitted %v, release %v, err %v", verdict.Admit, release != nil, err)
	}
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(log.String(), unlockErr.Error()) {
		t.Errorf("ticket unlock failure missing from admission log: %q", log.String())
	}
	count, drop, err := AdmitExecutorLease(ctx, localExecutor, 1)
	if err != nil || drop != nil || count != 1 {
		if drop != nil {
			err = errors.Join(err, drop())
		}
		t.Fatalf("granted lease was not held: count %d, err %v", count, err)
	}
}

// queueTestLimit is the builder limit of a waiter in a test that is not about limits.
const queueTestLimit = 4

// queueWaiters joins one ticket per request time, in order, and leaves them when the test ends.
func queueWaiters(t *testing.T, ctx context.Context, times ...int64) []*localTicket {
	t.Helper()
	tickets := make([]*localTicket, 0, len(times))
	for _, at := range times {
		tickets = append(tickets, queueLimited(t, ctx, at, queueTestLimit))
	}
	return tickets
}

// queueLimited joins one ticket whose waiter starts no step beside limit or more builders.
func queueLimited(t *testing.T, ctx context.Context, at int64, limit int) *localTicket {
	t.Helper()
	ticket, err := joinLocalQueue(ctx, time.Unix(0, at), limit, false)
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

// pollInTurn polls one ticket and reports whether it got a lease; the lease is released when the test ends.
func pollInTurn(t *testing.T, ctx context.Context, limit int, ticket *localTicket) (granted bool, ahead int) {
	t.Helper()
	_, ahead, release, err := admitLocalInTurn(ctx, limit, ticket)
	if err != nil {
		t.Fatal(err)
	}
	if release != nil {
		t.Cleanup(func() {
			if err := release(); err != nil {
				t.Errorf("release: %v", err)
			}
		})
	}
	return release != nil, ahead
}

// Positive and negative (order engine-admit-fifo-20261210): with one free slot and three waiters, the newer pollers
// get nothing while the oldest has not taken it; the oldest gets it; once it left the line, the next oldest is first.
func TestLocalQueue_OldestWaiterGetsTheFreeSlot(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, true)
	w := queueWaiters(t, ctx, 1, 2, 3)
	if granted, ahead := pollInTurn(t, ctx, 1, w[2]); granted || ahead != 2 {
		t.Fatalf("the newest waiter polling first: granted %v, ahead %d; want held behind 2", granted, ahead)
	}
	if granted, _ := pollInTurn(t, ctx, 1, w[1]); granted {
		t.Fatal("the second waiter jumped the oldest")
	}
	if granted, _ := pollInTurn(t, ctx, 2, w[0]); !granted {
		t.Fatal("the oldest waiter did not get the free slot")
	}
	if err := w[0].leave(); err != nil {
		t.Fatal(err)
	}
	if granted, ahead := pollInTurn(t, ctx, 2, w[2]); granted || ahead != 1 {
		t.Fatalf("the newest waiter after the oldest left: granted %v, ahead %d; want held behind 1", granted, ahead)
	}
	if granted, _ := pollInTurn(t, ctx, 2, w[1]); !granted {
		t.Fatal("the next oldest waiter did not get the next slot")
	}
}

// Positive: two free slots go to the two oldest waiting tickets, whichever of them polls first.
func TestLocalQueue_FreeSlotsGoToTheOldestWaiters(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, true)
	w := queueWaiters(t, ctx, 1, 2, 3)
	if granted, ahead := pollInTurn(t, ctx, 2, w[1]); !granted || ahead != 1 {
		t.Fatalf("the second waiter with two slots free: granted %v, ahead %d", granted, ahead)
	}
	if err := w[1].leave(); err != nil {
		t.Fatal(err)
	}
	if granted, _ := pollInTurn(t, ctx, 2, w[2]); granted {
		t.Fatal("the newest waiter took the slot owed to the oldest")
	}
	if granted, _ := pollInTurn(t, ctx, 2, w[0]); !granted {
		t.Fatal("the oldest waiter did not get the last slot")
	}
}

// Boundary: a ticket whose waiter died (its lock gone) is removed and blocks no one; a parked ticket (its waiter's own
// host check failed) holds no one up and takes its place back by its request time.
func TestLocalQueue_DeadAndParkedWaitersBlockNoOne(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, true)
	w := queueWaiters(t, ctx, 5, 6)
	dead := filepath.Join(w[0].dir, "00000000000000000001-1-dead"+waitTicketSuffix)
	if err := os.WriteFile(dead, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w[0].setParked(true); err != nil {
		t.Fatal(err)
	}
	if granted, ahead := pollInTurn(t, ctx, 2, w[1]); !granted || ahead != 0 {
		t.Fatalf("a dead and a parked ticket ahead: granted %v, ahead %d; want granted first in line", granted, ahead)
	}
	if _, err := os.Stat(dead); !os.IsNotExist(err) {
		t.Fatalf("the dead waiter's ticket stays: %v", err)
	}
	if err := w[0].setParked(false); err != nil {
		t.Fatal(err)
	}
	if granted, ahead := pollInTurn(t, ctx, 2, w[0]); !granted || ahead != 0 {
		t.Fatalf("the unparked waiter: granted %v, ahead %d", granted, ahead)
	}
}

// Positive and negative: a waiter that wants the host for itself is refused beside a running builder, and the free slots go
// to the waiters behind it. Boundary: the slot is owed to it again as soon as fewer builders run than its limit.
func TestLocalQueue_WaiterOverItsOwnLimitHoldsNoSlot(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, true)
	builders := &fullHost{t: t, ctx: ctx}
	builders.fill(1, 2)
	alone, behind := builders.queue(1), builders.queue(3)
	if granted, _ := pollInTurn(t, ctx, 1, alone); granted {
		t.Fatal("a waiter with limit 1 started beside a builder")
	}
	builders.endOldest()
	if granted, ahead := pollInTurn(t, ctx, 1, builders.queue(1)); granted || ahead != 2 {
		t.Fatalf("on an idle host the oldest waiter with limit 1 is owed its turn: granted %v, ahead %d, want held behind 2", granted, ahead)
	}
	if granted, _ := pollInTurn(t, ctx, 1, alone); !granted {
		t.Fatal("the waiter with limit 1 did not start on an idle host")
	}
	if err := alone.leave(); err != nil {
		t.Fatal(err)
	}
	queueLimited(t, ctx, 2, 1)
	if granted, ahead := pollInTurn(t, ctx, 3, behind); !granted || ahead != 1 {
		t.Fatalf("a free slot was kept for a waiter that cannot take it: granted %v, ahead %d", granted, ahead)
	}
}

// Positive, negative and boundary: which waiter may start beside which tickets ahead of it and behind it. A 0 stands for the
// ticket of an earlier release, which names no limit.
func TestMayStart_3D(t *testing.T) {
	for _, tc := range []struct {
		name          string
		ahead, behind []int
		count, limit  int
		want          bool
	}{
		{"idle host, nobody ahead", nil, nil, 0, 1, true},
		{"last slot, nobody ahead", nil, nil, 3, 4, true},
		{"its own limit is reached", nil, nil, 4, 4, false},
		{"a slot is left after the one ahead", []int{4}, nil, 2, 4, true},
		{"the one ahead is owed the last slot", []int{4}, nil, 3, 4, false},
		{"more ahead than free slots", []int{4, 4, 4, 4, 4}, nil, 1, 4, false},
		{"issue 2166: two that want the host alone", []int{1, 1}, nil, 1, 3, true},
		{"issue 2166: the third would shut out both ahead", []int{2, 2}, nil, 1, 3, false},
		{"far from its limit keeps no slot", []int{1}, nil, 3, 4, true},
		{"one builder away keeps the last slot", []int{3}, nil, 3, 4, false},
		{"one builder away keeps the last slot of two", []int{1}, nil, 1, 2, false},
		{"one builder away keeps no slot below a higher limit", []int{1}, []int{3}, 1, 2, true},
		{"one builder away does not keep one of two free slots", []int{2}, nil, 2, 4, true},
		{"could start now, would lose its turn", []int{3}, nil, 2, 4, false},
		{"idle host, the one ahead wants it alone", []int{1}, nil, 0, 4, false},
		{"could start now, keeps its turn", []int{3}, nil, 1, 4, true},
		{"the slot an older one is held back from", []int{2, 1, 2}, nil, 0, 2, false},
		{"old ticket is owed the last slot", []int{0}, nil, 3, 4, false},
		{"old ticket leaves the second slot", []int{0}, nil, 2, 4, true},
		{"old ticket on an idle host", []int{0}, nil, 0, 1, false},
		{"old ticket on an idle host leaves the second slot", []int{0}, nil, 0, 2, true},
		{"mixed releases", []int{0, 3, 1}, nil, 1, 4, false},
		{"in a chain the one below the top takes the slot", []int{1, 2}, nil, 1, 4, false},
		{"and once it runs, the slot below the top is held", []int{1, 2}, nil, 2, 3, false},
		{"the last slot of a chain is held", []int{2, 3}, nil, 3, 4, false},
		{"the turn behind a chain counts", []int{1, 2, 4}, nil, 3, 4, false},
		{"the hold counts the turns before it", []int{4, 3}, nil, 2, 4, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limits := slices.Concat(tc.ahead, []int{tc.limit}, tc.behind)
			if got := mayStart(limits, len(tc.ahead), tc.count); got != tc.want {
				t.Fatalf("ahead %v, behind %v, %d running, limit %d: may start %t, want %t", tc.ahead, tc.behind, tc.count, tc.limit, got, tc.want)
			}
		})
	}
}

// startInOrder starts waiters, the first in line first, until none may start, and returns the ids of those that did.
func startInOrder(limits, ids []int, count int) []int {
	var started []int
	for place := 0; place < len(limits); place++ {
		if mayStart(limits, place, count) {
			started, count = append(started, ids[place]), count+1
			limits, ids, place = slices.Delete(slices.Clone(limits), place, place+1), slices.Delete(slices.Clone(ids), place, place+1), -1
		}
	}
	return started
}

// Boundary, over every queue of up to five waiters with limits of 1 to 4 and every count of builders: when nobody starts, at
// most one slot is free below the highest limit and the host is not idle; and a waiter that starts takes no turn from an
// older one that could start as well.
func TestMayStart_EveryShortQueue(t *testing.T) {
	const most, top = 5, 4
	queues := 0
	for size, total := 1, top; size <= most; size, total = size+1, total*top {
		for code := range total {
			limits, ids := make([]int, size), make([]int, size)
			for place, rest := 0, code; place < size; place, rest = place+1, rest/top {
				limits[place], ids[place] = rest%top+1, place
			}
			for count := range top {
				queues++
				checkShortQueue(t, limits, ids, count)
			}
		}
	}
	if queues != 5456 {
		t.Fatalf("looked at %d queues", queues)
	}
}

// checkShortQueue fails when nobody may start though more than one slot is free, and when a start takes the turn of an older waiter.
func checkShortQueue(t *testing.T, limits, ids []int, count int) {
	t.Helper()
	var may []int
	for place := range limits {
		if mayStart(limits, place, count) {
			may = append(may, place)
		}
	}
	if free := slices.Max(limits) - count; len(may) == 0 && (free > 1 || free > 0 && count == 0) {
		t.Fatalf("limits %v, %d running: nobody starts and %d slots stay free", limits, count, free)
	}
	for at, newer := range may {
		started := startInOrder(slices.Delete(slices.Clone(limits), newer, newer+1), slices.Delete(slices.Clone(ids), newer, newer+1), count+1)
		for _, older := range may[:at] {
			if !slices.Contains(started, older) {
				t.Fatalf("limits %v, %d running: the start of waiter %d takes the turn of waiter %d", limits, count, newer, older)
			}
		}
	}
}

// fullHost is a host whose builders end one at a time, the oldest first, while waiters queue for their slots.
type fullHost struct {
	t       *testing.T
	ctx     context.Context
	serial  int64
	dir     string // of the tickets, known after the first one
	running []func() error
}

// queue puts one more waiter with this limit at the end of the line.
func (h *fullHost) queue(limit int) *localTicket {
	h.serial++
	ticket := queueLimited(h.t, h.ctx, h.serial, limit)
	h.dir = ticket.dir
	return ticket
}

// fill starts this many builders, each with this limit.
func (h *fullHost) fill(builders, limit int) {
	h.t.Helper()
	for at := range builders {
		if !h.start(limit, h.queue(limit)) {
			h.t.Fatalf("builder %d got no lease", at+1)
		}
	}
}

// start polls once for ticket and reports whether its builder runs now.
func (h *fullHost) start(limit int, ticket *localTicket) bool {
	h.t.Helper()
	_, _, release, err := admitLocalInTurn(h.ctx, limit, ticket)
	if err != nil {
		h.t.Fatal(err)
	}
	if release == nil {
		return false
	}
	h.running = append(h.running, release)
	if err := ticket.leave(); err != nil {
		h.t.Fatal(err)
	}
	return true
}

// endOldest ends the builder that runs longest.
func (h *fullHost) endOldest() {
	h.t.Helper()
	if err := h.running[0](); err != nil {
		h.t.Fatal(err)
	}
	h.running = h.running[1:]
}

// besideSteadyLine lets eight builders end one after the other. Two waiters with limit 4 always stand in line and poll first, those with
// the strict limits after them. It returns at which end each strict limit was admitted, 0 for never, and how many slots stayed idle.
func (h *fullHost) besideSteadyLine(limits []int) (admitted [4]int, idle int) {
	h.t.Helper()
	var strict []*localTicket
	for _, limit := range limits {
		strict = append(strict, h.queue(limit))
	}
	line := []*localTicket{h.queue(4), h.queue(4)}
	for end := 1; end <= 8; end++ {
		h.endOldest()
		for i := range line {
			if h.start(4, line[i]) {
				line[i] = h.queue(4)
			}
		}
		for i, limit := range limits {
			if admitted[limit] == 0 && h.start(limit, strict[i]) {
				admitted[limit] = end
			}
		}
		idle += 4 - len(h.running)
	}
	return admitted, idle
}

// Positive and negative: the waiter one below the limit of a steady line gets in beside it, though the line always polls
// first and a waiter with an even lower limit is ahead of it. Boundary: that one does not, and it keeps no slot from them.
func TestLocalQueue_StricterWaiterGetsInBesideASteadyLine(t *testing.T) {
	for _, tc := range []struct {
		strict       []int
		within, idle int
	}{{[]int{3}, 2, 2}, {[]int{1}, 0, 0}, {[]int{2, 3}, 2, 2}, {[]int{3, 2}, 2, 2}} {
		t.Run(fmt.Sprintf("limits %v", tc.strict), func(t *testing.T) {
			ctx, _, _ := localRootsFixture(t, true)
			host := &fullHost{t: t, ctx: ctx}
			host.fill(4, 4)
			admitted, idle := host.besideSteadyLine(tc.strict)
			for len(host.running) > 0 {
				host.endOldest()
			}
			if want := [4]int{3: tc.within}; admitted != want || idle > tc.idle {
				t.Fatalf("admitted at builder end, by limit: %v with %d idle slots, want %v and at most %d", admitted, idle, want, tc.idle)
			}
		})
	}
}

// Boundary: the limit is read from the names this release writes, and only from those.
func TestTicketLimit_3D(t *testing.T) {
	const at = "00000000000000000002-77-"
	for name, want := range map[string]int{
		at + "a1b2c3d4-b4-u.wait":          4,
		at + "a1b2c3d4-b64-s0f.hold":       64,
		at + "a1b2c3d4-u.wait":             0,
		at + "b0000001-u.wait":             0,
		at + "b1234567-u.wait":             0,
		at + "a1b2c3d4-b256-u.wait":        256,
		at + "a1b2c3d4-b257-u.wait":        0,
		at + "a1b2c3d4-b0-u.wait":          0,
		at + "a1b2c3d4-b-1-u.wait":         0,
		at + "a1b2c3d4-b01-u.wait":         0,
		at + "a1b2c3d4-bx-u.wait":          0,
		"00000000000000000001-1-dead.wait": 0,
		"dead.wait":                        0,
	} {
		if got := ticketLimit(name); got != want {
			t.Errorf("%s: limit %d, want %d", name, got, want)
		}
	}
}

// tickets lists the ticket files left in dir.
func tickets(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if ext := filepath.Ext(entry.Name()); ext == waitTicketSuffix || ext == heldTicketSuffix {
			names = append(names, entry.Name())
		}
	}
	return names
}

// requireWaitBehind checks that a timed-out waiter names its predecessor and removes only its own ticket.
func requireWaitBehind(t *testing.T, ctx context.Context, older *localTicket) {
	t.Helper()
	queued := pollingWaiter(time.Millisecond)
	queued.MaxWait = 20 * time.Millisecond
	_, release, err := queued.WaitLocal(ctx, "newer", 1)
	if err == nil || release != nil || !strings.Contains(err.Error(), "1 waiters ahead in the queue") {
		t.Fatalf("WaitLocal behind an older waiter: release %v, err %v", release != nil, err)
	}
	if left := tickets(t, older.dir); len(left) != 1 || left[0] != older.name() {
		t.Fatalf("tickets after a refused wait: %v, want only the older one", left)
	}
}

// TestWaitLocal_PassesAStricterWaiter drives two waiters with limits of their own through the whole wait: while two builders
// run, the one that wants the host for itself keeps no slot from the one behind it.
func TestWaitLocal_PassesAStricterWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, _, _ := localRootsFixture(t, true)
		builders := &fullHost{t: t, ctx: ctx}
		builders.fill(2, 3)
		strict := make(chan error)
		go func() {
			w := pollingWaiter(time.Millisecond)
			w.MaxWait = time.Second
			_, _, err := w.WaitLocal(ctx, "alone", 1)
			strict <- err
		}()
		synctest.Wait()
		if left := tickets(t, builders.dir); len(left) != 1 || ticketLimit(left[0]) != 1 {
			t.Fatalf("tickets %v, want one that names the limit 1", left)
		}
		behind := pollingWaiter(time.Millisecond)
		behind.MaxWait = 100 * time.Millisecond
		_, release, err := behind.WaitLocal(ctx, "behind", 3)
		if err != nil || release == nil {
			t.Fatalf("the free slot was kept for a waiter that cannot take it: %v", err)
		}
		if err := <-strict; err == nil {
			t.Fatal("the waiter with limit 1 started beside a builder")
		}
		if err := release(); err != nil {
			t.Fatal(err)
		}
		builders.endOldest()
		builders.endOldest()
	})
}

// TestLocalQueue_LostTicketRanksLast: a waiter whose ticket is gone is behind everybody who still holds one.
func TestLocalQueue_LostTicketRanksLast(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, true)
	lost, other := queueLimited(t, ctx, 1, 1), queueLimited(t, ctx, 2, 1)
	if err := os.Remove(filepath.Join(lost.dir, lost.name())); err != nil {
		t.Fatal(err)
	}
	if granted, ahead := pollInTurn(t, ctx, 1, lost); granted || ahead != 1 {
		t.Fatalf("a waiter without a ticket: granted %v, ahead %d; want held behind 1", granted, ahead)
	}
	if granted, _ := pollInTurn(t, ctx, 1, other); !granted {
		t.Fatal("the waiter with a ticket was not admitted")
	}
}

// TestWaitLocal_WaitsInLine requires admission on the first reading once the older waiter leaves.
func TestWaitLocal_WaitsInLine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, _, _ := localRootsFixture(t, true)
		older := queueWaiters(t, ctx, 1)[0]
		requireWaitBehind(t, ctx, older)
		if err := older.leave(); err != nil {
			t.Fatal(err)
		}
		// A slow host reading can outlast the refusal budget even with a free slot.
		var log bytes.Buffer
		first, calls := waiter([]sentinel.HostStats{host(20, 50, 10)}, nil, 30*time.Second, &log)
		read := first.Read
		first.Read = func(ctx context.Context) (sentinel.HostStats, error) {
			time.Sleep(30 * time.Millisecond)
			return read(ctx)
		}
		_, release, err := first.WaitLocal(ctx, "newer", 1)
		if err != nil || release == nil || *calls != 1 {
			t.Fatalf("WaitLocal first in line: release %v, err %v, readings %d", release != nil, err, *calls)
		}
		if err := release(); err != nil {
			t.Fatal(err)
		}
		if left := tickets(t, older.dir); len(left) != 0 {
			t.Fatalf("tickets after an admitted wait: %v", left)
		}
	})
}
