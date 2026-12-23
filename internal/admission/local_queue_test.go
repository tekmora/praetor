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
	ticket, err := joinLocalQueue(ctx, time.Now())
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
	ticket, err := createWaitTicket(root, time.Unix(0, int64(at)), "")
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

// queueWaiters joins one ticket per request time, in order, and leaves them when the test ends.
func queueWaiters(t *testing.T, ctx context.Context, times ...int64) []*localTicket {
	t.Helper()
	tickets := make([]*localTicket, 0, len(times))
	for _, at := range times {
		ticket, err := joinLocalQueue(ctx, time.Unix(0, at))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := ticket.leave(); err != nil {
				t.Errorf("leave %s: %v", ticket.name(), err)
			}
		})
		tickets = append(tickets, ticket)
	}
	return tickets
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
	if err == nil || release != nil || !strings.Contains(err.Error(), "1 earlier waiters first") {
		t.Fatalf("WaitLocal behind an older waiter: release %v, err %v", release != nil, err)
	}
	if left := tickets(t, older.dir); len(left) != 1 || left[0] != older.name() {
		t.Fatalf("tickets after a refused wait: %v, want only the older one", left)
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
		first.Read = func() (sentinel.HostStats, error) {
			time.Sleep(30 * time.Millisecond)
			return read()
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
