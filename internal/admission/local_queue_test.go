// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package admission

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/sentinel"
)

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

// Positive and negative: WaitLocal behind an older waiter is refused at its deadline naming the earlier waiter, and
// once that waiter left the line it is admitted; it leaves no ticket of its own behind either way.
func TestWaitLocal_WaitsInLine(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, true)
	older := queueWaiters(t, ctx, 1)[0]
	var log bytes.Buffer
	w, _ := waiter([]sentinel.HostStats{host(20, 50, 10)}, nil, 20*time.Millisecond, &log)
	_, release, err := w.WaitLocal(ctx, "newer", 1)
	if err == nil || release != nil || !strings.Contains(err.Error(), "1 earlier waiters first") {
		t.Fatalf("WaitLocal behind an older waiter: release %v, err %v", release != nil, err)
	}
	if left := tickets(t, older.dir); len(left) != 1 || left[0] != older.name() {
		t.Fatalf("tickets after a refused wait: %v, want only the older one", left)
	}
	if err := older.leave(); err != nil {
		t.Fatal(err)
	}
	_, release, err = w.WaitLocal(ctx, "newer", 1)
	if err != nil || release == nil {
		t.Fatalf("WaitLocal first in line: release %v, err %v", release != nil, err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	if left := tickets(t, older.dir); len(left) != 0 {
		t.Fatalf("tickets after an admitted wait: %v", left)
	}
}
