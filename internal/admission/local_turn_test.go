// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package admission

import (
	"context"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/sentinel"
)

// pollingWaiter admits on every host reading and sleeps poll between readings, as praetorctl admit -poll does.
func pollingWaiter(poll time.Duration) Waiter {
	return Waiter{Policy: policy, MaxWait: 10 * time.Second, Poll: poll, Log: io.Discard, Sleep: SleepContext,
		Read: func() (sentinel.HostStats, error) { return host(20, 50, 10), nil }}
}

// Planted (order engine-admit-fifo-20261210-20watts-measure): 20-watts PR 582 verify-all, polling every minute,
// starved two hours in admission while later steps polling faster took each freed slot; relaunched with a 10 s poll it
// was admitted in 80 s. Here a waiter polling every 400 ms joins first, a later one polls every 10 ms, and the only
// slot frees between the slow waiter's readings. The fast waiter polls the free slot before the slow waiter can.
func TestWaitLocal_SlowPollerKeepsItsTurn(t *testing.T) {
	ctx, tmpBase, _ := localRootsFixture(t, true)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, busy, err := AdmitExecutorLease(ctx, localExecutor, 1)
	if err != nil || busy == nil {
		t.Fatalf("fixture lease: %v", err)
	}
	t.Cleanup(func() {
		if err := busy(); err != nil {
			t.Error(err)
		}
	})
	var waiters sync.WaitGroup
	t.Cleanup(waiters.Wait)
	admitted := make(chan string, 2)
	slow, fast := newTurnPoll(), newTurnPoll()
	waiters.Go(func() { slow.run(t, ctx, "slow-earlier", 400*time.Millisecond, admitted) })
	waitForFirstTicket(t, ctx, localLeaseDirUnder(tmpBase))
	slow.awaitHeld(t, ctx, admitted)
	waiters.Go(func() { fast.run(t, ctx, "fast-later", 10*time.Millisecond, admitted) })
	fast.awaitHeld(t, ctx, admitted)
	if err := busy(); err != nil {
		t.Fatal(err)
	}
	close(fast.resume)
	fast.awaitHeld(t, ctx, admitted) // The free slot is owed to the slow waiter.
	close(slow.resume)
	first, second := <-admitted, <-admitted
	if first != "slow-earlier" || second != "fast-later" {
		t.Fatalf("admission order %q then %q, want the earlier slow poller first", first, second)
	}
}

// waitForFirstTicket waits, bounded by ctx, until dir holds the first waiter's published ticket.
func waitForFirstTicket(t *testing.T, ctx context.Context, dir string) {
	t.Helper()
	for range 1000 {
		if len(tickets(t, dir)) == 1 {
			return
		}
		if err := SleepContext(ctx, 5*time.Millisecond); err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("first waiter did not publish its ticket")
}

type turnPoll struct {
	held   chan struct{}
	resume chan struct{}
}

// newTurnPoll returns the poll fixture that reports each held poll.
func newTurnPoll() turnPoll {
	return turnPoll{held: make(chan struct{}, 1), resume: make(chan struct{})}
}

// run waits in line as name, polling every interval, and reports its admission on admitted.
func (p turnPoll) run(t *testing.T, ctx context.Context, name string, interval time.Duration, admitted chan<- string) {
	t.Helper()
	w := pollingWaiter(interval)
	w.Sleep = p.sleep
	_, release, err := w.WaitLocal(ctx, name, 1)
	if err != nil || release == nil {
		admitted <- name + " refused: " + errString(err)
		return
	}
	admitted <- name
	if err := release(); err != nil {
		t.Errorf("release %s: %v", name, err)
	}
}

// sleep reports one held poll, then waits interval or until ctx ends.
func (p turnPoll) sleep(ctx context.Context, interval time.Duration) error {
	select {
	case p.held <- struct{}{}:
	default:
	}
	select {
	case <-p.resume:
		return SleepContext(ctx, interval)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// awaitHeld waits, bounded by ctx, for a held poll and fails the test on an early admission.
func (p turnPoll) awaitHeld(t *testing.T, ctx context.Context, admitted <-chan string) {
	t.Helper()
	select {
	case <-p.held:
	case result := <-admitted:
		t.Fatalf("want a held poll, got %q", result)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func errString(err error) string {
	if err == nil {
		return "no lease"
	}
	return err.Error()
}
