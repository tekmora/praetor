// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package admission

import (
	"io"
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
// slot frees between the slow waiter's readings. The slow waiter is admitted first; without the arrival-order queue
// the fast later waiter takes the slot. Uses only WaitLocal and AdmitExecutorLease, so it replays on the old code.
func TestWaitLocal_SlowPollerKeepsItsTurn(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, true)
	_, busy, err := AdmitExecutorLease(ctx, localExecutor, 1)
	if err != nil || busy == nil {
		t.Fatalf("fixture lease: %v", err)
	}
	admitted := make(chan string, 2)
	wait := func(name string, poll time.Duration) {
		_, release, err := pollingWaiter(poll).WaitLocal(ctx, name, 1)
		if err != nil || release == nil {
			admitted <- name + " refused: " + errString(err)
			return
		}
		admitted <- name
		time.Sleep(50 * time.Millisecond)
		if err := release(); err != nil {
			t.Errorf("release %s: %v", name, err)
		}
	}
	go wait("slow-earlier", 400*time.Millisecond)
	time.Sleep(100 * time.Millisecond) // the slow waiter has joined and read once
	go wait("fast-later", 10*time.Millisecond)
	time.Sleep(100 * time.Millisecond) // the fast waiter is polling; the slow one sleeps until about 400 ms
	if err := busy(); err != nil {
		t.Fatal(err)
	}
	first, second := <-admitted, <-admitted
	if first != "slow-earlier" || second != "fast-later" {
		t.Fatalf("admission order %q then %q, want the earlier slow poller first", first, second)
	}
}

func errString(err error) string {
	if err == nil {
		return "no lease"
	}
	return err.Error()
}
