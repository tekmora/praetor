// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package admission

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"
)

// queueNow stops the clock of the queue for one test.
func queueNow(t *testing.T) time.Time {
	t.Helper()
	now, was := time.Now(), localQueueNow
	localQueueNow = func() time.Time { return now }
	t.Cleanup(func() { localQueueNow = was })
	return now
}

// requireQueue reads the queue and compares it.
func requireQueue(t *testing.T, ctx context.Context, want LocalQueue) {
	t.Helper()
	queue, err := ReadLocalQueue(ctx)
	if err != nil || queue.Builders != want.Builders || !slices.Equal(queue.Waiting, want.Waiting) {
		t.Errorf("queue %+v, %v; want %+v", queue, err, want)
	}
}

// TestReadLocalQueue_3D reads the order a free slot follows: a push first, then a step that has aged, then a younger one, and says which of them its
// own host check holds. Reading takes no place, and an empty queue is no error.
func TestReadLocalQueue_3D(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, true)
	requireQueue(t, ctx, LocalQueue{})
	now := queueNow(t)
	if _, busy, err := AdmitExecutorLease(ctx, localExecutor, 1); err != nil {
		t.Fatalf("fixture lease: %v", err)
	} else {
		leaveWithTest(t, busy)
	}
	young := queuedAt(t, ctx, now.Add(-time.Minute), 4, false)
	aged := queuedAt(t, ctx, now.Add(-time.Hour), 3, false)
	queuedAt(t, ctx, now.Add(-2*time.Hour), 2, true)
	if err := aged.setParked(true); err != nil {
		t.Fatal(err)
	}
	before := tickets(t, young.dir)
	requireQueue(t, ctx, LocalQueue{Builders: 1, Waiting: []QueuedStep{
		{PID: os.Getpid(), Waited: 2 * time.Hour, Limit: 2, Lands: true},
		{PID: os.Getpid(), Waited: time.Hour, Limit: 3, Parked: true},
		{PID: os.Getpid(), Waited: time.Minute, Limit: 4},
	}})
	if after := tickets(t, young.dir); !slices.Equal(after, before) {
		t.Errorf("reading changed the queue from %v to %v", before, after)
	}
	if step := queuedStep("unreadable"+waitTicketSuffix, now); step != (QueuedStep{}) {
		t.Errorf("a foreign name reads as %+v", step)
	}
}

// Boundary: a session that runs a builder already comes behind one that runs none, although it asked first.
func TestReadLocalQueue_Boundary_SessionWithABuilderComesLater(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, true)
	now := queueNow(t)
	t.Setenv("PRAETOR_SESSION_ID", "holder")
	if _, busy, err := AdmitExecutorLease(ctx, localExecutor, 1); err != nil || busy == nil {
		t.Fatalf("fixture lease: %v", err)
	} else {
		leaveWithTest(t, busy)
	}
	queuedAt(t, ctx, now.Add(-2*time.Minute), 3, false)
	t.Setenv("PRAETOR_SESSION_ID", "other")
	queuedAt(t, ctx, now.Add(-time.Minute), 4, false)
	requireQueue(t, ctx, LocalQueue{Builders: 1, Waiting: []QueuedStep{
		{PID: os.Getpid(), Waited: time.Minute, Limit: 4}, {PID: os.Getpid(), Waited: 2 * time.Minute, Limit: 3},
	}})
}

// leaveWithTest gives a place back when the test ends.
func leaveWithTest(t *testing.T, leave func() error) {
	t.Helper()
	t.Cleanup(func() {
		if err := leave(); err != nil {
			t.Error(err)
		}
	})
}

// queuedAt places a ticket that asked at the given time and leaves with the test.
func queuedAt(t *testing.T, ctx context.Context, at time.Time, limit int, landing bool) *localTicket {
	t.Helper()
	ticket, err := joinLocalQueue(ctx, at, limit, landing)
	if err != nil {
		t.Fatal(err)
	}
	leaveWithTest(t, ticket.leave)
	return ticket
}
