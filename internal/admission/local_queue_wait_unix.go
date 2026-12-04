// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package admission

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/sentinel"
)

// waitLocal shares the wait budget between registration and polling, and unwinds both resources on refusal.
func (w Waiter) waitLocal(ctx context.Context, label string, limit int) (verdict Verdict, release func() error, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, w.MaxWait)
	defer cancel()
	ticket, err := w.joinLocalQueue(ctx, label, limit)
	defer func() {
		resultErr = errors.Join(resultErr, ticket.close(ctx))
		if resultErr != nil && release != nil {
			resultErr = errors.Join(resultErr, release())
			verdict, release = Verdict{}, nil
		}
	}()
	if err != nil {
		return Verdict{}, nil, fmt.Errorf("admission %s: %w", label, err)
	}
	verdict, err = w.wait(ctx, label, func(waitCtx context.Context) (Verdict, error) {
		stats, err := w.readHostStats()
		if err != nil {
			return Verdict{}, err
		}
		var current Verdict
		current, release, err = ticket.poll(waitCtx, stats)
		return current, err
	})
	return verdict, release, err
}

// poll checks queue priority and reserves a lease under the same directory locks.
func (ticket *localQueueTicket) poll(ctx context.Context, stats sentinel.HostStats) (Verdict, func() error, error) {
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	for range maxLeaseRootAttempts {
		verdict, release, moved, err := ticket.pollAttempt(ctx, stats)
		if err != nil || !moved {
			return verdict, release, err
		}
		// Retire the old copy without holding any current root locks.
		if err := ticket.retire(ctx); err != nil {
			return Verdict{}, nil, err
		}
	}
	return Verdict{}, nil, fmt.Errorf("local admission queue: %w %d times, refused", errLeaseRootsMoved, maxLeaseRootAttempts)
}

// pollAttempt checks the pinned directory's identity against the locked root set.
func (ticket *localQueueTicket) pollAttempt(ctx context.Context, stats sentinel.HostStats) (verdict Verdict, release func() error, moved bool, err error) {
	err = withLockedLeaseRoots(ctx, localExecutor, func(roots []*os.Root) error {
		current, err := ticket.rootCurrent(roots)
		if err != nil || !current {
			moved = err == nil
			return err
		}
		verdict, release, err = ticket.pollLocked(ctx, roots, stats)
		return err
	})
	return
}

// pollLocked lets the first eligible waiter reserve and removes its queue entry before unlocking.
func (ticket *localQueueTicket) pollLocked(ctx context.Context, roots []*os.Root, stats sentinel.HostStats) (Verdict, func() error, error) {
	now, err := localQueueClock()
	if err != nil {
		return Verdict{}, nil, err
	}
	if now >= ticket.record.Schedule.Until {
		return Verdict{}, nil, context.DeadlineExceeded
	}
	queue, err := ticket.pollQueue(ctx, roots, now)
	if err != nil {
		return Verdict{}, nil, err
	}
	count, err := countLeaseRoots(ctx, localExecutor, "", roots)
	if err != nil {
		return Verdict{}, nil, err
	}
	position, oldest, err := localQueuePosition(queue, ticket.name, func(peer pendingLocalWaiter) bool {
		return peer.eligible(stats, count)
	})
	if err != nil {
		return Verdict{}, nil, err
	}
	status := fmt.Sprintf("queue position %d/%d, oldest wait %s", position, len(queue), oldest)
	schedule := ticket.record.Schedule
	host := Judge(stats, schedule.Policy)
	if !host.Admit {
		return Verdict{Reason: host.Reason + "; " + status}, nil, nil
	}
	if position != 1 || count >= schedule.Limit {
		return localQueueHeld(count, schedule.Limit, status), nil, nil
	}
	_, release, err := reserveCountedLease(ctx, localExecutor, roots[0], count)
	if err != nil {
		return Verdict{}, release, err
	}
	return host, release, ticket.removePublished(ctx)
}

// eligible checks a peer against the same reading and live-builder count as the polling waiter.
func (record pendingLocalWaiter) eligible(stats sentinel.HostStats, count int) bool {
	schedule := record.Schedule
	return schedule != nil && count < schedule.Limit && Judge(stats, schedule.Policy).Admit
}

// pollQueue republishes a ticket whose former directory left the locked root set.
func (ticket *localQueueTicket) pollQueue(ctx context.Context, roots []*os.Root, now time.Duration) (map[string]pendingLocalWaiter, error) {
	queue, err := readLocalQueue(ctx, roots, ticket.record.Schedule.BootID, now)
	if err != nil || ticket.root != nil {
		return queue, err
	}
	if err := ticket.enqueue(ctx, roots[0], queue); err != nil {
		return nil, err
	}
	queue[ticket.name] = ticket.record
	return queue, nil
}

// rootCurrent detects replacement even when the new lease directory has the same path.
func (ticket *localQueueTicket) rootCurrent(roots []*os.Root) (bool, error) {
	if ticket.root == nil {
		return true, nil
	}
	pinned, err := ticket.root.Stat(".")
	if err != nil {
		return false, err
	}
	for _, root := range roots {
		current, err := root.Stat(".")
		if err != nil || os.SameFile(pinned, current) {
			return err == nil, err
		}
	}
	return false, nil
}

// retire serializes removal with any scan of the pinned root.
func (ticket *localQueueTicket) retire(ctx context.Context) error {
	unlock, err := contextopt.LockDirectory(ctx, ticket.root)
	if err != nil {
		return err
	}
	return errors.Join(ticket.removePublished(ctx), unlock())
}

// removePublished unlinks the record and keeps its handle on a removal error so cleanup can retry.
func (ticket *localQueueTicket) removePublished(ctx context.Context) error {
	err := ticket.remove(ctx)
	if err != nil {
		return err
	}
	return ticket.releaseRoot()
}

// releaseRoot closes and clears the handle once the pending record has been removed.
func (ticket *localQueueTicket) releaseRoot() error {
	err := ticket.root.Close()
	ticket.root = nil
	return err
}

// localQueueHeld reports cap saturation when all slots are in use, or queue order when a slot is free.
func localQueueHeld(count, limit int, status string) Verdict {
	if count >= limit {
		return Verdict{Reason: fmt.Sprintf("admit: local builders %d of %d busy; %s", count, limit, status)}
	}
	return Verdict{Reason: status + "; waiting for the head"}
}
