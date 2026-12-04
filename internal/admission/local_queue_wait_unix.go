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

// poll takes the queue lock before the lease locks so replacement cannot hide earlier tickets.
func (ticket *localQueueTicket) poll(ctx context.Context, stats sentinel.HostStats) (verdict Verdict, release func() error, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	unlock, err := lockLocalQueue(ctx, ticket.root)
	if err != nil {
		return Verdict{}, nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, unlock()) }()
	resultErr = withLockedLeaseRoots(ctx, localExecutor, func(roots []*os.Root) error {
		verdict, release, err = ticket.pollLocked(ctx, roots, stats)
		return err
	})
	return
}

// pollLocked lets only the live head reserve after its host thresholds and cap pass.
func (ticket *localQueueTicket) pollLocked(ctx context.Context, roots []*os.Root, stats sentinel.HostStats) (Verdict, func() error, error) {
	now, err := localQueueClock()
	if err != nil {
		return Verdict{}, nil, err
	}
	if now >= ticket.record.Schedule.Until {
		return Verdict{}, nil, context.DeadlineExceeded
	}
	queue, err := readLocalQueue(ctx, ticket.root, ticket.record.Schedule.BootID, now)
	if err != nil {
		return Verdict{}, nil, err
	}
	count, err := countLeaseRoots(ctx, localExecutor, "", roots)
	if err != nil {
		return Verdict{}, nil, err
	}
	position, oldest, skipped, err := localQueuePosition(queue, ticket.name)
	if err != nil {
		return Verdict{}, nil, err
	}
	status := fmt.Sprintf("queue position %d/%d, oldest wait %s%s", position, len(queue), oldest, skipped)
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
	host.Reason += skipped
	return host, release, ticket.removePublished(ctx)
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
