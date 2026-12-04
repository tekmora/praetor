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

// poll keeps the queue locked from head election through any lease reservation.
func (ticket *localQueueTicket) poll(ctx context.Context, stats sentinel.HostStats) (verdict Verdict, release func() error, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	resultErr = withLockedLocalQueue(ctx, func(roots []*os.Root) error {
		var err error
		verdict, release, err = ticket.pollLocked(ctx, roots, stats)
		return err
	})
	return
}

// pollLocked checks order and headroom before touching any lease directory.
func (ticket *localQueueTicket) pollLocked(ctx context.Context, roots []*os.Root, stats sentinel.HostStats) (Verdict, func() error, error) {
	now, err := localQueueClock()
	if err != nil {
		return Verdict{}, nil, err
	}
	schedule := ticket.record.Schedule
	if now >= schedule.Until {
		return Verdict{}, nil, context.DeadlineExceeded
	}
	if err := ticket.checkQueueRoot(roots); err != nil {
		return Verdict{}, nil, err
	}
	queue, err := readLocalQueues(ctx, roots, schedule.BootID, now)
	if err != nil {
		return Verdict{}, nil, err
	}
	position, oldest, skipped, err := localQueuePosition(queue, ticket.name)
	if err != nil {
		return Verdict{}, nil, err
	}
	status := fmt.Sprintf("queue position %d/%d, oldest wait %s%s", position, len(queue), oldest, skipped)
	host := Judge(stats, schedule.Policy)
	if !host.Admit {
		return Verdict{Reason: host.Reason + "; " + status}, nil, nil
	}
	// Keep the live head first so a stream of smaller requests cannot starve it.
	if position != 1 {
		return Verdict{Reason: status + "; waiting for the head"}, nil, nil
	}
	host.Reason += skipped
	return ticket.reserveLocalSlot(ctx, host, status)
}

// checkQueueRoot refuses to use a ticket whose pinned directory left the locked set.
func (ticket *localQueueTicket) checkQueueRoot(roots []*os.Root) error {
	pinned, err := ticket.root.Stat(".")
	if err != nil {
		return err
	}
	for _, root := range roots {
		current, err := root.Stat(".")
		if err != nil {
			return err
		}
		if os.SameFile(pinned, current) {
			return nil
		}
	}
	return errors.New("local admission queue directory changed")
}

// reserveLocalSlot checks the head's cap under the lease locks and retires its ticket on success.
func (ticket *localQueueTicket) reserveLocalSlot(ctx context.Context, host Verdict, status string) (verdict Verdict, release func() error, resultErr error) {
	limit := ticket.record.Schedule.Limit
	resultErr = withLockedLeaseRoots(ctx, localExecutor, func(roots []*os.Root) error {
		count, drop, err := reserveCappedLease(ctx, localExecutor, roots, limit)
		release = drop
		if err != nil {
			return err
		}
		if release == nil {
			verdict.Reason = fmt.Sprintf("admit: local builders %d of %d busy; %s", count, limit, status)
			return nil
		}
		verdict = host
		return ticket.removePublished(ctx)
	})
	return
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
