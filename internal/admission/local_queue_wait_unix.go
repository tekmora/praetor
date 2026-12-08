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

// poll keeps the queue locked from head election through any lease reservation.
func (ticket *localQueueTicket) poll(ctx context.Context, stats sentinel.HostStats) (verdict Verdict, release func() error, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	resultErr = withLockedLocalQueue(ctx, func(roots []*os.Root) error {
		var err error
		verdict, release, err = ticket.pollLocked(ctx, roots, stats)
		return err
	})
	if resultErr != nil && release != nil {
		resultErr = errors.Join(resultErr, release())
		verdict, release = Verdict{}, nil
	}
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
	position, oldest, skipped, _, err := localQueuePosition(queue, ticket.name, nil)
	if err != nil {
		return Verdict{}, nil, err
	}
	status := formatQueueStatus(position, len(queue), oldest, skipped)
	host := Judge(stats, schedule.Policy)
	if !host.Admit {
		return Verdict{Reason: host.Reason + "; " + status}, nil, nil
	}
	host.Reason += skipped
	return ticket.reserveLocalSlot(ctx, queue, host)
}

// formatQueueStatus formats the 1-based queue position, total count, oldest wait and skipped suffix.
func formatQueueStatus(position, total int, oldest time.Duration, skipped string) string {
	return fmt.Sprintf("queue position %d/%d, oldest wait %s%s", position, total, oldest, skipped)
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

// reserveLocalSlot checks fair-share head order and the builder cap under the lease locks, retiring the ticket on admission.
func (ticket *localQueueTicket) reserveLocalSlot(ctx context.Context, queue map[string]pendingLocalWaiter, host Verdict) (verdict Verdict, release func() error, resultErr error) {
	limit := ticket.record.Schedule.Limit
	resultErr = withLockedLeaseRoots(ctx, localExecutor, func(roots []*os.Root) error {
		if len(roots) == 0 {
			return fmt.Errorf("executor %s: no lease directory", localExecutor)
		}
		state, err := scanLocalLeaseRoots(ctx, roots)
		if err != nil {
			return err
		}
		position, oldest, skipped, yielded, err := localQueuePosition(queue, ticket.name, state.sessions)
		if err != nil {
			return err
		}
		status := formatQueueStatus(position, len(queue), oldest, skipped)
		// Keep the live fair-share head first so neither unheld sessions nor higher-threshold heads are starved.
		if position != 1 {
			verdict.Reason = heldQueueReason(status, yielded)
			return nil
		}
		if state.count >= limit {
			verdict.Reason = fmt.Sprintf("admit: local builders %d of %d busy; %s", state.count, limit, status)
			return nil
		}
		_, drop, err := reserveCountedLease(ctx, localExecutor, roots[0], state.count, ticket.record.SessionHash)
		release = drop
		if err != nil {
			return err
		}
		verdict = host
		return ticket.removePublished(ctx)
	})
	return
}

// heldQueueReason names session lease ownership when fair share defers the request, or the head otherwise.
func heldQueueReason(status string, yielded bool) string {
	if yielded {
		return status + "; session already holds a lease"
	}
	return status + "; waiting for the head"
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
