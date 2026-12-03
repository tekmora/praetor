// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package admission

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// waitLocal shares the wait budget between registration and polling, and unwinds both resources on refusal.
func (w Waiter) waitLocal(ctx context.Context, label string, limit int) (verdict Verdict, release func() error, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, w.MaxWait)
	defer cancel()
	ticket, err := joinLocalQueue(ctx, label, w.LocalCompletion)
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
		host, err := w.readHost(waitCtx)
		if err != nil {
			return host, err
		}
		var current Verdict
		current, release, err = ticket.poll(waitCtx, host, limit)
		return current, err
	})
	return verdict, release, err
}

// poll checks queue priority and reserves a lease under the same directory locks.
func (ticket localQueueTicket) poll(ctx context.Context, host Verdict, limit int) (verdict Verdict, release func() error, err error) {
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	err = withLockedLeaseRoots(ctx, localExecutor, func(roots []*os.Root) error {
		var pollErr error
		verdict, release, pollErr = ticket.pollLocked(ctx, roots, host, limit)
		return pollErr
	})
	return verdict, release, err
}

// pollLocked keeps host and lease policy intact while letting only the live head reserve.
func (ticket localQueueTicket) pollLocked(ctx context.Context, roots []*os.Root, host Verdict, limit int) (Verdict, func() error, error) {
	queue, err := readLocalQueue(ctx, roots)
	if err != nil {
		return Verdict{}, nil, err
	}
	position, oldest, err := localQueuePosition(queue, ticket.name)
	if err != nil {
		return Verdict{}, nil, err
	}
	status := fmt.Sprintf("queue position %d/%d, oldest wait %s", position, len(queue), oldest)
	if !host.Admit {
		return Verdict{Reason: host.Reason + "; " + status}, nil, nil
	}
	if position != 1 {
		count, err := countLeaseRoots(ctx, localExecutor, "", roots)
		return localQueueHeld(count, limit, status), nil, err
	}
	count, release, err := reserveCappedLease(ctx, localExecutor, roots, limit)
	if err != nil {
		return Verdict{}, release, err
	}
	if release == nil {
		return localQueueHeld(count, limit, status), nil, nil
	}
	return host, release, ticket.remove(ctx)
}

// localQueueHeld reports cap saturation when all slots are in use, or queue order when a slot is free.
func localQueueHeld(count, limit int, status string) Verdict {
	if count >= limit {
		return Verdict{Reason: fmt.Sprintf("admit: local builders %d of %d busy; %s", count, limit, status)}
	}
	return Verdict{Reason: status + "; waiting for the head"}
}
