// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"strconv"
	"time"
)

const localExecutor = "local"

// LocalShortStepMaxTimeout bounds the declared --timeout of a short local step (15m):
// pre-commit parallel checks cap at 600s (10m) and package race checks at 5m (.config/lefthook/scripts/checks.py:81,561),
// measured loaded runs take 4-7m for adopters and 9-10m (10m5s) for the engine below the 20m race stage bound
// (internal/gating/race_bound_test.go:132-133, docs/guides/adoption-verification.md:2041-2043), and review-hold
// judge steps cap at 15m (internal/ghworkflow/reviewhold.go:22-29, docs/standards/hiss-21-platform-neutrality.md:83).
const LocalShortStepMaxTimeout = 15 * time.Minute

// IsShortLocalStep reports whether a positive step timeout qualifies the step for short-step priority.
func IsShortLocalStep(timeout time.Duration) bool {
	return timeout > 0 && timeout <= LocalShortStepMaxTimeout
}

// localSlotStatus summarizes local occupancy (every lease, short ones included) when a poll must wait.
type localSlotStatus struct {
	busy      int
	ahead     int
	heldShort int
	short     bool
}

// CheckLocalPlatform refuses a local step before any host reading or nested exemption.
func CheckLocalPlatform() error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("admit: local admission requires Linux, unavailable on %s", runtime.GOOS)
	}
	return nil
}

// CheckLocalBuilderLimit validates a requested cap against the bounded lease scan.
func CheckLocalBuilderLimit(limit int) error {
	if limit < 1 || limit > maxExecutorLeaseFiles {
		return fmt.Errorf("local builder limit requires a positive integer at most %d", maxExecutorLeaseFiles)
	}
	return nil
}

// localLeaseTempKey identifies the fixture filesystem root for per-UID local leases.
type localLeaseTempKey struct{}

// WithLocalLeaseTempRoot substitutes the filesystem's /tmp in an isolated fixture.
// Production callers use the fixed host root regardless of launch environment.
func WithLocalLeaseTempRoot(ctx context.Context, dir string) context.Context {
	return context.WithValue(ctx, localLeaseTempKey{}, dir)
}

// InheritedLocalLease accepts only a live local admission owned by an ancestor.
// A missing or malformed marker returns false with no error.
func InheritedLocalLease(ctx context.Context, marker string) (bool, error) {
	if runtime.GOOS != "linux" {
		return false, nil // Remote callers can carry a marker from another host.
	}
	owner, ok := localLeaseOwnerPID(marker)
	if !ok {
		return false, nil
	}
	return inheritedLocalLease(ctx, owner)
}

// localLeaseOwnerPID recognizes positive decimal ints with no sign or leading zero.
func localLeaseOwnerPID(marker string) (int, bool) {
	if marker == "" || marker[0] < '1' || marker[0] > '9' {
		return 0, false
	}
	owner, err := strconv.Atoi(marker)
	return owner, err == nil
}

// WaitLocal waits for host headroom and a local slot in the same polling loop, in line:
// it holds a queue ticket for its whole wait; free slots under limit go to queued short steps
// (IsShortLocalStep) first, oldest first, then to long steps oldest first, and while a short
// step is queued long steps hold at most limit-1 slots (local_queue.go). On success the caller
// owns release until its step finishes, and any ticket cleanup failure goes to the admission log.
func (w Waiter) WaitLocal(ctx context.Context, label string, limit int) (Verdict, func() error, error) {
	if err := CheckLocalPlatform(); err != nil {
		return Verdict{}, nil, err
	}
	if err := CheckLocalBuilderLimit(limit); err != nil {
		return Verdict{}, nil, err
	}
	// The wait budget starts before the queue join: a locked lease directory spends it too,
	// so joining never stretches the wait past MaxWait (TestLocalBuilderCap_LockDeadline).
	ctx, cancel := context.WithTimeout(ctx, w.MaxWait)
	defer cancel()
	ticket, err := joinLocalQueue(ctx, time.Now(), IsShortLocalStep(w.StepTimeout))
	if err != nil {
		return Verdict{}, nil, fmt.Errorf("admission %s: queue ticket: %w", label, err)
	}
	return w.waitLocalInQueue(ctx, label, limit, ticket)
}

// waitLocalInQueue polls for a slot while holding ticket, leaves the queue on every path, and keeps a granted
// lease when only the ticket cleanup fails (reported, not returned).
func (w Waiter) waitLocalInQueue(ctx context.Context, label string, limit int, ticket *localTicket) (Verdict, func() error, error) {
	var release func() error
	verdict, err := w.wait(ctx, label, w.localRead(limit, ticket, &release))
	leaveErr := ticket.leave()
	if err != nil {
		if release != nil {
			return Verdict{}, nil, errors.Join(err, leaveErr, release())
		}
		return verdict, nil, errors.Join(err, leaveErr)
	}
	if leaveErr != nil {
		w.reportTicketCleanup(label, leaveErr)
	}
	return verdict, release, nil
}

// reportTicketCleanup reports a ticket failure after the wait has granted a lease.
func (w Waiter) reportTicketCleanup(label string, leaveErr error) {
	if w.Log != nil {
		_, err := fmt.Fprintf(w.Log, "admission %s: queue ticket cleanup: %v\n", label, leaveErr)
		if err == nil {
			return
		}
		leaveErr = errors.Join(leaveErr, err)
	}
	slog.Warn("admission queue ticket cleanup", "label", label, "error", leaveErr)
}

// localRead is one poll of WaitLocal: the waiter's own host check (a failing one parks its
// ticket, so it holds no one up), then a slot in turn; a granted lease lands in release.
func (w Waiter) localRead(limit int, ticket *localTicket, release *func() error) func(context.Context) (Verdict, error) {
	return func(waitCtx context.Context) (Verdict, error) {
		verdict, err := w.readHost(waitCtx)
		if err != nil || !verdict.Admit {
			return verdict, errors.Join(err, ticket.setParked(true))
		}
		if err := ticket.setParked(false); err != nil {
			return Verdict{}, err
		}
		status, drop, err := admitLocalInTurn(waitCtx, limit, ticket)
		if err != nil || drop == nil {
			return Verdict{Reason: localBusyReason(status, limit)}, err
		}
		*release = drop
		return verdict, nil
	}
}

// localBusyReason names a held slot: the builders busy (short steps included), a long step held back for queued
// short steps, and any waiters going first.
func localBusyReason(status localSlotStatus, limit int) string {
	reason := fmt.Sprintf("admit: local builders %d of %d busy", status.busy, limit)
	if status.short {
		reason += "; short step"
	} else if status.heldShort > 0 {
		reason += fmt.Sprintf("; long step held for %d queued short steps", status.heldShort)
	}
	if status.ahead > 0 {
		reason += fmt.Sprintf("; %d earlier waiters first", status.ahead)
	}
	return reason
}
