// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package admission

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// The local builder queue (order engine-admit-fifo-20261210): a free builder slot went to whichever waiter polled first,
// so a waiter that had waited an hour was refused while steps that asked later started. Each waiter now holds a ticket
// in the first local lease root for its whole wait: a file named by its request time (so name order is queue order),
// locked by the waiting process (a dead waiter's ticket is found unlocked and removed, like a stale lease). A free slot
// goes to short steps first, in request order within each class. A waiter whose own host check fails (its
// memory or swap bound) parks its ticket, keeping name and lock, so it holds no one up, and takes its place back by
// its request time once its check passes.

const (
	waitTicketSuffix = ".wait"
	heldTicketSuffix = ".hold"
	shortTicketTag   = "-short"
)

// localTicket is one waiter's place in the local builder queue.
type localTicket struct {
	dir, base string
	parked    bool
	short     bool
	unlock    func() error
}

// isShortWaitTicket reports whether a live .wait ticket file belongs to a short step.
func isShortWaitTicket(entryName string) bool {
	return strings.HasSuffix(entryName, shortTicketTag+waitTicketSuffix)
}

// name is the ticket's current file name.
func (t *localTicket) name() string {
	if t.parked {
		return t.base + heldTicketSuffix
	}
	return t.base + waitTicketSuffix
}

// setParked renames the ticket between waiting and parked; the lock follows the file.
func (t *localTicket) setParked(parked bool) error {
	if t.parked == parked {
		return nil
	}
	from := filepath.Join(t.dir, t.name())
	t.parked = parked
	if err := os.Rename(from, filepath.Join(t.dir, t.name())); err != nil {
		t.parked = !parked
		return fmt.Errorf("executor %s: queue ticket: %w", localExecutor, err)
	}
	return nil
}

// leave removes the ticket and releases its lock.
func (t *localTicket) leave() error {
	removeErr := os.Remove(filepath.Join(t.dir, t.name()))
	if errors.Is(removeErr, os.ErrNotExist) {
		removeErr = nil
	}
	return errors.Join(removeErr, t.unlock())
}

// joinLocalQueue places a waiting ticket for this process, named by now and tagged when short, in the first local lease root.
func joinLocalQueue(ctx context.Context, now time.Time, short bool) (*localTicket, error) {
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	var ticket *localTicket
	err := withLockedLeaseRoots(ctx, localExecutor, func(roots []*os.Root) error {
		if len(roots) == 0 {
			return fmt.Errorf("executor %s: no lease directory", localExecutor)
		}
		var err error
		ticket, err = createWaitTicket(roots[0], now, short)
		return err
	})
	if err != nil && ticket != nil {
		return nil, errors.Join(err, ticket.leave())
	}
	return ticket, err
}

// createWaitTicket creates and locks a ticket file named <request time in ns>-<pid>-<random>[-short].wait.
func createWaitTicket(root *os.Root, now time.Time, short bool) (*localTicket, error) {
	var token [4]byte
	if _, err := rand.Read(token[:]); err != nil {
		return nil, fmt.Errorf("executor %s: queue ticket: %w", localExecutor, err)
	}
	base := fmt.Sprintf("%020d-%d-%s", now.UnixNano(), os.Getpid(), hex.EncodeToString(token[:]))
	if short {
		base += shortTicketTag
	}
	unlock, busy, err := util.LockPrivateFile(root, base+waitTicketSuffix, os.O_RDWR|os.O_CREATE|os.O_EXCL, "executor "+localExecutor+" queue")
	if err != nil {
		return nil, fmt.Errorf("executor %s: queue ticket: %w", localExecutor, err)
	}
	if busy {
		return nil, fmt.Errorf("executor %s: queue ticket %s already held", localExecutor, base)
	}
	var once sync.Once
	var unlockErr error
	release := func() error {
		once.Do(func() { unlockErr = unlock() })
		return unlockErr
	}
	return &localTicket{dir: root.Name(), base: base, short: short, unlock: release}, nil
}

// admitLocalInTurn reserves a local slot under limit for the waiter holding ticket when its turn rule
// (chooseLocalSlotTurn) grants one; nil release means busy or owed to an earlier waiter.
func admitLocalInTurn(ctx context.Context, limit int, ticket *localTicket) (status localSlotStatus, release func() error, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	if err := checkExecutorReservation(localExecutor, limit); err != nil {
		return localSlotStatus{}, nil, err
	}
	resultErr = withLockedLeaseRoots(ctx, localExecutor, func(roots []*os.Root) error {
		var err error
		status, release, err = reserveInTurn(ctx, roots, limit, ticket)
		return err
	})
	if resultErr != nil && release != nil {
		resultErr = errors.Join(resultErr, release())
		status, release = localSlotStatus{}, nil
	}
	return status, release, resultErr
}

// localTurnChoice records which lease suffix ("" when none) a queued ticket wins, how many waiters go before it, and
// how many queued short steps hold a long step back.
type localTurnChoice struct {
	leaseSuffix string
	ahead       int
	heldShort   int
}

// splitWaiting returns the request-ordered short and long waiting tickets.
func splitWaiting(waiting []string) (short, long []string) {
	for _, entry := range waiting {
		if isShortWaitTicket(entry) {
			short = append(short, entry)
		} else {
			long = append(long, entry)
		}
	}
	return short, long
}

// queuePosition is the number of tickets before target in queue, or the queue length when target is absent.
func queuePosition(queue []string, target string) int {
	if pos := slices.Index(queue, target); pos >= 0 {
		return pos
	}
	return len(queue)
}

// chooseLocalSlotTurn applies the local turn rule inside limit (engine-short-slot-within-limit-20261213): total
// occupancy (long plus short leases) never exceeds limit; queued short steps take the free slots first, oldest first;
// long steps share what the queued short steps leave, oldest first, and while any short step is queued long steps
// hold at most limit-1 slots, so the next freed slot goes to a short step.
func chooseLocalSlotTurn(waiting []string, ticket *localTicket, limit, longBusy, shortBusy int) localTurnChoice {
	shortQueue, longQueue := splitWaiting(waiting)
	free := max(0, limit-longBusy-shortBusy)
	if ticket.short {
		pos := queuePosition(shortQueue, ticket.name())
		return pickLocalTurn(pos < free, shortLeaseSuffix, pos, 0)
	}
	// Each queued short step keeps one free slot from the long steps, which also holds them under the limit while
	// any short step waits.
	pos := queuePosition(longQueue, ticket.name())
	room := free - len(shortQueue)
	return pickLocalTurn(pos < room, ordinaryLeaseSuffix, len(shortQueue)+pos, len(shortQueue))
}

// pickLocalTurn builds the choice: the lease suffix only when the ticket wins a slot.
func pickLocalTurn(wins bool, suffix string, ahead, heldShort int) localTurnChoice {
	if !wins {
		suffix = ""
	}
	return localTurnChoice{leaseSuffix: suffix, ahead: ahead, heldShort: heldShort}
}

// reserveInTurn reclaims stale tickets before counting every lease and the short-step leases across all roots.
func reserveInTurn(ctx context.Context, roots []*os.Root, limit int, ticket *localTicket) (localSlotStatus, func() error, error) {
	if len(roots) == 0 {
		return localSlotStatus{}, nil, fmt.Errorf("executor %s: no lease directory", localExecutor)
	}
	waiting, err := liveWaitTickets(ctx, roots)
	if err != nil {
		return localSlotStatus{}, nil, err
	}
	busy, err := countLeaseRoots(ctx, localExecutor, "", roots)
	if err != nil {
		return localSlotStatus{}, nil, err
	}
	shortBusy, err := countLeaseRootsWithSuffix(ctx, localExecutor, "", shortLeaseSuffix, roots, nil)
	if err != nil {
		return localSlotStatus{}, nil, err
	}
	choice := chooseLocalSlotTurn(waiting, ticket, limit, busy-shortBusy, shortBusy)
	status := localSlotStatus{busy: busy, ahead: choice.ahead, heldShort: choice.heldShort, short: ticket.short}
	if choice.leaseSuffix == "" {
		return status, nil, nil
	}
	_, release, err := createExecutorLeaseWithSuffix(ctx, localExecutor, roots[0], choice.leaseSuffix, currentSessionKey())
	if err != nil {
		return localSlotStatus{ahead: choice.ahead, short: ticket.short}, nil, err
	}
	return status, release, ctx.Err()
}

// liveWaitTickets merges request order across the locked roots, including tickets in a former primary root.
func liveWaitTickets(ctx context.Context, roots []*os.Root) ([]string, error) {
	var waiting []string
	for _, root := range roots {
		names, err := scanWaitTickets(ctx, root)
		if err != nil {
			return nil, err
		}
		waiting = append(waiting, names...)
	}
	slices.Sort(waiting)
	return waiting, nil
}

// scanWaitTickets requires a complete snapshot for FIFO. On overflow, a bounded reclamation pass can make room.
func scanWaitTickets(ctx context.Context, root *os.Root) ([]string, error) {
	for range 2 {
		entries, err := scanExecutorLeaseEntries(ctx, localExecutor, root)
		if err != nil {
			return nil, err
		}
		waiting, err := reclaimWaitTickets(ctx, root, entries)
		if err != nil || len(entries) <= maxExecutorLeaseDirEntries {
			return waiting, err
		}
	}
	return nil, executorLeaseCapError(localExecutor)
}

// reclaimWaitTickets removes unlocked waiting and parked tickets from one directory sample.
func reclaimWaitTickets(ctx context.Context, root *os.Root, entries []os.DirEntry) ([]string, error) {
	var waiting []string
	for i := 0; i < len(entries) && i <= maxExecutorLeaseDirEntries; i++ {
		entryName := entries[i].Name()
		if !strings.HasSuffix(entryName, waitTicketSuffix) && !strings.HasSuffix(entryName, heldTicketSuffix) {
			continue
		}
		held, err := probeExecutorLease(ctx, localExecutor, root, entryName)
		if err != nil {
			return nil, err
		}
		if held && strings.HasSuffix(entryName, waitTicketSuffix) {
			waiting = append(waiting, entryName)
		}
	}
	return waiting, nil
}
