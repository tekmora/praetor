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
// goes only to the oldest waiting tickets, as many as there are free slots. A waiter whose own host check fails (its
// memory or swap bound) parks its ticket, keeping name and lock, so it holds no one up, and takes its place back by
// its request time once its check passes.

const (
	waitTicketSuffix = ".wait"
	heldTicketSuffix = ".hold"
)

// localTicket is one waiter's place in the local builder queue.
type localTicket struct {
	dir, base string
	parked    bool
	unlock    func() error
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

// joinLocalQueue places a waiting ticket for this process, named by now, in the first local lease root.
func joinLocalQueue(ctx context.Context, now time.Time) (*localTicket, error) {
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	var ticket *localTicket
	err := withLockedLeaseRoots(ctx, localExecutor, func(roots []*os.Root) error {
		if len(roots) == 0 {
			return fmt.Errorf("executor %s: no lease directory", localExecutor)
		}
		var err error
		ticket, err = createWaitTicket(roots[0], now)
		return err
	})
	if err != nil && ticket != nil {
		return nil, errors.Join(err, ticket.leave())
	}
	return ticket, err
}

// createWaitTicket creates and locks a ticket file named <request time in ns>-<pid>-<random>.wait.
func createWaitTicket(root *os.Root, now time.Time) (*localTicket, error) {
	var token [4]byte
	if _, err := rand.Read(token[:]); err != nil {
		return nil, fmt.Errorf("executor %s: queue ticket: %w", localExecutor, err)
	}
	base := fmt.Sprintf("%020d-%d-%s", now.UnixNano(), os.Getpid(), hex.EncodeToString(token[:]))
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
	return &localTicket{dir: root.Name(), base: base, unlock: release}, nil
}

// admitLocalInTurn reserves a local builder slot for the waiter holding ticket when a slot is free and no older
// waiting ticket is owed it. It returns the live builder count, the number of waiting tickets ahead of this one and,
// on success, the lease release; a nil release means the slot is busy or owed to an earlier waiter.
func admitLocalInTurn(ctx context.Context, limit int, ticket *localTicket) (count, ahead int, release func() error, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	if err := checkExecutorReservation(localExecutor, limit); err != nil {
		return 0, 0, nil, err
	}
	resultErr = withLockedLeaseRoots(ctx, localExecutor, func(roots []*os.Root) error {
		var err error
		count, ahead, release, err = reserveInTurn(ctx, roots, limit, ticket)
		return err
	})
	if resultErr != nil && release != nil {
		resultErr = errors.Join(resultErr, release())
		count, release = 0, nil
	}
	return count, ahead, release, resultErr
}

// reserveInTurn reclaims stale tickets before the capped lease count, even when all slots are busy.
func reserveInTurn(ctx context.Context, roots []*os.Root, limit int, ticket *localTicket) (int, int, func() error, error) {
	if len(roots) == 0 {
		return 0, 0, nil, fmt.Errorf("executor %s: no lease directory", localExecutor)
	}
	waiting, err := liveWaitTickets(ctx, roots)
	if err != nil {
		return 0, 0, nil, err
	}
	count, err := countLeaseRoots(ctx, localExecutor, "", roots)
	if err != nil || count >= limit {
		return count, 0, nil, err
	}
	ahead := slices.Index(waiting, ticket.name())
	if ahead < 0 {
		ahead = len(waiting)
	}
	if ahead >= limit-count {
		return count, ahead, nil, nil
	}
	_, release, err := createExecutorLease(ctx, localExecutor, roots[0], currentSessionKey())
	if err != nil {
		return 0, ahead, nil, err
	}
	return count + 1, ahead, release, ctx.Err()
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
