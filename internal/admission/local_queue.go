// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package admission

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// The local builder queue (order engine-admit-fifo-20261210): a free builder slot went to whichever waiter polled first,
// so a waiter that had waited an hour was refused while steps that asked later started. Each waiter now holds a ticket
// in the first local lease root for its whole wait: a file named by its request time (so name order is queue order),
// locked by the waiting process (a dead waiter's ticket is found unlocked and removed, like a stale lease). A free slot
// goes to the first waiting ticket in rank order (rankWaitTickets) that can take it (mayStart). A waiter whose own host check fails (its
// memory or swap bound) parks its ticket, keeping name and lock, so it holds no one up, and takes its place back by
// its request time once its check passes. A ticket also names its waiter's own builder limit (--max-local-builders): while
// that many builders run, the waiter can take no slot.
//
// Fair share (PR 2105): a ticket names its session's hashed key (session_key.go) and a granted lease keeps the key in a
// sidecar, so the queue ranks in two tiers before request time: tickets of sessions that hold no local lease first,
// every other ticket second. A ticket without a session key ranks in the first tier, as no lease can name its session.
// One session with many steps no longer takes every builder while other sessions wait.
//
// Landing first (order engine-admit-pushes-before-builds-20261225): the ticket of a step that pushes or lands a change
// (LandingStep) says so and ranks before every other ticket, whatever its session holds; among each other landing tickets
// rank as above. An earlier release reads such a name as any other ticket.
//
// Aging (order engine-admit-queue-aging-20261229): while pushes kept coming, a build waited without end. A ticket that has
// waited landingLead therefore ranks with the landing ones, in request order. Only a ticket that says so in its name ages:
// the waiter of an earlier release does not know the rule, so it would leave the slot to a push that leaves it to the waiter.

const (
	waitTicketSuffix = ".wait"
	heldTicketSuffix = ".hold"
)

// localTicket is one waiter's place in the local builder queue.
type localTicket struct {
	dir, base string
	session   string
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

// joinLocalQueue places a waiting ticket for this process, named by now, its builder limit and whether it lands a change, in
// the first local lease root.
func joinLocalQueue(ctx context.Context, now time.Time, limit int, landing bool) (*localTicket, error) {
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	var ticket *localTicket
	err := withLockedLeaseRoots(ctx, localExecutor, func(roots []*os.Root) error {
		if len(roots) == 0 {
			return fmt.Errorf("executor %s: no lease directory", localExecutor)
		}
		var err error
		ticket, err = createWaitTicket(roots[0], now, limit, currentSessionKey(), landing)
		return err
	})
	if err != nil && ticket != nil {
		return nil, errors.Join(err, ticket.leave())
	}
	return ticket, err
}

// createWaitTicket creates and locks a ticket file named <request time in ns>-<pid>-<random>-<limit>-<session>.wait, where
// <limit> is ticketLimitPrefix and the waiter's builder limit, and <session> is ticketSessionPrefix and the hashed session
// key, or unkeyedTicketSession; landingTicket stands before the limit of a landing step, agingTicket before that of any other.
// The request time still leads, so name order stays request order.
func createWaitTicket(root *os.Root, now time.Time, limit int, session string, landing bool) (*localTicket, error) {
	if !validSessionKey(session) {
		return nil, fmt.Errorf("executor %s: queue ticket: malformed session key", localExecutor)
	}
	var token [4]byte
	if _, err := rand.Read(token[:]); err != nil {
		return nil, fmt.Errorf("executor %s: queue ticket: %w", localExecutor, err)
	}
	segment := unkeyedTicketSession
	if session != "" {
		segment = ticketSessionPrefix + session
	}
	kind := agingTicket
	if landing {
		kind = landingTicket
	}
	base := fmt.Sprintf("%020d-%d-%s-%s-%s%d-%s", now.UnixNano(), os.Getpid(), hex.EncodeToString(token[:]), kind, ticketLimitPrefix, limit, segment)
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
	return &localTicket{dir: root.Name(), base: base, session: session, unlock: release}, nil
}

const (
	// ticketSessionPrefix leads the last name segment of a ticket that carries a session key.
	ticketSessionPrefix = "s"
	// unkeyedTicketSession is the last name segment of a ticket without a session key.
	unkeyedTicketSession = "u"
	// ticketLimitPrefix leads the name segment before it, which carries the waiter's builder limit.
	ticketLimitPrefix = "b"
	// landingTicket is the name segment before that one in a ticket of a step that pushes or lands a change. The random
	// segment, which stands there otherwise, has eight digits.
	landingTicket = "land"
	// agingTicket stands in the same place in the ticket of any other step whose waiter ranks by ticketAged.
	agingTicket = "age"
)

// landingLead is how long landing steps go before a step that lands nothing. On 2026-12-29 such steps waited up to 1 h 54 min
// and pushes up to 1 h 5 min for four slots.
const landingLead = 30 * time.Minute

// localQueueNow is the clock that ages tickets; tests with small request times replace it.
var localQueueNow = time.Now

// ticketKind returns landingTicket or agingTicket, or another text for a ticket of a release that wrote neither.
func ticketKind(name string) string {
	segments := strings.Split(name, "-")
	if len(segments) <= 3 {
		return ""
	}
	return segments[len(segments)-3]
}

// ticketLands reports whether a ticket belongs to a step that pushes or lands a change.
func ticketLands(name string) bool {
	return ticketKind(name) == landingTicket
}

// ticketAged reports whether a ticket that lands nothing has waited landingLead at now. A request time that cannot be read, or
// one ahead of now, has not.
func ticketAged(name string, now time.Time) bool {
	request, _, _ := strings.Cut(name, "-")
	at, err := strconv.ParseInt(request, 10, 64)
	return err == nil && ticketKind(name) == agingTicket && now.Sub(time.Unix(0, at)) >= landingLead
}

// ticketLimit returns the builder limit a ticket name carries, or 0 for a ticket of a release that wrote none. Such a name
// has the random token in that place: eight hex digits, which a b and seven decimal digits can be, but no limit is that high.
func ticketLimit(name string) int {
	segments := strings.Split(name, "-")
	if len(segments) < 2 {
		return 0
	}
	digits, ok := strings.CutPrefix(segments[len(segments)-2], ticketLimitPrefix)
	limit, err := strconv.Atoi(digits)
	if !ok || err != nil || limit < 1 || limit > maxExecutorLeaseFiles || strconv.Itoa(limit) != digits {
		return 0
	}
	return limit
}

// ticketLimits returns the builder limit of each ticket (ticketLimit).
func ticketLimits(names []string) []int {
	limits := make([]int, len(names))
	for i, name := range names {
		limits[i] = ticketLimit(name)
	}
	return limits
}

// turnsInOrder returns the places in limits, the builder limits of waiting tickets in queue order, that start while count
// builders run when each of them takes its turn in that order. A ticket whose own limit is reached by then has no turn. One
// slot is held beyond that: a ticket with top, the highest limit of all that wait, leaves the last slot below its limit to a
// ticket before it that is one builder away from its own turn. That slot stays empty until the next builder ends, or a steady
// line of tickets with the highest limit would keep the count above the other's for good. A limit of 0 is the ticket of an
// earlier release, which names none and has a turn in any case, as that release counted it.
func turnsInOrder(limits []int, count, top int) []int {
	var turns, reached []int
	for place, own := range limits {
		running := count + len(turns)
		switch {
		case own > 0 && own <= running:
			reached = append(reached, own)
		case own == top && own == running+1 && slices.Contains(reached, running):
		default:
			turns = append(turns, place)
		}
	}
	return turns
}

// mayStart reports whether the ticket at place may start now, before the ones ahead of it: it has a turn when each takes its
// own in queue order, and each of those ahead keeps its turn when one more builder runs. limits holds every waiting ticket.
func mayStart(limits []int, place, count int) bool {
	top := slices.Max(limits)
	now, then := turnsInOrder(limits[:place+1], count, top), turnsInOrder(limits[:place], count+1, top)
	if !slices.Contains(now, place) {
		return false
	}
	return !slices.ContainsFunc(now[:len(now)-1], func(ahead int) bool { return !slices.Contains(then, ahead) })
}

// ticketSession returns the session key a ticket name carries, or "" for an unkeyed ticket and for a ticket of a
// release that wrote no session segment (its last segment is the random token).
func ticketSession(name string) string {
	base := strings.TrimSuffix(strings.TrimSuffix(name, waitTicketSuffix), heldTicketSuffix)
	last := base[strings.LastIndexByte(base, '-')+1:]
	key, ok := strings.CutPrefix(last, ticketSessionPrefix)
	if !ok || key == "" || !validSessionKey(key) {
		return ""
	}
	return key
}

// rankWaitTickets orders waiting tickets: those of landing steps and those that aged first, and within both groups in the two fair-share tiers,
// each in request (name) order: tickets whose session holds no local lease first, then tickets of sessions in held.
func rankWaitTickets(waiting []string, held map[string]bool, now time.Time) []string {
	slices.SortStableFunc(waiting, func(a, b string) int {
		return cmp.Or(cmp.Compare(ticketTier(a, held, now), ticketTier(b, held, now)), strings.Compare(a, b))
	})
	return waiting
}

// ticketTier is 1 when the ticket's session holds a local lease, else 0, and 2 more for a step that lands nothing and has not aged.
func ticketTier(name string, held map[string]bool, now time.Time) int {
	tier := 0
	if key := ticketSession(name); key != "" && held[key] {
		tier = 1
	}
	if !ticketLands(name) && !ticketAged(name, now) {
		tier += 2
	}
	return tier
}

// admitLocalInTurn reserves a local builder slot for the waiter holding ticket when a slot is free and no older
// waiting ticket that could take it is owed it (mayStart). It returns the live builder count, the number of waiting tickets
// ahead of this one and, on success, the lease release; a nil release means the slot is busy or owed to an earlier waiter.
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
	snapshot, err := scanLocalLeaseRoots(ctx, roots)
	count := snapshot.count
	if err != nil || count >= limit {
		return count, 0, nil, err
	}
	place := slices.Index(rankWaitTickets(waiting, snapshot.sessions, localQueueNow()), ticket.name())
	if place < 0 {
		place, waiting = len(waiting), append(waiting, ticket.name())
	}
	limits := ticketLimits(waiting)
	limits[place] = limit
	if !mayStart(limits, place, count) {
		return count, place, nil, nil
	}
	_, release, err := createExecutorLease(ctx, localExecutor, roots[0], ticket.session)
	if err != nil {
		return 0, place, nil, err
	}
	return count + 1, place, release, ctx.Err()
}

// ReadLocalQueue reads the running local builders and the waiting steps, in the order in which a free slot asks them. It takes no place in
// the queue. As each poll of a waiting step does, it removes the tickets and leases of processes that have ended. Steps of the light lane hold
// no ticket and are not in it.
func ReadLocalQueue(ctx context.Context) (LocalQueue, error) {
	var queue LocalQueue
	if err := CheckLocalPlatform(); err != nil {
		return queue, err
	}
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	err := withLockedLeaseRoots(ctx, localExecutor, func(roots []*os.Root) error {
		tickets, err := liveTickets(ctx, roots)
		if err != nil {
			return err
		}
		running, err := scanLocalLeaseRoots(ctx, roots)
		if err != nil {
			return err
		}
		now := localQueueNow()
		queue = LocalQueue{Builders: running.count}
		for _, name := range rankWaitTickets(tickets, running.sessions, now) {
			queue.Waiting = append(queue.Waiting, queuedStep(name, now))
		}
		return nil
	})
	return queue, err
}

// queuedStep reads a ticket name. A part that cannot be read is zero.
func queuedStep(name string, now time.Time) QueuedStep {
	segments := strings.Split(name, "-")
	step := QueuedStep{Limit: ticketLimit(name), Lands: ticketLands(name), Parked: strings.HasSuffix(name, heldTicketSuffix)}
	if at, err := strconv.ParseInt(segments[0], 10, 64); err == nil {
		step.Waited = max(now.Sub(time.Unix(0, at)), 0)
	}
	if len(segments) > 1 {
		if pid, err := strconv.Atoi(segments[1]); err == nil {
			step.PID = pid
		}
	}
	return step
}

// liveWaitTickets lists the waiting tickets that are not parked, in request order.
func liveWaitTickets(ctx context.Context, roots []*os.Root) ([]string, error) {
	tickets, err := liveTickets(ctx, roots)
	return slices.DeleteFunc(tickets, func(name string) bool { return !strings.HasSuffix(name, waitTicketSuffix) }), err
}

// liveTickets merges request order across the locked roots, including tickets in a former primary root.
func liveTickets(ctx context.Context, roots []*os.Root) ([]string, error) {
	var tickets []string
	for _, root := range roots {
		names, err := scanWaitTickets(ctx, root)
		if err != nil {
			return nil, err
		}
		tickets = append(tickets, names...)
	}
	slices.Sort(tickets)
	return tickets, nil
}

// scanWaitTickets requires a complete snapshot for FIFO. On overflow, a bounded reclamation pass can make room.
func scanWaitTickets(ctx context.Context, root *os.Root) ([]string, error) {
	for range 2 {
		entries, err := scanExecutorLeaseEntries(ctx, localExecutor, root)
		if err != nil {
			return nil, err
		}
		tickets, err := reclaimWaitTickets(ctx, root, entries)
		if err != nil || len(entries) <= maxExecutorLeaseDirEntries {
			return tickets, err
		}
	}
	return nil, executorLeaseCapError(localExecutor)
}

// reclaimWaitTickets removes unlocked waiting and parked tickets from one directory sample and returns the others.
func reclaimWaitTickets(ctx context.Context, root *os.Root, entries []os.DirEntry) ([]string, error) {
	var live []string
	for i := 0; i < len(entries) && i <= maxExecutorLeaseDirEntries; i++ {
		entryName := entries[i].Name()
		if !strings.HasSuffix(entryName, waitTicketSuffix) && !strings.HasSuffix(entryName, heldTicketSuffix) {
			continue
		}
		held, err := probeExecutorLease(ctx, localExecutor, root, entryName)
		if err != nil {
			return nil, err
		}
		if held {
			live = append(live, entryName)
		}
	}
	return live, nil
}
