// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package admission

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/strictjson"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	productReposEnv = "PRAETOR_ADMIT_PRODUCT_REPOS"
	maxProductRepos = 256
	maxProductBytes = 16 << 10
	originTimeout   = 8 * time.Second
	queuePlain      = "plain"
	queueCompletion = "completion"
	queuePrefix     = "pending-"
	queueSuffix     = ".json"
	maxQueueWaiters = 256
	maxQueueRecord  = 16 << 10
	maxQueueTokens  = 33
)

// pendingLocalWaiter is the on-disk record of an outer local admission.
type pendingLocalWaiter struct {
	PID       int       `json:"pid"`
	Identity  string    `json:"identity"`
	Created   time.Time `json:"created"`
	Class     string    `json:"class"`
	Label     string    `json:"label"`
	Directory string    `json:"directory"`
	// SessionHash lives in the record's sidecar (sessionSidecar), never in the JSON: released binaries decode
	// records strictly and would reject an extra field (Sourcery on PR 2105).
	SessionHash string             `json:"-"`
	Schedule    *localWaitSchedule `json:"schedule,omitempty"`

	invalidSchedule bool
}

// localWaitSchedule records monotonic order and expiry plus the waiter's own admission policy.
type localWaitSchedule struct {
	BootID string        `json:"boot_id,omitempty"`
	Order  time.Duration `json:"order"`
	Until  time.Duration `json:"until"`
	Limit  int           `json:"limit"`
	Policy
}

// localQueueTicket pins the directory of an immutable record until cleanup.
type localQueueTicket struct {
	name   string
	root   *os.Root
	record pendingLocalWaiter
}

// localQueueDirs resolves the two stores in lock order, independently of the lease directories.
func localQueueDirs(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	candidates, err := localRootCandidates(ctx, "praetor-admit-queue")
	if err != nil {
		return nil, err
	}
	return usableLocalRoots(candidates, os.Getuid(), "queue")
}

// withLockedLocalQueue locks every usable store so registrations and reservations share one order.
func withLockedLocalQueue(ctx context.Context, fn func([]*os.Root) error) error {
	resolve := func() ([]string, error) { return localQueueDirs(ctx) }
	return withLockedAdmissionRoots(ctx, "local admission queue", resolve, nil, fn)
}

// readLocalWorkingDirectory returns the kernel cwd. Tests can hold the read in flight.
var readLocalWorkingDirectory = syscall.Getwd

// joinLocalQueue classifies a request before registering it under the queue lock.
func (w Waiter) joinLocalQueue(ctx context.Context, label string, limit int) (localQueueTicket, error) {
	dir, err := queueWorkingDirectory(ctx, readLocalWorkingDirectory)
	if err != nil {
		return localQueueTicket{}, fmt.Errorf("local admission queue: working directory: %w", err)
	}
	class, err := localQueueClass(ctx, dir, w.LocalCompletion, w.Log)
	if err != nil {
		return localQueueTicket{}, err
	}
	return w.registerLocalWaiter(ctx, label, dir, class, limit)
}

// localQueueRegistration hands the worker's ticket to a caller whose deadline still allows it.
type localQueueRegistration struct {
	ticket localQueueTicket
	err    error
}

// registerLocalWaiter bounds the caller even when the filesystem stalls inside the transaction.
func (w Waiter) registerLocalWaiter(ctx context.Context, label, dir, class string, limit int) (localQueueTicket, error) {
	deadline, _ := ctx.Deadline()
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	ready := make(chan localQueueRegistration)
	accepted := make(chan bool, 1)
	go func() {
		ticket, err := w.registerQueueRecord(ctx, label, dir, class, limit, deadline)
		select {
		case ready <- localQueueRegistration{ticket, err}:
			if <-accepted {
				return
			}
		case <-ctx.Done():
		}
		// The caller left without taking the ticket. Removal can still use the pinned root.
		if err := ticket.close(ctx); err != nil {
			if ticket.root != nil {
				err = errors.Join(err, ticket.releaseRoot())
			}
			slog.Warn("local admission queue: abandoned registration cleanup failed", "error", err)
		}
	}()
	select {
	case result := <-ready:
		err := ctx.Err()
		accepted <- err == nil
		if err == nil {
			return result.ticket, result.err
		}
		return localQueueTicket{}, errors.Join(result.err, err)
	case <-ctx.Done():
		return localQueueTicket{}, ctx.Err()
	}
}

// registerQueueRecord builds the ticket and publishes it while all queue roots are locked.
func (w Waiter) registerQueueRecord(ctx context.Context, label, dir, class string, limit int, deadline time.Time) (localQueueTicket, error) {
	pid := os.Getpid()
	identity, err := localProcessIdentity(ctx, pid)
	if err != nil {
		return localQueueTicket{}, fmt.Errorf("local admission queue: identify waiter: %w", err)
	}
	bootID, err := localQueueBootID(ctx)
	if err != nil {
		return localQueueTicket{}, err
	}
	ticket := localQueueTicket{
		name: queuePrefix + strconv.Itoa(pid) + "-" + rand.Text() + queueSuffix,
		record: pendingLocalWaiter{PID: pid, Identity: identity, Label: cmp.Or(label, "unnamed"),
			Directory: dir, Class: class, SessionHash: currentSessionKey(),
			Schedule: &localWaitSchedule{BootID: bootID, Limit: limit, Policy: w.Policy}},
	}
	err = withLockedLocalQueue(ctx, func(roots []*os.Root) error {
		return ticket.registerLocked(ctx, roots, deadline)
	})
	return ticket, err
}

// registerLocked checks queue capacity and reserves a monotonic position before the wait deadline.
func (ticket *localQueueTicket) registerLocked(ctx context.Context, roots []*os.Root, deadline time.Time) error {
	sampledAt := time.Now()
	now, err := localQueueClock()
	if err != nil {
		return err
	}
	schedule := ticket.record.Schedule
	pending, err := readLocalQueues(ctx, roots, schedule.BootID, now)
	if err != nil {
		return err
	}
	if len(pending) >= maxQueueWaiters {
		return fmt.Errorf("local admission queue is full (%d waiters)", maxQueueWaiters)
	}
	ticket.record.Created = time.Now().UTC()
	schedule.Order = nextLocalQueueOrder(pending, now)
	schedule.Until = now + min(deadline.Sub(sampledAt), math.MaxInt64-now)
	if schedule.Until <= schedule.Order {
		return context.DeadlineExceeded
	}
	err = errors.Join(ticket.publish(ctx, roots[len(roots)-1]), ctx.Err())
	if err != nil && ticket.root != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), leaseIOTimeout)
		defer cancel()
		return errors.Join(err, ticket.removePublished(cleanup))
	}
	return err
}

// nextLocalQueueOrder breaks ties if two registrations read the same kernel tick.
func nextLocalQueueOrder(queue map[string]pendingLocalWaiter, now time.Duration) time.Duration {
	order := now
	for _, peer := range queue {
		if peer.Schedule != nil {
			order = max(order, peer.Schedule.Order+1)
		}
	}
	return order
}

// readLocalOrigin resolves a configured origin. Tests replace it with a controlled read.
var readLocalOrigin = util.ReadCheckoutOriginRemote

// localQueueClass promotes only a declared completion in a configured origin repository.
func localQueueClass(ctx context.Context, dir string, completion bool, log io.Writer) (string, error) {
	config := strings.TrimSpace(os.Getenv(productReposEnv))
	if !completion || config == "" {
		return queuePlain, nil
	}
	products, err := localProductRepos(config)
	if err != nil {
		return "", err
	}
	originCtx, cancel := context.WithTimeout(ctx, originTimeout)
	defer cancel()
	remote, err := readLocalOrigin(originCtx, dir)
	if errors.Is(err, util.ErrRepoIdentityUnresolved) {
		return queuePlain, nil
	}
	if errors.Join(err, originCtx.Err()) != nil {
		_, logErr := fmt.Fprintln(log, "local admission queue: origin read failed; using plain class")
		return queuePlain, logErr
	}
	for _, product := range products {
		if strings.EqualFold(product, remote.Path) {
			return queueCompletion, nil
		}
	}
	return queuePlain, nil
}

// localProductRepos validates the configured owner/name list before looking up origin.
func localProductRepos(config string) ([]string, error) {
	if len(config) > maxProductBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", productReposEnv, maxProductBytes)
	}
	entries := strings.SplitN(config, ",", maxProductRepos+1)
	if len(entries) > maxProductRepos {
		return nil, fmt.Errorf("%s exceeds %d repositories", productReposEnv, maxProductRepos)
	}
	for i, raw := range entries {
		entry := strings.TrimSpace(raw)
		owner, repo, ok := strings.Cut(entry, "/")
		if !ok || owner == "" || repo == "" || strings.Contains(repo, "/") {
			return nil, fmt.Errorf("%s requires owner/name entries, got %q", productReposEnv, entry)
		}
		entries[i] = entry
	}
	return entries, nil
}

// createLocalQueueSnapshot publishes a staged record. Tests can stall the write.
var createLocalQueueSnapshot = contextopt.CreateRootSnapshot

// publish creates a complete record and retains a pinned cleanup handle if it was published.
func (ticket *localQueueTicket) publish(ctx context.Context, root *os.Root) error {
	data, err := json.Marshal(ticket.record)
	if err != nil {
		return fmt.Errorf("local admission queue: encode %s: %w", ticket.name, err)
	}
	if len(data) > maxQueueRecord {
		return fmt.Errorf("local admission queue: %s exceeds %d bytes", ticket.name, maxQueueRecord)
	}
	pinned, err := root.OpenRoot(".")
	if err != nil {
		return fmt.Errorf("local admission queue: pin %s: %w", root.Name(), err)
	}
	if ticket.record.SessionHash != "" {
		// The sidecar is in place before the record appears; both land under the queue lock, so no scan sees a
		// half-written sidecar.
		if err := pinned.WriteFile(sessionSidecar(ticket.name), []byte(ticket.record.SessionHash), 0o600); err != nil {
			return fmt.Errorf("local admission queue: publish %s: %w", sessionSidecar(ticket.name),
				errors.Join(err, removeIfPresent(pinned, sessionSidecar(ticket.name)), pinned.Close()))
		}
	}
	created, err := createLocalQueueSnapshot(ctx, pinned, ticket.name, data, 0o600)
	if !created {
		return fmt.Errorf("local admission queue: publish %s: %w", ticket.name,
			errors.Join(cmp.Or(err, os.ErrExist), removeIfPresent(pinned, sessionSidecar(ticket.name)), pinned.Close()))
	}
	// A publish error can arrive after the link. Retain the handle for cleanup.
	ticket.root = pinned
	if err != nil {
		return fmt.Errorf("local admission queue: publish %s: %w", ticket.name, err)
	}
	return nil
}

// remove unlinks a pending record. Only its owner and the stale-record scan remove it.
func (ticket localQueueTicket) remove(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := ticket.root.Remove(ticket.name)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err = errors.Join(err, removeIfPresent(ticket.root, sessionSidecar(ticket.name))); err != nil {
		return fmt.Errorf("local admission queue: remove %s: %w", ticket.name, err)
	}
	return ctx.Err()
}

// close lets the directory lock retry within the cleanup budget after caller cancellation.
// If removal still fails, the ticket keeps its root and a later scan can reap the record at expiry.
func (ticket *localQueueTicket) close(ctx context.Context) error {
	if ticket.root == nil {
		return nil
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), leaseIOTimeout)
	defer cancel()
	return ticket.retire(cleanup)
}

// readLocalQueues merges all live records before assigning order or electing a head.
func readLocalQueues(ctx context.Context, roots []*os.Root, bootID string, now time.Duration) (map[string]pendingLocalWaiter, error) {
	queue := make(map[string]pendingLocalWaiter)
	for _, root := range roots {
		records, err := readLocalQueue(ctx, root, bootID, now)
		if err != nil {
			return nil, err
		}
		if len(queue)+len(records) > maxQueueWaiters {
			return nil, fmt.Errorf("local admission queue: more than %d waiters", maxQueueWaiters)
		}
		for name, record := range records {
			if _, duplicate := queue[name]; duplicate {
				return nil, fmt.Errorf("local admission queue: duplicate record %s", name)
			}
			queue[name] = record
		}
	}
	return queue, ctx.Err()
}

// readLocalQueue scans the bounded queue under its lock, reaping abandoned stages and expired owners.
func readLocalQueue(ctx context.Context, root *os.Root, bootID string, now time.Duration) (map[string]pendingLocalWaiter, error) {
	entries, err := readExecutorLeaseEntries(ctx, localExecutor, root)
	if err != nil {
		return nil, fmt.Errorf("local admission queue: %w", err)
	}
	queue := make(map[string]pendingLocalWaiter)
	if err := reapOrphanSidecars(root, entries); err != nil {
		return nil, fmt.Errorf("local admission queue: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, queuePrefix) || !strings.HasSuffix(name, queueSuffix) {
			continue
		}
		record, live, err := readLocalWaiter(ctx, localQueueTicket{name: name, root: root}, bootID, now)
		if err != nil {
			return nil, fmt.Errorf("local admission queue: %s: %w", filepath.Join(root.Name(), name), err)
		}
		if live {
			if len(queue) >= maxQueueWaiters {
				return nil, fmt.Errorf("local admission queue: %s makes more than %d waiters", name, maxQueueWaiters)
			}
			queue[name] = record
		}
	}
	return queue, ctx.Err()
}

// reapOrphanSidecars removes waiter sidecars whose record is gone, as a released binary that reaps a stale record
// leaves its sidecar behind. The scan holds the queue lock, under which every record and sidecar is published.
func reapOrphanSidecars(root *os.Root, entries []os.DirEntry) error {
	names := make(map[string]bool, len(entries))
	for i := 0; i < len(entries) && i < maxExecutorLeaseDirEntries; i++ {
		names[entries[i].Name()] = true
	}
	var errs []error
	for i := 0; i < len(entries) && i < maxExecutorLeaseDirEntries; i++ {
		name := entries[i].Name()
		if !strings.HasPrefix(name, queuePrefix) || !strings.HasSuffix(name, sessionSidecarSuffix) {
			continue
		}
		if !names[strings.TrimSuffix(name, sessionSidecarSuffix)+queueSuffix] {
			errs = append(errs, removeIfPresent(root, name))
		}
	}
	return errors.Join(errs...)
}

// readLocalWaiter checks ownership before decoding schedule and display fields.
func readLocalWaiter(ctx context.Context, ticket localQueueTicket, bootID string, now time.Duration) (pendingLocalWaiter, bool, error) {
	var empty pendingLocalWaiter
	data, err := contextopt.ReadRootSnapshot(ctx, ticket.root, ticket.name)
	if errors.Is(err, os.ErrNotExist) {
		return empty, false, nil
	}
	if err != nil {
		return empty, false, err
	}
	if len(data) > maxQueueRecord {
		return empty, false, fmt.Errorf("%w (%d bytes)", util.ErrFileTooLarge, maxQueueRecord)
	}
	owner, err := decodeLocalWaitOwner(data, ticket.name)
	if err != nil {
		return empty, false, err
	}
	live, err := owner.live(ctx, bootID)
	if err != nil {
		return empty, false, err
	}
	if !live {
		return empty, false, ticket.remove(ctx)
	}
	return readLiveWaiter(ctx, ticket, data, now)
}

// live checks boot identity and the current process start tick before any schedule can enter the order.
func (owner localWaitOwner) live(ctx context.Context, bootID string) (bool, error) {
	if owner.bootID != "" && owner.bootID != bootID {
		return false, nil
	}
	identity, err := localProcessIdentity(ctx, owner.pid)
	if processGone(err) {
		return false, nil
	}
	return identity == owner.identity, err
}

// readLiveWaiter keeps invalid live records in the count while excluding them from the order.
func readLiveWaiter(ctx context.Context, ticket localQueueTicket, data []byte, now time.Duration) (pendingLocalWaiter, bool, error) {
	var record pendingLocalWaiter
	opts := strictjson.Options{MaxBytes: maxQueueRecord, MaxDepth: 2, MaxTokens: maxQueueTokens, RejectNull: true}
	decoded := strictjson.Decode(data, &record, opts) == nil
	if !decoded || !record.validDetails() {
		return pendingLocalWaiter{invalidSchedule: true}, true, nil
	}
	sidecar, err := contextopt.ReadRootSnapshot(ctx, ticket.root, sessionSidecar(ticket.name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return record, false, err
	}
	if record.SessionHash = parseSessionSidecar(sidecar); len(sidecar) > 0 && record.SessionHash == "" {
		// A malformed key keeps the record counted but out of the order, as a malformed field does.
		return pendingLocalWaiter{invalidSchedule: true}, true, nil
	}
	switch schedule := record.Schedule; {
	case schedule == nil:
	case schedule.BootID == "":
		// Pre-boot-ID records have no comparable clock.
		record.Schedule = nil
	case !schedule.validAt(now):
		record.Schedule = nil
		record.invalidSchedule = true
	case schedule.Until <= now:
		return record, false, ticket.remove(ctx)
	}
	return record, true, nil
}

// localWaitOwner carries the only ticket fields needed to identify an abandoned record.
type localWaitOwner struct {
	pid      int
	identity string
	bootID   string
}

// decodeLocalWaitOwner validates identity independently of schedule and display field types.
func decodeLocalWaitOwner(data []byte, name string) (localWaitOwner, error) {
	var owner localWaitOwner
	fields, err := queueOwnerFields(data, "pid", "identity", "schedule")
	if err != nil {
		return owner, fmt.Errorf("malformed record: %w", err)
	}
	err = errors.Join(json.Unmarshal(fields["pid"], &owner.pid), json.Unmarshal(fields["identity"], &owner.identity))
	if err != nil || !owner.validIdentity(name) {
		return owner, errors.Join(errors.New("malformed record fields"), err)
	}
	// A malformed boot ID supplies no evidence for foreign-boot removal. The PID still can.
	if schedule, err := queueOwnerFields(fields["schedule"], "boot_id"); err == nil {
		if err := json.Unmarshal(schedule["boot_id"], &owner.bootID); err != nil {
			owner.bootID = ""
		}
	}
	return owner, nil
}

// queueOwnerFields projects selected keys from already size-checked JSON, leaving other values untyped.
func queueOwnerFields(data []byte, keys ...string) (map[string]jsontext.Value, error) {
	decoder := jsontext.NewDecoder(bytes.NewReader(data), jsontext.AllowDuplicateNames(true))
	start, err := decoder.ReadToken()
	if err != nil || start.Kind() != jsontext.KindBeginObject {
		return nil, errors.Join(errors.New("expected JSON object"), err)
	}
	fields := make(map[string]jsontext.Value, len(keys))
	for range len(data) {
		token, err := decoder.ReadToken()
		if err != nil {
			return nil, err
		}
		if token.Kind() == jsontext.KindEndObject {
			break
		}
		name := token.String()
		value, err := decoder.ReadValue()
		if err != nil {
			return nil, err
		}
		index := slices.IndexFunc(keys, func(key string) bool { return strings.EqualFold(name, key) })
		if index < 0 {
			continue
		}
		key := keys[index]
		if _, exists := fields[key]; exists {
			fields[key] = nil // Ambiguous ownership fields cannot support removal.
			continue
		}
		fields[key] = value.Clone()
	}
	if _, err := decoder.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, errors.Join(errors.New("expected one JSON object"), err)
	}
	return fields, nil
}

// validIdentity binds the filename and recorded start tick to the same positive PID.
func (owner localWaitOwner) validIdentity(name string) bool {
	pid := strconv.Itoa(owner.pid)
	recordedPID, tick, found := strings.Cut(owner.identity, " ")
	_, err := strconv.ParseUint(tick, 10, 64)
	return owner.pid > 0 && found && recordedPID == pid && err == nil &&
		strings.HasPrefix(name, queuePrefix+pid+"-")
}

// validDetails checks the display fields, session key hash and queue class.
func (record pendingLocalWaiter) validDetails() bool {
	return !record.Created.IsZero() && record.Label != "" && filepath.IsAbs(record.Directory) &&
		(record.Class == queuePlain || record.Class == queueCompletion) && validSessionKey(record.SessionHash)
}

// holdsSessionLease reports whether a waiter carries a session key that already holds a local lease.
func (record pendingLocalWaiter) holdsSessionLease(heldSessions map[string]bool) bool {
	return record.SessionHash != "" && heldSessions[record.SessionHash]
}

// validAt checks the registration tick, expiry and cap before a same-boot schedule can enter the order.
func (schedule *localWaitSchedule) validAt(now time.Duration) bool {
	return schedule.Order > 0 && schedule.Order <= now+maxQueueWaiters &&
		schedule.Until > schedule.Order && CheckLocalBuilderLimit(schedule.Limit) == nil
}

// queueRank summarizes a waiter's 1-based position, earliest entry time, skipped count and fair-share deferral.
type queueRank struct {
	position int
	earliest time.Time
	invalid  int
	yielded  bool
}

// localQueuePosition ranks scheduled waiters and describes schedules skipped from the order.
func localQueuePosition(queue map[string]pendingLocalWaiter, name string, heldSessions map[string]bool) (position int, oldest time.Duration, skipped string, yielded bool, err error) {
	current, ok := queue[name]
	if !ok || current.Schedule == nil {
		return 0, 0, "", false, fmt.Errorf("local admission queue: own record %s disappeared or has no valid schedule", name)
	}
	rank := rankQueuePeers(queue, current, name, heldSessions)
	if rank.invalid > 0 {
		skipped = fmt.Sprintf("; invalid schedules skipped (%d)", rank.invalid)
	}
	return rank.position, max(0, time.Since(rank.earliest)).Truncate(time.Second), skipped, rank.yielded, nil
}

// rankQueuePeers compares current against every live entry in queue under heldSessions.
func rankQueuePeers(queue map[string]pendingLocalWaiter, current pendingLocalWaiter, name string, heldSessions map[string]bool) queueRank {
	rank := queueRank{position: 1, earliest: current.Created}
	currentHeld := current.holdsSessionLease(heldSessions)
	for peerName, peer := range queue {
		if peer.invalidSchedule {
			rank.invalid++
			continue
		}
		if peer.Created.Before(rank.earliest) {
			rank.earliest = peer.Created
		}
		if peer.Schedule == nil {
			continue
		}
		rank.yielded = rank.yielded || (currentHeld && !peer.holdsSessionLease(heldSessions))
		if compareScheduledWaiters(peer, peerName, current, name, heldSessions) < 0 {
			rank.position++
		}
	}
	return rank
}

// compareScheduledWaiters places sessions holding no lease ahead of sessions holding a lease,
// then applies compareLocalWaiters within each tier.
func compareScheduledWaiters(a pendingLocalWaiter, aName string, b pendingLocalWaiter, bName string, heldSessions map[string]bool) int {
	aHeld, bHeld := a.holdsSessionLease(heldSessions), b.holdsSessionLease(heldSessions)
	if aHeld != bHeld {
		if aHeld {
			return 1
		}
		return -1
	}
	return compareLocalWaiters(a, aName, b, bName)
}

// compareLocalWaiters orders scheduled completions first, then by registration order, PID and filename.
func compareLocalWaiters(a pendingLocalWaiter, aName string, b pendingLocalWaiter, bName string) int {
	if a.Class != b.Class {
		if a.Class == queueCompletion {
			return -1
		}
		return 1
	}
	return cmp.Or(cmp.Compare(a.Schedule.Order, b.Schedule.Order), cmp.Compare(a.PID, b.PID), cmp.Compare(aName, bName))
}
