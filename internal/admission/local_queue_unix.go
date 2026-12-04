// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package admission

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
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
	maxQueueTokens  = 31
)

// pendingLocalWaiter is the on-disk record of an outer local admission.
type pendingLocalWaiter struct {
	PID       int                `json:"pid"`
	Identity  string             `json:"identity"`
	Created   time.Time          `json:"created"`
	Class     string             `json:"class"`
	Label     string             `json:"label"`
	Directory string             `json:"directory"`
	Schedule  *localWaitSchedule `json:"schedule,omitempty"`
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

// joinLocalQueue reaps stale requests and atomically publishes a new request under the lease locks.
func (w Waiter) joinLocalQueue(ctx context.Context, label string, limit int) (localQueueTicket, error) {
	dir, err := queueWorkingDirectory(ctx, syscall.Getwd)
	if err != nil {
		return localQueueTicket{}, fmt.Errorf("local admission queue: working directory: %w", err)
	}
	class, err := localQueueClass(ctx, dir, w.LocalCompletion, w.Log)
	if err != nil {
		return localQueueTicket{}, err
	}
	return w.registerLocalWaiter(ctx, label, dir, class, limit)
}

// registerLocalWaiter reserves queue space and stamps order while all current roots are locked.
func (w Waiter) registerLocalWaiter(ctx context.Context, label, dir, class string, limit int) (localQueueTicket, error) {
	deadline, _ := ctx.Deadline()
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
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
			Directory: dir, Class: class, Schedule: &localWaitSchedule{BootID: bootID, Limit: limit, Policy: w.Policy}},
	}
	err = withLockedLeaseRoots(ctx, localExecutor, func(roots []*os.Root) error {
		sampledAt := time.Now()
		now, err := localQueueClock()
		if err != nil {
			return err
		}
		pending, err := readLocalQueue(ctx, roots, bootID, now)
		if err != nil {
			return err
		}
		ticket.record.Created = time.Now().UTC()
		ticket.record.Schedule.Order = nextLocalQueueOrder(pending, now)
		ticket.record.Schedule.Until = now + min(deadline.Sub(sampledAt), math.MaxInt64-now)
		if ticket.record.Schedule.Until <= ticket.record.Schedule.Order {
			return context.DeadlineExceeded
		}
		return ticket.enqueue(ctx, roots[0], pending)
	})
	return ticket, err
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
var readLocalOrigin = util.ReadOriginRemote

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

// enqueue checks capacity before publishing a new or relocated ticket.
func (ticket *localQueueTicket) enqueue(ctx context.Context, root *os.Root, queue map[string]pendingLocalWaiter) error {
	if len(queue) >= maxQueueWaiters {
		return fmt.Errorf("local admission queue is full (%d waiters)", maxQueueWaiters)
	}
	if _, exists := queue[ticket.name]; exists {
		return fmt.Errorf("local admission queue: pending record %s already exists", ticket.name)
	}
	return ticket.publish(ctx, root)
}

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
	created, err := contextopt.CreateRootSnapshot(ctx, pinned, ticket.name, data, 0o600)
	if !created {
		return fmt.Errorf("local admission queue: publish %s: %w", ticket.name, errors.Join(cmp.Or(err, os.ErrExist), pinned.Close()))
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
		return nil
	}
	if err != nil {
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

// readLocalQueue reads and reaps pending requests across all currently usable lease roots.
func readLocalQueue(ctx context.Context, roots []*os.Root, bootID string, now time.Duration) (map[string]pendingLocalWaiter, error) {
	queue := make(map[string]pendingLocalWaiter)
	for _, root := range roots {
		if err := collectLocalWaiters(ctx, root, queue, bootID, now); err != nil {
			return nil, err
		}
	}
	return queue, ctx.Err()
}

// collectLocalWaiters walks the bounded directory listing under its lease lock.
func collectLocalWaiters(ctx context.Context, root *os.Root, queue map[string]pendingLocalWaiter, bootID string, now time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	entries, err := readExecutorLeaseEntries(localExecutor, root)
	if err != nil {
		return fmt.Errorf("local admission queue: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, queuePrefix) || !strings.HasSuffix(name, queueSuffix) {
			continue
		}
		record, live, err := readLocalWaiter(ctx, localQueueTicket{name: name, root: root}, bootID, now)
		if err != nil {
			return fmt.Errorf("local admission queue: %s: %w", filepath.Join(root.Name(), name), err)
		}
		if live {
			if _, duplicate := queue[name]; duplicate || len(queue) >= maxQueueWaiters {
				return fmt.Errorf("local admission queue: duplicate %s or more than %d waiters", name, maxQueueWaiters)
			}
			queue[name] = record
		}
	}
	return nil
}

// readLocalWaiter distinguishes a stale process from an unreadable or malformed live record.
func readLocalWaiter(ctx context.Context, ticket localQueueTicket, bootID string, now time.Duration) (pendingLocalWaiter, bool, error) {
	record, err := loadLocalWaiterRecord(ctx, ticket)
	if errors.Is(err, os.ErrNotExist) {
		return record, false, nil
	}
	if err != nil {
		return record, false, err
	}
	if record.Schedule != nil && record.Schedule.BootID == "" {
		// Pre-boot-ID records have no comparable clock.
		record.Schedule = nil
	}
	expired, err := record.Schedule.expired(bootID, now)
	if err != nil {
		return record, false, err
	}
	if expired {
		return record, false, ticket.remove(ctx)
	}
	return readLiveWaiter(ctx, ticket, record)
}

// readLiveWaiter verifies the process before trusting display fields from its record.
func readLiveWaiter(ctx context.Context, ticket localQueueTicket, record pendingLocalWaiter) (pendingLocalWaiter, bool, error) {
	identity, err := localProcessIdentity(ctx, record.PID)
	if processGone(err) || (err == nil && identity != record.Identity) {
		return record, false, ticket.remove(ctx)
	}
	if err != nil {
		return record, false, err
	}
	if !record.validDetails() {
		return record, false, errors.New("malformed record fields")
	}
	return record, true, nil
}

// loadLocalWaiterRecord decodes the snapshot and verifies its filename and process identity agree.
func loadLocalWaiterRecord(ctx context.Context, ticket localQueueTicket) (pendingLocalWaiter, error) {
	var record pendingLocalWaiter
	data, err := contextopt.ReadRootSnapshot(ctx, ticket.root, ticket.name)
	if err != nil {
		return record, err
	}
	if len(data) > maxQueueRecord {
		return record, fmt.Errorf("%w (%d bytes)", util.ErrFileTooLarge, maxQueueRecord)
	}
	opts := strictjson.Options{MaxBytes: maxQueueRecord, MaxDepth: 2, MaxTokens: maxQueueTokens, RejectNull: true}
	if err := strictjson.Decode(data, &record, opts); err != nil {
		return record, fmt.Errorf("malformed record: %w", err)
	}
	if !record.validIdentity(ticket.name) {
		return record, errors.New("malformed record fields")
	}
	return record, nil
}

// validIdentity binds the filename and recorded start tick to the same positive PID.
func (record pendingLocalWaiter) validIdentity(name string) bool {
	pid := strconv.Itoa(record.PID)
	owner, tick, found := strings.Cut(record.Identity, " ")
	_, err := strconv.ParseUint(tick, 10, 64)
	return record.PID > 0 && found && owner == pid && err == nil &&
		strings.HasPrefix(name, queuePrefix+pid+"-")
}

// validDetails checks the display fields and the queue class.
func (record pendingLocalWaiter) validDetails() bool {
	return !record.Created.IsZero() && record.Label != "" && filepath.IsAbs(record.Directory) &&
		(record.Class == queuePlain || record.Class == queueCompletion)
}

// expired treats foreign boot IDs as stale before checking monotonic timestamps.
func (schedule *localWaitSchedule) expired(bootID string, now time.Duration) (bool, error) {
	if schedule == nil {
		return false, nil
	}
	if schedule.BootID != bootID {
		return true, nil
	}
	if schedule.Order <= 0 || schedule.Order > now+maxQueueWaiters ||
		schedule.Until <= schedule.Order || CheckLocalBuilderLimit(schedule.Limit) != nil {
		return false, errors.New("malformed record fields")
	}
	return schedule.Until <= now, nil
}

// localQueuePosition counts requests with priority over the specified ticket and finds the longest wait.
func localQueuePosition(queue map[string]pendingLocalWaiter, name string, eligible func(pendingLocalWaiter) bool) (position int, oldest time.Duration, err error) {
	current, ok := queue[name]
	if !ok {
		return 0, 0, fmt.Errorf("local admission queue: own record %s disappeared", name)
	}
	position = 1
	earliest := current.Created
	for peerName, peer := range queue {
		if compareLocalWaiters(peer, peerName, current, name) < 0 && eligible(peer) {
			position++
		}
		if peer.Created.Before(earliest) {
			earliest = peer.Created
		}
	}
	return position, max(0, time.Since(earliest)).Truncate(time.Second), nil
}

// compareLocalWaiters orders completions first, then monotonic registration order.
func compareLocalWaiters(a pendingLocalWaiter, aName string, b pendingLocalWaiter, bName string) int {
	if a.Class != b.Class {
		if a.Class == queueCompletion {
			return -1
		}
		return 1
	}
	return cmp.Or(compareSchedule(a, b), cmp.Compare(a.PID, b.PID), cmp.Compare(aName, bName))
}

// compareSchedule orders scheduled tickets by kernel tick and legacy tickets by wall time.
func compareSchedule(a, b pendingLocalWaiter) int {
	switch {
	case a.Schedule == nil && b.Schedule == nil:
		return a.Created.Compare(b.Created)
	case a.Schedule == nil:
		return 1
	case b.Schedule == nil:
		return -1
	default:
		return cmp.Compare(a.Schedule.Order, b.Schedule.Order)
	}
}
