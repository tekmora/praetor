// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package admission

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/strictjson"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	productReposEnv = "PRAETOR_ADMIT_PRODUCT_REPOS"
	queuePlain      = "plain"
	queueCompletion = "completion"
	queuePrefix     = "pending-"
	queueSuffix     = ".json"
	maxQueueWaiters = 256
	maxQueueRecord  = 16 << 10
)

// pendingLocalWaiter is the on-disk record of an outer local admission.
type pendingLocalWaiter struct {
	PID       int       `json:"pid"`
	Identity  string    `json:"identity"`
	Created   time.Time `json:"created"`
	Class     string    `json:"class"`
	Label     string    `json:"label"`
	Directory string    `json:"directory"`
}

// localQueueTicket pins the directory of an immutable record until cleanup.
type localQueueTicket struct {
	name string
	root *os.Root
}

// joinLocalQueue reaps stale requests and atomically publishes a new request under the lease locks.
func joinLocalQueue(ctx context.Context, label string, completion bool) (localQueueTicket, error) {
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	record, err := newPendingLocalWaiter(ctx, label, completion)
	if err != nil {
		return localQueueTicket{}, err
	}
	ticket := localQueueTicket{name: queuePrefix + strconv.Itoa(record.PID) + "-" + rand.Text() + queueSuffix}
	err = withLockedLeaseRoots(ctx, localExecutor, func(roots []*os.Root) error {
		pending, err := readLocalQueue(ctx, roots)
		if err != nil {
			return err
		}
		if len(pending) >= maxQueueWaiters {
			return fmt.Errorf("local admission queue is full (%d waiters)", maxQueueWaiters)
		}
		if _, exists := pending[ticket.name]; exists {
			return fmt.Errorf("local admission queue: pending record %s already exists", ticket.name)
		}
		return ticket.publish(ctx, roots[0], record)
	})
	return ticket, err
}

// newPendingLocalWaiter records the entrant before it starts polling host thresholds.
func newPendingLocalWaiter(ctx context.Context, label string, completion bool) (pendingLocalWaiter, error) {
	record := pendingLocalWaiter{PID: os.Getpid(), Created: time.Now().UTC(), Label: cmp.Or(label, "unnamed")}
	var err error
	if record.Identity, err = localProcessIdentity(ctx, record.PID); err != nil {
		return record, fmt.Errorf("local admission queue: identify waiter: %w", err)
	}
	if record.Directory, err = os.Getwd(); err != nil {
		return record, fmt.Errorf("local admission queue: working directory: %w", err)
	}
	record.Class, err = localQueueClass(ctx, record.Directory, completion)
	return record, errors.Join(err, ctx.Err())
}

// localQueueClass promotes only a declared completion in a configured origin repository.
func localQueueClass(ctx context.Context, dir string, completion bool) (string, error) {
	config := strings.TrimSpace(os.Getenv(productReposEnv))
	if !completion || config == "" {
		return queuePlain, nil
	}
	products, err := localProductRepos(config)
	if err != nil {
		return "", err
	}
	remote, err := util.ReadOriginRemote(ctx, dir)
	if errors.Is(err, util.ErrRepoIdentityUnresolved) {
		return queuePlain, nil
	}
	if err != nil {
		return "", fmt.Errorf("local admission queue: classify completion: %w", err)
	}
	if _, ok := products[remote.Path]; ok {
		return queueCompletion, nil
	}
	return queuePlain, nil
}

// localProductRepos validates the configured owner/name list before looking up origin.
func localProductRepos(config string) (map[string]struct{}, error) {
	if len(config) > maxQueueRecord {
		return nil, fmt.Errorf("%s exceeds %d bytes", productReposEnv, maxQueueRecord)
	}
	entries := strings.SplitN(config, ",", maxQueueWaiters+1)
	if len(entries) > maxQueueWaiters {
		return nil, fmt.Errorf("%s exceeds %d repositories", productReposEnv, maxQueueWaiters)
	}
	products := make(map[string]struct{}, len(entries))
	for i := 0; i < len(entries) && i < maxQueueWaiters; i++ {
		entry := strings.TrimSpace(entries[i])
		owner, repo, ok := strings.Cut(entry, "/")
		if !ok || owner == "" || repo == "" || strings.Contains(repo, "/") {
			return nil, fmt.Errorf("%s requires owner/name entries, got %q", productReposEnv, entry)
		}
		products[entry] = struct{}{}
	}
	return products, nil
}

// publish creates a complete record and retains a pinned cleanup handle if it was published.
func (ticket *localQueueTicket) publish(ctx context.Context, root *os.Root, record pendingLocalWaiter) error {
	data, err := json.Marshal(record)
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
	if !created && err == nil {
		return fmt.Errorf("local admission queue: publish %s: %w", ticket.name, errors.Join(os.ErrExist, pinned.Close()))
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

// close drops the record even after the caller cancelled, without waiting behind a lease lock.
func (ticket localQueueTicket) close(ctx context.Context) error {
	if ticket.root == nil {
		return nil
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), leaseIOTimeout)
	defer cancel()
	return errors.Join(ticket.remove(cleanup), ticket.root.Close())
}

// readLocalQueue reads and reaps pending requests across all currently usable lease roots.
func readLocalQueue(ctx context.Context, roots []*os.Root) (map[string]pendingLocalWaiter, error) {
	queue := make(map[string]pendingLocalWaiter)
	for _, root := range roots {
		if err := collectLocalWaiters(ctx, root, queue); err != nil {
			return nil, err
		}
	}
	return queue, ctx.Err()
}

// collectLocalWaiters walks the bounded directory listing under its lease lock.
func collectLocalWaiters(ctx context.Context, root *os.Root, queue map[string]pendingLocalWaiter) error {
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
		record, live, err := readLocalWaiter(ctx, localQueueTicket{name: name, root: root})
		if err != nil {
			return fmt.Errorf("local admission queue: %s: %w", name, err)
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
func readLocalWaiter(ctx context.Context, ticket localQueueTicket) (pendingLocalWaiter, bool, error) {
	var record pendingLocalWaiter
	data, err := contextopt.ReadRootSnapshot(ctx, ticket.root, ticket.name)
	if errors.Is(err, os.ErrNotExist) {
		return record, false, nil // The owner cancelled between listing and reading.
	}
	if err != nil {
		return record, false, err
	}
	if len(data) > maxQueueRecord {
		return record, false, fmt.Errorf("%w (%d bytes)", util.ErrFileTooLarge, maxQueueRecord)
	}
	opts := strictjson.Options{MaxBytes: maxQueueRecord, MaxDepth: 1, MaxTokens: 14, RejectNull: true}
	if err := strictjson.Decode(data, &record, opts); err != nil {
		return record, false, fmt.Errorf("malformed record: %w", err)
	}
	if !record.valid(ticket.name) {
		return record, false, errors.New("malformed record fields")
	}
	identity, err := localProcessIdentity(ctx, record.PID)
	if processGone(err) || (err == nil && identity != record.Identity) {
		return record, false, ticket.remove(ctx)
	}
	return record, err == nil, err
}

// valid binds the filename and recorded start tick to the same positive PID.
func (record pendingLocalWaiter) valid(name string) bool {
	pid := strconv.Itoa(record.PID)
	owner, tick, found := strings.Cut(record.Identity, " ")
	_, err := strconv.ParseUint(tick, 10, 64)
	return record.PID > 0 && found && owner == pid && err == nil &&
		strings.HasPrefix(name, queuePrefix+pid+"-") &&
		!record.Created.IsZero() && record.Label != "" && filepath.IsAbs(record.Directory) &&
		(record.Class == queuePlain || record.Class == queueCompletion)
}

// localQueuePosition counts requests with priority over the specified ticket and finds the longest wait.
func localQueuePosition(queue map[string]pendingLocalWaiter, name string) (position int, oldest time.Duration, err error) {
	current, ok := queue[name]
	if !ok {
		return 0, 0, fmt.Errorf("local admission queue: own record %s disappeared", name)
	}
	position = 1
	earliest := current.Created
	for peerName, peer := range queue {
		if compareLocalWaiters(peer, peerName, current, name) < 0 {
			position++
		}
		if peer.Created.Before(earliest) {
			earliest = peer.Created
		}
	}
	return position, max(0, time.Since(earliest)).Truncate(time.Second), nil
}

// compareLocalWaiters orders completions first, then creation times and PIDs.
func compareLocalWaiters(a pendingLocalWaiter, aName string, b pendingLocalWaiter, bName string) int {
	if a.Class != b.Class {
		if a.Class == queueCompletion {
			return -1
		}
		return 1
	}
	return cmp.Or(a.Created.Compare(b.Created), cmp.Compare(a.PID, b.PID), cmp.Compare(aName, bName))
}
