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
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

// localProcRoot is the procfs root the ancestry walk reads; tests point it at a fixture tree.
var localProcRoot = "/proc"

// inheritedLocalLease verifies ancestry and lease ownership.
func inheritedLocalLease(ctx context.Context, owner int) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	identity, err := ancestorIdentity(ctx, owner)
	if err != nil || identity == "" {
		return false, err
	}
	return localOwnerHasLease(ctx, owner, identity)
}

// inheritedLocalPolicy verifies the lease as inheritedLocalLease does and reads the limits beside it under the same lock.
func inheritedLocalPolicy(ctx context.Context, owner int) (Policy, error) {
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	identity, err := ancestorIdentity(ctx, owner)
	if err != nil {
		return Policy{}, fmt.Errorf("the admission lease cannot be verified: %w", err)
	}
	if identity == "" {
		return Policy{}, fmt.Errorf("process %d is not a running ancestor of this one", owner)
	}
	var policy Policy
	found, err := withLocalOwnerLease(ctx, owner, identity, func(root *os.Root, name string) (readErr error) {
		policy, readErr = readLeasePolicy(root, name)
		return readErr
	})
	if err != nil {
		return Policy{}, err
	}
	if !found {
		return Policy{}, fmt.Errorf("process %d holds no local admission lease", owner)
	}
	return policy, nil
}

// readLeasePolicy reads the limits beside the lease name in root.
func readLeasePolicy(root *os.Root, name string) (Policy, error) {
	data, err := util.ReadLimitedIn(root, leasePolicySidecar(name), maxLeasePolicyBytes)
	if errors.Is(err, os.ErrNotExist) {
		return Policy{}, errLeaseWithoutPolicy
	}
	if err != nil {
		return Policy{}, fmt.Errorf("the limits beside the admission lease are unreadable: %w", err)
	}
	return decodeLeasePolicy(data)
}

// publishLeasePolicy records beside the lease name the limits its step was admitted under, for what the step admits
// itself (InheritedLocalPolicy). The caller holds the root's directory lock, under which readers look, and releasing the
// lease removes the file. A nil policy records nothing.
//
// Records of killed steps do not add up, also where an earlier build shares the directory: it takes a stale lease away, counts
// the record left behind and removes none. Under the same lock the caller has removed every record without a lease
// (scanExecutorLeaseEntries) and refused a directory with more than maxExecutorLeaseFiles leases, and nothing else writes a
// record. So at most maxExecutorLeaseFiles+1 of the maxExecutorLeaseDirEntries entries are records.
func publishLeasePolicy(root *os.Root, name string, policy *Policy) error {
	if policy == nil {
		return nil
	}
	data, err := encodeLeasePolicy(*policy)
	if err != nil {
		return err
	}
	if err := root.WriteFile(leasePolicySidecar(name), data, 0o600); err != nil {
		return fmt.Errorf("executor %s: lease limits: %w", localExecutor, err)
	}
	return nil
}

// ancestorIdentity returns the identity of owner when it is a running ancestor of this process, else "".
func ancestorIdentity(ctx context.Context, owner int) (string, error) {
	identity, err := localProcessIdentity(ctx, owner)
	if util.ProcessGone(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	ancestor, err := localAncestor(ctx, owner)
	if err != nil || !ancestor {
		return "", err
	}
	return identity, nil
}

// localProcessIdentity pairs a PID with its kernel start tick to distinguish PID reuse.
func localProcessIdentity(ctx context.Context, pid int) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	tick, err := util.ProcStartTick(localProcRoot, pid)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d %d", pid, tick), ctx.Err()
}

// localAncestor walks a bounded parent chain without reading other processes' environments.
func localAncestor(ctx context.Context, owner int) (bool, error) {
	pid := os.Getppid()
	for depth := 0; depth < 128 && pid > 0; depth++ {
		if pid == owner {
			return true, nil
		}
		if pid == 1 {
			return false, nil
		}
		parent, err := localParentPID(ctx, pid)
		if util.ProcessGone(err) {
			// An intermediate ancestor exited: this process was reparented, so the owner is no longer above it.
			return false, nil
		}
		if err != nil {
			return false, err
		}
		pid = parent
	}
	return false, nil
}

// localParentPID reads the next ancestor from Linux procfs within the verification budget.
func localParentPID(ctx context.Context, pid int) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	parent, err := util.ProcParentPID(localProcRoot, pid)
	if err != nil {
		return 0, fmt.Errorf("admit: read parent of %d: %w", pid, err)
	}
	return parent, ctx.Err()
}

// localOwnerHasLease checks the existing private lease files in every local root for the marker's holder.
func localOwnerHasLease(ctx context.Context, owner int, identity string) (bool, error) {
	return withLocalOwnerLease(ctx, owner, identity, nil)
}

// withLocalOwnerLease looks for the holder's lease in every local root and calls read, when set, with the first one. A
// stale-file scan holds an exclusive flock briefly, so every root stays locked for the identity and liveness checks and
// for read.
func withLocalOwnerLease(ctx context.Context, owner int, identity string, read func(*os.Root, string) error) (bool, error) {
	prefix, live := strconv.Itoa(owner)+"-", false
	err := withLockedLeaseRoots(ctx, localExecutor, func(roots []*os.Root) error {
		for _, root := range roots {
			name, err := findLocalOwner(ctx, root, prefix, identity)
			if err != nil {
				return err
			}
			if name == "" {
				continue
			}
			live = true
			if read == nil {
				return nil
			}
			return read(root, name)
		}
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("admit: inspect local lease owner: %w", err)
	}
	return live, nil
}

// findLocalOwner reclaims stale wait tickets under the caller's root lock before matching the ancestor's PID and
// process start tick to a live lease, whose name it returns.
func findLocalOwner(ctx context.Context, root *os.Root, prefix, identity string) (string, error) {
	if _, err := scanWaitTickets(ctx, root); err != nil {
		return "", err
	}
	names, err := peerExecutorLeaseNames(ctx, localExecutor, "", root)
	if err != nil {
		return "", err
	}
	for i := 0; i < len(names) && i < maxExecutorLeaseFiles; i++ {
		if !strings.HasPrefix(names[i], prefix) {
			continue
		}
		matches, err := matchesLocalHolder(ctx, root, names[i], identity)
		if err != nil {
			return "", err
		}
		if matches {
			return names[i], nil
		}
	}
	return "", nil
}

// matchesLocalHolder checks the lock and the start tick published by its owner.
func matchesLocalHolder(ctx context.Context, root *os.Root, name, identity string) (bool, error) {
	held, err := probeExecutorLease(ctx, localExecutor, root, name)
	if err != nil || !held {
		return false, err
	}
	recorded, err := util.ReadLimitedIn(root, name, maxLocalLeaseBytes)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil // Released since the flock check.
	}
	if err != nil {
		return false, err
	}
	return string(recorded) == identity, ctx.Err()
}
