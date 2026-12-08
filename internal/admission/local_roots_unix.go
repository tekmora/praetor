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
	"path/filepath"
	"slices"
	"strconv"
	"syscall"

	"github.com/cordanaLLM/praetor/internal/contextopt"
)

// localRunUserKey identifies the fixture directory that stands in for /run/user.
type localRunUserKey struct{}

// withLocalRunUserRoot substitutes /run/user beside a temporary-root fixture; a fixture without it has no run-user root.
func withLocalRunUserRoot(ctx context.Context, dir string) context.Context {
	return context.WithValue(ctx, localRunUserKey{}, dir)
}

// executorLeaseDirs lists the directories one executor's accounting spans, in lock order.
func executorLeaseDirs(ctx context.Context, name string) ([]string, error) {
	if name == localExecutor {
		return localLeaseDirs(ctx)
	}
	dir, err := executorLeaseDir(ctx, name)
	if err != nil {
		return nil, err
	}
	return []string{dir}, nil
}

// localRootCandidate is one possible local lease or queue root. skipForeign marks the per-UID temporary path, which another user can
// create first; nobody but root can create an entry under /run/user/<uid>, so a foreign entry there refuses.
type localRootCandidate struct {
	base        string
	skipForeign bool
}

// localLeaseDirs returns the local lease directories in lock order. Leases are created in the first usable one: the
// per-UID temporary root, which outlives a logout, then <run-user>/<uid>/praetor-admit when another user holds the
// temporary path. Admission counts every usable root, so no lease escapes the cap when either root appears or goes away.
func localLeaseDirs(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	candidates, err := localRootCandidates(ctx, "praetor-admit")
	if err != nil {
		return nil, err
	}
	return usableLocalLeaseDirs(candidates, os.Getuid())
}

// localTempRoot is the temporary directory local leases use: the literal /tmp, never TMPDIR, so launchers with
// different environments count the same leases; a fixture replaces it.
func localTempRoot(ctx context.Context) string {
	if fixture, ok := ctx.Value(localLeaseTempKey{}).(string); ok {
		return fixture
	}
	return "/tmp"
}

// localRootCandidates names the candidate roots in lock order. A temporary-root fixture has no run-user root unless
// withLocalRunUserRoot names one.
func localRootCandidates(ctx context.Context, name string) ([]localRootCandidate, error) {
	uid := os.Getuid()
	runUser := "/run/user"
	if _, ok := ctx.Value(localLeaseTempKey{}).(string); ok {
		runUser = ""
		if dir, ok := ctx.Value(localRunUserKey{}).(string); ok {
			runUser = dir
		}
	}
	candidates := []localRootCandidate{{base: filepath.Join(localTempRoot(ctx), fmt.Sprintf("%s-%d", name, uid)), skipForeign: true}}
	if runUser == "" {
		return candidates, nil
	}
	dir, present, err := runUserDir(runUser, uid)
	if err != nil || !present {
		return candidates, err
	}
	return append(candidates, localRootCandidate{base: filepath.Join(dir, name)}), nil
}

// runUserDir reports <root>/<uid>: absent is no root; the caller's own 0700 directory is one; anything else (an
// unreadable entry, another owner, another mode, a file or a link) refuses, since it may hold live leases.
func runUserDir(root string, uid int) (string, bool, error) {
	dir := filepath.Join(root, strconv.Itoa(uid))
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return dir, false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("executor local: run-user directory: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != 0o700 || int(stat.Uid) != uid {
		return "", false, fmt.Errorf("executor local: %q must be absent or a 0700 directory owned by uid %d", dir, uid)
	}
	return dir, true, nil
}

// usableLocalLeaseDirs creates the lease directories inside the private candidate roots.
func usableLocalLeaseDirs(candidates []localRootCandidate, uid int) ([]string, error) {
	bases, err := usableLocalRoots(candidates, uid, "lease")
	if err != nil {
		return nil, fmt.Errorf("executor local: %w", err)
	}
	dirs := make([]string, 0, len(bases))
	for _, base := range bases {
		dir := filepath.Join(base, executorLeasesDir, localExecutor)
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a lease directory needs the owner search bit; 0o700 is least privilege
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("executor local: lease directory: %w", err)
		}
		dirs = append(dirs, dir)
	}
	return dirs, nil
}

// usableLocalRoots creates private roots, skipping only a temporary root held by a foreign UID.
func usableLocalRoots(candidates []localRootCandidate, uid int, kind string) ([]string, error) {
	dirs := make([]string, 0, len(candidates))
	var foreign []error
	for _, candidate := range candidates {
		err := ensurePrivateRuntimeDir(candidate.base, uid)
		if candidate.skipForeign && errors.Is(err, errForeignLeaseRoot) {
			foreign = append(foreign, err)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s directory: %w", kind, err)
		}
		dirs = append(dirs, candidate.base)
	}
	if len(dirs) == 0 {
		return nil, fmt.Errorf("no private %s root (%w); remove the directory another user created "+
			"or provide /run/user/%d, for example with loginctl enable-linger", kind, errors.Join(foreign...), uid)
	}
	return dirs, nil
}

// maxLeaseRootAttempts bounds the retries when the root set changes between resolving and locking it.
const maxLeaseRootAttempts = 4

// errLeaseRootsMoved marks a root set that changed between resolution and locking.
var errLeaseRootsMoved = errors.New("lease roots changed while locking")

// leaseRootsResolved runs after the roots are opened and before they are locked; tests change the roots there.
var leaseRootsResolved func()

// withLockedLeaseRoots resolves and opens the executor's roots, then locks each unique directory in order. It checks
// under the locks that every path is still current, and runs fn on the locked roots. A root that appeared, vanished or was
// replaced in between retries, at most maxLeaseRootAttempts times, and only after that attempt's unlock and close
// succeeded; a cleanup failure is returned, never hidden by a later successful attempt.
func withLockedLeaseRoots(ctx context.Context, name string, fn func(roots []*os.Root) error) error {
	resolve := func() ([]string, error) { return executorLeaseDirs(ctx, name) }
	resolved := func() {
		if leaseRootsResolved != nil {
			leaseRootsResolved()
		}
	}
	return withLockedAdmissionRoots(ctx, "executor "+name+": lease directory", resolve, resolved, fn)
}

// withLockedAdmissionRoots retries a root-set change before invoking fn with every current root locked.
func withLockedAdmissionRoots(ctx context.Context, label string, resolve func() ([]string, error), resolved func(), fn func([]*os.Root) error) error {
	for range maxLeaseRootAttempts {
		moved, err := lockedAdmissionRootsOnce(ctx, label, resolve, resolved, fn)
		if err != nil || !moved {
			return err
		}
	}
	return fmt.Errorf("%s: %w %d times, refused", label, errLeaseRootsMoved, maxLeaseRootAttempts)
}

// lockedAdmissionRootsOnce is one attempt of withLockedAdmissionRoots: moved reports a stale root set whose locks and roots
// were released cleanly; fn did not run then.
func lockedAdmissionRootsOnce(ctx context.Context, label string, resolve func() ([]string, error), resolved func(), fn func([]*os.Root) error) (moved bool, resultErr error) {
	dirs, err := resolve()
	if err != nil {
		return false, err
	}
	roots, closeRoots, err := openLeaseRoots(label, dirs)
	if err != nil {
		return false, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, closeRoots())
		moved = moved && resultErr == nil
	}()
	if resolved != nil {
		resolved()
	}
	distinct, err := distinctLeaseRoots(label, roots)
	if err != nil {
		return false, err
	}
	unlock, err := lockLeaseRoots(ctx, distinct)
	if err != nil {
		return false, fmt.Errorf("%s: directory lock: %w", label, err)
	}
	defer func() { resultErr = errors.Join(resultErr, unlock()) }()
	current, err := admissionRootsCurrent(label, resolve, dirs, roots)
	if err != nil || !current {
		return !current && err == nil, err
	}
	return false, fn(distinct)
}

// admissionRootsCurrent re-resolves the root set under the locks: false for a different set, or for a locked directory
// that is no longer the one at its path (an absent path included); any other lookup failure keeps its cause.
func admissionRootsCurrent(label string, resolve func() ([]string, error), dirs []string, roots []*os.Root) (bool, error) {
	now, err := resolve()
	if err != nil {
		return false, err
	}
	if !slices.Equal(now, dirs) {
		return false, nil
	}
	for i, root := range roots {
		held, err := root.Stat(".")
		if err != nil {
			return false, fmt.Errorf("%s: %w", label, err)
		}
		at, err := lstatLeaseRoot(dirs[i])
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("%s: %w", label, err)
		}
		if !os.SameFile(held, at) {
			return false, nil
		}
	}
	return true, nil
}

// closeLeaseRoot releases one pinned root; tests plant a failure.
var closeLeaseRoot = (*os.Root).Close

// openLeaseRoot pins a resolved lease directory. Tests can change a path before it opens.
var openLeaseRoot = os.OpenRoot

// maxLeaseRoots bounds the lease directories one accounting opens, locks and scans (HISS-02): local
// accounting uses the temporary root and the per-user runtime root, so two are in use.
const maxLeaseRoots = 4

// openLeaseRoots pins each lease directory; the closer releases every root it opened. More than
// maxLeaseRoots directories are refused, so every later loop over the roots has a scalar bound.
func openLeaseRoots(label string, dirs []string) ([]*os.Root, func() error, error) {
	if len(dirs) > maxLeaseRoots {
		return nil, nil, fmt.Errorf("%s: %d lease directories exceed the bound of %d", label, len(dirs), maxLeaseRoots)
	}
	roots := make([]*os.Root, 0, len(dirs))
	closeAll := func() error {
		errs := make([]error, 0, len(roots))
		for i := 0; i < len(roots) && i < maxLeaseRoots; i++ {
			errs = append(errs, closeLeaseRoot(roots[i]))
		}
		return errors.Join(errs...)
	}
	for i := 0; i < len(dirs) && i < maxLeaseRoots; i++ {
		dir := dirs[i]
		root, err := openLeaseRoot(dir)
		if err != nil {
			return nil, nil, errors.Join(fmt.Errorf("%s: %w", label, err), closeAll())
		}
		roots = append(roots, root)
	}
	return roots, closeAll, nil
}

// distinctLeaseRoots identifies the opened directories so paths that became aliases after listing share one lock.
func distinctLeaseRoots(label string, roots []*os.Root) ([]*os.Root, error) {
	distinct := make([]*os.Root, 0, len(roots))
	seen := make([]os.FileInfo, 0, len(roots))
	for i := 0; i < len(roots) && i < maxLeaseRoots; i++ {
		root := roots[i]
		info, err := root.Stat(".")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		if slices.ContainsFunc(seen, func(earlier os.FileInfo) bool { return os.SameFile(earlier, info) }) {
			continue
		}
		distinct, seen = append(distinct, root), append(seen, info)
	}
	return distinct, nil
}

// lockLeaseRoots takes every root's directory lock in slice order, the order every contender uses, so contenders that
// see one root or both serialize without a lock cycle; the unlocker releases in reverse order.
func lockLeaseRoots(ctx context.Context, roots []*os.Root) (func() error, error) {
	unlocks := make([]func() error, 0, len(roots))
	unlockAll := func() error {
		errs := make([]error, 0, len(unlocks))
		for i := len(unlocks) - 1; i >= 0; i-- {
			errs = append(errs, unlocks[i]())
		}
		return errors.Join(errs...)
	}
	for i := 0; i < len(roots) && i < maxLeaseRoots; i++ {
		unlock, err := contextopt.LockDirectory(ctx, roots[i])
		if err != nil {
			return nil, errors.Join(err, unlockAll())
		}
		unlocks = append(unlocks, unlock)
	}
	return unlockAll, nil
}

// leaseSnapshot summarizes live peer leases and held session keys across local lease roots.
type leaseSnapshot struct {
	count    int
	sessions map[string]bool
}

// scanLocalLeaseRoots tallies live local leases and their session keys across every locked root.
func scanLocalLeaseRoots(ctx context.Context, roots []*os.Root) (leaseSnapshot, error) {
	snapshot := leaseSnapshot{sessions: make(map[string]bool)}
	if len(roots) > maxLeaseRoots {
		return leaseSnapshot{}, fmt.Errorf("local lease scan: %d roots exceed the bound of %d", len(roots), maxLeaseRoots)
	}
	for i := 0; i < len(roots) && i < maxLeaseRoots; i++ {
		count, err := scanExecutorLeases(ctx, localExecutor, "", roots[i], snapshot.sessions)
		if err != nil {
			return leaseSnapshot{}, err
		}
		snapshot.count += count
	}
	return snapshot, nil
}

// countLeaseRoots sums live leases across every root of one executor's accounting.
func countLeaseRoots(ctx context.Context, name, ownName string, roots []*os.Root) (int, error) {
	total := 0
	if len(roots) > maxLeaseRoots {
		return 0, fmt.Errorf("executor %s: %d lease roots exceed the bound of %d", name, len(roots), maxLeaseRoots)
	}
	for i := 0; i < len(roots) && i < maxLeaseRoots; i++ {
		count, err := countExecutorLeases(ctx, name, ownName, roots[i])
		if err != nil {
			return 0, err
		}
		total += count
	}
	return total, nil
}
