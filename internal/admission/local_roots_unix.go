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

// localLeaseDirs returns the local lease directories in lock order. Leases are created in the first usable one: the
// per-UID temporary root, which outlives a logout, then <run-user>/<uid>/praetor-admit when another user holds the
// temporary path. Admission counts every usable root, so no lease escapes the cap when either root appears or goes away.
func localLeaseDirs(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return usableLocalLeaseDirs(localLeaseCandidates(ctx), os.Getuid())
}

// localLeaseCandidates names the candidate roots in lock order. The temporary root is the literal /tmp, never TMPDIR,
// so launchers with different environments count the same leases.
func localLeaseCandidates(ctx context.Context) []string {
	uid := os.Getuid()
	tmp, runUser := "/tmp", "/run/user"
	if fixture, ok := ctx.Value(localLeaseTempKey{}).(string); ok {
		tmp, runUser = fixture, ""
		if dir, ok := ctx.Value(localRunUserKey{}).(string); ok {
			runUser = dir
		}
	}
	candidates := []string{filepath.Join(tmp, fmt.Sprintf("praetor-admit-%d", uid))}
	if runUser != "" {
		if dir, ok := privateRunUserDir(runUser, uid); ok {
			candidates = append(candidates, filepath.Join(dir, "praetor-admit"))
		}
	}
	return candidates
}

// usableLocalLeaseDirs creates each candidate's lease directory. Only a root another user holds is skipped: it cannot
// contain this user's leases. Any other failure refuses, since that root may hold live leases.
func usableLocalLeaseDirs(candidates []string, uid int) ([]string, error) {
	dirs := make([]string, 0, len(candidates))
	var foreign []error
	for _, base := range candidates {
		err := ensurePrivateRuntimeDir(base, uid)
		if errors.Is(err, errForeignLeaseRoot) {
			foreign = append(foreign, err)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("executor local: lease directory: %w", err)
		}
		dir := filepath.Join(base, executorLeasesDir, localExecutor)
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a lease directory needs the owner search bit; 0o700 is least privilege
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("executor local: lease directory: %w", err)
		}
		dirs = append(dirs, dir)
	}
	if len(dirs) == 0 {
		return nil, fmt.Errorf("executor local: no private lease root (%w); remove the directory another user created "+
			"or provide /run/user/%d, for example with loginctl enable-linger", errors.Join(foreign...), uid)
	}
	return dirs, nil
}

// privateRunUserDir returns <root>/<uid> when it is a 0700 directory owned by uid. No other user can create it, so
// local leases move there when another user holds the per-UID temporary path.
func privateRunUserDir(root string, uid int) (string, bool) {
	dir := filepath.Join(root, strconv.Itoa(uid))
	info, err := os.Lstat(dir)
	if err != nil {
		return "", false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return dir, ok && info.IsDir() && info.Mode().Perm() == 0o700 && int(stat.Uid) == uid
}

// openLeaseRoots pins each lease directory; the closer releases every root it opened.
func openLeaseRoots(name string, dirs []string) ([]*os.Root, func() error, error) {
	roots := make([]*os.Root, 0, len(dirs))
	closeAll := func() error {
		errs := make([]error, 0, len(roots))
		for _, root := range roots {
			errs = append(errs, root.Close())
		}
		return errors.Join(errs...)
	}
	for _, dir := range dirs {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return nil, nil, errors.Join(fmt.Errorf("executor %s: lease directory: %w", name, err), closeAll())
		}
		roots = append(roots, root)
	}
	return roots, closeAll, nil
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
	for _, root := range roots {
		unlock, err := contextopt.LockDirectory(ctx, root)
		if err != nil {
			return nil, errors.Join(err, unlockAll())
		}
		unlocks = append(unlocks, unlock)
	}
	return unlockAll, nil
}

// countLeaseRoots sums live leases across every root of one executor's accounting.
func countLeaseRoots(ctx context.Context, name, ownName string, roots []*os.Root) (int, error) {
	total := 0
	for _, root := range roots {
		count, err := countExecutorLeases(ctx, name, ownName, root)
		if err != nil {
			return 0, err
		}
		total += count
	}
	return total, nil
}
