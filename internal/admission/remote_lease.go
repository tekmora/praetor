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
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// leaseIOTimeout bounds an attempt to inspect the local runtime directory and its locks.
const leaseIOTimeout = 5 * time.Second

// AdmitExecutorLease creates and locks a per-step lease file under the user's runtime directory
// (<dir>/praetor-admit-leases/<executor>/<pid>-<random>.lock) and returns the inclusive count of
// live steps holding a flock lease on that executor across processes, along with a release
// closure that unlocks and removes the lease file when the step ends. A positive limit
// makes the reservation atomic with the cap decision. When full, the result is the
// number of other live builders and a nil release. Zero requests uncapped remote accounting.
func AdmitExecutorLease(ctx context.Context, name string, limit int) (concurrent int, release func() error, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, leaseIOTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	if err := checkExecutorReservation(name, limit); err != nil {
		return 0, nil, err
	}
	if limit == 0 {
		return admitUncappedLease(ctx, name)
	}
	// Serialize local publication and counting so simultaneous contenders cannot
	// all count one another's tentative leases and turn away from an empty host.
	resultErr = withLockedLeaseRoots(ctx, name, func(roots []*os.Root) error {
		var err error
		concurrent, release, err = reserveCappedLease(ctx, name, roots, limit)
		return err
	})
	if resultErr != nil && release != nil {
		resultErr = errors.Join(resultErr, release())
		concurrent, release = 0, nil
	}
	return concurrent, release, resultErr
}

// reserveCappedLease reclaims peers in every root before publishing a reservation in the first root while the caller
// holds every root's directory lock. When full it returns the live count and a nil release.
func reserveCappedLease(ctx context.Context, name string, roots []*os.Root, limit int) (int, func() error, error) {
	if len(roots) == 0 {
		return 0, nil, fmt.Errorf("executor %s: no lease directory", name)
	}
	count, err := countLeaseRoots(ctx, name, "", roots)
	if err != nil || count >= limit {
		return count, nil, err
	}
	sessionKey := ""
	if name == localExecutor {
		sessionKey = currentSessionKey()
	}
	return reserveCountedLease(ctx, name, roots[0], count, sessionKey)
}

// reserveCountedLease publishes a lease after the caller has checked its count under the root locks.
func reserveCountedLease(ctx context.Context, name string, root *os.Root, count int, sessionKey string) (int, func() error, error) {
	_, release, err := createExecutorLease(ctx, name, root, sessionKey)
	if err != nil {
		return 0, nil, err
	}
	return count + 1, release, ctx.Err()
}

// admitUncappedLease publishes a remote lease first, so peers can count it, then counts its peers without a lock.
func admitUncappedLease(ctx context.Context, name string) (concurrent int, release func() error, resultErr error) {
	dirs, err := executorLeaseDirs(ctx, name)
	if err != nil {
		return 0, nil, err
	}
	roots, closeRoots, err := openLeaseRoots(name, dirs)
	if err != nil {
		return 0, nil, err
	}
	defer func() {
		resultErr = errors.Join(resultErr, closeRoots())
		if resultErr != nil && release != nil {
			resultErr = errors.Join(resultErr, release())
			concurrent, release = 0, nil
		}
	}()
	if len(roots) == 0 {
		return 0, nil, fmt.Errorf("executor %s: no lease directory", name)
	}
	ownName, release, err := createExecutorLease(ctx, name, roots[0], "")
	if err != nil {
		return 0, nil, err
	}
	peers, err := countLeaseRoots(ctx, name, ownName, roots)
	if err != nil {
		return 0, release, err
	}
	return peers + 1, release, ctx.Err()
}

// executorRuntimeDir selects the per-user runtime root for remote executor accounting and pinned host keys: the XDG
// runtime directory, else a per-UID directory under the temporary directory. Local leases use localLeaseDirs.
func executorRuntimeDir(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
		return xdg, nil
	}
	uid := os.Getuid()
	base := filepath.Join(os.TempDir(), fmt.Sprintf("praetor-admit-%d", uid))
	return base, ensurePrivateRuntimeDir(base, uid)
}

// checkExecutorReservation validates the platform, name and cap before filesystem I/O.
func checkExecutorReservation(name string, limit int) error {
	if name == localExecutor {
		if err := CheckLocalPlatform(); err != nil {
			return err
		}
		return CheckLocalBuilderLimit(limit)
	}
	if !validExecutorName(name) {
		return fmt.Errorf("executor %s: invalid or reserved executor name", name)
	}
	if limit != 0 {
		return CheckLocalBuilderLimit(limit)
	}
	return nil
}

// mkdirExecutorLeaseDir creates the remote lease directory and its parents. Tests can stall this call.
var mkdirExecutorLeaseDir = os.MkdirAll

// executorLeaseDir waits for directory setup within ctx. Late setup can leave an empty directory, but only the caller reserves a lease.
func executorLeaseDir(ctx context.Context, name string) (string, error) {
	if !validExecutorName(name) {
		return "", fmt.Errorf("executor %s: invalid or reserved executor name", name)
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("executor %s: lease directory: %w", name, err)
	}
	type result struct {
		dir string
		err error
	}
	ready := make(chan result, 1)
	go func() {
		dir, err := prepareExecutorLeaseDir(ctx, name)
		ready <- result{dir: dir, err: err}
	}()
	select {
	case <-ctx.Done():
	case made := <-ready:
		if ctx.Err() == nil {
			return made.dir, made.err
		}
	}
	return "", fmt.Errorf("executor %s: lease directory: %w", name, ctx.Err())
}

// prepareExecutorLeaseDir creates the private runtime path for a validated remote executor name.
func prepareExecutorLeaseDir(ctx context.Context, name string) (string, error) {
	base, err := executorRuntimeDir(ctx)
	if err != nil {
		return "", fmt.Errorf("executor %s: lease directory: %w", name, err)
	}
	dir := filepath.Join(base, executorLeasesDir, name)
	// #nosec G703 -- name matches validExecutorName (alphanumeric, no path separators) under the user's runtime directory.
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a lease directory needs the owner search bit; 0o700 is least privilege
	if err := mkdirExecutorLeaseDir(dir, 0o700); err != nil {
		return "", fmt.Errorf("executor %s: lease directory: %w", name, err)
	}
	return dir, nil
}

// errForeignLeaseRoot marks a root path another user holds: it cannot contain this user's leases.
var errForeignLeaseRoot = errors.New("held by another user")

// lstatLeaseRoot reads a candidate root without following links; tests substitute the owner it reports.
var lstatLeaseRoot = os.Lstat

// ensurePrivateRuntimeDir ensures that the directory exists with 0700 permissions and is owned by the specified UID.
// A path another user owns returns errForeignLeaseRoot.
func ensurePrivateRuntimeDir(dir string, uid int) error {
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a private runtime directory needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := lstatLeaseRoot(dir)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if ok && int(stat.Uid) != uid {
		return fmt.Errorf("%q is %w (uid %d)", dir, errForeignLeaseRoot, stat.Uid)
	}
	if !ok || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return fmt.Errorf("%q must be a 0700 directory owned by uid %d", dir, uid)
	}
	return nil
}

// Every lease ends in .lock so older binaries count short steps against the same builder limit.
const (
	ordinaryLeaseSuffix = ".lock"
	shortLeaseSuffix    = shortTicketTag + ordinaryLeaseSuffix
)

// createExecutorLease generates and locks a unique ordinary lease file, returning its name and a release function.
func createExecutorLease(ctx context.Context, name string, root *os.Root, sessionKey string) (string, func() error, error) {
	return createExecutorLeaseWithSuffix(ctx, name, root, ordinaryLeaseSuffix, sessionKey)
}

// createExecutorLeaseWithSuffix locks and publishes a unique lease and its optional local session sidecar.
func createExecutorLeaseWithSuffix(ctx context.Context, name string, root *os.Root, suffix, sessionKey string) (string, func() error, error) {
	var token [8]byte
	if _, err := rand.Read(token[:]); err != nil {
		return "", nil, fmt.Errorf("executor %s: lease token: %w", name, err)
	}
	ownName := fmt.Sprintf("%d-%s%s", os.Getpid(), hex.EncodeToString(token[:]), suffix)
	tmpName := "." + ownName + ".tmp"
	unlock, busy, err := util.LockPrivateFile(root, tmpName, os.O_RDWR|os.O_CREATE|os.O_EXCL, "executor "+name+" lease")
	if err != nil {
		return "", nil, fmt.Errorf("executor %s: lease directory: %w", name, err)
	}
	if busy {
		return "", nil, fmt.Errorf("executor %s: lease %s already held", name, ownName)
	}
	ownPath := filepath.Join(root.Name(), ownName)
	if err := publishExecutorLease(ctx, name, root, tmpName, ownName, sessionKey); err != nil {
		return "", nil, errors.Join(fmt.Errorf("executor %s: lease directory: %w", name, err), root.Remove(tmpName),
			removeIfPresent(root, sessionSidecar(ownName)), unlock())
	}
	// The release outlives root, which its caller closes, so it removes by path like the lease itself.
	sidecarPath := filepath.Join(root.Name(), sessionSidecar(ownName))
	var once sync.Once
	var releaseErr error
	release := func() error {
		once.Do(func() {
			removeErr := os.Remove(ownPath)
			if errors.Is(removeErr, os.ErrNotExist) {
				removeErr = nil
			}
			sidecarErr := os.Remove(sidecarPath)
			if errors.Is(sidecarErr, os.ErrNotExist) {
				sidecarErr = nil
			}
			releaseErr = errors.Join(removeErr, sidecarErr, unlock())
		})
		return releaseErr
	}
	return ownName, release, nil
}

// removeIfPresent removes name from root; a name already gone is no error.
func removeIfPresent(root *os.Root, name string) error {
	if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// publishExecutorLease records the local holder's Linux process start tick under its exclusive lock, and the
// optional session key in the lease's sidecar, before renaming the lease into view. Remote leases need only the flock.
func publishExecutorLease(ctx context.Context, name string, root *os.Root, tmpName, ownName, sessionKey string) error {
	if name == localExecutor {
		identity, err := localProcessIdentity(ctx, os.Getpid())
		if err != nil {
			return err
		}
		if err := root.WriteFile(tmpName, []byte(identity), 0o600); err != nil {
			return err
		}
		if sessionKey != "" {
			if err := root.WriteFile(sessionSidecar(ownName), []byte(sessionKey), 0o600); err != nil {
				return err
			}
		}
	}
	return root.Rename(tmpName, ownName)
}

const maxExecutorLeaseDirEntries = 1024

// countExecutorLeasesWithSuffix counts live peer locks with suffix and optionally collects their local session keys.
func countExecutorLeasesWithSuffix(ctx context.Context, name, ownName, suffix string, root *os.Root, sessions map[string]bool) (int, error) {
	return scanExecutorLeases(ctx, name, ownName, suffix, root, sessions)
}

// scanExecutorLeases counts matching live peer leases in root and records local session keys when sessions is non-nil.
func scanExecutorLeases(ctx context.Context, name, ownName, suffix string, root *os.Root, sessions map[string]bool) (int, error) {
	peers, err := peerExecutorLeaseNamesWithSuffix(ctx, name, ownName, suffix, root)
	if err != nil {
		return 0, err
	}
	readKey := sessions != nil && name == localExecutor
	concurrent := 0
	for i := 0; i < len(peers) && i < maxExecutorLeaseFiles; i++ {
		held, key, err := inspectPeerLease(ctx, name, root, peers[i], readKey)
		if err != nil {
			return 0, err
		}
		if !held {
			continue
		}
		concurrent++
		if key != "" {
			sessions[key] = true
		}
	}
	return concurrent, nil
}

const maxOversizedLeaseWarnings = 256

// oversizedLeaseWarnings deduplicates warnings for oversized held lease payloads and sidecars.
type oversizedLeaseWarnings struct {
	mu   sync.Mutex
	seen map[string]struct{}
	ring [maxOversizedLeaseWarnings]string
	next int
}

var reportedOversizedLeases = oversizedLeaseWarnings{seen: make(map[string]struct{})}

// warnOnce logs an oversized held lease payload or sidecar at most once per active path within a 256-entry ring.
func (w *oversizedLeaseWarnings) warnOnce(path string, err error) {
	w.mu.Lock()
	_, dup := w.seen[path]
	if !dup {
		if evicted := w.ring[w.next]; evicted != "" {
			delete(w.seen, evicted)
		}
		w.ring[w.next] = path
		w.next = (w.next + 1) % maxOversizedLeaseWarnings
		w.seen[path] = struct{}{}
	}
	w.mu.Unlock()
	if !dup {
		slog.Warn("local admission: oversized held lease counted without session key", "path", path, "error", err)
	}
}

// inspectPeerLease probes one peer lock file and optionally reads its local session key from the lease's sidecar.
// The flock alone decides that the slot is taken: an oversized lease payload or a missing, oversized, malformed
// or unreadable sidecar makes the holder unkeyed and never fails the scan (Sourcery and CodeRabbit on PR 2105).
// Oversized held lease payloads and sidecars are reported once; only context cancellation propagates.
func inspectPeerLease(ctx context.Context, name string, root *os.Root, entryName string, readKey bool) (bool, string, error) {
	held, err := probeExecutorLease(ctx, name, root, entryName)
	if err != nil || !held || !readKey {
		return held, "", err
	}
	if _, leaseErr := util.ReadLimitedIn(root, entryName, maxLocalLeaseBytes); errors.Is(leaseErr, util.ErrFileTooLarge) {
		reportedOversizedLeases.warnOnce(filepath.Join(root.Name(), entryName), leaseErr)
		return true, "", ctx.Err()
	}
	recorded, err := util.ReadLimitedIn(root, sessionSidecar(entryName), sessionKeyHexLen+1)
	if errors.Is(err, util.ErrFileTooLarge) {
		reportedOversizedLeases.warnOnce(filepath.Join(root.Name(), sessionSidecar(entryName)), err)
		return true, "", ctx.Err()
	}
	if err != nil {
		return true, "", ctx.Err()
	}
	return true, parseSessionSidecar(recorded), ctx.Err()
}

// peerExecutorLeaseNamesWithSuffix lists peer lease filenames carrying suffix in root and refuses when matching files exceed maxExecutorLeaseFiles.
func peerExecutorLeaseNamesWithSuffix(ctx context.Context, name, ownName, suffix string, root *os.Root) ([]string, error) {
	entries, err := scanExecutorLeaseEntries(ctx, name, root)
	if err != nil {
		return nil, err
	}
	if len(entries) > maxExecutorLeaseDirEntries {
		return nil, executorLeaseCapError(name)
	}
	peers := make([]string, 0, min(len(entries), maxExecutorLeaseFiles))
	lockFiles := 0
	for i := 0; i < len(entries) && i < maxExecutorLeaseDirEntries; i++ {
		entryName := entries[i].Name()
		if !strings.HasSuffix(entryName, suffix) {
			continue
		}
		lockFiles++
		if lockFiles > maxExecutorLeaseFiles {
			return nil, executorLeaseCapError(name)
		}
		if entryName != ownName {
			peers = append(peers, entryName)
		}
	}
	return peers, nil
}

// reapOrphanSidecars removes local session sidecars whose lease is gone: a released binary that reaps a stale lease
// leaves its sidecar behind (CodeRabbit on PR 2105: orphans fill the directory cap). The caller holds the directory
// lock, under which every lease and its sidecar is published; each owner is checked by name, so a capped listing never
// removes a sidecar whose owner it did not list. Waiting tickets carry their session in their name and have no sidecar.
func reapOrphanSidecars(root *os.Root, entries []os.DirEntry) ([]os.DirEntry, error) {
	kept := entries[:0]
	for i := 0; i < len(entries) && i <= maxExecutorLeaseDirEntries; i++ {
		name := entries[i].Name()
		orphan, err := orphanSidecar(root, name)
		if err != nil {
			return nil, err
		}
		if !orphan {
			kept = append(kept, entries[i])
			continue
		}
		if err := removeIfPresent(root, name); err != nil {
			return nil, err
		}
	}
	return kept, nil
}

// orphanSidecar reports whether name is a session sidecar whose lease (.lock) is absent.
func orphanSidecar(root *os.Root, name string) (bool, error) {
	if !strings.HasSuffix(name, sessionSidecarSuffix) {
		return false, nil
	}
	_, err := root.Lstat(strings.TrimSuffix(name, sessionSidecarSuffix) + ".lock")
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	return false, err
}

// executorLeaseCapError names the executor whose lease root holds more entries than its cap.
func executorLeaseCapError(name string) error {
	return fmt.Errorf("executor %s: %w (%d)", name, ErrExecutorLeaseCap, maxExecutorLeaseFiles)
}

// scanExecutorLeaseEntries reads a bounded sample, with one extra entry to detect overflow. A local scan reaps orphan
// session sidecars; every caller of a local scan holds the directory lock, so reaping cannot race a lease being
// published. A full page (one entry past the cap) may hide entries the read did not return, so reaping its orphans must
// not make it look complete: after a reap of a full page the directory is read again, at most maxLeaseEntryReads times,
// and a page still full is returned whole, so the caller refuses on the cap (CodeRabbit on PR 2105).
func scanExecutorLeaseEntries(ctx context.Context, name string, root *os.Root) ([]os.DirEntry, error) {
	entries, err := readExecutorLeaseEntries(ctx, name, root)
	if err != nil || name != localExecutor {
		return entries, err
	}
	for read := 1; read <= maxLeaseEntryReads; read++ {
		full := len(entries) > maxExecutorLeaseDirEntries
		listed := len(entries)
		kept, err := reapOrphanSidecars(root, slices.Clone(entries))
		if err != nil {
			return nil, fmt.Errorf("executor %s: remove orphan session sidecar: %w", name, err)
		}
		if !full {
			return kept, nil
		}
		if len(kept) == listed || read == maxLeaseEntryReads {
			return entries, nil
		}
		if entries, err = readExecutorLeaseEntries(ctx, name, root); err != nil {
			return nil, err
		}
	}
	return entries, nil
}

// maxLeaseEntryReads bounds the reads of one local scan whose full pages shrink as orphans are reaped (HISS-02).
const maxLeaseEntryReads = 3

// readExecutorLeaseEntries reads one page of at most one entry past the cap.
func readExecutorLeaseEntries(ctx context.Context, name string, root *os.Root) ([]os.DirEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("executor %s: lease directory: %w", name, err)
	}
	f, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("executor %s: lease directory: %w", name, err)
	}
	entries, readErr := f.ReadDir(maxExecutorLeaseDirEntries + 1)
	if errors.Is(readErr, io.EOF) {
		readErr = nil
	}
	if err := errors.Join(readErr, f.Close()); err != nil {
		return nil, fmt.Errorf("executor %s: lease directory: %w", name, err)
	}
	return entries, nil
}

// probeExecutorLease tests whether a lease file is actively locked, removing stale unheld lock files.
func probeExecutorLease(ctx context.Context, name string, root *os.Root, entryName string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("executor %s: lease scan: %w", name, err)
	}
	unlock, busy, err := util.LockPrivateFile(root, entryName, os.O_RDONLY, "executor "+name+" lease")
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("executor %s: %w", name, err)
	}
	if busy {
		return true, nil
	}
	removeErr := root.Remove(entryName)
	if errors.Is(removeErr, os.ErrNotExist) {
		removeErr = nil
	}
	if err := errors.Join(removeErr, removeIfPresent(root, sessionSidecar(entryName)), unlock()); err != nil {
		return false, fmt.Errorf("executor %s: remove stale lease %s: %w", name, entryName, err)
	}
	return false, nil
}
