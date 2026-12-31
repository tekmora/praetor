// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package admission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// localRootsFixture returns a context whose temporary and run-user roots are fixture directories; with withRunUser
// the run-user directory for this UID exists and is private. It also returns both root paths.
func localRootsFixture(t *testing.T, withRunUser bool) (ctx context.Context, tmpBase, runBase string) {
	t.Helper()
	uid := strconv.Itoa(os.Getuid())
	tmp, run := t.TempDir(), t.TempDir()
	if withRunUser {
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
		if err := os.Mkdir(filepath.Join(run, uid), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ctx = withLocalRunUserRoot(WithLocalLeaseTempRoot(context.Background(), tmp), run)
	return ctx, filepath.Join(tmp, "praetor-admit-"+uid), filepath.Join(run, uid, "praetor-admit")
}

// localLeaseDirUnder names the local lease directory under one root.
func localLeaseDirUnder(base string) string {
	return filepath.Join(base, executorLeasesDir, localExecutor)
}

// foreignInfo reports the wrapped file as owned by the next UID.
type foreignInfo struct{ os.FileInfo }

// Sys returns a copy of the stat record with another owner.
func (f foreignInfo) Sys() any {
	stat, ok := f.FileInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	other := *stat
	other.Uid++
	return &other
}

// foreignOwner makes lstatLeaseRoot report another user's ownership of path until restore or the test ends.
func foreignOwner(t *testing.T, path string) (restore func()) {
	t.Helper()
	prev := lstatLeaseRoot
	lstatLeaseRoot = func(name string) (os.FileInfo, error) {
		info, err := prev(name)
		if err != nil || name != path {
			return info, err
		}
		return foreignInfo{info}, nil
	}
	restore = func() { lstatLeaseRoot = prev }
	t.Cleanup(restore)
	return restore
}

// ownLeases counts this process's lease files in dir.
func ownLeases(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	prefix, n := strconv.Itoa(os.Getpid())+"-", 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) && strings.HasSuffix(entry.Name(), ".lock") {
			n++
		}
	}
	return n
}

// TestLocalLeaseDirs_Order: the temporary root comes first, then the run-user root when that directory is private.
func TestLocalLeaseDirs_Order(t *testing.T) {
	ctx, tmpBase, runBase := localRootsFixture(t, true)
	dirs, err := localLeaseDirs(ctx, localExecutor)
	if want := []string{localLeaseDirUnder(tmpBase), localLeaseDirUnder(runBase)}; err != nil || !slices.Equal(dirs, want) {
		t.Fatalf("both roots: got (%q, %v), want %q", dirs, err, want)
	}
	ctx, tmpBase, _ = localRootsFixture(t, false)
	dirs, err = localLeaseDirs(ctx, localExecutor)
	if err != nil || !slices.Equal(dirs, []string{localLeaseDirUnder(tmpBase)}) {
		t.Fatalf("no run-user directory: got (%q, %v), want the temporary root only", dirs, err)
	}
}

// TestLocalLeaseDirs_SkipsForeignTempRoot: a temporary root another user holds is skipped for the run-user root; with
// no run-user directory either, admission refuses by name instead of failing on the planted path alone.
func TestLocalLeaseDirs_SkipsForeignTempRoot(t *testing.T) {
	ctx, tmpBase, runBase := localRootsFixture(t, true)
	foreignOwner(t, tmpBase)
	dirs, err := localLeaseDirs(ctx, localExecutor)
	if err != nil || !slices.Equal(dirs, []string{localLeaseDirUnder(runBase)}) {
		t.Fatalf("foreign temporary root: got (%q, %v), want the run-user root only", dirs, err)
	}
	ctx, tmpBase, _ = localRootsFixture(t, false)
	foreignOwner(t, tmpBase)
	if _, err := localLeaseDirs(ctx, localExecutor); !errors.Is(err, errForeignLeaseRoot) || !strings.Contains(err.Error(), "no private lease root") {
		t.Fatalf("foreign root and no run-user directory: got %v, want a named refusal", err)
	}
}

// TestLocalLeaseDirs_OwnBadRootFailsClosed: an own root with a wrong mode or a link is refused, not skipped, because
// it may hold live leases.
func TestLocalLeaseDirs_OwnBadRootFailsClosed(t *testing.T) {
	ctx, tmpBase, _ := localRootsFixture(t, true)
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(tmpBase, 0o700); err != nil {
		t.Fatal(err)
	}
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission, go_file-permissions_rule-fileperm -- planted wrong mode: an own root with a wrong mode must be refused
	if err := os.Chmod(tmpBase, 0o755); err != nil { // #nosec G302 -- planted wrong mode for the refusal case
		t.Fatal(err)
	}
	if _, err := localLeaseDirs(ctx, localExecutor); err == nil || errors.Is(err, errForeignLeaseRoot) {
		t.Fatalf("own 0755 root: got %v, want a refusal", err)
	}
	ctx, tmpBase, _ = localRootsFixture(t, true)
	if err := os.Symlink(t.TempDir(), tmpBase); err != nil {
		t.Fatal(err)
	}
	if _, err := localLeaseDirs(ctx, localExecutor); err == nil || errors.Is(err, errForeignLeaseRoot) {
		t.Fatalf("own link as root: got %v, want a refusal", err)
	}
}

// leaseInRunUserRoot takes a local lease while the temporary root reports another owner, so the lease lands in the
// run-user root, then makes the temporary root usable again, as when the other user's directory goes away.
func leaseInRunUserRoot(t *testing.T) (context.Context, func() error) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("local admission requires Linux")
	}
	ctx, tmpBase, runBase := localRootsFixture(t, true)
	restore := foreignOwner(t, tmpBase)
	count, release, err := AdmitExecutorLease(ctx, localExecutor, 3)
	if err != nil || release == nil || count != 1 {
		t.Fatalf("lease while the temporary root is foreign: got (%d, %v)", count, err)
	}
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
	if got := ownLeases(t, localLeaseDirUnder(runBase)); got != 1 {
		t.Fatalf("run-user root holds %d own leases, want 1", got)
	}
	restore()
	return ctx, release
}

// TestAdmitExecutorLease_CountsEveryLocalRoot: a lease held in the run-user root still fills the cap after the
// temporary root becomes usable again, so a root change cannot lift the cap; its release frees the slot.
func TestAdmitExecutorLease_CountsEveryLocalRoot(t *testing.T) {
	ctx, release := leaseInRunUserRoot(t)
	if count, drop, err := AdmitExecutorLease(ctx, localExecutor, 1); err != nil || drop != nil || count != 1 {
		t.Fatalf("cap of one with a lease in the run-user root: got (%d, %t, %v), want busy at 1", count, drop != nil, err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	count, drop, err := AdmitExecutorLease(ctx, localExecutor, 1)
	if err != nil || drop == nil || count != 1 {
		t.Fatalf("after release: got (%d, %v), want admitted", count, err)
	}
	if err := drop(); err != nil {
		t.Fatal(err)
	}
}

// TestLocalOwnerHasLease_SearchesEveryRoot: a nested admit finds its owner's lease in the run-user root.
func TestLocalOwnerHasLease_SearchesEveryRoot(t *testing.T) {
	ctx, _ := leaseInRunUserRoot(t)
	identity, err := localProcessIdentity(ctx, os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if live, err := localOwnerHasLease(ctx, os.Getpid(), identity); !live || err != nil {
		t.Fatalf("owner lookup across roots: got (%v, %v), want (true, nil)", live, err)
	}
	if live, err := localOwnerHasLease(ctx, os.Getpid(), identity+"0"); live || err != nil {
		t.Fatalf("owner with another start tick: got (%v, %v), want (false, nil)", live, err)
	}
}

// TestLocalTempRoot_IgnoresTMPDIR: without a fixture the temporary root is /tmp whatever TMPDIR says, so a launcher with
// another TMPDIR counts the same leases.
func TestLocalTempRoot_IgnoresTMPDIR(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	if got := localTempRoot(context.Background()); got != "/tmp" {
		t.Fatalf("temporary root with TMPDIR set: got %q, want /tmp", got)
	}
}

// TestAdmitExecutorLease_RootSetChangesBeforeLock replays the second review's interleaving of 66c2832bf: two leases
// in the run-user root while another user holds the temporary path; contender A resolves [run-user] and, before it
// locks, the temporary root becomes usable and contender B takes the third slot there. A must re-resolve under its
// locks and find the cap full; without the re-check it counts the run-user root alone and admits a fourth builder.
func TestAdmitExecutorLease_RootSetChangesBeforeLock(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local admission requires Linux")
	}
	ctx, tmpBase, _ := localRootsFixture(t, true)
	restore := foreignOwner(t, tmpBase)
	holdLease(t, ctx, 1)
	holdLease(t, ctx, 2)
	leaseRootsResolved = func() {
		leaseRootsResolved = nil
		restore()
		holdLease(t, ctx, 3)
	}
	t.Cleanup(func() { leaseRootsResolved = nil })
	count, drop, err := AdmitExecutorLease(ctx, localExecutor, 3)
	if err != nil || drop != nil || count != 3 {
		t.Fatalf("contender A after the root set changed: got (%d, %t, %v), want busy at 3", count, drop != nil, err)
	}
}

// holdLease takes a local lease under a cap of three until the test ends and requires it to be lease number want.
func holdLease(t *testing.T, ctx context.Context, want int) {
	t.Helper()
	count, release, err := AdmitExecutorLease(ctx, localExecutor, 3)
	if err != nil || release == nil || count != want {
		t.Errorf("lease %d: got (%d, %v)", want, count, err)
		return
	}
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
}

// TestAdmitExecutorLease_RootReplacedBeforeLock: a root removed and recreated between resolving and locking is a
// different directory at the same path; the check under the locks retries on the new one, so the lease lands where
// peers count it instead of in the unlinked directory.
func TestAdmitExecutorLease_RootReplacedBeforeLock(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local admission requires Linux")
	}
	ctx, tmpBase, _ := localRootsFixture(t, false)
	leaseRootsResolved = func() {
		leaseRootsResolved = nil
		if err := os.RemoveAll(tmpBase); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { leaseRootsResolved = nil })
	count, release, err := AdmitExecutorLease(ctx, localExecutor, 3)
	if err != nil || release == nil || count != 1 {
		t.Fatalf("lease after the root was replaced: got (%d, %v)", count, err)
	}
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
	if got := ownLeases(t, localLeaseDirUnder(tmpBase)); got != 1 {
		t.Fatalf("recreated root holds %d own leases, want 1", got)
	}
}

// TestAdmitExecutorLease_RootSetKeepsMoving: a root set that changes before every lock refuses by name after
// maxLeaseRootAttempts attempts instead of retrying without end.
func TestAdmitExecutorLease_RootSetKeepsMoving(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local admission requires Linux")
	}
	ctx, tmpBase, _ := localRootsFixture(t, true)
	foreign := false
	prev := lstatLeaseRoot
	lstatLeaseRoot = func(name string) (os.FileInfo, error) {
		info, err := prev(name)
		if err != nil || name != tmpBase || !foreign {
			return info, err
		}
		return foreignInfo{info}, nil
	}
	t.Cleanup(func() { lstatLeaseRoot = prev })
	attempts := 0
	leaseRootsResolved = func() { attempts++; foreign = !foreign }
	t.Cleanup(func() { leaseRootsResolved = nil })
	_, drop, err := AdmitExecutorLease(ctx, localExecutor, 3)
	if !errors.Is(err, errLeaseRootsMoved) || drop != nil || attempts != maxLeaseRootAttempts {
		t.Fatalf("moving root set: got (%t, %v) after %d attempts, want a refusal after %d", drop != nil, err, attempts, maxLeaseRootAttempts)
	}
}

// TestAdmitExecutorLease_CleanupFailureNotRetried: when the root set moved and closing a root then failed, the
// failure is returned at once instead of being hidden by a successful retry.
func TestAdmitExecutorLease_CleanupFailureNotRetried(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local admission requires Linux")
	}
	ctx, tmpBase, _ := localRootsFixture(t, true)
	restore := foreignOwner(t, tmpBase)
	attempts := 0
	leaseRootsResolved = func() { attempts++; restore() }
	t.Cleanup(func() { leaseRootsResolved = nil })
	planted := errors.New("planted close failure")
	prevClose := closeLeaseRoot
	closeLeaseRoot = func(root *os.Root) error { return errors.Join(prevClose(root), planted) }
	t.Cleanup(func() { closeLeaseRoot = prevClose })
	_, drop, err := AdmitExecutorLease(ctx, localExecutor, 3)
	if !errors.Is(err, planted) || drop != nil || attempts != 1 {
		t.Fatalf("cleanup failure on a moved set: got (%t, %v) after %d attempts, want the close failure after 1", drop != nil, err, attempts)
	}
}

// TestAdmitExecutorLease_RecheckKeepsCause: a lookup failure other than an absent path during the check under the
// locks is returned with its cause, not read as a moved root and retried.
func TestAdmitExecutorLease_RecheckKeepsCause(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local admission requires Linux")
	}
	ctx, tmpBase, _ := localRootsFixture(t, false)
	leaf := localLeaseDirUnder(tmpBase)
	armed := false
	prev := lstatLeaseRoot
	lstatLeaseRoot = func(name string) (os.FileInfo, error) {
		if armed && name == leaf {
			return nil, &os.PathError{Op: "lstat", Path: name, Err: syscall.EIO}
		}
		return prev(name)
	}
	t.Cleanup(func() { lstatLeaseRoot = prev })
	leaseRootsResolved = func() { armed = true }
	t.Cleanup(func() { leaseRootsResolved = nil })
	_, drop, err := AdmitExecutorLease(ctx, localExecutor, 3)
	if !errors.Is(err, syscall.EIO) || errors.Is(err, errLeaseRootsMoved) || drop != nil {
		t.Fatalf("I/O failure in the re-check: got (%t, %v), want the EIO cause", drop != nil, err)
	}
}

// aliasLeaseDirs replaces the run-user root's lease folder with a link to the temporary root's, so both roots reach
// one inode as a bind mount would make them.
func aliasLeaseDirs(t *testing.T, tmpBase, runBase string) {
	t.Helper()
	if err := os.RemoveAll(filepath.Join(runBase, executorLeasesDir)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(tmpBase, executorLeasesDir), filepath.Join(runBase, executorLeasesDir)); err != nil {
		t.Fatal(err)
	}
}

// TestAdmitExecutorLease_SameInodeOnce: two roots whose lease directories are one inode (here a linked subdirectory, as a
// bind mount would make them) are locked and counted once, so admission does not wait on its own lock.
func TestAdmitExecutorLease_SameInodeOnce(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local admission requires Linux")
	}
	ctx, tmpBase, runBase := localRootsFixture(t, true)
	dirs, err := localLeaseDirs(ctx, localExecutor) // creates both roots
	if err != nil || len(dirs) != 2 {
		t.Fatalf("both roots: got (%q, %v)", dirs, err)
	}
	aliasLeaseDirs(t, tmpBase, runBase)
	count, release, err := AdmitExecutorLease(ctx, localExecutor, 3)
	if err != nil || release == nil || count != 1 {
		t.Fatalf("lease with aliased roots: got (%d, %v)", count, err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
}

// TestAdmitExecutorLease_RootsAliasBeforeOpen aliases the second directory after listing returned two distinct paths.
func TestAdmitExecutorLease_RootsAliasBeforeOpen(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local admission requires Linux")
	}
	ctx, tmpBase, runBase := localRootsFixture(t, true)
	previous := openLeaseRoot
	aliased := false
	openLeaseRoot = func(dir string) (*os.Root, error) {
		if dir == localLeaseDirUnder(runBase) && !aliased {
			aliasLeaseDirs(t, tmpBase, runBase)
			aliased = true
		}
		return previous(dir)
	}
	t.Cleanup(func() { openLeaseRoot = previous })
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	count, release, err := AdmitExecutorLease(ctx, localExecutor, 3)
	if !aliased || err != nil || release == nil || count != 1 {
		t.Fatalf("lease after the second path became an alias: aliased=%t, count=%d, release=%t, err=%v", aliased, count, release != nil, err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
}

// TestAdmitExecutorLease_MkdirDeadline checks that a blocked mkdir cannot spend the wait budget or publish a lease later.
func TestAdmitExecutorLease_MkdirDeadline(t *testing.T) {
	runtimeDir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	previous := mkdirExecutorLeaseDir
	t.Cleanup(func() { mkdirExecutorLeaseDir = previous })
	synctest.Test(t, func(t *testing.T) {
		finished := make(chan struct{})
		mkdirExecutorLeaseDir = func(dir string, mode os.FileMode) error {
			defer close(finished)
			time.Sleep(500 * time.Millisecond)
			return previous(dir, mode)
		}
		const wait = 200 * time.Millisecond
		ctx, cancel := context.WithTimeout(t.Context(), wait)
		defer cancel()
		start := time.Now()
		count, release, err := AdmitExecutorLease(ctx, "home", 0)
		if release != nil {
			t.Error(release())
		}
		if elapsed := time.Since(start); elapsed != wait || !errors.Is(err, context.DeadlineExceeded) || count != 0 || release != nil {
			t.Fatalf("reservation at %s: count=%d, release=%t, err=%v; want deadline at %s", elapsed, count, release != nil, err, wait)
		}
		<-finished
		assertNoLeaseFiles(t, filepath.Join(runtimeDir, executorLeasesDir, "home"))
	})
}

// TestOpenLeaseRoots_RootBound_3D verifies the lease-root bound (HISS-02, Sourcery on PR 2105): maxLeaseRoots
// directories open, one more is refused before any opens, and a scan or count over too many roots is refused.
func TestOpenLeaseRoots_RootBound_3D(t *testing.T) {
	dirs := make([]string, 0, maxLeaseRoots+1)
	for i := 0; i <= maxLeaseRoots; i++ {
		dirs = append(dirs, t.TempDir())
	}
	roots, closeRoots, err := openLeaseRoots("bound", dirs[:maxLeaseRoots])
	if err != nil || len(roots) != maxLeaseRoots {
		t.Fatalf("positive: %d dirs at the bound: roots=%d err=%v", maxLeaseRoots, len(roots), err)
	}
	if err := closeRoots(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, _, err := openLeaseRoots("bound", dirs); err == nil ||
		!strings.Contains(err.Error(), fmt.Sprintf("%d lease directories exceed the bound of %d", len(dirs), maxLeaseRoots)) {
		t.Fatalf("negative: %d dirs past the bound: err=%v, want the bound refusal naming count", len(dirs), err)
	}
	over := make([]*os.Root, maxLeaseRoots+1)
	if _, err := scanLocalLeaseRoots(context.Background(), over); err == nil ||
		!strings.Contains(err.Error(), fmt.Sprintf("%d roots exceed the bound of %d", len(over), maxLeaseRoots)) {
		t.Fatalf("boundary: scan over %d roots: err=%v, want the bound refusal naming count", len(over), err)
	}
	if _, err := countLeaseRoots(context.Background(), "local", "", over); err == nil ||
		!strings.Contains(err.Error(), fmt.Sprintf("%d lease roots exceed the bound of %d", len(over), maxLeaseRoots)) {
		t.Fatalf("boundary: count over %d roots: err=%v, want the bound refusal naming count", len(over), err)
	}
}

// captureSlogWarnings routes the default slog logger to a buffer for the duration of t.
func captureSlogWarnings(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &buf
}

// TestScanExecutorLeases_OversizedHeldLease_3D verifies that a held local lease whose payload exceeds
// maxLocalLeaseBytes counts as one unkeyed holder and logs once instead of failing the scan (Sourcery on PR 2105),
// that a payload at the bound is read without warning, and that an unheld oversized lease is removed as stale.
func TestScanExecutorLeases_OversizedHeldLease_3D(t *testing.T) {
	for _, tc := range []struct {
		name     string
		size     int
		hold     bool
		want     int
		wantWarn int
	}{
		{"positive_oversized_held_counts_unkeyed", maxLocalLeaseBytes + 1, true, 1, 1},
		{"boundary_payload_at_the_bound_counts", maxLocalLeaseBytes, true, 1, 0},
		{"negative_oversized_unheld_is_stale", maxLocalLeaseBytes + 1, false, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			warnings := captureSlogWarnings(t)
			dir := t.TempDir()
			plantPeerLease(t, filepath.Join(dir, "peer.lock"), tc.size, tc.hold)
			sessions := make(map[string]bool)
			count, err := scanExecutorLeases(context.Background(), localExecutor, "", openTestRoot(t, dir), sessions)
			if err != nil || count != tc.want || len(sessions) != 0 || strings.Count(warnings.String(), "level=WARN") != tc.wantWarn {
				t.Fatalf("scan: count %d err %v sessions %v warnings %q, want %d holders, %d warnings",
					count, err, sessions, warnings.String(), tc.want, tc.wantWarn)
			}
			// A held lease stays; an unheld one is removed as stale, not only left uncounted (CodeRabbit on PR 2105).
			if _, statErr := os.Lstat(filepath.Join(dir, "peer.lock")); tc.hold == errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("peer.lock after the scan: stat err %v, want present=%v", statErr, tc.hold)
			}
		})
	}
}

// TestScanExecutorLeases_UnreadableSidecar_3D pins CodeRabbit's PR 2105 finding: a held lease whose sidecar cannot be
// read counts as an unkeyed holder instead of failing the queue poll; context cancellation still fails the scan.
func TestScanExecutorLeases_UnreadableSidecar_3D(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-0 file, so the sidecar cannot be made unreadable")
	}
	key := strings.Repeat("a", sessionKeyHexLen)
	for _, tc := range []struct {
		name    string
		mode    os.FileMode
		cancel  bool
		want    int
		keyed   bool
		wantErr bool
	}{
		{"positive_unreadable_sidecar_counts_unkeyed", 0, false, 1, false, false},
		{"boundary_readable_sidecar_keeps_its_key", 0o600, false, 1, true, false},
		{"negative_cancelled_scan_fails", 0, true, 0, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			plantPeerLease(t, filepath.Join(dir, "peer.lock"), 8, true)
			sidecar := filepath.Join(dir, sessionSidecar("peer.lock"))
			if err := os.WriteFile(sidecar, []byte(key), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(sidecar, tc.mode); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.cancel {
				cancel()
			}
			sessions := make(map[string]bool)
			count, err := scanExecutorLeases(ctx, localExecutor, "", openTestRoot(t, dir), sessions)
			if (err != nil) != tc.wantErr || count != tc.want || sessions[key] != tc.keyed {
				t.Fatalf("scan: count %d err %v keyed %v, want %d holders, error %v, keyed %v",
					count, err, sessions[key], tc.want, tc.wantErr, tc.keyed)
			}
		})
	}
}

// TestScanExecutorLeaseEntries_OrphanSidecars_3D pins CodeRabbit's PR 2105 finding: a sidecar whose lease is gone is
// reaped under the directory lock, so orphans that released binaries leave cannot fill the cap.
func TestScanExecutorLeaseEntries_OrphanSidecars_3D(t *testing.T) {
	planted := []string{"held.lock", "held.session", "gone.session", "1-2-ab-u.wait"}
	for _, tc := range []struct {
		name     string
		executor string
		want     []string
	}{
		{"positive_orphans_reaped_owned_kept", localExecutor, []string{"1-2-ab-u.wait", "held.lock", "held.session"}},
		{"negative_remote_executor_keeps_every_entry", "remote", slices.Sorted(slices.Values(planted))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			plantEntries(t, dir, planted)
			entries, err := scanExecutorLeaseEntries(context.Background(), tc.executor, openTestRoot(t, dir))
			if got := sortedEntryNames(entries); err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("entries %v err %v, want %v", got, err, tc.want)
			}
		})
	}
	t.Run("boundary_a_full_cap_of_orphans_clears", func(t *testing.T) {
		dir := t.TempDir()
		orphans := make([]string, 0, maxExecutorLeaseDirEntries+1)
		for i := range maxExecutorLeaseDirEntries {
			orphans = append(orphans, fmt.Sprintf("orphan-%04d.session", i))
		}
		plantEntries(t, dir, append(orphans, "held.lock"))
		entries, err := scanExecutorLeaseEntries(context.Background(), localExecutor, openTestRoot(t, dir))
		if got := sortedEntryNames(entries); err != nil || !slices.Equal(got, []string{"held.lock"}) {
			t.Fatalf("entries %v err %v, want only held.lock", got, err)
		}
	})
}

// TestScanExecutorLeaseEntries_ReapKeepsOverflowVisible pins CodeRabbit's PR 2105 finding: a directory past the cap
// whose first page held orphan sidecars still reads as past the cap after the reap, so callers refuse instead of
// counting a page that shrank below the cap; a directory the reap brings below the cap reads complete.
func TestScanExecutorLeaseEntries_ReapKeepsOverflowVisible(t *testing.T) {
	plant := func(t *testing.T, orphans, leases int) string {
		t.Helper()
		dir := t.TempDir()
		names := make([]string, 0, orphans+leases)
		for i := range orphans {
			names = append(names, fmt.Sprintf("orphan-%04d.session", i))
		}
		for i := range leases {
			names = append(names, fmt.Sprintf("live-%04d.lock", i))
		}
		plantEntries(t, dir, names)
		return dir
	}
	entries, err := scanExecutorLeaseEntries(context.Background(), localExecutor, openTestRoot(t, plant(t, 1100, 1100)))
	if err != nil || len(entries) <= maxExecutorLeaseDirEntries {
		t.Fatalf("planted: 1100 live leases past the cap read as %d entries (err %v); want a full page", len(entries), err)
	}
	entries, err = scanExecutorLeaseEntries(context.Background(), localExecutor, openTestRoot(t, plant(t, 1100, 600)))
	if err != nil || len(entries) != 600 {
		t.Fatalf("600 live leases behind 1100 orphans read as %d entries (err %v); want all 600 after the reap", len(entries), err)
	}
}

// plantEntries creates an empty file for each name in dir.
func plantEntries(t *testing.T, dir string, names []string) {
	t.Helper()
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// sortedEntryNames returns the names of entries in lexical order.
func sortedEntryNames(entries []os.DirEntry) []string {
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	slices.Sort(names)
	return names
}

// plantPeerLease writes a lease payload of size bytes at path and, with hold, keeps an exclusive flock on it until
// the test ends, as a live holder does.
func plantPeerLease(t *testing.T, path string, size int, hold bool) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Repeat("x", size)), 0o600); err != nil {
		t.Fatal(err)
	}
	if !hold {
		return
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
}

// openTestRoot opens dir as an os.Root closed when the test ends.
func openTestRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

// holdLeaseRoots takes the directory lock of executor name, as a count of running steps does, until free is called.
func holdLeaseRoots(t *testing.T, name string) (free func()) {
	t.Helper()
	held, freed, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- withLockedLeaseRoots(t.Context(), name, func([]*os.Root) error {
			close(held)
			<-freed
			return nil
		})
	}()
	select {
	case <-held:
	case err := <-done:
		t.Fatalf("the lock was not taken: %v", err)
	}
	return func() {
		close(freed)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}

// TestAdmitExecutorLease_UncappedCountsUnderTheDirectoryLock holds the directory lock as a count of running steps does: a
// remote reservation neither counts nor removes a stale lease until the lock is free.
func TestAdmitExecutorLease_UncappedCountsUnderTheDirectoryLock(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	dir, err := executorLeaseDir(t.Context(), "home")
	if err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, "1-0123456789abcdef.lock")
	if err := os.WriteFile(stale, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	free := holdLeaseRoots(t, "home")
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	count, release, err := AdmitExecutorLease(ctx, "home", 0)
	_, statErr := os.Stat(stale)
	free()
	if err == nil || release != nil || count != 0 || statErr != nil {
		t.Errorf("under a held lock: count %d, release %t, %v; the stale lease: %v", count, release != nil, err, statErr)
	}
	count, release, err = AdmitExecutorLease(t.Context(), "home", 0)
	if err != nil || count != 1 {
		t.Fatalf("with the lock free: count %d, %v", count, err)
	}
	if _, statErr = os.Stat(stale); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("the stale lease stayed: %v", statErr)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
}
