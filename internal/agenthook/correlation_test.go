package agenthook

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

func TestCorrelationStorePositive(t *testing.T) {
	store, err := newCorrelationStore(t.Context(), "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	want := config.Resolution{Register: config.TextRegisterInternal, MaxTokens: 512, Source: "tasks.ci_debugging"}
	if err := store.reserve(t.Context(), "claude", "session", "tool", want, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := store.promote(t.Context(), "claude", "session", "tool", "agent"); err != nil {
		t.Fatal(err)
	}
	if got, err := store.active(t.Context(), "claude", "session", "agent"); err != nil || got.Resolution != want {
		t.Fatalf("correlation = %+v, %v", got, err)
	}
	if err := store.markHandbackValidated(t.Context(), "claude", "session", "agent", "handback", "report"); err != nil {
		t.Fatal(err)
	}
	if err := store.markHandbackDelivered(t.Context(), "claude", "session", "agent", "handback", "report"); err != nil {
		t.Fatal(err)
	}
	delivered, err := correlationName("delivered", "claude", "session", "agent")
	if err != nil {
		t.Fatal(err)
	}
	active, err := correlationName("active", "claude", "session", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := store.active(t.Context(), "claude", "session", "agent"); err != nil || !got.HandbackDelivered {
		t.Fatalf("delivered correlation = %+v, %v", got, err)
	}
	if _, err := os.Lstat(filepath.Join(store.dir, active)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("active correlation remained after delivery: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(store.dir, delivered)); err != nil {
		t.Fatalf("delivered correlation missing: %v", err)
	}
	if err := store.complete(t.Context(), "claude", "session", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.active(t.Context(), "claude", "session", "agent"); err == nil {
		t.Fatal("completed correlation remained readable")
	}
}

func TestCorrelationStoreNegative(t *testing.T) {
	if _, err := newCorrelationStore(t.Context(), "", "relative"); err == nil {
		t.Fatal("relative override accepted")
	}
	store, err := newCorrelationStore(t.Context(), "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	resolution := config.Resolution{Register: config.TextRegisterInternal, Source: "surfaces.agent"}
	for name, call := range map[string]func() error{
		"empty id": func() error { return store.reserve(t.Context(), "claude", "", "tool", resolution, "") },
		"long id": func() error {
			return store.reserve(t.Context(), "claude", "session", string(make([]byte, MaxCorrelationIDBytes+1)), resolution, "")
		},
		"missing bind": func() error {
			_, err := store.promote(t.Context(), "claude", "session", "missing", "agent")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := call(); err == nil {
				t.Fatal("invalid correlation accepted")
			}
		})
	}
}

// TestCorrelationStoreEvictsOldestAtCapacity: below the cap nothing is evicted; at the cap a
// reservation evicts exactly the least recently written row, never a newer one, and a
// conflicting reservation evicts nothing.
func TestCorrelationStoreEvictsOldestAtCapacity(t *testing.T) {
	dir := t.TempDir()
	store, err := newCorrelationStore(t.Context(), "", dir)
	if err != nil {
		t.Fatal(err)
	}
	resolution := config.Resolution{Register: config.TextRegisterInternal, Source: "surfaces.agent"}
	for index := 0; index < MaxCorrelationEntries; index++ {
		if err := store.reserve(t.Context(), "claude", "session", fmt.Sprintf("tool-%03d", index), resolution, ""); err != nil {
			t.Fatalf("reserve %d: %v", index, err)
		}
	}
	requireStoreRows(t, dir, MaxCorrelationEntries)
	oldest := correlationPath(t, dir, "pending", "tool-064")
	older := time.Now().Add(-time.Minute)
	if err := os.Chtimes(oldest, older, older); err != nil {
		t.Fatal(err)
	}
	if err := store.reserve(t.Context(), "claude", "session", "tool-010", resolution, ""); err == nil {
		t.Fatal("conflicting reservation accepted")
	}
	if _, err := os.Lstat(oldest); err != nil {
		t.Fatalf("a refused reservation evicted a row: %v", err)
	}
	if err := store.reserve(t.Context(), "claude", "session", "overflow", resolution, ""); err != nil {
		t.Fatalf("reservation at capacity refused: %v", err)
	}
	requireStoreRows(t, dir, MaxCorrelationEntries)
	if _, err := os.Lstat(oldest); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oldest row survived eviction: %v", err)
	}
	for _, kept := range []string{"tool-000", "tool-063", "tool-065", "tool-127", "overflow"} {
		if _, err := os.Lstat(correlationPath(t, dir, "pending", kept)); err != nil {
			t.Fatalf("%s was evicted instead of the oldest row: %v", kept, err)
		}
	}
}

// fillBoundRows reserves and binds count agents, aged so that index 0 is the oldest of them and
// all are older than any reservation fillReservations writes.
func fillBoundRows(t *testing.T, store correlationStore, count int) {
	t.Helper()
	resolution := config.Resolution{Register: config.TextRegisterInternal, Source: "surfaces.agent"}
	for index := 0; index < count; index++ {
		tool, agent := fmt.Sprintf("bound-tool-%03d", index), fmt.Sprintf("bound-%03d", index)
		if err := store.reserve(t.Context(), "claude", "session", tool, resolution, ""); err != nil {
			t.Fatalf("reserve %d: %v", index, err)
		}
		if _, err := store.promote(t.Context(), "claude", "session", tool, agent); err != nil {
			t.Fatalf("promote %d: %v", index, err)
		}
		stamp := time.Now().Add(-time.Hour + time.Duration(index)*time.Second)
		if err := os.Chtimes(correlationPath(t, store.dir, "active", agent), stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
}

// fillReservations writes count reservations that never got a receipt or an abort, index 0 the
// oldest, every one newer than every bound row of fillBoundRows. The rows are written past
// reserve, which would evict: a store over the cap is what a crash between launches leaves.
func fillReservations(t *testing.T, store correlationStore, count int) {
	t.Helper()
	resolution := config.Resolution{Register: config.TextRegisterInternal, Source: "surfaces.agent"}
	for index := 0; index < count; index++ {
		tool := fmt.Sprintf("aborted-tool-%03d", index)
		name, err := correlationName("pending", "claude", "session", tool)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.write(name, correlationEntry{Resolution: resolution, CreatedAt: time.Now().UTC().Unix()}); err != nil {
			t.Fatalf("write reservation %d: %v", index, err)
		}
		stamp := time.Now().Add(-time.Minute + time.Duration(index)*time.Second)
		if err := os.Chtimes(filepath.Join(store.dir, name), stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCorrelationStoreEvictsReservationsBeforeBindings: at the cap a launch evicts rows that have
// no launch receipt (a reservation whose receipt or abort never ran, because the launcher failed
// between them) before any bound agent, oldest first inside each class, so one failed launch
// never makes an unrelated live agent's return unowned. A bound row goes only when no
// reservation is left, which an over-full store reaches last.
func TestCorrelationStoreEvictsReservationsBeforeBindings(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		bound, reserved            int
		goneBound, goneReservation []int
	}{
		{"an unaborted reservation, newest row of the store, goes first", MaxCorrelationEntries - 1, 1, nil, []int{0}},
		{"the oldest reservation goes, not the newer one", MaxCorrelationEntries - 2, 2, nil, []int{0}},
		{"without a reservation the oldest binding goes", MaxCorrelationEntries, 0, []int{0}, nil},
		{"an over-full store loses reservations, then the oldest binding", MaxCorrelationEntries, 2, []int{0}, []int{0, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			store, err := newCorrelationStore(t.Context(), "", dir)
			if err != nil {
				t.Fatal(err)
			}
			fillBoundRows(t, store, tc.bound)
			fillReservations(t, store, tc.reserved)
			resolution := config.Resolution{Register: config.TextRegisterInternal, Source: "surfaces.agent"}
			if err := store.reserve(t.Context(), "claude", "session", "overflow", resolution, ""); err != nil {
				t.Fatalf("reservation at capacity refused: %v", err)
			}
			requireStoreRows(t, dir, tc.bound+tc.reserved-len(tc.goneBound)-len(tc.goneReservation)+1)
			for index := 0; index < tc.bound; index++ {
				requireRow(t, correlationPath(t, dir, "active", fmt.Sprintf("bound-%03d", index)), !slices.Contains(tc.goneBound, index),
					fmt.Sprintf("bound row %d", index))
			}
			for index := 0; index < tc.reserved; index++ {
				requireRow(t, correlationPath(t, dir, "pending", fmt.Sprintf("aborted-tool-%03d", index)),
					!slices.Contains(tc.goneReservation, index), fmt.Sprintf("reservation %d", index))
			}
			requireRow(t, correlationPath(t, dir, "pending", "overflow"), true, "the new reservation")
		})
	}
}

// requireRow fails unless the row at path exists exactly when want says so.
func requireRow(t *testing.T, path string, want bool, label string) {
	t.Helper()
	_, err := os.Lstat(path)
	if want && err != nil {
		t.Fatalf("%s was evicted: %v", label, err)
	}
	if !want && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s survived eviction: %v", label, err)
	}
}

func TestCorrelationStoreReclaimsExpiredRowsBeforeEvicting(t *testing.T) {
	dir := t.TempDir()
	store, err := newCorrelationStore(t.Context(), "", dir)
	if err != nil {
		t.Fatal(err)
	}
	resolution := config.Resolution{Register: config.TextRegisterInternal, Source: "surfaces.agent"}
	for index := 0; index < MaxCorrelationEntries; index++ {
		if err := store.reserve(t.Context(), "claude", "session", fmt.Sprintf("tool-%03d", index), resolution, ""); err != nil {
			t.Fatalf("reserve %d: %v", index, err)
		}
	}
	stale := correlationPath(t, dir, "pending", "tool-100")
	old := time.Now().Add(-correlationActiveTTL - time.Minute)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	if err := store.reserve(t.Context(), "claude", "session", "replacement", resolution, ""); err != nil {
		t.Fatalf("stale slot was not reclaimed: %v", err)
	}
	requireStoreRows(t, dir, MaxCorrelationEntries)
	if _, err := os.Lstat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired row survived: %v", err)
	}
	if _, err := os.Lstat(correlationPath(t, dir, "pending", "tool-000")); err != nil {
		t.Fatalf("a live row was evicted although an expired one freed the slot: %v", err)
	}
}

// TestCorrelationStoreSweepsAbandonedTempFiles: a writer killed mid-write leaves a
// util.WriteFileAtomic temporary file; one older than the lock lease is removed, a fresh one
// (a writer that may still hold the lock) is kept, and a foreign file is never touched.
func TestCorrelationStoreSweepsAbandonedTempFiles(t *testing.T) {
	dir := t.TempDir()
	store, err := newCorrelationStore(t.Context(), "", dir)
	if err != nil {
		t.Fatal(err)
	}
	abandoned := filepath.Join(dir, util.AtomicTempPrefix+"pending-abandoned.json-1")
	fresh := filepath.Join(dir, util.AtomicTempPrefix+"pending-fresh.json-2")
	foreign := filepath.Join(dir, "notes.txt")
	for _, path := range []string{abandoned, fresh, foreign} {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-correlationLockTTL - time.Minute)
	for _, path := range []string{abandoned, foreign} {
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	resolution := config.Resolution{Register: config.TextRegisterInternal, Source: "surfaces.agent"}
	if err := store.reserve(t.Context(), "claude", "session", "tool", resolution, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(abandoned); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("abandoned temporary file survived: %v", err)
	}
	for _, path := range []string{fresh, foreign} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("%s was removed: %v", filepath.Base(path), err)
		}
	}
}

func correlationPath(t *testing.T, dir, kind, identifier string) string {
	t.Helper()
	name, err := correlationName(kind, "claude", "session", identifier)
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, name)
}

func TestCorrelationStoreReclaimsShortPendingLeaseButKeepsActiveAgent(t *testing.T) {
	dir := t.TempDir()
	store, err := newCorrelationStore(t.Context(), "", dir)
	if err != nil {
		t.Fatal(err)
	}
	resolution := config.Resolution{Register: config.TextRegisterInternal, Source: "surfaces.agent"}
	if err := store.reserve(t.Context(), "claude", "session", "stale-tool", resolution, ""); err != nil {
		t.Fatal(err)
	}
	pending, err := correlationName("pending", "claude", "session", "stale-tool")
	if err != nil {
		t.Fatal(err)
	}
	oldPending := time.Now().Add(-6 * time.Minute)
	if err := os.Chtimes(filepath.Join(dir, pending), oldPending, oldPending); err != nil {
		t.Fatal(err)
	}
	if err := store.reserve(t.Context(), "claude", "session", "stale-tool", resolution, ""); err != nil {
		t.Fatalf("five-minute pending lease was not reclaimed: %v", err)
	}
	if _, err := store.promote(t.Context(), "claude", "session", "stale-tool", "active-agent"); err != nil {
		t.Fatal(err)
	}
	active, err := correlationName("active", "claude", "session", "active-agent")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(dir, active), oldPending, oldPending); err != nil {
		t.Fatal(err)
	}
	if _, err := store.active(t.Context(), "claude", "session", "active-agent"); err != nil {
		t.Fatalf("active agent was reaped on the pending lease: %v", err)
	}
}

func TestCorrelationStoreConcurrentReservations(t *testing.T) {
	store, err := newCorrelationStore(t.Context(), "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	store.lockWait = 2 * time.Minute
	resolution := config.Resolution{Register: config.TextRegisterInternal, Source: "surfaces.agent"}
	const workers = 16
	errorsSeen := make(chan error, workers)
	var group sync.WaitGroup
	for index := 0; index < workers; index++ {
		group.Add(1)
		go func(worker int) {
			defer group.Done()
			errorsSeen <- store.reserve(context.Background(), "claude", "session", fmt.Sprintf("tool-%d", worker), resolution, "")
		}(index)
	}
	group.Wait()
	close(errorsSeen)
	for err := range errorsSeen {
		if err != nil {
			t.Fatal(err)
		}
	}
}

// Negative (#1566): production correlationStore leaves lockWait unset and uses correlationLockWait.
func TestCorrelationStoreProductionLockWaitBound(t *testing.T) {
	store, err := newCorrelationStore(t.Context(), "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got := store.lockWaitBound(); got != correlationLockWait {
		t.Fatalf("production store.lockWaitBound() = %v, want correlationLockWait (%v)", got, correlationLockWait)
	}
}

// holdCorrelationLock keeps the store locked until the test explicitly releases it.
func holdCorrelationLock(t *testing.T, dir string) func() {
	t.Helper()
	if err := util.MkdirSecure(dir, util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(dir, correlationLockName)
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.Remove(lock); err != nil {
			t.Fatal(err)
		}
	}
}

// newSlowHolderStore creates a store in a temporary directory whose lock wait bound outlasts hold.
func newSlowHolderStore(t *testing.T, hold time.Duration) (correlationStore, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := newCorrelationStore(t.Context(), "", dir)
	if err != nil {
		t.Fatal(err)
	}
	if store.lockWaitBound() <= hold {
		t.Fatalf("lock wait %s does not outlast the %s hold", store.lockWaitBound(), hold)
	}
	return store, dir
}

// measureCorrelationHolderWait orders a reservation behind a signalled holder. The
// caller runs inside synctest: scheduler and filesystem delays never advance its clock.
func measureCorrelationHolderWait(t *testing.T, hold, gap time.Duration) (time.Duration, time.Duration) {
	t.Helper()
	store, dir := newSlowHolderStore(t, hold)
	began := time.Now()
	release := holdCorrelationLock(t, dir)
	done := make(chan error, 1)
	resolution := config.Resolution{Register: config.TextRegisterInternal, Source: "surfaces.agent"}
	go func() {
		done <- store.reserve(t.Context(), "claude", "session", "tool", resolution, "")
	}()
	synctest.Wait()
	requireCorrelationHolderBlocked(t, done)
	synctest.Sleep(gap)
	oldBegan := time.Now()
	synctest.Sleep(hold - gap)
	requireCorrelationHolderBlocked(t, done)
	release()
	synctest.Sleep(correlationLockDelay)
	if err := <-done; err != nil {
		t.Fatalf("reserve behind the holder: %v", err)
	}
	return time.Since(oldBegan), time.Since(began)
}

// requireCorrelationHolderBlocked refuses a waiter that completes before holder release.
func requireCorrelationHolderBlocked(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("reservation completed before holder release: %v", err)
	default:
	}
}

// TestCorrelationStoreWaitsForASlowHolder keeps the lock past the old 400ms bound.
func TestCorrelationStoreWaitsForASlowHolder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const hold = 700 * time.Millisecond
		_, took := measureCorrelationHolderWait(t, hold, 0)
		if took != hold+correlationLockDelay {
			t.Fatalf("fake-clock wait = %s, want hold plus one retry", took)
		}
	})
}

// TestCorrelationStoreSlowHolderWaitPlantedDelay proves the old measurement omits
// the planted gap. Exact fake-clock deltas keep the negative case independent of load.
func TestCorrelationStoreSlowHolderWaitPlantedDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			hold = 700 * time.Millisecond
			gap  = 300 * time.Millisecond
		)
		old, fixed := measureCorrelationHolderWait(t, hold, gap)
		want := hold + correlationLockDelay
		if fixed != want {
			t.Fatalf("fake-clock wait = %s, want %s", fixed, want)
		}
		if old != want-gap || old == want {
			t.Fatalf("planted old measurement = %s; must omit the %s gap from %s", old, gap, want)
		}
	})
}

// A lock held past the wait bound, or past the caller's deadline, is an error, and the wait
// ends at whichever comes first.
func TestCorrelationStoreLockWaitEndsAtItsBound(t *testing.T) {
	resolution := config.Resolution{Register: config.TextRegisterInternal, Source: "surfaces.agent"}
	cases := []struct {
		name     string
		lockWait time.Duration
		deadline time.Duration
		want     func(error) bool
	}{
		{"wait bound", 150 * time.Millisecond, time.Minute, func(err error) bool {
			return err != nil && strings.Contains(err.Error(), "remained locked for 150ms")
		}},
		{"caller deadline", time.Minute, 150 * time.Millisecond, func(err error) bool {
			return errors.Is(err, context.DeadlineExceeded)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			release := holdCorrelationLock(t, dir)
			store := correlationStore{dir: dir, lockWait: tc.lockWait}
			ctx, cancel := context.WithTimeout(t.Context(), tc.deadline)
			defer cancel()
			// The holder remains locked until reserve reports its bound or deadline.
			if err := store.reserve(ctx, "claude", "session", "tool", resolution, ""); !tc.want(err) {
				t.Fatalf("reserve against a held lock: %v", err)
			}
			release()
		})
	}
}

// A wait bound shorter than one retry delay still tries the lock once: a free lock is taken,
// a held one is reported without waiting.
func TestCorrelationStoreLockWaitBelowOneDelayTriesOnce(t *testing.T) {
	resolution := config.Resolution{Register: config.TextRegisterInternal, Source: "surfaces.agent"}
	free := correlationStore{dir: t.TempDir(), lockWait: time.Nanosecond}
	if err := free.reserve(t.Context(), "claude", "session", "tool", resolution, ""); err != nil {
		t.Fatalf("a free lock was not taken: %v", err)
	}
	dir := t.TempDir()
	release := holdCorrelationLock(t, dir)
	held := correlationStore{dir: dir, lockWait: time.Nanosecond}
	err := held.reserve(t.Context(), "claude", "session", "tool", resolution, "")
	if err == nil || !strings.Contains(err.Error(), "remained locked") {
		t.Fatalf("a held lock was not reported: %v", err)
	}
	release()
	if (correlationStore{}).lockWaitBound() != correlationLockWait {
		t.Fatalf("an unset lock wait is %s, want %s", (correlationStore{}).lockWaitBound(), correlationLockWait)
	}
}

func TestCorrelationStoreReclaimsStaleLock(t *testing.T) {
	dir := t.TempDir()
	store, err := newCorrelationStore(t.Context(), "", dir)
	if err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(dir, ".lock")
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-correlationLockTTL - time.Minute)
	if err := os.Chtimes(lock, old, old); err != nil {
		t.Fatal(err)
	}
	resolution := config.Resolution{Register: config.TextRegisterInternal, Source: "surfaces.agent"}
	if err := store.reserve(t.Context(), "claude", "session", "tool", resolution, ""); err != nil {
		t.Fatalf("stale lock was not reclaimed: %v", err)
	}
}

// fillCorrelationDir writes count empty files named prefix-<n> into dir, aged by age.
func fillCorrelationDir(t *testing.T, dir, prefix string, count int, age time.Duration) {
	t.Helper()
	stamp := time.Now().Add(-age)
	for index := 0; index < count; index++ {
		path := filepath.Join(dir, fmt.Sprintf("%s-%04d", prefix, index))
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCorrelationStoreScanBoundIsNotTheRowCap: the sweep reads up to correlationScanLimit
// entries, the lock included, and fails closed past it with the bound named. Exactly the
// bound is read in full.
func TestCorrelationStoreScanBoundIsNotTheRowCap(t *testing.T) {
	resolution := config.Resolution{Register: config.TextRegisterInternal, Source: "surfaces.agent"}
	atBound := t.TempDir()
	fillCorrelationDir(t, atBound, "foreign", correlationScanLimit-1, 0)
	store, err := newCorrelationStore(t.Context(), "", atBound)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.reserve(t.Context(), "claude", "session", "tool", resolution, ""); err != nil {
		t.Fatalf("%d entries with the lock were refused: %v", correlationScanLimit, err)
	}
	pastBound := t.TempDir()
	fillCorrelationDir(t, pastBound, "foreign", correlationScanLimit, 0)
	if store, err = newCorrelationStore(t.Context(), "", pastBound); err != nil {
		t.Fatal(err)
	}
	err = store.reserve(t.Context(), "claude", "session", "tool", resolution, "")
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("more than %d entries", correlationScanLimit)) {
		t.Fatalf("%d entries with the lock: %v", correlationScanLimit+1, err)
	}
	requireStoreRows(t, pastBound, 0)
}

// TestCorrelationStoreFullOfRowsSurvivesDebris: a full store plus abandoned temporary files
// and foreign entries, together far past the row cap, still takes a launch. The launch
// evicts one row, the sweep removes the abandoned files, and the foreign ones stay.
func TestCorrelationStoreFullOfRowsSurvivesDebris(t *testing.T) {
	dir := t.TempDir()
	store, err := newCorrelationStore(t.Context(), "", dir)
	if err != nil {
		t.Fatal(err)
	}
	resolution := config.Resolution{Register: config.TextRegisterInternal, Source: "surfaces.agent"}
	for index := 0; index < MaxCorrelationEntries; index++ {
		if err := store.reserve(t.Context(), "claude", "session", fmt.Sprintf("tool-%03d", index), resolution, ""); err != nil {
			t.Fatalf("reserve %d: %v", index, err)
		}
	}
	fillCorrelationDir(t, dir, util.AtomicTempPrefix+"pending-abandoned.json", 16, correlationLockTTL+time.Minute)
	fillCorrelationDir(t, dir, "foreign", 2*MaxCorrelationEntries, correlationActiveTTL+time.Hour)
	if err := store.reserve(t.Context(), "claude", "session", "launch", resolution, ""); err != nil {
		t.Fatalf("launch refused by debris: %v", err)
	}
	requireStoreRows(t, dir, MaxCorrelationEntries)
	if matches, err := filepath.Glob(filepath.Join(dir, util.AtomicTempPrefix+"*")); err != nil || len(matches) != 0 {
		t.Fatalf("abandoned temporary files survived the sweep: %v, %v", matches, err)
	}
	if matches, err := filepath.Glob(filepath.Join(dir, "foreign-*")); err != nil || len(matches) != 2*MaxCorrelationEntries {
		t.Fatalf("foreign entries = %d (%v), want all %d kept", len(matches), err, 2*MaxCorrelationEntries)
	}
}
