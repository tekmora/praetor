package agenthook

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/router"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	MaxCorrelationEntries   = 128
	MaxCorrelationIDBytes   = 1024
	correlationFileMaxBytes = 4096
	correlationLockDelay    = 10 * time.Millisecond
	// correlationLockWait bounds how long one call waits for the store lock. Holders
	// serialise, so a caller waits behind every holder queued before it: n concurrent
	// dispatches wait up to n-1 holds, and one hold is a directory sweep plus an fsynced
	// atomic write. On the Windows runner 16 concurrent reservations outlasted the earlier
	// fixed 400 ms (40 attempts of 10 ms), a wait the 10 s dispatch budget had room for
	// (#558). Every row that reaches the store runs under at least dispatchBudget; half of
	// it leaves the other half to the hold and the rest of the evaluation, and the caller's
	// own deadline still ends the wait earlier.
	correlationLockWait = dispatchBudget / 2
	correlationLockTTL  = 2 * time.Minute
	// correlationLockName is the lock file's name inside the store.
	correlationLockName   = ".lock"
	correlationPendingTTL = 5 * time.Minute
	// correlationReservationGrace is how long a reservation counts as a launch in flight. The
	// handshake from the pre-launch row to the async receipt runs under dispatchBudget, a
	// fraction of the lock lease, so a reservation older than the lease lost its receipt or
	// abort. Eviction takes only those first; a younger one ranks by age with the bound rows,
	// because parallel launches reserve before any receipt and a reservation that is still
	// bound to run must not go before a binding a killed agent leaked.
	correlationReservationGrace = correlationLockTTL
	// correlationDoomedPrefix and correlationDoomedSuffix name the marker a refused hook call
	// leaves for a row whose release it could not run: doomed-<64 hex>.mark, the digest being
	// the one in the row's own name (correlationName). The hook scripts write it with the
	// standard library alone (praetor_hook.py and helper_guard.py), because the engine is what
	// they could not start; TestDoomedMarkerSpellingIsThePythonOne holds this spelling, the row
	// names, the store folder and the bounds equal to the constants helper_guard.py carries.
	correlationDoomedPrefix = "doomed-"
	correlationDoomedSuffix = ".mark"
	// correlationRowSuffix ends the name of every row: <kind>-<64 hex>.json (correlationName).
	correlationRowSuffix = ".json"
	// correlationPendingPrefix starts the name of a reservation: a dispatch row that has no
	// launch receipt yet. Every other row is bound to an agent.
	correlationPendingPrefix = "pending-"
	correlationActiveTTL     = 24 * time.Hour
	correlationDirRel        = "praetor/agenthook-correlations"
	// correlationScanLimit bounds the entries of one sweep's directory read that are not doomed
	// markers (HISS-02). Only live rows count against MaxCorrelationEntries, and eviction keeps
	// them there; the rest of the bound is room for the lock, temporary files the sweep removes
	// once stale, and entries Praetor did not write, which the sweep leaves alone. More entries
	// than this fail closed with the bound named instead of being read in part.
	correlationScanLimit = 1024
	// correlationMarkerLimit is the room the read has for doomed markers on top of
	// correlationScanLimit: a marker is Praetor's own, the sweep removes it once its row is gone,
	// so a store full of markers whose rows left must take the next launch instead of refusing
	// it (the hook scripts leave at most MaxCorrelationEntries of them, and none without a row).
	correlationMarkerLimit = 1024
	// correlationReadLimit bounds the directory read: the entries counted by correlationScanLimit
	// and the markers of correlationMarkerLimit.
	correlationReadLimit = correlationScanLimit + correlationMarkerLimit
)

// correlationRowKinds are the states a row name carries: <kind>-<64 hex>.json. A reservation is
// pending, a launched agent's binding active, and a binding whose handback was delivered delivered.
var correlationRowKinds = []string{"pending", "active", "delivered"}

// errNoCorrelation reports an agent without a Praetor-owned dispatch binding: launched
// without a gated brief, already completed, or expired. Its text is not a Praetor-owned
// boundary, so callers report it as unenforceable instead of denying it.
var errNoCorrelation = errors.New("agent correlation missing")

type correlationEntry struct {
	// ClaudeSubagent records the routed override or requested model and effort.
	ClaudeSubagent  *router.ClaudeSubagentRoute `json:"claude_subagent,omitempty"`
	Resolution      config.Resolution           `json:"resolution"`
	CreatedAt       int64                       `json:"created_at"`
	HandbackDigest  string                      `json:"handback_digest,omitempty"`
	HandbackVerdict string                      `json:"handback_verdict,omitempty"`
	Task            string                      `json:"task,omitempty"`
	ResolvedModel   string                      `json:"resolved_model,omitempty"`
	// LaunchDigest is the SHA-256 of the prompt a read-only dispatch was rewritten to; the
	// dispatch receipt compares the prompt the agent launched with against it.
	LaunchDigest      string `json:"launch_digest,omitempty"`
	HandbackDelivered bool   `json:"-"`
}

type correlationStore struct {
	dir string
	// lockWait bounds the wait for the store lock; zero means correlationLockWait.
	lockWait time.Duration
}

func newCorrelationStore(ctx context.Context, root, override string) (correlationStore, error) {
	if override != "" {
		if !filepath.IsAbs(override) {
			return correlationStore{}, errors.New("correlation directory override must be absolute")
		}
		return correlationStore{dir: filepath.Clean(override)}, nil
	}
	result, err := util.RunGitProbe(ctx, root, maxRootBytes, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return correlationStore{}, fmt.Errorf("resolve shared Git directory: %w", err)
	}
	commonDir := strings.TrimSpace(string(result.Stdout))
	if !filepath.IsAbs(commonDir) {
		commonDir = filepath.Join(root, commonDir)
	}
	dir, err := util.ConfinePath(commonDir, correlationDirRel)
	if err != nil {
		return correlationStore{}, fmt.Errorf("resolve correlation directory: %w", err)
	}
	return correlationStore{dir: dir}, nil
}

// reserve stores the pending row of one gated dispatch. At MaxCorrelationEntries it evicts
// rows instead of refusing, doomed rows and stale reservations before the rest: a leaked
// binding (an agent killed before SubagentStop) must not shut off every later launch until its
// TTL runs out, a reservation that never got its receipt or abort (the launcher failed between
// them) and a row whose release a refused hook call could not run (a doomed marker) must not
// cost an unrelated live agent its binding, and a launch still in flight (reserved within
// correlationReservationGrace) must not lose its row to a binding that outlived its agent. An
// evicted agent's text is then unowned, a stated skip, never a hold.
func (s correlationStore) reserve(ctx context.Context, client, session, toolID string, resolution config.Resolution, launchDigest string) error {
	return s.reserveEntry(ctx, client, session, toolID, correlationEntry{Resolution: resolution, LaunchDigest: launchDigest})
}

func (s correlationStore) reserveEntry(ctx context.Context, client, session, toolID string, entry correlationEntry) error {
	name, err := correlationName("pending", client, session, toolID)
	if err != nil {
		return err
	}
	return s.withLock(ctx, func() error {
		live, cleanupErr := s.cleanup()
		if cleanupErr != nil {
			return cleanupErr
		}
		if absentErr := s.requireAbsent(name, "dispatch correlation already exists"); absentErr != nil {
			return absentErr
		}
		if evictErr := s.evictOldest(live); evictErr != nil {
			return evictErr
		}
		entry.CreatedAt = time.Now().UTC().Unix()
		return s.write(name, entry)
	})
}

// promote binds the pending row of a dispatch to the agent it launched and returns that row.
func (s correlationStore) promote(ctx context.Context, client, session, toolID, agentID string) (correlationEntry, error) {
	return s.promoteResolved(ctx, client, session, toolID, agentID, "")
}

func (s correlationStore) promoteResolved(ctx context.Context, client, session, toolID, agentID, resolvedModel string) (correlationEntry, error) {
	pending, err := correlationName("pending", client, session, toolID)
	if err != nil {
		return correlationEntry{}, err
	}
	active, err := correlationName("active", client, session, agentID)
	if err != nil {
		return correlationEntry{}, err
	}
	if resolvedModel == "" {
		resolvedModel = "none"
	}
	var entry correlationEntry
	err = s.withLock(ctx, func() error {
		if _, cleanupErr := s.cleanup(); cleanupErr != nil {
			return cleanupErr
		}
		var readErr error
		if entry, readErr = s.read(pending); readErr != nil {
			return fmt.Errorf("dispatch correlation missing: %w", readErr)
		}
		if absentErr := s.requireAbsent(active, "agent correlation already exists"); absentErr != nil {
			return absentErr
		}
		// The rename keeps the bind atomic; the resolved model is written onto the bound entry.
		if renameErr := s.rename(pending, active, "bind dispatch correlation"); renameErr != nil {
			return renameErr
		}
		entry.ResolvedModel = resolvedModel
		if writeErr := s.write(active, entry); writeErr != nil {
			return fmt.Errorf("record resolved model: %w", writeErr)
		}
		return nil
	})
	return entry, err
}

func (s correlationStore) cancelPending(ctx context.Context, client, session, toolID string) error {
	name, err := correlationName("pending", client, session, toolID)
	if err != nil {
		return err
	}
	return s.withLock(ctx, func() error {
		err := os.Remove(filepath.Join(s.dir, name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove pending correlation: %w", err)
		}
		return nil
	})
}

func (s correlationStore) active(ctx context.Context, client, session, agentID string) (correlationEntry, error) {
	active, err := correlationName("active", client, session, agentID)
	if err != nil {
		return correlationEntry{}, err
	}
	delivered, err := correlationName("delivered", client, session, agentID)
	if err != nil {
		return correlationEntry{}, err
	}
	var found correlationEntry
	err = s.withLock(ctx, func() error {
		if _, cleanupErr := s.cleanup(); cleanupErr != nil {
			return cleanupErr
		}
		entry, readErr := s.read(delivered)
		if readErr == nil {
			entry.HandbackDelivered = true
			found = entry
			return nil
		}
		if !errors.Is(readErr, os.ErrNotExist) {
			return fmt.Errorf("read delivered correlation: %w", readErr)
		}
		entry, readErr = s.readActive(active)
		if readErr != nil {
			return readErr
		}
		entry.HandbackVerdict = ""
		found = entry
		return nil
	})
	return found, err
}

func (s correlationStore) markHandbackValidated(ctx context.Context, client, session, agentID, toolID, text string) error {
	active, err := correlationName("active", client, session, agentID)
	if err != nil {
		return err
	}
	delivered, err := correlationName("delivered", client, session, agentID)
	if err != nil {
		return err
	}
	return s.withLock(ctx, func() error {
		if deliveredErr := s.requireUndelivered(delivered); deliveredErr != nil {
			return deliveredErr
		}
		entry, readErr := s.readActive(active)
		if readErr != nil {
			return readErr
		}
		entry.HandbackDigest = correlationHandbackDigest(toolID, text)
		entry.HandbackVerdict = claudeVerdictWord(text)
		return s.write(active, entry)
	})
}

func (s correlationStore) markHandbackDelivered(ctx context.Context, client, session, agentID, toolID, text string) error {
	active, err := correlationName("active", client, session, agentID)
	if err != nil {
		return err
	}
	delivered, err := correlationName("delivered", client, session, agentID)
	if err != nil {
		return err
	}
	return s.withLock(ctx, func() error {
		if deliveredErr := s.requireUndelivered(delivered); deliveredErr != nil {
			return deliveredErr
		}
		entry, readErr := s.readActive(active)
		if readErr != nil {
			return readErr
		}
		if !entry.handbackMatches(toolID, text) {
			return errors.New("handback receipt does not match a validated report")
		}
		return s.rename(active, delivered, "mark handback delivered")
	})
}

func (s correlationStore) cancelHandback(ctx context.Context, client, session, agentID, toolID, text string) error {
	active, err := correlationName("active", client, session, agentID)
	if err != nil {
		return err
	}
	return s.withLock(ctx, func() error {
		entry, readErr := s.readActive(active)
		if readErr != nil {
			return readErr
		}
		if !entry.handbackMatches(toolID, text) {
			return errors.New("handback abort does not match a validated report")
		}
		entry.HandbackDigest = ""
		entry.HandbackVerdict = ""
		return s.write(active, entry)
	})
}

// handbackMatches reports whether entry holds the provisional digest of exactly this
// validated report and tool use.
func (e correlationEntry) handbackMatches(toolID, text string) bool {
	return e.HandbackDigest != "" && e.HandbackDigest == correlationHandbackDigest(toolID, text)
}

// requireAbsent fails when the named row exists; exists names that conflict.
func (s correlationStore) requireAbsent(name, exists string) error {
	_, err := os.Lstat(filepath.Join(s.dir, name))
	if err == nil {
		return errors.New(exists)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect correlation: %w", err)
	}
	return nil
}

// requireUndelivered fails when the agent's handback was already delivered, or when the
// delivered row cannot be read.
func (s correlationStore) requireUndelivered(delivered string) error {
	_, err := s.read(delivered)
	if err == nil {
		return errors.New("subagent handback already delivered")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read delivered correlation: %w", err)
	}
	return nil
}

// rename moves one row to another name inside the store; action names the step in errors.
func (s correlationStore) rename(from, to, action string) error {
	fromPath, err := util.ConfinePath(s.dir, from)
	if err != nil {
		return fmt.Errorf("%s: %w", action, err)
	}
	toPath, err := util.ConfinePath(s.dir, to)
	if err != nil {
		return fmt.Errorf("%s: %w", action, err)
	}
	if err := os.Rename(fromPath, toPath); err != nil {
		return fmt.Errorf("%s: %w", action, err)
	}
	return nil
}

func (s correlationStore) complete(ctx context.Context, client, session, agentID string) error {
	active, err := correlationName("active", client, session, agentID)
	if err != nil {
		return err
	}
	delivered, err := correlationName("delivered", client, session, agentID)
	if err != nil {
		return err
	}
	return s.withLock(ctx, func() error {
		if removeErr := os.Remove(filepath.Join(s.dir, delivered)); removeErr == nil {
			return nil
		} else if !errors.Is(removeErr, os.ErrNotExist) {
			return fmt.Errorf("remove delivered correlation: %w", removeErr)
		}
		if removeErr := os.Remove(filepath.Join(s.dir, active)); removeErr != nil {
			return fmt.Errorf("remove agent correlation: %w", removeErr)
		}
		return nil
	})
}

func (s correlationStore) withLock(ctx context.Context, action func() error) (resultErr error) {
	if err := util.MkdirSecure(s.dir, util.SecureDirPerm); err != nil {
		return fmt.Errorf("create correlation store: %w", err)
	}
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return fmt.Errorf("open correlation store: %w", err)
	}
	defer func() { resultErr = errors.Join(resultErr, root.Close()) }()
	if err := acquireCorrelationLock(ctx, root, s.lockWaitBound()); err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, removeCorrelationLock(root, correlationLockName)) }()
	return action()
}

// lockWaitBound is how long withLock waits for the lock: lockWait, or correlationLockWait
// when unset.
func (s correlationStore) lockWaitBound() time.Duration {
	if s.lockWait > 0 {
		return s.lockWait
	}
	return correlationLockWait
}

// acquireCorrelationLock creates the lock file in root, retrying every correlationLockDelay
// while another caller holds it. It tries at least once, and at most wait/correlationLockDelay
// times (HISS-02); ctx ends the wait earlier. A lock older than correlationLockTTL is a
// holder that died and is reclaimed.
func acquireCorrelationLock(ctx context.Context, root *os.Root, wait time.Duration) error {
	attempts := max(1, int(wait/correlationLockDelay))
	for attempt := 0; attempt < attempts; attempt++ {
		if held, err := tryCorrelationLock(root); err != nil || held {
			return err
		}
		if staleErr := removeStaleCorrelationLock(root, correlationLockName, time.Now().UTC()); staleErr != nil {
			return staleErr
		}
		timer := time.NewTimer(correlationLockDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return fmt.Errorf("correlation store remained locked for %s", wait)
}

// tryCorrelationLock creates the lock file once and reports whether this call now holds it.
// A lock another caller holds is not an error.
func tryCorrelationLock(root *os.Root) (bool, error) {
	file, err := root.OpenFile(correlationLockName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, util.SecureFilePerm)
	if util.LockFileContended(err, runtime.GOOS) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("acquire correlation lock: %w", err)
	}
	if closeErr := file.Close(); closeErr != nil {
		return false, errors.Join(closeErr, removeCorrelationLock(root, correlationLockName))
	}
	return true, nil
}

func removeCorrelationLock(root *os.Root, name string) error {
	// A Windows lock file whose deletion is pending is already on its way out.
	if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) && !util.WindowsPendingDelete(err, runtime.GOOS) {
		return fmt.Errorf("remove correlation lock: %w", err)
	}
	return nil
}

func removeStaleCorrelationLock(root *os.Root, name string, now time.Time) error {
	info, err := root.Lstat(name)
	// Gone, or on Windows being deleted: either way no stale lock is left to reclaim.
	if errors.Is(err, os.ErrNotExist) || util.WindowsPendingDelete(err, runtime.GOOS) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect correlation lock: %w", err)
	}
	if info.ModTime().Before(now.Add(-correlationLockTTL)) {
		return removeCorrelationLock(root, name)
	}
	return nil
}

// correlationFile is one live row the sweep kept, with its last write time.
type correlationFile struct {
	name     string
	modified time.Time
	// doomed is set when a doomed marker names the row: its release (an abort or a return)
	// was refused, so no launch or agent holds it any longer.
	doomed bool
}

// correlationFileState classifies one directory entry for the sweep.
type correlationFileState int

const (
	correlationOther correlationFileState = iota // the lock, a fresh temporary file, or a foreign file: left alone
	correlationLive
	correlationStale
	correlationMarker // a doomed marker: kept while its row lives
)

// cleanup removes expired rows and abandoned temporary files, and returns the live rows.
// The directory read is bounded by correlationScanLimit (and correlationMarkerLimit for doomed
// markers), not by the row cap: abandoned temporary files and foreign entries never count
// against MaxCorrelationEntries, so they cannot wedge the store below the scan bound, and the
// sweep removes the stale ones, and every marker whose row is gone, before the caller evicts or
// reserves.
func (s correlationStore) cleanup() ([]correlationFile, error) {
	entries, err := s.list()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	live := make([]correlationFile, 0, min(len(entries), MaxCorrelationEntries+1))
	var markers []os.FileInfo
	for index := 0; index < len(entries) && index < correlationReadLimit; index++ {
		entry := entries[index]
		switch correlationFileStateOf(entry, now) {
		case correlationLive:
			live = append(live, correlationFile{name: entry.Name(), modified: entry.ModTime()})
		case correlationStale:
			if err := os.Remove(filepath.Join(s.dir, entry.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("remove stale correlation: %w", err)
			}
		case correlationMarker:
			markers = append(markers, entry)
		case correlationOther:
		}
	}
	return s.applyDoomedMarkers(live, markers, now)
}

// applyDoomedMarkers flags the live rows a doomed marker names and removes every marker whose
// row is gone (released, evicted or expired) or that outlived correlationActiveTTL, the longest
// a row lives. The markers are the ones the sweep read, so the walk is bounded by
// correlationReadLimit (HISS-02).
func (s correlationStore) applyDoomedMarkers(live []correlationFile, markers []os.FileInfo, now time.Time) ([]correlationFile, error) {
	rows := correlationRowIndex(live)
	for _, marker := range markers {
		digest, _ := doomedMarkerDigest(marker.Name())
		indexes := rows[digest]
		if len(indexes) > 0 && !marker.ModTime().Before(now.Add(-correlationActiveTTL)) {
			for _, index := range indexes {
				live[index].doomed = true
			}
			continue
		}
		if err := s.removeDoomedMarker(digest); err != nil {
			return nil, err
		}
	}
	return live, nil
}

// correlationRowIndex maps the digest in each live row's name to the rows that carry it.
func correlationRowIndex(live []correlationFile) map[string][]int {
	rows := make(map[string][]int, len(live))
	for index, file := range live {
		if digest, ok := correlationRowDigest(file.name); ok {
			rows[digest] = append(rows[digest], index)
		}
	}
	return rows
}

// removeDoomedMarker deletes the marker of digest; one that is already gone is no error.
func (s correlationStore) removeDoomedMarker(digest string) error {
	name := correlationDoomedPrefix + digest + correlationDoomedSuffix
	if err := os.Remove(filepath.Join(s.dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove doomed marker: %w", err)
	}
	return nil
}

// correlationRowDigest is the 64 hex characters of a row name (<kind>-<digest>.json), and
// whether name is one; the kind is pending, active or delivered.
func correlationRowDigest(name string) (string, bool) {
	for _, kind := range correlationRowKinds {
		digest, found := strings.CutPrefix(name, kind+"-")
		if !found {
			continue
		}
		digest, found = strings.CutSuffix(digest, correlationRowSuffix)
		return digest, found && validCorrelationRowDigest(digest)
	}
	return "", false
}

// doomedMarkerDigest is the digest a doomed marker name carries, and whether name is one.
func doomedMarkerDigest(name string) (string, bool) {
	digest, found := strings.CutPrefix(name, correlationDoomedPrefix)
	if !found {
		return "", false
	}
	digest, found = strings.CutSuffix(digest, correlationDoomedSuffix)
	return digest, found && validCorrelationRowDigest(digest)
}

// validCorrelationRowDigest accepts exactly the lower-case hex of a SHA-256 digest, the form
// correlationName writes.
func validCorrelationRowDigest(digest string) bool {
	return len(digest) == 2*sha256.Size && strings.ToLower(digest) == digest && validCorrelationDigest(digest)
}

// list reads at most correlationReadLimit entries of the store directory: correlationScanLimit
// of them that are no doomed marker, and the markers on top, counted apart so that markers whose
// rows are gone never refuse a launch before the sweep can remove them.
func (s correlationStore) list() ([]os.FileInfo, error) {
	dir, err := os.Open(s.dir)
	if err != nil {
		return nil, fmt.Errorf("open correlation store: %w", err)
	}
	entries, readErr := dir.Readdir(correlationReadLimit + 1)
	closeErr := dir.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, errors.Join(fmt.Errorf("read correlation store: %w", readErr), closeErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close correlation store: %w", closeErr)
	}
	if bound, over := correlationOverBound(entries); over {
		return nil, fmt.Errorf("correlation store %s holds more than %d entries; remove what Praetor did not write there and the doomed-*.mark markers, or reset the store", s.dir, bound)
	}
	return entries, nil
}

// correlationOverBound reports whether the entries read of a store pass its bounds, and the bound
// they pass: correlationReadLimit for the whole read, and correlationScanLimit for the entries
// that are no doomed marker.
func correlationOverBound(entries []os.FileInfo) (int, bool) {
	if len(entries) > correlationReadLimit {
		return correlationReadLimit, true
	}
	others := 0
	for _, entry := range entries {
		if _, marker := doomedMarkerDigest(entry.Name()); !marker {
			others++
		}
	}
	return correlationScanLimit, others > correlationScanLimit
}

// evictOldest removes rows until one more row fits under MaxCorrelationEntries, in three
// classes, the least recently written first within each:
//
//  1. doomed rows, whose release a refused hook call could not run (an abort that failed, or a
//     return whose launcher was unusable): nothing holds them, and the agent they bind is done;
//  2. stale reservations (rows without a launch receipt, older than correlationReservationGrace);
//  3. every other row.
//
// A launch still in flight ranks by age with the bound rows, so it does not go before a leaked
// binding; a stale reservation or a doomed row goes before any live agent's binding. Ties break
// by name, so the choice does not depend on the directory order or the file system's timestamp
// resolution.
func (s correlationStore) evictOldest(live []correlationFile) error {
	excess := len(live) - MaxCorrelationEntries + 1
	if excess <= 0 {
		return nil
	}
	now := time.Now().UTC()
	slices.SortFunc(live, func(a, b correlationFile) int {
		if order := cmp.Compare(a.evictionClass(now), b.evictionClass(now)); order != 0 {
			return order
		}
		if order := a.modified.Compare(b.modified); order != 0 {
			return order
		}
		return strings.Compare(a.name, b.name)
	})
	for index := 0; index < excess && index < len(live); index++ {
		if err := s.evict(live[index]); err != nil {
			return err
		}
	}
	return nil
}

// evict removes one row and, with it, the doomed marker that named it.
func (s correlationStore) evict(file correlationFile) error {
	if err := os.Remove(filepath.Join(s.dir, file.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("evict correlation: %w", err)
	}
	if !file.doomed {
		return nil
	}
	digest, _ := correlationRowDigest(file.name)
	return s.removeDoomedMarker(digest)
}

// evictionClass is 0 for a doomed row, 1 for a stale reservation and 2 for every other row;
// lower classes go first. A reservation written within correlationReservationGrace of now is
// a launch whose receipt has not run yet, so it stays in the class of the bound rows.
func (f correlationFile) evictionClass(now time.Time) int {
	switch {
	case f.doomed:
		return 0
	case strings.HasPrefix(f.name, correlationPendingPrefix) && f.modified.Before(now.Add(-correlationReservationGrace)):
		return 1
	}
	return 2
}

// correlationFileStateOf classifies entry. A temporary file older than the lock lease was
// left by a writer killed mid-write: no live writer outlives the lease.
func correlationFileStateOf(entry os.FileInfo, now time.Time) correlationFileState {
	name := entry.Name()
	switch {
	case strings.HasPrefix(name, util.AtomicTempPrefix):
		if entry.ModTime().Before(now.Add(-correlationLockTTL)) {
			return correlationStale
		}
		return correlationOther
	case filepath.Ext(name) == correlationDoomedSuffix:
		if _, ok := doomedMarkerDigest(name); ok {
			return correlationMarker
		}
		return correlationOther
	case filepath.Ext(name) != correlationRowSuffix:
		return correlationOther
	case correlationExpired(entry, now):
		return correlationStale
	}
	return correlationLive
}

func correlationExpired(entry os.FileInfo, now time.Time) bool {
	ttl := correlationActiveTTL
	if strings.HasPrefix(entry.Name(), correlationPendingPrefix) {
		ttl = correlationPendingTTL
	}
	return entry.ModTime().Before(now.Add(-ttl))
}

func (s correlationStore) write(name string, entry correlationEntry) error {
	data, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("encode correlation: %w", err)
	}
	path, err := util.ConfinePath(s.dir, name)
	if err != nil {
		return fmt.Errorf("resolve correlation row: %w", err)
	}
	if err := util.WriteFileAtomic(path, append(data, '\n'), util.SecureFilePerm); err != nil {
		return fmt.Errorf("write correlation row: %w", err)
	}
	return nil
}

// readActive reads one active agent row. A missing row is errNoCorrelation; any other
// failure stays a store error.
func (s correlationStore) readActive(name string) (correlationEntry, error) {
	entry, err := s.read(name)
	if errors.Is(err, os.ErrNotExist) {
		return correlationEntry{}, fmt.Errorf("%w: %w", errNoCorrelation, err)
	}
	if err != nil {
		return correlationEntry{}, fmt.Errorf("read agent correlation: %w", err)
	}
	return entry, nil
}

func (s correlationStore) read(name string) (correlationEntry, error) {
	data, err := util.ReadConfinedLimited(s.dir, name, correlationFileMaxBytes)
	if err != nil {
		return correlationEntry{}, err
	}
	var entry correlationEntry
	if err := json.Unmarshal(data, &entry); err != nil || entry.CreatedAt <= 0 || !validCorrelationDigest(entry.HandbackDigest) ||
		!validCorrelationDigest(entry.LaunchDigest) {
		return correlationEntry{}, errors.New("invalid correlation record")
	}
	return entry, nil
}

func correlationHandbackDigest(toolID, text string) string {
	digest := sha256.Sum256([]byte(toolID + "\x00" + text))
	return hex.EncodeToString(digest[:])
}

// correlationLaunchDigest is the LaunchDigest of a rewritten prompt; empty for none.
func correlationLaunchDigest(prompt string) string {
	if prompt == "" {
		return ""
	}
	digest := sha256.Sum256([]byte(prompt))
	return hex.EncodeToString(digest[:])
}

func validCorrelationDigest(value string) bool {
	if value == "" {
		return true
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}

func correlationName(kind, client, session, identifier string) (string, error) {
	for _, value := range []string{client, session, identifier} {
		if value == "" || len(value) > MaxCorrelationIDBytes {
			return "", errors.New("correlation identifiers must be bounded nonempty text")
		}
	}
	digest := sha256.Sum256([]byte(client + "\x00" + session + "\x00" + identifier))
	return kind + "-" + hex.EncodeToString(digest[:]) + correlationRowSuffix, nil
}
