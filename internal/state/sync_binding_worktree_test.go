// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package state

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

// syncWorktree syncs the ledger from root and fails the test where that is refused.
func syncWorktree(t *testing.T, root, activity string) *StateSnapshot {
	t.Helper()
	snap, err := SyncState(t.Context(), root, activity)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

// verifyWorktrees fails the test for each root whose state does not verify.
func verifyWorktrees(t *testing.T, roots ...string) {
	t.Helper()
	for _, root := range roots {
		if err := VerifyStateSync(t.Context(), root); err != nil {
			t.Errorf("verify %q: %v", root, err)
		}
	}
}

// Positive: after a sync in each of several worktrees all of them verify, in any order of the syncs.
func TestStateSyncSharedWorktrees(t *testing.T) {
	for _, order := range []string{"main first", "linked first", "three"} {
		t.Run(order, func(t *testing.T) {
			main, linked := archiveWorktreeFixture(t)
			roots := []string{main, linked}
			switch order {
			case "linked first":
				roots = []string{linked, main}
			case "three":
				third := filepath.Join(t.TempDir(), "third")
				stateFixtureGit(t, main, "worktree", "add", "--detach", third)
				roots = append(roots, third)
			}
			for _, root := range roots {
				syncWorktree(t, root, "shared")
			}
			verifyWorktrees(t, roots...)
		})
	}
}

// Negative: a commit in one worktree makes that one stale. Positive: the other one still verifies.
func TestStateSyncSharedCommits(t *testing.T) {
	for _, who := range []string{"linked", "main"} {
		t.Run(who, func(t *testing.T) {
			main, linked := archiveWorktreeFixture(t)
			syncWorktree(t, main, "main")
			syncWorktree(t, linked, "linked")
			changed, other := linked, main
			if who == "main" {
				changed, other = main, linked
			}
			changeSyncInput(t, changed, "head")
			verifyWorktrees(t, other)
			requireErrorContains(t, VerifyStateSync(t.Context(), changed), "state synchronization stale;", "tree")
			syncWorktree(t, changed, "new head")
			verifyWorktrees(t, main, linked)
		})
	}
}

// Negative: a worktree without a marker, and every worktree after a change of a ledger file, are refused until the next sync.
func TestStateSyncSharedLedger(t *testing.T) {
	main, linked := archiveWorktreeFixture(t)
	syncWorktree(t, main, "main")
	t.Run("missing", func(t *testing.T) {
		requireErrorContains(t, VerifyStateSync(t.Context(), linked), "state synchronization missing for this worktree;", "praetorctl state sync .")
	})
	syncWorktree(t, linked, "linked")
	changeSyncInput(t, main, "ledger")
	for name, root := range map[string]string{"main": main, "linked": linked} {
		t.Run(name, func(t *testing.T) {
			requireErrorContains(t, VerifyStateSync(t.Context(), root), "state synchronization stale;", "ledger differs")
		})
	}
	syncWorktree(t, linked, "ledger updated")
	verifyWorktrees(t, main, linked)
}

// Negative: a change of an earlier entry, of the last one or of the last marker, text behind it, a marker of another entry, an exchange
// of two entries and a cut at the end are refused in every worktree.
func TestStateSyncLogEdits(t *testing.T) {
	main, linked := archiveWorktreeFixture(t)
	path := filepath.Join(main, WorkingDirName, "STATE.md")
	syncWorktree(t, main, "earlier")
	first := readLedgerFile(t, path)
	syncWorktree(t, linked, "later")
	both := readLedgerFile(t, path)
	start := strings.Index(first, "### [")
	last := strings.LastIndex(both, "### [")
	marker := strings.LastIndex(both, "<!-- praetor-state:v2")
	copied := first[strings.LastIndex(first, "<!-- praetor-state:v2"):]
	for name, edited := range map[string]string{
		"old":       strings.Replace(both, "- earlier", "- changed", 1),
		"last":      strings.Replace(both, "- later", "- changed", 1),
		"trailing":  both + "extra\n",
		"copied":    both[:marker] + copied,
		"exchanged": both[:start] + both[last:] + both[start:last],
		"cut":       strings.TrimSuffix(both[:last], "\n"),
		"tree":      flipDigit(t, both, " tree:"),
		"worktree":  flipDigit(t, both, " at:"),
	} {
		t.Run(name, func(t *testing.T) {
			writeIntegrityFile(t, path, edited)
			for _, root := range []string{main, linked} {
				requireErrorContains(t, VerifyStateSync(t.Context(), root), "state synchronization stale;", "log differs")
			}
		})
	}
}

// verifyFormer judges the ledger of root as a praetorctl from before the present marker does: by a former marker at the very end alone.
func verifyFormer(t *testing.T, root string) error {
	t.Helper()
	content := []byte(readLedgerFile(t, filepath.Join(ledgerRoot(t.Context(), root), WorkingDirName, "STATE.md")))
	match := syncMarker.FindSubmatchIndex(content)
	if match == nil {
		return errors.New("state synchronization missing")
	}
	return verifyLegacyState(t.Context(), root, content, match)
}

// Positive: an engine from before the present marker accepts the ledger of the checkout that synced last, also after a compaction, and the
// log keeps no former marker but the last line. Negative: it refuses that ledger after a change, and for the other checkout, as it always did.
// Boundary: this engine judges the present marker alone, so a former one of another text behind it changes nothing.
func TestStateSync_FormerEngineReadsTheLastSync(t *testing.T) {
	main, linked := archiveWorktreeFixture(t)
	path := filepath.Join(main, WorkingDirName, "STATE.md")
	changeSyncInput(t, linked, "head") // so a binding of the other checkout does not fit this one
	for _, root := range []string{main, linked, main} {
		syncWorktree(t, root, "sync")
		if err := verifyFormer(t, root); err != nil {
			t.Fatalf("former engine: %v", err)
		}
		log := readLedgerFile(t, path)
		if strings.Count(log, "praetor-state:v1") != 1 || len(log)-strings.LastIndex(log, "<!-- praetor-state:v1") != companionSize {
			t.Fatalf("former markers in %q", log)
		}
	}
	requireErrorContains(t, verifyFormer(t, linked), "state synchronization stale")
	log := readLedgerFile(t, path)
	writeIntegrityFile(t, path, flipDigit(t, log, " sha256:"))
	verifyWorktrees(t, main, linked)
	requireErrorContains(t, verifyFormer(t, main), "state synchronization stale")
	writeIntegrityFile(t, path, log[:strings.LastIndex(log, "<!-- praetor-state:v1")])
	verifyWorktrees(t, main, linked)
	writeIntegrityFile(t, path, log)
	changeSyncInput(t, main, "head")
	requireErrorContains(t, verifyFormer(t, main), "state synchronization stale")
}

// flipDigit changes the first digit behind the last field of log.
func flipDigit(t *testing.T, log, field string) string {
	t.Helper()
	at := strings.LastIndex(log, field) + len(field)
	digit := "0"
	if log[at:at+1] == digit {
		digit = "1"
	}
	return log[:at] + digit + log[at+1:]
}

// Boundary: entries near their size bound from more worktrees than the snapshot cap can hold leave
// room for the next entry, and the newest of them stay.
func TestPlanStateRotation_Boundary_ManyMarkedWorktrees(t *testing.T) {
	var body strings.Builder
	for i := range stateKeepEntries {
		fmt.Fprintf(&body, "### [2026-12-30 23:%02d] entry\n%s\n<!-- praetor-state:v2 tree:%064x at:%016x -->\n", i%60,
			strings.Repeat("x", maxStateEntryBytes-200), i, i)
	}
	plan, err := planStateRotation(body.String())
	if err != nil {
		t.Fatal(err)
	}
	if room := contextopt.MaxSourceBytes - len(plan.body); room < maxStateEntryBytes {
		t.Fatalf("%d bytes are left for the next entry", room)
	}
	if newest := fmt.Sprintf("at:%016x -->", stateKeepEntries-1); !strings.Contains(plan.body, newest) || plan.entries == 0 {
		t.Fatalf("kept %d bytes and moved %d entries without the newest one", len(plan.body), plan.entries)
	}
}

// Positive: the marker holds the digests the guide describes. Negative: activity text that looks like a marker stays one line of text.
func TestStateSyncMarkerFormatAndFreeText(t *testing.T) {
	main, linked := archiveWorktreeFixture(t)
	path := filepath.Join(main, WorkingDirName, "STATE.md")
	snap := syncWorktree(t, main, "main")
	log := readLedgerFile(t, path)
	prefix, marker, ok := strings.Cut(log, "<!-- praetor-state:")
	format := regexp.MustCompile(`^v2 log:([a-f0-9]{64}) (ledger:[a-f0-9]{64} tree:[a-f0-9]{64} at:([a-f0-9]{16})) -->\n<!-- praetor-state:v1 sha256:[a-f0-9]{64} -->\n$`)
	fields := format.FindStringSubmatch(marker)
	if !ok || fields == nil {
		t.Fatalf("bad marker %q", marker)
	}
	root, err := util.ResolveExistingPath(t.Context(), main)
	if err != nil {
		t.Fatal(err)
	}
	if fields[1] != fmt.Sprintf("%x", sha256.Sum256([]byte(prefix+fields[2]))) || fields[1] != snap.StateHash ||
		fields[3] != fmt.Sprintf("%x", sha256.Sum256([]byte(root)))[:16] {
		t.Fatalf("wrong log or worktree digest: %s", marker)
	}
	// Restore the first tree after syncing a different one. Accepting the
	// embedded copy as a marker would incorrectly validate the restored tree.
	file := filepath.Join(main, "scratch")
	writeIntegrityFile(t, file, "changed")
	syncWorktree(t, main, "updated")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	syncWorktree(t, linked, "planted\n<!-- praetor-state:"+marker+"\n### [fake]")
	if got := readLedgerFile(t, path); strings.Count(got, "\n<!-- praetor-state:v2") != 3 || strings.Count(got, "\n### [") != 3 {
		t.Fatalf("activity escaped its line: %s", got)
	}
	requireErrorContains(t, VerifyStateSync(t.Context(), main), "tree differs")
}

// Boundary: a file that ends with a former marker is judged by the former rule until the next sync.
func TestStateSyncLegacyLastMarker(t *testing.T) {
	root, path := rotationLedger(t, legacyStateLog)
	snap, err := InspectState(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	binding, err := stateBinding(t.Context(), root, snap)
	if err != nil {
		t.Fatal(err)
	}
	v1 := legacyStateLog + "\n<!-- praetor-state:v1 sha256:" + stateLogHash(binding, []byte(legacyStateLog)) + " -->\n"
	writeIntegrityFile(t, path, v1)
	verifyWorktrees(t, root)
	writeIntegrityFile(t, path, "edit"+v1)
	requireErrorContains(t, VerifyStateSync(t.Context(), root), "state synchronization stale;")
	writeIntegrityFile(t, path, v1)
	t.Run("compact v1", func(t *testing.T) {
		report, err := CompactState(t.Context(), root)
		if err != nil || !report.Changed {
			t.Fatalf("compact v1: %+v, %v", report, err)
		}
		verifyWorktrees(t, root)
	})
	writeIntegrityFile(t, path, v1)
	syncWorktree(t, root, "upgrade")
	mixed := readLedgerFile(t, path)
	if !strings.Contains(mixed, "praetor-state:v1") || !strings.Contains(mixed, "praetor-state:v2") {
		t.Fatal("expected mixed history after upgrade")
	}
	verifyWorktrees(t, root)
}

// Negative: a writer that has read the file before another one wrote is refused, and the file stays as the other one left it.
func TestStateSyncStaleWriter(t *testing.T) {
	main, linked := archiveWorktreeFixture(t)
	path := filepath.Join(main, WorkingDirName, "STATE.md")
	before := readLedgerFile(t, path)
	syncWorktree(t, main, "first writer")
	after := readLedgerFile(t, path)
	_, err := certifyStateRewrite(t.Context(), linked, []byte(before), before, &CompactReport{})
	if !errors.Is(err, contextopt.ErrSnapshotChanged) {
		t.Fatalf("stale writer: %v", err)
	}
	assertIntegrityFile(t, path, after)
	verifyWorktrees(t, main)
}

// Boundary: compaction and rotation keep the newest entry of a worktree within the window, and one behind it has to sync again.
func TestStateSyncSharedRetention(t *testing.T) {
	for _, kind := range []string{"compact", "rotate", "byte pressure", "expired"} {
		t.Run(kind, func(t *testing.T) {
			main, linked := archiveWorktreeFixture(t)
			path := filepath.Join(main, WorkingDirName, "STATE.md")
			writeIntegrityFile(t, path, legacyStateLog)
			syncWorktree(t, linked, "keep linked")
			history := readLedgerFile(t, path)
			switch kind {
			case "rotate":
				history = syntheticLog(stateRotateEntries) + history
			case "byte pressure":
				history += strings.Repeat("\n### [large]\n"+strings.Repeat("x", 15000)+"\n", 18)
			case "expired":
				history = syntheticLog(stateRotateEntries) + history + syntheticLog(stateKeepEntries)
			}
			writeIntegrityFile(t, path, history)
			snap := syncWorktree(t, main, "main")
			if kind == "compact" {
				report, err := CompactState(t.Context(), main)
				if err != nil || !report.Changed {
					t.Fatalf("compact: %+v, %v", report, err)
				}
			} else if snap.ArchivedEntries == 0 {
				t.Fatal("expected rotation")
			}
			if kind == "expired" {
				requireErrorContains(t, VerifyStateSync(t.Context(), linked), "missing for this worktree")
				return
			}
			verifyWorktrees(t, main, linked)
		})
	}
}

// Boundary: only the newest marker of a worktree survives, and an earlier tree of it does not verify.
func TestStateSyncNewestTreeSurvivesCompaction(t *testing.T) {
	main, linked := archiveWorktreeFixture(t)
	syncWorktree(t, main, "main")
	syncWorktree(t, linked, "original")
	file := filepath.Join(linked, "scratch")
	writeIntegrityFile(t, file, "changed")
	syncWorktree(t, linked, "updated")
	// Compact from the earlier writer. The other worktree must retain only
	// its newest marker and a second pass must leave the file alone.
	report, err := CompactState(t.Context(), main)
	if err != nil || !report.Changed || report.MarkersDropped != 1 {
		t.Fatalf("compact: %+v, %v", report, err)
	}
	verifyWorktrees(t, main, linked)
	again, err := CompactState(t.Context(), linked)
	if err != nil || again.Changed {
		t.Fatalf("repeat compact: %+v, %v", again, err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	requireErrorContains(t, VerifyStateSync(t.Context(), linked), "tree differs")
	verifyWorktrees(t, main)
}

// Boundary: count the certificate in the window, including on the first compact.
func TestStateSyncCompactWindow(t *testing.T) {
	for _, distance := range []int{stateKeepEntries - 1, stateKeepEntries, stateKeepEntries + 1} {
		t.Run(fmt.Sprint(distance), func(t *testing.T) {
			main, linked := archiveWorktreeFixture(t)
			path := filepath.Join(main, WorkingDirName, "STATE.md")
			writeIntegrityFile(t, path, legacyStateLog)
			syncWorktree(t, linked, "boundary")
			// The linked entry, main sync and certificate occupy three slots.
			writeIntegrityFile(t, path, readLedgerFile(t, path)+syntheticLog(distance-3))
			syncWorktree(t, main, "last")
			report, err := CompactState(t.Context(), main)
			if err != nil || !report.Changed {
				t.Fatalf("compact: %+v, %v", report, err)
			}
			if distance <= stateKeepEntries {
				verifyWorktrees(t, linked)
			} else {
				requireErrorContains(t, VerifyStateSync(t.Context(), linked), "missing for this worktree")
			}
			again, err := CompactState(t.Context(), main)
			if err != nil || again.Changed {
				t.Fatalf("repeat compact: %+v, %v", again, err)
			}
		})
	}
}

// markedHistory builds distinct worktree entries with short markers, as they appear before the final sync.
func markedHistory(snap *StateSnapshot, count int) string {
	var body strings.Builder
	entry := entryFromSnapshot(snap, strings.Repeat("x", 16180)).render()
	for i := 1; i <= count; i++ {
		fmt.Fprintf(&body, "%s\n<!-- praetor-state:v2 tree:%064x at:%016x -->\n\n", entry, i, i)
	}
	return body.String()
}

// compactByteFixture pads the last of 32 worktree entries to a raw or post-certification byte boundary.
func compactByteFixture(t *testing.T, boundary string, delta int) (string, string) {
	t.Helper()
	root, path := rotationLedger(t, defaultStateMD())
	snap := syncWorktree(t, root, "main")
	main := supersedeMarkers(readLedgerFile(t, path)) + "\n"
	binding, err := bindStateV2(t.Context(), root, snap)
	if err != nil {
		t.Fatal(err)
	}
	marker, _ := binding.marker("")
	cert := entryFromSnapshot(snap, "compact 0 entries, 1 markers dropped").render() + "\n" + marker + strings.Repeat("c", companionSize)
	binding.at = fmt.Sprintf("%016x", 32)
	history := markedHistory(snap, 31)
	last := entryFromSnapshot(snap, "x").render() + "\n"
	target := stateKeepMarkedBytes + delta
	if boundary == "review" {
		target -= len(marker)
	} else {
		target -= len(supersedeMarkers(marker)) + 1 + len(cert)
		// Force a rewrite even when the small main entry would still fit.
		main = strings.Replace(main, "- main |", "- "+strings.Repeat("m", 1024)+" |", 1)
	}
	padding := target - len(history) - len(last)
	last = strings.Replace(last, "- x |", "- x"+strings.Repeat("x", padding)+" |", 1)
	if boundary == "replace" {
		// Put the large caller entry inside the window. Its replacement frees space for worktree 1.
		at := strings.Index(main, "### [")
		main, history = main[:at], history+main[at:]
	}
	log := main + history + last
	marker, _ = binding.marker(log)
	writeIntegrityFile(t, path, log+marker)
	return root, path
}

// TestCompactStateMarkedBytes checks the review input and both sides of the inclusive half-cap bound.
func TestCompactStateMarkedBytes(t *testing.T) {
	for name, delta := range map[string]int{"review": -50, "below": -1, "exact": 0, "above": 1, "replace": 0} {
		t.Run(name, func(t *testing.T) {
			root, path := compactByteFixture(t, name, delta)
			report, err := CompactState(t.Context(), root)
			if err != nil || !report.Changed {
				t.Fatalf("first compact: %+v, %v", report, err)
			}
			first := readLedgerFile(t, path)
			wantFirst := name != "review" && delta <= 0
			if kept := strings.Contains(first, "at:0000000000000001 -->"); kept != wantFirst {
				t.Errorf("first worktree marker kept = %v, want %v", kept, wantFirst)
			}
			if !strings.Contains(first, "at:0000000000000002 -->") {
				t.Error("second worktree marker lost")
			}
			again, err := CompactState(t.Context(), root)
			if err != nil || again.Changed || readLedgerFile(t, path) != first {
				t.Fatalf("repeat compact: %+v, %v", again, err)
			}
		})
	}
}

// TestSyncStateBatchesHistory checks that large retained markers alone never force an archive per sync.
func TestSyncStateBatchesHistory(t *testing.T) {
	root, path := rotationLedger(t, defaultStateMD())
	snap, err := InspectState(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	const trees, syncs = 20, 40
	body := defaultStateMD() + "\n" + markedHistory(snap, trees)
	writeIntegrityFile(t, path, body)
	for i := range syncs {
		snap = syncWorktree(t, root, strings.Repeat("y", 15000))
		if i < 10 && snap.ArchivedEntries != 0 {
			t.Errorf("sync %d archived %d entries despite room for history", i, snap.ArchivedEntries)
		}
	}
	archives := historyArchives(t, root)
	active := readLedgerFile(t, path)
	moved := 0
	for _, archive := range archives {
		count := strings.Count(readLedgerFile(t, archive), "### [")
		if count < 2 {
			t.Fatalf("%s contains only %d entries", archive, count)
		}
		moved += count
	}
	if len(archives) == 0 || moved+strings.Count(active, "### [") != trees+syncs {
		t.Fatalf("%d archives for %d moved entries, %d active", len(archives), moved, strings.Count(active, "### ["))
	}
	if !strings.Contains(active, "at:0000000000000001 -->") {
		t.Error("rotation archived a retained marker")
	}
}
