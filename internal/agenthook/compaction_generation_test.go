// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

// generationCall opens one session record for overlapping event fixtures.
func generationCall(t *testing.T, client string) compactionCall {
	t.Helper()
	root := compactionRepository(t, plantedTask)
	store, err := openCompactionStore(t.Context(), root, compactionSession, true)
	if err != nil {
		t.Fatal(err)
	}
	return compactionCall{root: root, client: client, input: compactionInput{Session: compactionSession, Trigger: "manual"},
		store: store, settings: config.CompactionSettings{}.Effective(), now: time.Now(), folder: true}
}

// delayedHookInput advances the test clock as the client starts supplying input.
type delayedHookInput struct {
	*strings.Reader
	started atomic.Bool
}

// Read places a checkpoint publication between invocation and payload decoding.
func (d *delayedHookInput) Read(p []byte) (int, error) {
	d.started.Store(true)
	return d.Reader.Read(p)
}

// TestCompactionInvocationClock simulates a newer checkpoint published while stdin was blocked.
func TestCompactionInvocationClock(t *testing.T) {
	for _, event := range []string{"pre-compact", "compact-restore", "post-compact"} {
		t.Run(event, func(t *testing.T) {
			checkDelayedInput(t, event)
		})
	}
}

// checkDelayedInput requires the pending measurement and messages to survive a late payload.
func checkDelayedInput(t *testing.T, event string) {
	t.Helper()
	latest := generationCall(t, "claude")
	latest.preCompact(t.Context(), &compactionResult{})
	if err := latest.store.update(t.Context(), func(record *compactionRecord) bool {
		record.notice("newer notice")
		record.Loop.Summary = "newer summary"
		record.Loop.Pending = []pendingLine{{Line: "newer alert"}}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	before := storedRecord(t, latest.root)
	response := delayedCompaction(t, latest, event)
	after := storedRecord(t, latest.root)
	if before.epoch() != after.epoch() || after.Loop.Summary != before.Loop.Summary ||
		len(after.Loop.Pending) != 1 || after.Loop.Pending[0].Cause != "" ||
		strings.Contains(string(response.Stdout), "newer") || strings.Contains(string(response.Stderr), "newer") {
		t.Fatalf("delayed event crossed generations: %+v, %s", after.Loop, response)
	}
	if event == "compact-restore" && !strings.Contains(string(response.Stdout), plantedTask) {
		t.Fatal("delayed restore lost live tasks")
	}
}

// delayedCompaction runs the real entry point, with stdin arriving after the checkpoint.
func delayedCompaction(t *testing.T, latest compactionCall, event string) Response {
	t.Helper()
	payload := commandPayload(t, map[string]any{"session_id": compactionSession, "cwd": latest.root,
		"source": "compact", "trigger": "manual", "compact_summary": "old"})
	input := &delayedHookInput{Reader: strings.NewReader(string(payload))}
	return Run(t.Context(), Invocation{
		Client: "claude", Event: event, Stdin: input, Getenv: noEnvironment, WorkDir: latest.root, Policy: policy(t),
		Now: func() time.Time {
			if input.started.Load() {
				return latest.now.Add(time.Second)
			}
			return latest.now.Add(-time.Second)
		},
	})
}

// TestOlderObservationLeavesNewMeasurement pauses a reader across a checkpoint replacement.
func TestOlderObservationLeavesNewMeasurement(t *testing.T) {
	call := generationCall(t, "claude")
	call.now = time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	call.settings.WindowTokens = 100
	transcript := &claudeTranscript{t: t, path: filepath.Join(t.TempDir(), compactionSession+".jsonl")}
	call.input.Transcript = transcript.path
	call.preCompact(t.Context(), &compactionResult{})
	if err := call.store.update(t.Context(), func(record *compactionRecord) bool {
		record.Loop.Run, record.Loop.Measure = 2, true
		return true
	}); err != nil {
		t.Fatal(err)
	}
	stale := call
	stale.now = call.now.Add(-time.Millisecond)
	for _, moment := range []string{"before transcript", "after marker"} {
		stale.measureStart(t.Context(), &compactionResult{}, false)
		if loop := storedRecord(t, call.root).Loop; !loop.Measure || loop.Run != 2 {
			t.Fatalf("%s: an old observer consumed the new sample: %+v", moment, loop)
		}
		if moment == "before transcript" {
			stale.now = call.now // checkpoint is visible now, marker still lies ahead
			call.now = call.now.Add(time.Second)
			marker := strings.Replace(boundaryRow("current", 100), "10:00:00", "10:00:01", 1)
			transcript.add(marker, usageRow(false, 90, 0, 0))
		}
	}
	call.measureStart(t.Context(), &compactionResult{}, false)
	if loop := storedRecord(t, call.root).Loop; loop.Measure || loop.Run != 3 || len(loop.Pending) != 1 {
		t.Fatalf("the current observer missed the high start: %+v", loop)
	}
}

// completeDelivery acknowledges a successfully written response when the hook requested it.
func completeDelivery(t *testing.T, result compactionResult) {
	t.Helper()
	if result.afterWrite != nil {
		if err := result.afterWrite(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestSessionStartBeforeNewCheckpoint interleaves a restore and a later checkpoint publication.
func TestSessionStartBeforeNewCheckpoint(t *testing.T) {
	for _, client := range []string{"claude", "codex"} {
		t.Run(client, func(t *testing.T) {
			earlier := generationCall(t, client)
			live := earlier.checkpoint(t.Context())
			current := earlier
			current.now = earlier.now.Add(time.Second)
			var saved compactionResult
			current.preCompact(t.Context(), &saved)
			if record, err := current.store.read(t.Context()); err != nil || record.Checkpoint == nil {
				t.Fatalf("no checkpoint was stored: %v; %s %s", err, saved.warning, strings.Join(saved.notes, "; "))
			}
			if err := current.store.update(t.Context(), func(record *compactionRecord) bool {
				record.notice("newer notice")
				return true
			}); err != nil {
				t.Fatal(err)
			}
			var result compactionResult
			earlier.returnState(t.Context(), live, &result)
			completeDelivery(t, result)
			got := storedRecord(t, current.root)
			if got.Checkpoint.Used || len(got.Loop.Notices) != 1 || strings.Contains(result.text, "newer notice") {
				t.Fatal("an older restore consumed or returned a later notice")
			}
			if !strings.Contains(result.text, plantedTask) {
				t.Fatal("the older restore lost its live ledger")
			}
		})
	}
}

// TestDelayedCompactionLeavesNewCheckpoint replays old pre and post events against a later epoch.
func TestDelayedCompactionLeavesNewCheckpoint(t *testing.T) {
	current := generationCall(t, "claude")
	current.preCompact(t.Context(), &compactionResult{})
	if err := current.store.update(t.Context(), func(record *compactionRecord) bool {
		record.Loop.Run, record.Loop.Measure, record.Loop.Summary = 2, true, "latest"
		return true
	}); err != nil {
		t.Fatal(err)
	}
	before := storedRecord(t, current.root)
	old := current
	old.now = current.now.Add(-time.Millisecond)
	old.preCompact(t.Context(), &compactionResult{})
	after := storedRecord(t, current.root)
	if after.epoch() != before.epoch() || !after.Loop.Measure || after.Loop.Run != 2 {
		t.Errorf("delayed pre-compaction replaced the checkpoint or measurement: %+v", after)
	}
	old.input.Summary = "outdated"
	old.postCompact(t.Context(), &compactionResult{})
	if got := storedRecord(t, current.root).Loop.Summary; got != "latest" {
		t.Errorf("delayed summary changed the newer measurement: %s", got)
	}
}

// TestGeminiRecoveryHasNoGap interrupts the hook immediately after maintenance.
func TestGeminiRecoveryHasNoGap(t *testing.T) {
	call := generationCall(t, "gemini")
	writeFile(t, call.store.path, "{broken")
	if _, err := call.store.maintain(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(call.store.path); err != nil || call.silentTurn(t.Context()) {
		t.Fatalf("restore disappeared during cleanup: %v", err)
	}
}

// TestGeminiDelayedGeneration starts a new manual compression while the previous turn reads live tasks.
func TestGeminiDelayedGeneration(t *testing.T) {
	c := generationCall(t, "gemini")
	c.preCompact(t.Context(), &compactionResult{})
	if c.silentTurn(t.Context()) {
		t.Fatal("missing initial restore")
	}
	live := c.checkpoint(t.Context())
	newer := c
	newer.now = c.now.Add(time.Second)
	newer.preCompact(t.Context(), &compactionResult{})
	var result compactionResult
	c.returnState(t.Context(), live, &result)
	completeDelivery(t, result)
	if !storedRecord(t, c.root).Loop.Restore {
		t.Fatal("older restore acknowledged a later compression")
	}
}

// TestOpenCodeDelayedSummary keeps a late summary from replacing a newer measurement.
func TestOpenCodeDelayedSummary(t *testing.T) {
	c := generationCall(t, "opencode")
	c.input.CompactionID = "new"
	c.preCompact(t.Context(), &compactionResult{})
	c.input.Summary = "new"
	c.postCompact(t.Context(), &compactionResult{})
	before := storedRecord(t, c.root).Loop.Summary
	c.input.CompactionID = "old"
	c.input.Summary = "outdated"
	c.settings.SummaryMaxChars = 4
	c.postCompact(t.Context(), &compactionResult{})
	if loop := storedRecord(t, c.root).Loop; loop.Summary != before || len(loop.Raised) != 0 {
		t.Fatalf("old summary overwrote the new one: %+v", loop)
	}
}

// TestClaudeIncompleteBoundary allows a later observation to finish the sample.
func TestClaudeIncompleteBoundary(t *testing.T) {
	c := generationCall(t, "claude")
	c.input.Transcript = filepath.Join(t.TempDir(), compactionSession+".jsonl")
	c.now = time.Date(2026, 12, 25, 10, 0, 1, 0, time.UTC)
	if err := c.store.update(t.Context(), func(r *compactionRecord) bool {
		r.Loop = compactionLoop{Compactions: 3, Measure: true, Run: 2}
		r.Checkpoint = &compactionCheckpoint{Time: c.now.Add(-time.Second).Format(time.RFC3339)}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	marker := boundaryRow("new", 100)
	writeFile(t, c.input.Transcript, marker[:len(marker)/2])
	c.measureStart(t.Context(), &compactionResult{}, false)
	if loop := storedRecord(t, c.root).Loop; !loop.Measure || loop.Run != 2 {
		t.Errorf("incomplete boundary dropped measurement: %+v", loop)
	}
	writeFile(t, c.input.Transcript, marker+"\n"+usageRow(false, 9, 0, 0)+"\n")
	c.measureStart(t.Context(), &compactionResult{}, false)
	if loop := storedRecord(t, c.root).Loop; loop.Measure || loop.Boundary != "new" {
		t.Errorf("later observation failed: %+v", loop)
	}
}

// TestClaimSyncErrorReturnsUnusedTry plants an error after each successful publication.
func TestClaimSyncErrorReturnsUnusedTry(t *testing.T) {
	c := generationCall(t, "opencode")
	const line = "queued alert"
	if err := c.store.update(t.Context(), func(record *compactionRecord) bool {
		record.Loop.Pending = []pendingLine{{Line: line}}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	failSync := func(ctx context.Context, data, old []byte, exists bool) error {
		if err := c.store.publish(ctx, data, old, exists); err != nil {
			t.Fatal(err)
		}
		return os.ErrPermission
	}
	for range maxSendTries {
		got, _, _, _, err := c.publishClaim(t.Context(), t.Context(), line, failSync)
		if got != line || err == nil {
			t.Fatal("missing failed publication")
		}
		if entry := storedRecord(t, c.root).Loop.Pending[0]; entry.Tries != 0 || !entry.Started.IsZero() {
			t.Fatalf("unexecuted command used a try: %+v", entry)
		}
	}
	got, _, _, _, err := c.publishClaim(t.Context(), t.Context(), line, c.store.publish)
	if got != line || err != nil {
		t.Fatalf("healthy publication lost retry: %v", err)
	}
}

// TestGeminiRecoveryWithoutMaintenance models publication after the folder lock timed out.
func TestGeminiRecoveryWithoutMaintenance(t *testing.T) {
	c := generationCall(t, "gemini")
	writeFile(t, c.store.path, "{broken")
	c.folder = false // maintenance failed to obtain the lock
	c.input.Trigger = "auto"
	writeFile(t, filepath.Join(c.root, ".workingdir", "OPEN.md"), strings.Repeat("ledger row\n", 100000))
	c.preCompact(t.Context(), &compactionResult{})
	if c.silentTurn(t.Context()) {
		t.Fatal("automatic compression hid a damaged checkpoint")
	}
}

// TestGeminiRecoveryDirectory repairs an empty directory but must never remove user files.
func TestGeminiRecoveryDirectory(t *testing.T) {
	c := generationCall(t, "gemini")
	if err := util.MkdirSecure(c.store.path, util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(c.store.path, "keep")
	writeFile(t, child, "data")
	if _, err := c.store.maintain(t.Context(), true); err == nil {
		t.Fatal("nonempty directory was replaced")
	}
	if err := os.Remove(child); err != nil {
		t.Fatal(err)
	}
	if _, err := c.store.maintain(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if !storedRecord(t, c.root).Loop.Restore {
		t.Fatal("damaged directory lost restore mark")
	}
}

// TestGeminiRecoveryInterruptedDirectory replays a stop between removal and publication.
func TestGeminiRecoveryInterruptedDirectory(t *testing.T) {
	c := generationCall(t, "gemini")
	if err := util.MkdirSecure(c.store.path+".recovering", util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	if c.silentTurn(t.Context()) {
		t.Fatal("interrupted replacement looked like a new session")
	}
	if _, err := c.store.maintain(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if !storedRecord(t, c.root).Loop.Restore {
		t.Fatal("interrupted replacement lost restore mark")
	}
}

// TestGeminiRecoveryFinishedDuringRead resumes the reader after the writer removed the marker.
func TestGeminiRecoveryFinishedDuringRead(t *testing.T) {
	c := generationCall(t, "gemini")
	if err := util.MkdirSecure(c.store.path+".recovering", util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(c.store.path); !os.IsNotExist(err) {
		t.Fatal("expected a reader to observe the gap")
	}
	if _, err := c.store.maintain(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	data, exists, err := c.store.confirmAbsent(t.Context())
	if err != nil || !exists {
		t.Fatalf("missed published restore: %v", err)
	}
	record, err := decodeCompactionRecord(data, exists)
	if err != nil || !record.Loop.Restore {
		t.Fatalf("lost restore after publication: %v", err)
	}
}

// TestLinkedRestoreLongMainLedger keeps both pointers usable from a separate checkout.
func TestLinkedRestoreLongMainLedger(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	parent := filepath.Dir(root)
	mainPath := filepath.Join(parent, strings.Repeat("r", max(8, maxRestoreRow-len([]rune(parent)))))
	if err := os.Rename(root, mainPath); err != nil {
		t.Fatal(err)
	}
	gitCompaction(t, mainPath, "add", ".gitignore", ".standards.yaml")
	gitCompaction(t, mainPath, "commit", "-qm", "init")
	linked := filepath.Join(parent, "linked")
	gitCompaction(t, mainPath, "worktree", "add", "-q", "-b", "side", linked)
	restore := func() string {
		_, text := delivered(t, compact(t, "claude", "compact-restore", linked, config.CompactionSettings{}, restoreFields))
		return text
	}
	compact(t, "claude", "pre-compact", linked, config.CompactionSettings{}, map[string]any{"trigger": "manual"})
	requireText(t, "shared ledger", restore(),
		[]string{plantedTask, "main worktree: .workingdir/OPEN.md", "main worktree: .workingdir/checkpoints/"}, nil)
	writeFile(t, filepath.Join(linked, ".workingdir", "OPEN.md"), "# Open\n\n- [ ] LOCAL-TASK\n")
	requireText(t, "own ledger", restore(), []string{"LOCAL-TASK"}, []string{"main worktree:", plantedTask})
}
