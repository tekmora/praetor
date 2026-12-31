// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/state"
	"github.com/cordanaLLM/praetor/internal/util"
)

func TestCompactionPrunePreservesPendingDelivery(t *testing.T) {
	root := compactionRepository(t)
	dir := filepath.Dir(recordPath(root))
	for i := range maxCheckpointFiles {
		loop := compactionLoop{}
		switch i {
		case 0:
			loop.Restore = true
		case 1:
			loop.Pending = []pendingLine{{Line: "not yet sent"}}
		case 2:
			loop.Notices = []string{"not yet displayed"}
		}
		data, err := encodeCompactionRecord(&compactionRecord{Version: compactionRecordVersion, Loop: loop})
		if err != nil {
			t.Fatal(err)
		}
		writeDatedFile(t, filepath.Join(dir, fmt.Sprintf("%016x.json", i)), string(data), time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC))
	}
	compact(t, "claude", "pre-compact", root, config.CompactionSettings{}, nil)
	for i := range 4 {
		_, err := os.Stat(filepath.Join(dir, fmt.Sprintf("%016x.json", i)))
		if (err == nil) != (i < 3) {
			t.Errorf("record %d: %v", i, err)
		}
	}
}

func TestCompactionFullDeliveryQueuePreservesEveryRestore(t *testing.T) {
	root := compactionRepository(t)
	store, err := openCompactionStore(t.Context(), root, compactionSession, true)
	if err != nil {
		t.Fatal(err)
	}
	for i := range maxCheckpointFiles {
		writeFile(t, filepath.Join(store.dir, fmt.Sprintf("%016x.json", i)), `{"version":1,"loop":{"restore_pending":true}}`)
	}
	err = store.publish(t.Context(), []byte(`{"version":1}`), nil, false)
	if err == nil || !strings.Contains(err.Error(), "no room") {
		t.Fatalf("expected full delivery queue, got %v", err)
	}
	if _, err := os.Stat(store.path); !os.IsNotExist(err) {
		t.Fatalf("unexpected publication: %v", err)
	}
	entries, err := os.ReadDir(store.dir)
	if err != nil || len(entries) != maxCheckpointFiles {
		t.Fatalf("found %d records after refusal: %v", len(entries), err)
	}
}

func TestCompactionManualCheckpointSurvivesAutomaticCheck(t *testing.T) {
	root := compactionRepository(t, "manual task")
	settings := config.CompactionSettings{}
	compact(t, "gemini", "pre-compact", root, settings, map[string]any{"trigger": "manual"})
	openRows(t, root, "automatic task")
	compact(t, "gemini", "pre-compact", root, settings, map[string]any{"trigger": "auto"})
	record := storedRecord(t, root)
	if !record.Loop.Restore || record.Checkpoint == nil || !strings.Contains(strings.Join(record.Checkpoint.Tasks, " "), "manual task") {
		t.Fatalf("manual checkpoint was replaced: %+v", record.Checkpoint)
	}
}

func TestCompactionDoesNotCertifyUnpairedSnapshot(t *testing.T) {
	root := compactionRepository(t, "first task")
	settings := config.CompactionSettings{}
	compact(t, "claude", "pre-compact", root, settings, nil)
	openRows(t, root, "second task")
	_, text := delivered(t, compact(t, "claude", "compact-restore", root, settings, restoreFields))
	requireText(t, "unpaired restore", text, []string{"second task", "Last saved checkpoint"}, []string{"first task", "saved before this compaction"})
}

// TestCompactionRejectsForeignTranscript covers both file and row identities.
func TestCompactionRejectsForeignTranscript(t *testing.T) {
	for _, name := range []string{"foreign", compactionSession} {
		root := compactionRepository(t, plantedTask)
		transcript := &claudeTranscript{t: t, path: filepath.Join(t.TempDir(), name+".jsonl")}
		settings := config.CompactionSettings{WindowTokens: 50000}
		fields := map[string]any{"transcript_path": transcript.path, "trigger": "auto"}
		compact(t, "claude", "pre-compact", root, settings, fields)
		boundary := boundaryRow("b", 50000)
		if name == compactionSession {
			boundary = strings.Replace(boundary, compactionSession, "another", 1)
		}
		transcript.add(boundary, usageRow(false, 1, 35000, 1))
		compact(t, "claude", "post-compact", root, settings, map[string]any{"compact_summary": "s"})
		compact(t, "claude", "pre-compact", root, settings, fields)
		if loop := storedRecord(t, root).Loop; loop.Run != 0 || !strings.Contains(loop.StartFill, "unavailable") {
			t.Errorf("%s: %+v", name, loop)
		}
	}
}

func TestCompactionBoundIncludesLongNotices(t *testing.T) {
	result := compactionResult{rules: "go", text: "go" + strings.Repeat("ü", maxAnswerChars+1)}
	result.fitRules()
	if len([]rune(result.text))+1 > maxAnswerChars || len(result.notes) == 0 {
		t.Fatalf("answer has %d runes and notes %v", len([]rune(result.text)), result.notes)
	}
}

func TestCompactionDirtyReadFailureIsNotClean(t *testing.T) {
	point := compactionCheckpoint{Branch: "work", Head: "1234567"}
	call := compactionCall{}
	ctx, cancel := context.WithTimeout(t.Context(), 0)
	defer cancel()
	call.addDirty(ctx, &point)
	head := restoreHead(restoreView{live: point})
	requireText(t, "dirty check failed", head, []string{"dirty paths unavailable"}, []string{"0 dirty paths"})
}

func TestPruneReleasesOnlyFinishedCompactionLines(t *testing.T) {
	store, err := openCompactionStore(t.Context(), compactionRepository(t), compactionSession, true)
	if err != nil {
		t.Fatal(err)
	}
	const unset = "hooks.compaction.escalate_command is unset"
	for _, tc := range []struct {
		name string
		line pendingLine
		done bool
	}{
		{"unset shown", pendingLine{Shown: true, Cause: unset}, true},
		{"unset unseen", pendingLine{Cause: unset}, false},
		{"gave up shown", pendingLine{Shown: true, Tries: maxSendTries}, true},
		{"gave up unseen", pendingLine{Tries: maxSendTries}, false},
		{"retry", pendingLine{Tries: 1, Shown: true}, false},
		{"claimed after unset", pendingLine{Shown: true, Cause: unset, Tries: 1, Started: time.Now()}, false},
		{"waiting for first try", pendingLine{Shown: true}, false},
	} {
		tc.line.Line = "notice"
		loop := compactionLoop{Pending: []pendingLine{tc.line}}
		data, err := encodeCompactionRecord(&compactionRecord{Version: compactionRecordVersion, Loop: loop})
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, store.path, string(data))
		if store.delivered(filepath.Base(store.path)) != tc.done {
			t.Errorf("%s: expected disposable=%v", tc.name, tc.done)
		}
	}
}

func TestEscalateRejectsResolvedBatchFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("PATHEXT", ".CMD")
	if err := util.WriteFileNoFollow(filepath.Join(dir, "notify.CMD"), []byte("exit 0"), 0o700); err != nil {
		t.Fatal(err)
	}
	name := "notify.CMD"
	if runtime.GOOS == "windows" {
		name = "notify"
	}
	program, err := exec.LookPath(name)
	if err != nil || !strings.EqualFold(filepath.Ext(program), ".cmd") {
		t.Fatalf("batch fixture did not resolve: %q, %v", program, err)
	}
	if err := escalate(t.Context(), []string{name}, "notice"); err == nil || err.Error() != "escalate_command requires a directly executable program" {
		t.Fatalf("batch file not refused before execution: %v", err)
	}
}

// TestGeminiAutoAlertReleasesItsSlot verifies a silent turn never has to
// restore open tasks to acknowledge the automatic compression warning.
func TestGeminiAutoAlertReleasesItsSlot(t *testing.T) {
	root := compactionRepository(t)
	writeFile(t, filepath.Join(root, ".workingdir", "OPEN.md"), strings.Repeat("ledger row\n", 100000))
	settings := config.CompactionSettings{}
	fields := map[string]any{"hook_event_name": "PreCompress", "trigger": "auto"}
	response := compact(t, "gemini", "pre-compact", root, settings, fields)
	requireText(t, "automatic warning", string(response.Stdout), []string{`"systemMessage"`, "-ledger-limit-"}, nil)
	record := storedRecord(t, root)
	if record.Loop.Restore || len(record.Loop.Pending) != 1 || record.Loop.Pending[0].needsSlot() {
		t.Fatalf("displayed line still reserves a slot: %+v", record.Loop)
	}
	again := compact(t, "gemini", "pre-compact", root, settings, fields)
	if len(again.Stdout) != 0 {
		t.Fatalf("repeated automatic warning: %s", again.Stdout)
	}
}

// TestMalformedFirstEnvelopeEndsSample stops an unrelated later request
// from masquerading as the first request after a compaction.
func TestMalformedFirstEnvelopeEndsSample(t *testing.T) {
	bad := strings.Replace(usageRow(false, 5, 0, 0), "false", `"false"`, 1)
	rows := []string{boundaryRow("first", 100), bad, usageRow(false, 70, 0, 0)}
	sample := scanStartSample(t.Context(), []byte(strings.Join(rows, "\n")), compactionSession)
	if sample.state != sampleUnavailable {
		t.Fatalf("counted later usage after invalid envelope: %+v", sample)
	}
	rows = append(rows, boundaryRow("second", 100), usageRow(false, 20, 0, 0))
	sample = scanStartSample(t.Context(), []byte(strings.Join(rows, "\n")), compactionSession)
	if sample.state != sampleMeasured || sample.start != 20 {
		t.Fatalf("next boundary failed to recover: %+v", sample)
	}
}

// TestGeminiWarningAfterBudgetUsesDeliveryFloor keeps the user notification
// and its acknowledgement on the same bounded write path as the ledger.
func TestGeminiWarningAfterBudgetUsesDeliveryFloor(t *testing.T) {
	root := compactionRepository(t)
	store, err := openCompactionStore(t.Context(), root, compactionSession, true)
	if err != nil {
		t.Fatal(err)
	}
	call := compactionCall{client: "gemini", root: root, store: store,
		input: compactionInput{Trigger: "auto", Session: compactionSession}}
	spent, cancel := context.WithCancel(t.Context())
	cancel()
	var result compactionResult
	call.checkLedger(spent, compactionCheckpoint{LedgerBytes: state.OpenReadLimit + 1}, &result)
	call.settle(spent, &result)
	result.placeLines()
	lines := storedRecord(t, root).Loop.Pending
	if !strings.Contains(result.warning, "-ledger-limit-") || len(lines) != 1 || lines[0].needsSlot() {
		t.Fatalf("warning %q, pending %+v", result.warning, lines)
	}
}

// TestRenamedUsageStopsTheFirstSample verifies that the reader checks the
// envelope before assuming that no request took place.
func TestRenamedUsageStopsTheFirstSample(t *testing.T) {
	renamed := strings.Replace(usageRow(false, 5, 0, 0), "usage", "usage_v2", 1)
	rows := []string{boundaryRow("first", 100), renamed, usageRow(false, 70, 0, 0)}
	sample := scanStartSample(t.Context(), []byte(strings.Join(rows, "\n")), compactionSession)
	if sample.state != sampleUnavailable {
		t.Fatalf("counted later usage after invalid request: %+v", sample)
	}
}

// TestForeignUsageAfterFirstRequestInvalidatesSample protects attribution
// after a valid sample, until the next boundary starts a new measurement.
func TestForeignUsageAfterFirstRequestInvalidatesSample(t *testing.T) {
	foreign := strings.Replace(usageRow(false, 20, 0, 0), compactionSession, "another", 1)
	for _, last := range []string{
		foreign,
		strings.Replace(foreign, "false", `"false"`, 1),
		strings.Replace(foreign, "usage", `\u0075sage`, 1),
		strings.Replace(foreign, `"another"`, `"another","session\u0049d":"`+compactionSession+`"`, 1),
		strings.Replace(foreign, `"another"`, `"another","SESSIONID":"`+compactionSession+`"`, 1),
	} {
		rows := []string{boundaryRow("first", 100), usageRow(false, 70, 0, 0), last}
		sample := scanStartSample(t.Context(), []byte(strings.Join(rows, "\n")), compactionSession)
		if sample.state != sampleUnavailable {
			t.Errorf("kept a sample from a mixed transcript: %+v", sample)
		}
	}
}

// A record operation after a spent event must not mint another recovery budget.
func TestCompactionRecordWritesShareFloor(t *testing.T) {
	deadline := time.Now().Add(-recordFloor)
	ctx, stop := context.WithDeadline(t.Context(), deadline)
	defer stop()
	for range 2 {
		write, cancel := writeContext(ctx)
		until, ok := write.Deadline()
		cancel()
		if !ok || until.After(deadline.Add(recordFloor)) {
			t.Fatal("a later write extended the recovery deadline")
		}
	}
}

// raiseRecordFloor gives the record writes of one test a floor that no slow disk reaches.
func raiseRecordFloor(t *testing.T) {
	t.Helper()
	floor := recordFloor
	recordFloor = 5 * time.Minute
	t.Cleanup(func() { recordFloor = floor })
}

// The write after an event's reads keeps a budget that is left, has the floor behind a spent one, and is not cut to the floor where there
// is no event at all. It outlives a cancellation in each case.
func TestCompactionWriteContext(t *testing.T) {
	raiseRecordFloor(t)
	now := time.Now()
	for name, tc := range map[string]struct{ deadline, earliest, latest time.Time }{
		"budget left":     {now.Add(time.Hour), now.Add(time.Hour), now.Add(time.Hour)},
		"budget spent":    {now, now.Add(recordFloor), now.Add(recordFloor)},
		"no event at all": {time.Time{}, now.Add(preCompactBudget), now.Add(preCompactBudget + time.Minute)},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		if !tc.deadline.IsZero() {
			bounded, end := context.WithDeadline(ctx, tc.deadline)
			defer end()
			ctx = bounded
		}
		cancel()
		write, stop := writeContext(ctx)
		until, bounded := write.Deadline()
		if !bounded || until.Before(tc.earliest) || until.After(tc.latest) || write.Err() != nil {
			t.Errorf("%s: until %s, want %s to %s; %v", name, until, tc.earliest, tc.latest, write.Err())
		}
		stop()
	}
}

// A long checkout path must not use up the task or ledger pointer budget.
func TestCompactionRestoreKeepsTasksWithLongPaths(t *testing.T) {
	base := strings.Repeat("deep/", 300)
	point := compactionCheckpoint{TasksRead: true, OpenTasks: 1, Tasks: []string{"repair media index"},
		Ledger: base + ".workingdir/OPEN.md"}
	view := restoreView{path: base + ".workingdir/checkpoints/session.json", current: true, saved: &point, live: point}
	text := restoreText(view, 1)
	for _, want := range []string{"repair media index", ".workingdir/OPEN.md", ".workingdir/checkpoints/session.json"} {
		if !strings.Contains(text, want) {
			t.Errorf("restore lost %q", want)
		}
	}
}

// An interrupted writer leaves the manual restore available to the next turn.
func TestGeminiRestoreSurvivesInterruptedWriter(t *testing.T) {
	checkInterruptedRestore(t, "gemini", map[string]any{"hook_event_name": "BeforeAgent", "prompt": "first"})
}

// TestSessionStartKeepsUndeliveredTasks leaves an interrupted restore available to its retry.
func TestSessionStartKeepsUndeliveredTasks(t *testing.T) {
	for _, client := range []string{"claude", "codex"} {
		t.Run(client, func(t *testing.T) {
			checkInterruptedRestore(t, client, map[string]any{"hook_event_name": "SessionStart", "source": "compact"})
		})
	}
}

// checkInterruptedRestore stops a real handler before stdout and retries through the writer.
func checkInterruptedRestore(t *testing.T, client string, turn map[string]any) {
	t.Helper()
	root := compactionRepository(t, plantedTask)
	settings := config.CompactionSettings{}
	compact(t, client, "pre-compact", root, settings, map[string]any{"trigger": "manual"})
	writeFile(t, filepath.Join(root, ".workingdir", "OPEN.md"), "# Open\n\n```\n")
	store, err := openCompactionStore(t.Context(), root, compactionSession, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.update(t.Context(), func(record *compactionRecord) bool {
		record.notice("retry this notice")
		record.Loop.Pending = []pendingLine{{Line: "retry this alert", Tries: maxSendTries}}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	interruptRestore(t, client, root, turn)
	_, text := delivered(t, compact(t, client, "compact-restore", root, settings, turn))
	requireRestoredTask(t, root, text)
	after := storedRecord(t, root)
	if !strings.Contains(text, "retry this notice") || !strings.Contains(text, "retry this alert") ||
		len(after.Loop.Notices) != 0 || !after.Checkpoint.Used || after.Loop.Restore || after.Loop.Measure != (client == "claude") {
		t.Fatalf("notice not delivered exactly once: %s", text)
	}
}

// interruptRestore verifies the prepared response has not acknowledged the stored data.
func interruptRestore(t *testing.T, client, root string, turn map[string]any) {
	t.Helper()
	turn["session_id"], turn["cwd"] = compactionSession, root
	undelivered := Run(t.Context(), Invocation{
		Client: client, Event: "compact-restore", Stdin: strings.NewReader(string(commandPayload(t, turn))),
		Now:    compactionTestTime,
		Getenv: noEnvironment, WorkDir: root, Policy: policy(t),
	})
	before := storedRecord(t, root)
	if len(undelivered.Stdout) == 0 || !before.Loop.Restore || before.Checkpoint.Used ||
		len(before.Loop.Pending) != 1 || before.Loop.Pending[0].Shown {
		t.Fatal("the restore was consumed before the response was written")
	}
}

// TestOpenCodeRestoreRetriesSavedTasks keeps the saved fallback until stdout accepts it.
func TestOpenCodeRestoreRetriesSavedTasks(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	settings := config.CompactionSettings{}
	compact(t, "opencode", "pre-compact", root, settings, nil)
	writeFile(t, filepath.Join(root, ".workingdir", "OPEN.md"), "# Open\n\n```\n")
	payload := map[string]any{"session_id": compactionSession, "cwd": root}
	first := Run(t.Context(), Invocation{
		Client: "opencode", Event: "compact-restore", Stdin: strings.NewReader(string(commandPayload(t, payload))),
		Getenv: noEnvironment, WorkDir: root, Policy: policy(t),
	})
	requireRestoredTask(t, root, openCodeContext(t, first))
	retry := compact(t, "opencode", "compact-restore", root, settings, nil)
	requireRestoredTask(t, root, openCodeContext(t, retry))
	if !storedRecord(t, root).Checkpoint.Used {
		t.Fatal("successful retry did not consume the checkpoint")
	}
}

// TestAwaitingStartBreaksConsecutiveRun ends an unmeasured interval when the next compaction begins.
func TestAwaitingStartBreaksConsecutiveRun(t *testing.T) {
	record := compactionRecord{Loop: compactionLoop{Run: 2, Measure: true, Boundary: "previous"}}
	settings := config.CompactionSettings{}.Effective()
	sample := startSample{state: sampleAwaiting, boundary: "next"}
	record.applySample(sample, settings)
	if record.Loop.Run != 2 || !record.Loop.Measure {
		t.Errorf("an early prompt lost the pending measurement: %+v", record.Loop)
	}
	record.finishSample(sample, settings)
	if record.Loop.Run != 0 || record.Loop.Measure {
		t.Errorf("skipped compaction preserved a high streak: %+v", record.Loop)
	}
}

// TestCompactionCheckpointPrecision preserves the ordering of events in the same second.
func TestCompactionCheckpointPrecision(t *testing.T) {
	root := compactionRepository(t)
	now := time.Date(2026, 12, 25, 10, 0, 0, 900000000, time.UTC)
	call := compactionCall{now: now, root: root, store: compactionStore{ledger: filepath.Join(root, ".workingdir", "OPEN.md")}}
	saved, err := time.Parse(time.RFC3339, call.checkpoint(t.Context()).Time)
	if err != nil || !saved.Equal(now) {
		t.Fatalf("boundary moved from %v to %v: %v", now, saved, err)
	}
}

// TestGeminiShortDeadlineReportsMissingRestore holds the lock through both write attempts.
func TestGeminiShortDeadlineReportsMissingRestore(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	store, err := openCompactionStore(t.Context(), root, compactionSession, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.update(t.Context(), func(record *compactionRecord) bool {
		record.Client = "gemini"
		return true
	}); err != nil {
		t.Fatal(err)
	}
	release := holdFolderLock(t, store.dir)
	defer release()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	call := compactionCall{client: "gemini", now: time.Now(), root: root, store: store, folder: true,
		input: compactionInput{Trigger: "manual", Session: compactionSession}}
	var result compactionResult
	call.preCompact(ctx, &result)
	if !strings.Contains(result.warning, "-restore-unmarked-") {
		t.Fatalf("missing warning: %q", result.warning)
	}
}

// TestCompactionPrunesAfterDirectorySyncFailure keeps the record bound after a successful link.
func TestCompactionPrunesAfterDirectorySyncFailure(t *testing.T) {
	root := compactionRepository(t)
	store, err := openCompactionStore(t.Context(), root, compactionSession, true)
	if err != nil {
		t.Fatal(err)
	}
	for i := range maxCheckpointFiles {
		writeFile(t, filepath.Join(store.dir, fmt.Sprintf("%016x.json", i)), `{"version":1}`)
	}
	failSync := func(ctx context.Context, root *os.Root, name string, data []byte, mode os.FileMode) (bool, error) {
		created, err := contextopt.CreateRootSnapshot(ctx, root, name, data, mode)
		if !created || err != nil {
			t.Fatalf("publication failed: %v", err)
		}
		return true, os.ErrPermission
	}
	if err := store.create(t.Context(), []byte(`{"version":1}`), failSync); err == nil {
		t.Fatal("sync failure lost")
	}
	others, err := store.otherRecords()
	if err != nil || len(others) != maxCheckpointFiles-1 {
		t.Fatalf("unexpected other records: %d, %v", len(others), err)
	}
}

// A stale command completion must not release or remove a successor claim.
func TestClaimOutcomeBelongsToOriginalTry(t *testing.T) {
	now := time.Now()
	for _, err := range []error{nil, os.ErrPermission} {
		entry := pendingLine{Line: "notice", Tries: maxSendTries, Started: now}
		record := compactionRecord{Loop: compactionLoop{Pending: []pendingLine{entry}}}
		if record.outcome(entry.Line, now.Add(-sendWindow), err) || record.Loop.Pending[0] != entry {
			t.Fatal("late outcome changed the live claim")
		}
		if !record.outcome(entry.Line, now, err) {
			t.Fatal("current claim lost its outcome")
		}
	}
}

// A directory sync can fail after publication. Reapplying the mutation in
// that case would count one compaction twice.
func TestCompactionSyncFailureDoesNotReplayPublication(t *testing.T) {
	root := compactionRepository(t)
	store, err := openCompactionStore(t.Context(), root, compactionSession, true)
	if err != nil {
		t.Fatal(err)
	}
	increment := func(r *compactionRecord) bool { r.Loop.Compactions++; return true }
	if err := store.update(t.Context(), increment); err != nil {
		t.Fatal(err)
	}
	failAfterPublish := func(ctx context.Context, data, old []byte, exists bool) error {
		if err := store.publish(ctx, data, old, exists); err != nil {
			t.Fatal(err)
		}
		return os.ErrPermission
	}
	err = store.apply(t.Context(), func(r *compactionRecord) bool {
		r.queue(reasonSummary, func() string { return "summary line" })
		return increment(r)
	}, failAfterPublish)
	var result compactionResult
	call := compactionCall{store: store}
	call.checkPublication(t.Context(), &result, reasonSummary, "summary line")
	if len(result.lines) != 0 || !strings.Contains(strings.Join(result.notes, " "), "published") {
		t.Errorf("published alert reported as unsent: %v", result.notes)
	}
	if err == nil || storedRecord(t, root).Loop.Compactions != 2 {
		t.Fatal("publication error lost or increment applied repeatedly")
	}
}

// TestCompactionRequiresCurrentBoundary rejects unbound and obsolete
// evidence even when the file name and the boundary ID appear valid.
func TestCompactionRequiresCurrentBoundary(t *testing.T) {
	marker, request := boundaryRow("fresh-id", 100), usageRow(false, 90, 0, 0)
	dropSession := func(row string) string {
		return strings.Replace(row, `"sessionId":"session-compaction",`, "", 1)
	}
	for name, rows := range map[string][]string{
		"anonymous boundary": {dropSession(marker), request},
		"anonymous usage":    {marker, dropSession(request)},
		"stale marker":       {strings.Replace(marker, "10:00:00", "09:59:59", 1), request},
		"undated marker":     {strings.Replace(marker, "timestamp", "oldTimestamp", 1), request},
	} {
		t.Run(name, func(t *testing.T) {
			root := compactionRepository(t, plantedTask)
			transcript := &claudeTranscript{t: t, path: filepath.Join(t.TempDir(), compactionSession+".jsonl")}
			fields := map[string]any{"transcript_path": transcript.path, "trigger": "auto"}
			settings := config.CompactionSettings{WindowTokens: 100}
			compact(t, "claude", "pre-compact", root, settings, fields)
			transcript.add(rows...)
			compact(t, "claude", "post-compact", root, settings, fields)
			compact(t, "claude", "pre-compact", root, settings, fields)
			if loop := storedRecord(t, root).Loop; loop.Run != 0 || !strings.Contains(loop.StartFill, "unavailable") {
				t.Fatalf("unbound start accepted: %+v", loop)
			}
		})
	}
}

func TestOpenCodeSupersededCheckpoint(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	settings := config.CompactionSettings{}
	latest := map[string]any{"compaction_id": "B"}
	compact(t, "opencode", "pre-compact", root, settings, latest)
	store, err := openCompactionStore(t.Context(), root, compactionSession, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.update(t.Context(), func(record *compactionRecord) bool {
		record.notice("newer notice")
		return true
	}); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, ".workingdir", "OPEN.md"), "# Open\n\n```\n")
	old := compact(t, "opencode", "compact-restore", root, settings, map[string]any{"compaction_id": "A"})
	if text := openCodeContext(t, old); strings.Contains(text, "newer notice") || strings.Contains(text, plantedTask) {
		t.Fatal("superseded restore returned a newer notice or saved task")
	}
	if storedRecord(t, root).Checkpoint.Used {
		t.Fatal("superseded restore consumed the newer checkpoint")
	}
	restart := compact(t, "opencode", "compact-restore", root, settings, nil)
	requireRestoredTask(t, root, openCodeContext(t, restart))
	if storedRecord(t, root).Checkpoint.Used {
		t.Fatal("plugin restart without a token consumed the newer checkpoint")
	}
	current := openCodeContext(t, compact(t, "opencode", "compact-restore", root, settings, latest))
	requireRestoredTask(t, root, current)
	if !strings.Contains(current, "newer notice") {
		t.Fatal("current restore lost its notice")
	}
	if !storedRecord(t, root).Checkpoint.Used {
		t.Fatal("current restore did not acknowledge the checkpoint")
	}
}

func TestDelayedAckDoesNotHideFinalFailure(t *testing.T) {
	old := pendingLine{Line: "failure", Tries: maxSendTries - 1, Cause: "previous failure"}
	final := pendingLine{Line: old.Line, Tries: maxSendTries, Cause: "final failure"}
	record := compactionRecord{Loop: compactionLoop{Pending: []pendingLine{final}}}
	markShown(&record, []pendingLine{old})
	if record.Loop.Pending[0].Shown {
		t.Fatal("stale delivery consumed the final failure")
	}
	markShown(&record, []pendingLine{final})
	if !record.Loop.Pending[0].Shown {
		t.Fatal("final failure did not acknowledge")
	}
}
