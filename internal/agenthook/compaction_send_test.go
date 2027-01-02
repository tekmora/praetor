// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
)

// One line, one command per try: what overlapping events, a killed hook, a record that takes
// no write and a spent line do, and what the context is told.

// waitForFile waits for the helper command to create path.
func waitForFile(t *testing.T, path string) {
	t.Helper()
	for range 1000 {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s never appeared", path)
}

// plantPending replaces the stored pending lines with raw JSON, so a case can state a try
// that started or the lines a session collected.
func plantPending(t *testing.T, root string, lines ...map[string]any) {
	t.Helper()
	data, err := os.ReadFile(recordPath(root))
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	loop, ok := record["loop"].(map[string]any)
	if !ok {
		t.Fatalf("no loop state: %s", data)
	}
	loop["pending_lines"] = lines
	planted, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, recordPath(root), string(planted))
}

// lineSettings raises the summary line at once and answers where the command writes it.
func lineSettings(t *testing.T) (config.CompactionSettings, string) {
	t.Helper()
	settings, sent := escalateSettings(t)
	settings.SummaryMaxChars = 1
	return settings, sent
}

// TestAnOverlappingEventStartsNoSecondCommand: while the command of one event runs, the
// restore and the pre-compact of the same session start none and do not call the line unsent.
func TestAnOverlappingEventStartsNoSecondCommand(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	settings, sent := lineSettings(t)
	t.Setenv(escalateModeEnv, "slow")
	compact(t, "claude", "pre-compact", root, settings, nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		compact(t, "claude", "post-compact", root, settings, map[string]any{"compact_summary": "too long"})
	}()
	waitForFile(t, sent+".started")
	_, restored := delivered(t, compact(t, "claude", "compact-restore", root, settings, restoreFields))
	compact(t, "claude", "pre-compact", root, settings, nil)
	writeFile(t, sent+".release", "")
	<-done
	if lines := sentLines(t, sent); len(lines) != 1 {
		t.Fatalf("%d commands ran to the end, want one: %q", len(lines), lines)
	}
	requireText(t, "restore while the command runs", restored, nil, []string{"Not sent to the operator"})
}

// TestAStartedTryBlocksUntilItsWindowEnds: a hook killed while its command ran leaves the try
// marked. Inside the window no second command starts; after it the next try does, and a last
// try that never ended is given up.
func TestAStartedTryBlocksUntilItsWindowEnds(t *testing.T) {
	for name, tc := range map[string]struct {
		age          time.Duration
		tries, sends int
		gaveUp       bool
	}{
		"running":         {0, 1, 0, false},
		"killed":          {time.Hour, 1, 1, false},
		"last try killed": {time.Hour, 3, 0, true},
	} {
		t.Run(name, func(t *testing.T) {
			root := compactionRepository(t, plantedTask)
			settings, sent := escalateSettings(t)
			compact(t, "claude", "pre-compact", root, settings, nil)
			plantPending(t, root, map[string]any{"line": "FACT planted-line", "tries": tc.tries,
				"try_started": time.Now().Add(-tc.age).Format(time.RFC3339Nano)})
			compact(t, "claude", "pre-compact", root, settings, nil)
			if lines := sentLines(t, sent); len(lines) != tc.sends {
				t.Fatalf("%d commands, want %d", len(lines), tc.sends)
			}
			pending := storedRecord(t, root).Loop.Pending
			if got := len(pending) == 1 && strings.Contains(pending[0].Cause, "the last try never ended"); got != tc.gaveUp {
				t.Fatalf("given up %t, want %t: %+v", got, tc.gaveUp, pending)
			}
		})
	}
}

// TestAFailingLineGetsThreeTriesAndOneGiveUp: a try per event, three in all, then one notice
// in what an event returns and no further command.
func TestAFailingLineGetsThreeTriesAndOneGiveUp(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	settings, sent := lineSettings(t)
	t.Setenv(escalateModeEnv, "fail")
	answers := []string{string(summaryOver(t, root, settings).Stdout)}
	for range 4 {
		answers = append(answers, string(compact(t, "claude", "pre-compact", root, settings, nil).Stdout))
	}
	_, restored := delivered(t, compact(t, "claude", "compact-restore", root, settings, restoreFields))
	answers = append(answers, restored)
	if tries := sentLines(t, sent+".tries"); len(tries) != 3 {
		t.Fatalf("%d tries, want 3", len(tries))
	}
	// Claude Code drops a compaction event's message, so the notice waits for the restore.
	if got := strings.Count(strings.Join(answers, "\n"), "gave up after 3 tries"); got != 1 || !strings.Contains(restored, "gave up after 3 tries") {
		t.Fatalf("%d give-up notices, want one: %q", got, answers)
	}
}

// TestAGivenUpLineIsShownOnlyWhereTheClientShowsIt: Codex and Gemini CLI show the user what
// a compaction event answers, so the event that ends the third try says so there. Claude Code
// and the opencode plugin drop it, so the line stays unshown for the restore.
func TestAGivenUpLineIsShownOnlyWhereTheClientShowsIt(t *testing.T) {
	for client, here := range map[string]bool{"claude": false, "codex": true, "gemini": true, "opencode": false} {
		t.Run(client, func(t *testing.T) {
			root := compactionRepository(t, plantedTask)
			settings, _ := escalateSettings(t)
			t.Setenv(escalateModeEnv, "fail")
			manual := map[string]any{"trigger": "manual"}
			compact(t, client, "pre-compact", root, settings, manual)
			plantPending(t, root, map[string]any{"line": "FACT planted-line", "tries": 2})
			ending := compact(t, client, "pre-compact", root, settings, manual)
			told := strings.Contains(string(ending.Stdout), "gave up after 3 tries")
			pending := storedRecord(t, root).Loop.Pending
			if told != here || len(pending) != 1 || pending[0].Shown != here {
				t.Fatalf("told %t, pending %+v: %s", told, pending, ending)
			}
		})
	}
}

// TestARecordThatTakesNoWriteStartsNoCommand: a try is recorded before its command starts, so
// where the record takes no write no command starts and the answer holds the line.
func TestARecordThatTakesNoWriteStartsNoCommand(t *testing.T) {
	const stated = "no command was started"
	t.Run("stored line", func(t *testing.T) {
		root := compactionRepository(t, plantedTask)
		settings, sent := lineSettings(t)
		t.Setenv(escalateModeEnv, "fail")
		summaryOver(t, root, settings)
		t.Setenv(escalateModeEnv, "")
		readOnlyFolder(t, filepath.Dir(recordPath(root)))
		for range 3 {
			before := compact(t, "claude", "pre-compact", root, settings, nil)
			requireText(t, "pre-compact", string(before.Stdout), []string{"FACT ", stated}, nil)
		}
		if lines := sentLines(t, sent); len(lines) != 0 {
			t.Fatalf("the command ran %d times", len(lines))
		}
	})
	t.Run("new line", func(t *testing.T) {
		root := compactionRepository(t, plantedTask)
		settings, sent := lineSettings(t)
		compact(t, "claude", "pre-compact", root, settings, nil)
		readOnlyFolder(t, filepath.Dir(recordPath(root)))
		// Claude Code drops what PostCompact answers, so stderr is where this line is.
		after := compact(t, "claude", "post-compact", root, settings, map[string]any{"compact_summary": "too long"})
		requireText(t, "post-compact", string(after.Stderr), []string{"FACT ", stated}, nil)
		if lines := sentLines(t, sent); len(lines) != 0 {
			t.Fatalf("the command ran %d times", len(lines))
		}
	})
	t.Run("ledger line", func(t *testing.T) {
		root := compactionRepository(t)
		settings, sent := escalateSettings(t)
		compact(t, "claude", "pre-compact", root, settings, nil)
		openRows(t, root, strings.Repeat(strings.Repeat("f", 200)+"\n- [ ] ", 6000)+plantedTask)
		readOnlyFolder(t, filepath.Dir(recordPath(root)))
		before := compact(t, "claude", "pre-compact", root, settings, nil)
		requireText(t, "pre-compact", string(before.Stdout), []string{"-ledger-limit-", stated}, nil)
		if lines := sentLines(t, sent); len(lines) != 0 {
			t.Fatalf("the command ran %d times", len(lines))
		}
	})
}

// TestAStartFillLineThatTakesNoWriteStartsNoCommand: the third high start is measured on a
// prompt row while the record takes no write. Each row puts the line into the context and
// none starts the command.
func TestAStartFillLineThatTakesNoWriteStartsNoCommand(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	settings, sent := escalateSettings(t)
	transcript := &claudeTranscript{t: t, path: filepath.Join(t.TempDir(), compactionSession+".jsonl")}
	transcript.compaction(root, settings, 90000)
	transcript.compaction(root, settings, 90000)
	fields := map[string]any{"transcript_path": transcript.path, "trigger": "auto"}
	compact(t, "claude", "pre-compact", root, settings, fields)
	transcript.add(boundaryRow("b3", 100000), usageRow(false, 2, 89000, 998))
	compact(t, "claude", "post-compact", root, settings, map[string]any{"compact_summary": "s"})
	readOnlyFolder(t, filepath.Dir(recordPath(root)))
	for range 3 {
		_, text := delivered(t, compact(t, "claude", "prompt", root, settings, fields))
		requireText(t, "prompt", text, []string{"3 starts in a row", "no command was started"}, nil)
	}
	if lines := sentLines(t, sent); len(lines) != 0 {
		t.Fatalf("the command ran %d times", len(lines))
	}
}

// TestOnlyAListedLineCountsAsShown: the restore lists two pending lines; the third stays
// unshown and the next prompt row lists it.
func TestOnlyAListedLineCountsAsShown(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	settings, _ := escalateSettings(t)
	compact(t, "claude", "pre-compact", root, settings, nil)
	plantPending(t, root, map[string]any{"line": "FACT one-summary", "tries": 3},
		map[string]any{"line": "FACT two-loop", "tries": 3}, map[string]any{"line": "FACT three-ledger", "tries": 3})
	_, restored := delivered(t, compact(t, "claude", "compact-restore", root, settings, restoreFields))
	requireText(t, "restore", restored, []string{"FACT one-summary", "FACT two-loop"}, []string{"FACT three-ledger"})
	_, next := delivered(t, compact(t, "claude", "prompt", root, settings, nil))
	requireText(t, "prompt", next, []string{"FACT three-ledger"}, []string{"FACT one-summary"})
}

// TestALineTheContextGotIsNotRepeated: a prompt row puts an unsent line into the context once.
func TestALineTheContextGotIsNotRepeated(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	settings := config.CompactionSettings{SummaryMaxChars: 1}
	summaryOver(t, root, settings)
	_, first := delivered(t, compact(t, "claude", "prompt", root, settings, nil))
	requireText(t, "first prompt", first, []string{"Not sent to the operator: FACT "}, nil)
	_, second := delivered(t, compact(t, "claude", "prompt", root, settings, nil))
	requireText(t, "second prompt", second, nil, []string{"Not sent to the operator"})
}

// TestAManualStartIsMeasuredAgainstTheAutomaticWindow: the window stored at the last automatic
// compaction measures the manual one, whose own count is not a window.
func TestAManualStartIsMeasuredAgainstTheAutomaticWindow(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	settings, sent := escalateSettings(t)
	transcript := &claudeTranscript{t: t, path: filepath.Join(t.TempDir(), compactionSession+".jsonl")}
	transcript.compaction(root, settings, 70000)
	transcript.compaction(root, settings, 70000)
	fields := map[string]any{"transcript_path": transcript.path, "trigger": "manual"}
	compact(t, "claude", "pre-compact", root, settings, fields)
	transcript.add(`{"sessionId":"session-compaction","timestamp":"2026-12-25T10:00:00Z","type":"system","subtype":"compact_boundary","uuid":"m1","compactMetadata":{"trigger":"manual","preTokens":30000}}`,
		usageRow(false, 2, 68998, 1000))
	compact(t, "claude", "post-compact", root, settings, map[string]any{"compact_summary": "s"})
	compact(t, "claude", "prompt", root, settings, fields)
	loop := storedRecord(t, root).Loop
	if lines := sentLines(t, sent); loop.Run != 3 || len(lines) != 1 || !strings.Contains(loop.StartFill, "of 100000 tokens") {
		t.Fatalf("lines %q, %+v", lines, loop)
	}
}

// TestGeminiNamesACompressionThatReturnsNoTasks: where the restore mark cannot be stored the
// per-turn row has nothing to act on, so the compression itself says so. An automatic
// compression marks nothing and says nothing of it.
func TestGeminiNamesACompressionThatReturnsNoTasks(t *testing.T) {
	const lost = "do not come back"
	manual := map[string]any{"trigger": "manual"}
	for name, folder := range map[string]string{"checkpoints folder": "checkpoints", "state folder": ""} {
		t.Run(name, func(t *testing.T) {
			root := compactionRepository(t, plantedTask)
			settings := config.CompactionSettings{}
			if folder != "" {
				compact(t, "gemini", "pre-compact", root, settings, manual)
				compact(t, "gemini", "compact-restore", root, settings, nil)
			}
			readOnlyFolder(t, filepath.Join(root, ".workingdir", folder))
			warned := compact(t, "gemini", "pre-compact", root, settings, manual)
			requireText(t, "manual compression", string(warned.Stdout), []string{`"systemMessage"`, "FACT ",
				"-restore-unmarked-", lost, filepath.Join(root, ".workingdir", "OPEN.md")}, nil)
			if restored := compact(t, "gemini", "compact-restore", root, settings, nil); len(restored.Stdout) != 0 {
				t.Fatalf("tasks returned without a mark: %s", restored)
			}
			automatic := compact(t, "gemini", "pre-compact", root, settings, map[string]any{"trigger": "auto"})
			requireText(t, "automatic compression", string(automatic.Stdout), nil, []string{lost})
		})
	}
}

// TestGeminiNamesALockedCompressionThatReturnsNoTasks: the waits for a lock that is not
// released use the event's time up, and the compression still says that no tasks come back.
func TestGeminiNamesALockedCompressionThatReturnsNoTasks(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	writeFile(t, filepath.Join(filepath.Dir(recordPath(root)), "keep"), "")
	release := holdFolderLock(t, filepath.Dir(recordPath(root)))
	defer release()
	warned := compact(t, "gemini", "pre-compact", root, config.CompactionSettings{}, map[string]any{"trigger": "manual"})
	requireText(t, "manual compression", string(warned.Stdout), []string{"-restore-unmarked-", "do not come back"}, nil)
}

// TestAnUnreadableRecordIsCalledReplacedOnlyAfterTheWrite: in a folder that takes no write the
// record stays as it is, so nothing is called replaced; the tasks still return.
func TestAnUnreadableRecordIsCalledReplacedOnlyAfterTheWrite(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	writeFile(t, recordPath(root), "{broken")
	readOnlyFolder(t, filepath.Dir(recordPath(root)))
	settings := config.CompactionSettings{}
	warned := compact(t, "gemini", "pre-compact", root, settings, map[string]any{"trigger": "manual"})
	requireText(t, "stderr", string(warned.Stderr), []string{"could not be replaced"}, []string{"replaced by a new one"})
	requireText(t, "warning", string(warned.Stdout), []string{"could not be written"}, []string{"do not come back"})
	_, restored := delivered(t, compact(t, "gemini", "compact-restore", root, settings, nil))
	requireText(t, "restore", restored, []string{plantedTask}, nil)
	if data, err := os.ReadFile(recordPath(root)); err != nil || string(data) != "{broken" {
		t.Fatalf("the record changed: %q %v", data, err)
	}
}

// markTries dates a try on every stored line, as a killed hook leaves one behind or as a
// clock that stepped back sees it.
func markTries(t *testing.T, root string, at time.Time) {
	t.Helper()
	data, err := os.ReadFile(recordPath(root))
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	loop, ok := record["loop"].(map[string]any)
	if !ok {
		t.Fatalf("no loop state: %s", data)
	}
	lines, ok := loop["pending_lines"].([]any)
	if !ok {
		return // nothing is stored
	}
	for _, line := range lines {
		if entry, ok := line.(map[string]any); ok {
			entry["try_started"] = at.Format(time.RFC3339Nano)
		}
	}
	marked, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, recordPath(root), string(marked))
}

// TestADeliveredLineIsRemovedAndNotRunAgain: the command that ends with status 0 takes the
// line out of the record, so no event runs it again once the window of that try is over.
func TestADeliveredLineIsRemovedAndNotRunAgain(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	settings, sent := lineSettings(t)
	summaryOver(t, root, settings)
	// A slow machine can use up the budget of that event before the command starts. The line then stays for the next event, as it should.
	for i := 0; i < 5 && len(sentLines(t, sent)) == 0; i++ {
		compact(t, "claude", "pre-compact", root, settings, nil)
	}
	if pending := storedRecord(t, root).Loop.Pending; len(pending) != 0 {
		t.Errorf("a delivered line stays stored: %+v", pending)
	}
	markTries(t, root, time.Now().Add(-time.Hour))
	compact(t, "claude", "pre-compact", root, settings, nil)
	if lines := sentLines(t, sent); len(lines) != 1 {
		t.Fatalf("%d runs, want one: %q", len(lines), lines)
	}
}

// TestAClockSteppedBackRepeatsALineThreeRunsAtMost: a clock that stepped back an hour sees
// the mark of a try an hour ahead. It does not block the line for that hour; the line is run
// again, and the tries bound the runs.
func TestAClockSteppedBackRepeatsALineThreeRunsAtMost(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	settings, sent := lineSettings(t)
	t.Setenv(escalateModeEnv, "fail")
	summaryOver(t, root, settings)
	for range 6 {
		markTries(t, root, time.Now().Add(time.Hour))
		compact(t, "claude", "pre-compact", root, settings, nil)
	}
	if tries := sentLines(t, sent+".tries"); len(tries) != 3 {
		t.Fatalf("%d runs in all, want 3", len(tries))
	}
}

// holdFolderLock takes the lock every writer of dir takes and answers its release, which
// runs once.
func holdFolderLock(t *testing.T, dir string) func() {
	t.Helper()
	root, err := contextopt.OpenDirectory(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := contextopt.LockDirectory(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	release := sync.OnceFunc(func() {
		if err := errors.Join(unlock(), root.Close()); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(release)
	return release
}

// TestPostCompactStartsNoCommandItCannotFinish: after two seconds behind the folder lock the
// post-compact budget has less left than a try takes, so the line stays stored and the next
// event sends it.
func TestPostCompactStartsNoCommandItCannotFinish(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	settings, sent := lineSettings(t)
	compact(t, "claude", "pre-compact", root, settings, nil)
	timer := time.AfterFunc(2*time.Second, holdFolderLock(t, filepath.Dir(recordPath(root))))
	defer timer.Stop()
	compact(t, "claude", "post-compact", root, settings, map[string]any{"compact_summary": "too long"})
	pending := storedRecord(t, root).Loop.Pending
	if lines := sentLines(t, sent); len(lines) != 0 || len(pending) != 1 || pending[0].Tries != 0 {
		t.Fatalf("runs %q, pending %+v", lines, pending)
	}
	compact(t, "claude", "pre-compact", root, settings, nil)
	if lines := sentLines(t, sent); len(lines) != 1 {
		t.Fatalf("the next event: %q", lines)
	}
}

// TestClaimPreservesCommandReserve: when waiting for the folder lock would eat into
// commandWindow + outcomeReserve, flush stops without consuming a try or starting a command
// under a shortened deadline, and a later call with room delivers the line.
func TestClaimPreservesCommandReserve(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	settings, sent := escalateSettings(t)
	t.Setenv(escalateModeEnv, "slow")
	compact(t, "claude", "pre-compact", root, settings, nil)
	plantPending(t, root, map[string]any{"line": "FACT planted-reserve"})
	store, err := openCompactionStore(t.Context(), root, compactionSession, true)
	if err != nil {
		t.Fatal(err)
	}
	call := compactionCall{client: "claude", root: root, settings: settings.Effective(), store: store, now: compactionTestTime()}
	release := holdFolderLock(t, store.dir)
	timer := time.AfterFunc(2800*time.Millisecond, release)
	defer timer.Stop()
	tight, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	var tightResult compactionResult
	call.flush(tight, &tightResult)
	release()
	pending := storedRecord(t, root).Loop.Pending
	if len(sentLines(t, sent)) != 0 || len(pending) != 1 || pending[0].Tries != 0 {
		t.Fatalf("sent %q, pending %+v", sentLines(t, sent), pending)
	}
	if started := sentLines(t, sent+".started"); len(started) != 0 {
		t.Fatalf("command started without its reserve: %q", started)
	}
	// Release the helper for the permitted attempt. Waiting for its entire
	// fallback loop plus race-detector shutdown exceeds the command deadline.
	writeFile(t, sent+".release", "")
	full, fullCancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer fullCancel()
	var fullResult compactionResult
	call.flush(full, &fullResult)
	if lines := sentLines(t, sent); len(lines) != 1 || len(storedRecord(t, root).Loop.Pending) != 0 {
		t.Fatalf("later flush: sent %q, pending %+v", lines, storedRecord(t, root).Loop.Pending)
	}
}

// TestClaimWindowStartsAfterFolderLockWait: a folder lock wait longer than sendWindow does not
// publish an already-expired try_started timestamp that lets a concurrent event start a second
// command while the first still runs.
func TestClaimWindowStartsAfterFolderLockWait(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	settings, sent := escalateSettings(t)
	t.Setenv(escalateModeEnv, "slow")
	compact(t, "claude", "pre-compact", root, settings, nil)
	plantPending(t, root, map[string]any{"line": "FACT planted-lock-wait"})
	store, err := openCompactionStore(t.Context(), root, compactionSession, true)
	if err != nil {
		t.Fatal(err)
	}
	call := compactionCall{client: "claude", root: root, settings: settings.Effective(), store: store, now: compactionTestTime()}
	release := holdFolderLock(t, store.dir)
	timer := time.AfterFunc(sendWindow+200*time.Millisecond, release)
	defer timer.Stop()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		var first compactionResult
		call.flush(ctx, &first)
	}()
	waitForFile(t, sent+".started")
	var second compactionResult
	call.flush(ctx, &second)
	writeFile(t, sent+".release", "")
	<-done
	if lines := sentLines(t, sent); len(lines) != 1 {
		t.Fatalf("%d commands ran, want 1: %q", len(lines), lines)
	}
}

// TestTheFolderIsClearedAfterTheBudgetIsSpent: reads that used the event's time up leave the
// cleanup its floor, so a damaged record is named before a write replaces it.
func TestTheFolderIsClearedAfterTheBudgetIsSpent(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	store, err := openCompactionStore(t.Context(), root, compactionSession, true)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, recordPath(root), "{broken")
	raiseRecordFloor(t)
	spent, cancel := context.WithDeadline(t.Context(), time.Now())
	defer cancel()
	var result compactionResult
	compactionCall{store: store, folder: true}.clearFolder(spent, &result)
	requireText(t, "notes", strings.Join(result.notes, "\n"), []string{"was replaced by a new one"}, nil)
	if notices := storedRecord(t, root).Loop.Notices; len(notices) != 1 {
		t.Fatalf("notices %q", notices)
	}
}

// postToolRow runs Claude Code's post-tool row for one shell call in the given environment.
func postToolRow(t *testing.T, root string, settings config.CompactionSettings, environment map[string]string) Response {
	t.Helper()
	payload := commandPayload(t, map[string]any{"session_id": compactionSession, "cwd": root, "hook_event_name": "PostToolUse",
		"tool_name": "Bash", "tool_input": map[string]any{"command": "true"}})
	return Run(t.Context(), Invocation{Client: "claude", Event: string(EventPostTool), Stdin: bytes.NewReader(payload),
		Getenv: func(name string) string { return environment[name] }, WorkDir: root, Policy: policy(t),
		Settings: config.HookSettings{Compaction: settings}})
}

// TestADeniedPostToolKeepsTheLine: a post-tool answer the environment check denies carries no
// context, so the pending line is not marked shown and the next restore holds it. An answer
// that goes out carries the line once.
func TestADeniedPostToolKeepsTheLine(t *testing.T) {
	for name, environment := range map[string]map[string]string{
		"narrowed hooks": {"LEFTHOOK_EXCLUDE": "x"}, "disabled hooks": {"LEFTHOOK": "0"}, "allowed": nil,
	} {
		t.Run(name, func(t *testing.T) {
			root := compactionRepository(t, plantedTask)
			settings := config.CompactionSettings{SummaryMaxChars: 1}
			summaryOver(t, root, settings)
			denied := environment != nil
			response := postToolRow(t, root, settings, environment)
			if (response.ExitCode != 0) != denied || strings.Contains(string(response.Stdout), "-compact-loop-") == denied {
				t.Fatalf("denied %t: %s", denied, response)
			}
			if shown := storedRecord(t, root).Loop.Pending[0].Shown; shown == denied {
				t.Fatalf("denied %t, marked shown %t", denied, shown)
			}
			_, restored := delivered(t, compact(t, "claude", "compact-restore", root, settings, restoreFields))
			if strings.Contains(restored, "-compact-loop-") != denied {
				t.Fatalf("denied %t, restore:\n%s", denied, restored)
			}
		})
	}
}

// TestAStopRowTakesNoLine: the stop row sends a pending line and leaves it unshown, also where
// it allows the stop; the prompt row that follows takes it.
func TestAStopRowTakesNoLine(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	settings := config.CompactionSettings{SummaryMaxChars: 1}
	summaryOver(t, root, settings)
	for _, event := range []Event{EventStop, EventPrompt} {
		row, err := ParseArguments("claude", string(event))
		if err != nil {
			t.Fatal(err)
		}
		canonical := Canonical{Event: event, Observed: compactionInput{Session: compactionSession, Workspace: root}}
		verdict, _ := observeCompaction(t.Context(), row, canonical, Verdict{Outcome: Allow},
			Invocation{WorkDir: root, Settings: config.HookSettings{Compaction: settings}})
		takes := event == EventPrompt
		if strings.Contains(verdict.AddedContext, "-compact-loop-") != takes || storedRecord(t, root).Loop.Pending[0].Shown != takes {
			t.Fatalf("%s: context %q, %+v", event, verdict.AddedContext, storedRecord(t, root).Loop.Pending)
		}
	}
}

// TestAWriteOverAnUnreadableRecordNamesIt: where the cleanup never got the folder lock, the
// write that follows is what replaces the record, so it keeps the notice and states it, once.
func TestAWriteOverAnUnreadableRecordNamesIt(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	var result compactionResult
	store, _, ok := prepareStore(t.Context(), root, compactionSession, &result)
	if !ok {
		t.Fatal(result.notes)
	}
	writeFile(t, recordPath(root), "{broken")
	count := func(record *compactionRecord) bool {
		record.Loop.Compactions++
		return true
	}
	for range 2 {
		if err := store.keep(t.Context(), count); err != nil {
			t.Fatal(err)
		}
	}
	loop := storedRecord(t, root).Loop
	if loop.Compactions != 2 || len(loop.Notices) != 1 || !strings.Contains(loop.Notices[0], "was replaced by a new one") {
		t.Fatalf("%+v", loop)
	}
	if len(result.notes) != 1 || !strings.Contains(result.notes[0], "record was unreadable") {
		t.Fatalf("stated %q", result.notes)
	}
}

// TestAFailedWriteLeavesTheUnreadableRecord: another writer wins every attempt, so nothing is
// written and nothing is removed that no notice would name.
func TestAFailedWriteLeavesTheUnreadableRecord(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	store, err := openCompactionStore(t.Context(), root, compactionSession, true)
	if err != nil {
		t.Fatal(err)
	}
	turn := 0
	err = store.update(t.Context(), func(*compactionRecord) bool {
		turn++
		writeFile(t, recordPath(root), "{broken "+strconv.Itoa(turn))
		return true
	})
	if err == nil || turn != compactionAttempts {
		t.Fatalf("%d attempts, %v", turn, err)
	}
	if data, err := os.ReadFile(recordPath(root)); err != nil || string(data) != "{broken "+strconv.Itoa(turn) {
		t.Fatalf("the unreadable record is gone: %q %v", data, err)
	}
}
