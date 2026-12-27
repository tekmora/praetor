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

func TestCompactionRejectsForeignTranscript(t *testing.T) {
	for _, name := range []string{"foreign", compactionSession} {
		root := compactionRepository(t, plantedTask)
		transcript := &claudeTranscript{t: t, path: filepath.Join(t.TempDir(), name+".jsonl")}
		settings := config.CompactionSettings{WindowTokens: 50000}
		fields := map[string]any{"transcript_path": transcript.path, "trigger": "auto"}
		compact(t, "claude", "pre-compact", root, settings, fields)
		boundary := boundaryRow("b", 50000)
		if name == compactionSession {
			boundary = strings.Replace(boundary, "{", `{"sessionId":"another",`, 1)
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
	foreign := strings.Replace(usageRow(false, 20, 0, 0), "{", `{"sessionId":"another",`, 1)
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
