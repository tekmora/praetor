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
