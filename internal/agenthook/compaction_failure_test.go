// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

// The failure paths of the compaction hooks: what a checkpoint that cannot be written, a
// damaged record, a misbehaving operator command and an oversized ledger must not lose.

var restoreFields = map[string]any{"source": "compact"}

// readOnlyFolder makes dir refuse new files, or skips where the host does not enforce that.
func readOnlyFolder(t *testing.T, dir string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("a folder's mode does not refuse new files on Windows")
	}
	if err := os.Chmod(dir, 0o500); err != nil { // nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the fixture needs a traversable folder that takes no new file
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, util.SecureDirPerm); err != nil {
			t.Error(err)
		}
	})
	probe := filepath.Join(dir, "probe")
	if err := os.WriteFile(probe, nil, 0o600); err == nil {
		t.Skip("this user writes into a read-only folder")
	}
}

func openRows(t *testing.T, root string, rows ...string) {
	t.Helper()
	writeFile(t, filepath.Join(root, ".workingdir", "OPEN.md"), "# Open\n\n- [ ] "+strings.Join(rows, "\n- [ ] ")+"\n")
}

// TestRestoreReadsTheLiveLedgerAfterAFailedWrite: a checkpoint folder that takes no write
// leaves the record of the earlier compaction behind. The restore returns the rows of now,
// names the failed write and shows no earlier checkpoint as this compaction's.
func TestRestoreReadsTheLiveLedgerAfterAFailedWrite(t *testing.T) {
	root := compactionRepository(t, "T1 old task")
	settings := config.CompactionSettings{}
	compact(t, "claude", "pre-compact", root, settings, nil)
	compact(t, "claude", "compact-restore", root, settings, restoreFields)
	openRows(t, root, "T2 new task")
	readOnlyFolder(t, filepath.Dir(recordPath(root)))
	before := compact(t, "claude", "pre-compact", root, settings, nil)
	requireText(t, "instructions", string(before.Stdout), []string{"checkpoint could not be written"}, nil)
	_, text := delivered(t, compact(t, "claude", "compact-restore", root, settings, restoreFields))
	requireText(t, "restore", text, []string{"T2 new task", "could not be written", "earlier compaction"},
		[]string{"T1 old task", "Last saved checkpoint"})
}

// TestRestoreReadsTheLiveLedgerWithoutACheckpointFolder: where no checkpoints folder can be
// made, the tasks still return from the ledger and the failed write is named. An entry of that
// name that is a link or a file is neither followed nor used: the hooks skip the repository.
func TestRestoreReadsTheLiveLedgerWithoutACheckpointFolder(t *testing.T) {
	t.Run("read-only state folder", func(t *testing.T) {
		root := compactionRepository(t, plantedTask)
		readOnlyFolder(t, filepath.Join(root, ".workingdir"))
		before := compact(t, "claude", "pre-compact", root, config.CompactionSettings{}, nil)
		requireText(t, "instructions", string(before.Stdout), []string{"checkpoint could not be written"}, nil)
		_, text := delivered(t, compact(t, "claude", "compact-restore", root, config.CompactionSettings{}, restoreFields))
		requireText(t, "restore", text, []string{plantedTask, "could not be written", "No checkpoint was saved"}, nil)
	})
	for name, occupy := range map[string]func(t *testing.T, entry, outside string){
		"checkpoints entry is a link": func(t *testing.T, entry, outside string) {
			if err := os.Symlink(outside, entry); err != nil {
				t.Skipf("no symlinks here: %v", err)
			}
		},
		"checkpoints entry is a link inside the repository": func(t *testing.T, entry, _ string) {
			writeFile(t, filepath.Join(filepath.Dir(entry), "elsewhere", "keep"), "")
			if err := os.Symlink("elsewhere", entry); err != nil {
				t.Skipf("no symlinks here: %v", err)
			}
		},
		"checkpoints entry is a file": func(t *testing.T, entry, _ string) { writeFile(t, entry, "x") },
	} {
		t.Run(name, func(t *testing.T) {
			root := compactionRepository(t, plantedTask)
			outside := t.TempDir()
			occupy(t, filepath.Join(root, ".workingdir", "checkpoints"), outside)
			requireFinalRestoreSkip(t, root)
			for _, event := range []string{"pre-compact", "post-compact", "compact-restore"} {
				response := compact(t, "claude", event, root, config.CompactionSettings{}, restoreFields)
				requireText(t, event, string(response.Stderr), []string{"compaction hook skipped"}, nil)
				if len(response.Stdout) != 0 {
					t.Fatalf("%s: %s", event, response)
				}
			}
			if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
				t.Fatalf("%v %v", entries, err)
			}
		})
	}
}

// requireFinalRestoreSkip verifies the plugin can distinguish an occupied path from a retry.
func requireFinalRestoreSkip(t *testing.T, root string) {
	t.Helper()
	skip := compact(t, "opencode", "compact-restore", root, config.CompactionSettings{}, nil)
	if strings.TrimSpace(string(skip.Stdout)) != `{"restoreSkipped":true}` {
		t.Fatalf("permanent skip did not end the plugin retry: %s", skip)
	}
}

// TestRestoreReturnsTheTasksWhileTheFolderLockIsHeld: the ledger is read before any wait for
// the folder lock, so a lock that is not released costs the record write alone and the restore
// says why. A damaged record, which only the locked cleanup removes, costs no task either, and
// the line of an oversized ledger is returned although nothing can store it.
func TestRestoreReturnsTheTasksWhileTheFolderLockIsHeld(t *testing.T) {
	for _, state := range []string{"stored record", "damaged record", "oversized ledger"} {
		t.Run(state, func(t *testing.T) {
			root := compactionRepository(t, plantedTask)
			writeFile(t, filepath.Join(filepath.Dir(recordPath(root)), "keep"), "")
			wanted := []string{`- "` + plantedTask + `"`, "record could not be written", "snapshot directory busy"}
			switch state {
			case "stored record":
				compact(t, "claude", "pre-compact", root, config.CompactionSettings{}, nil)
			case "damaged record":
				writeFile(t, recordPath(root), "{broken")
			default:
				oversizedLedger(t, root, plantedTask)
				wanted = append(wanted, "Not sent to the operator: FACT ", "-ledger-limit-")
			}
			release := holdFolderLock(t, filepath.Dir(recordPath(root)))
			defer release()
			_, text := delivered(t, compact(t, "claude", "compact-restore", root, config.CompactionSettings{}, restoreFields))
			requireText(t, "restore", text, wanted, []string{"could not be read"})
		})
	}
}

// oversizedLedger writes rows as open tasks, then finished ones past the ledger's read limit.
func oversizedLedger(t *testing.T, root string, rows ...string) {
	t.Helper()
	ledger := "# Open\n\n- [ ] " + strings.Join(rows, "\n- [ ] ") + "\n" +
		strings.Repeat("- [x] done "+strings.Repeat("f", 200)+"\n", 5200)
	writeFile(t, filepath.Join(root, ".workingdir", "OPEN.md"), ledger)
}

// TestADamagedRecordReturnsTheGeminiTasks: the mark of the per-turn restore was in the record,
// so the turn that finds it unreadable returns the tasks and says why.
func TestADamagedRecordReturnsTheGeminiTasks(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	writeFile(t, recordPath(root), "{broken")
	payload := map[string]any{"session_id": compactionSession, "cwd": root,
		"hook_event_name": "BeforeAgent", "prompt": "first"}
	interrupted := Run(t.Context(), Invocation{
		Client: "gemini", Event: "compact-restore", Stdin: strings.NewReader(string(commandPayload(t, payload))),
		Getenv: noEnvironment, WorkDir: root, Policy: policy(t),
	})
	if len(interrupted.Stdout) == 0 {
		t.Fatal("missing initial recovery")
	}
	_, text := delivered(t, compact(t, "gemini", "compact-restore", root, config.CompactionSettings{}, nil))
	requireText(t, "restore", text, []string{plantedTask, "record was unreadable"}, nil)
	if notices := storedRecord(t, root).Loop.Notices; len(notices) != 0 {
		t.Errorf("delivered recovery notice still queued: %v", notices)
	}
	if again := compact(t, "gemini", "compact-restore", root, config.CompactionSettings{}, nil); len(again.Stdout) != 0 {
		t.Fatalf("restored twice: %s", again)
	}
}

// TestASecondRestoreNamesTheCheckpointAsEarlier: a restore without a checkpoint of its own
// compaction, its pre-compact lost, names the saved one as earlier and reads the ledger.
func TestASecondRestoreNamesTheCheckpointAsEarlier(t *testing.T) {
	root := compactionRepository(t, "T1 old task")
	settings := config.CompactionSettings{}
	compact(t, "claude", "pre-compact", root, settings, nil)
	_, first := delivered(t, compact(t, "claude", "compact-restore", root, settings, restoreFields))
	requireText(t, "first restore", first, []string{"Last saved checkpoint", "T1 old task"}, nil)
	openRows(t, root, "T2 new task")
	_, second := delivered(t, compact(t, "claude", "compact-restore", root, settings, restoreFields))
	requireText(t, "second restore", second, []string{"earlier compaction", "T2 new task"},
		[]string{"T1 old task", "Last saved checkpoint"})
}

// TestRestoreReturnsAtMostTheConfiguredRows: restore_max_rows bounds the rows that name the
// session, and without the setting the default does. Other rows never exceed unmatchedRows.
func TestRestoreReturnsAtMostTheConfiguredRows(t *testing.T) {
	rows := make([]string, 0, 30)
	for i := range cap(rows) {
		rows = append(rows, fmt.Sprintf("T%02d planted row row-limit", i))
	}
	for _, c := range []struct {
		branch      string
		limit, want int
	}{
		{"row-limit", 1, 1}, {"row-limit", config.MaxRestoreRows, config.MaxRestoreRows},
		{"row-limit", 0, config.DefaultRestoreMaxRows}, {"other-work", config.MaxRestoreRows, unmatchedRows},
	} {
		limit, want := c.limit, c.want
		root := compactionRepository(t, rows...)
		gitCompaction(t, root, "symbolic-ref", "HEAD", "refs/heads/"+c.branch)
		settings := config.CompactionSettings{RestoreMaxRows: limit}
		compact(t, "claude", "pre-compact", root, settings, nil)
		_, text := delivered(t, compact(t, "claude", "compact-restore", root, settings, restoreFields))
		if got := strings.Count(text, "planted row"); got != want {
			t.Errorf("branch %s, restore_max_rows %d returned %d rows, want %d:\n%s", c.branch, limit, got, want, text)
		}
	}
}

// TestUnreadableRecordIsReplaced: a record with a NUL byte, one over the read limit and one
// that is a link are each replaced by a new one, named once; the link's target stays.
func TestUnreadableRecordIsReplaced(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "victim")
	writeFile(t, outside, "VICTIM")
	for name, damage := range map[string]func(t *testing.T, path string){
		"nul byte":       func(t *testing.T, path string) { writeFile(t, path, "\x00{{{") },
		"over the limit": func(t *testing.T, path string) { writeFile(t, path, strings.Repeat("a", 2<<20)) },
		"a link": func(t *testing.T, path string) {
			if err := os.Symlink(outside, path); err != nil {
				t.Skipf("no symlinks here: %v", err)
			}
		},
		"another version": func(t *testing.T, path string) { writeFile(t, path, `{"version":99}`) },
	} {
		t.Run(name, func(t *testing.T) {
			root := compactionRepository(t, plantedTask)
			writeFile(t, filepath.Join(filepath.Dir(recordPath(root)), "keep"), "")
			damage(t, recordPath(root))
			first := compact(t, "gemini", "pre-compact", root, config.CompactionSettings{}, map[string]any{"trigger": "manual"})
			requireText(t, "first call", string(first.Stderr), []string{"replaced"}, nil)
			requirePrivateRecord(t, root)
			_, text := delivered(t, compact(t, "gemini", "compact-restore", root, config.CompactionSettings{}, nil))
			requireText(t, "restore", text, []string{plantedTask, "record was unreadable"}, nil)
			second := compact(t, "gemini", "pre-compact", root, config.CompactionSettings{}, map[string]any{"trigger": "manual"})
			requireText(t, "second call", string(second.Stderr), nil, []string{"replaced", "unreadable"})
		})
	}
	if data, err := os.ReadFile(outside); err != nil || string(data) != "VICTIM" {
		t.Fatalf("the link's target changed: %q %v", data, err)
	}
}

// summaryOver raises the summary line of one compaction with the settings' command.
func summaryOver(t *testing.T, root string, settings config.CompactionSettings) Response {
	t.Helper()
	compact(t, "claude", "pre-compact", root, settings, nil)
	return compact(t, "claude", "post-compact", root, settings, map[string]any{"compact_summary": "too long"})
}

// TestUnsentLineSurvivesAStubbornCommand: a command that ignores SIGTERM is killed instead of
// being waited for, leaves the line stored, and the next event sends it.
func TestUnsentLineSurvivesAStubbornCommand(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	settings, sent := escalateSettings(t)
	settings.SummaryMaxChars = 1
	t.Setenv(escalateModeEnv, "stubborn")
	summaryOver(t, root, settings)
	if woke := sentLines(t, sent+".woke"); len(woke) != 0 {
		t.Fatalf("the hook waited for the command: %q", woke)
	}
	if record, err := os.ReadFile(recordPath(root)); err != nil || !strings.Contains(string(record), "FACT ") {
		t.Fatalf("the line is not stored: %v\n%s", err, record)
	}
	t.Setenv(escalateModeEnv, "")
	compact(t, "claude", "pre-compact", root, settings, nil)
	compact(t, "claude", "pre-compact", root, settings, nil)
	if lines := sentLines(t, sent); len(lines) != 1 || !strings.Contains(lines[0], "summary 8 > 1") {
		t.Fatalf("sent %q, want the line once", lines)
	}
}

// TestCommandOutputNeverLeaves: a token the failing command prints reaches no file, no stderr
// line and no context; its exit status does, and no literal token sits in source text.
func TestCommandOutputNeverLeaves(t *testing.T) {
	patShape := regexp.MustCompile("ghp_" + "[A-Za-z0-9]{36,}")
	if !patShape.MatchString(plantedToken()) {
		t.Fatalf("plantedToken() %q does not exercise the PAT pattern", plantedToken())
	}
	source, err := os.ReadFile("compaction_test.go")
	if err != nil || patShape.Match(source) {
		t.Fatalf("compaction_test.go carries a literal PAT token (%v)", err)
	}
	root := compactionRepository(t, plantedTask)
	settings, _ := escalateSettings(t)
	settings.SummaryMaxChars = 1
	t.Setenv(escalateModeEnv, "fail")
	response := summaryOver(t, root, settings)
	record, err := os.ReadFile(recordPath(root))
	if err != nil {
		t.Fatal(err)
	}
	_, text := delivered(t, compact(t, "claude", "compact-restore", root, settings, restoreFields))
	for name, got := range map[string]string{"stderr": string(response.Stderr), "record": string(record), "context": text} {
		requireText(t, name, got, nil, []string{"PLANTEDTOKEN", "curl:", "stdout ghp"})
	}
	requireText(t, "stderr", string(response.Stderr), []string{"exit status 22"}, nil)
}

// TestAlertsSurviveAnUnreadableCompactionRecord: when ObserveSnapshot fails before a keep
// callback runs, known summary-budget and ledger-limit alerts are still returned without
// starting escalate_command.
func TestAlertsSurviveAnUnreadableCompactionRecord(t *testing.T) {
	t.Run("summary budget", func(t *testing.T) {
		root := compactionRepository(t, plantedTask)
		settings, sent := lineSettings(t)
		writeFile(t, recordPath(root), "\x00{{{")
		readOnlyFolder(t, filepath.Dir(recordPath(root)))
		after := compact(t, "codex", "post-compact", root, settings, map[string]any{"compact_summary": "too long"})
		var answer map[string]string
		if err := json.Unmarshal(after.Stdout, &answer); err != nil {
			t.Fatal(err)
		}
		requireText(t, "stdout", answer["systemMessage"], []string{"-compact-loop-", "summary 8 > 1", "no command was started"}, nil)
		requireText(t, "stderr", string(after.Stderr), []string{"-compact-loop-", "summary 8 > 1", "no command was started"}, nil)
		if lines := sentLines(t, sent); len(lines) != 0 {
			t.Fatalf("command ran %d times", len(lines))
		}
	})
	t.Run("ledger limit", func(t *testing.T) {
		root := compactionRepository(t)
		oversizedLedger(t, root, plantedTask)
		settings, sent := escalateSettings(t)
		writeFile(t, recordPath(root), "\x00{{{")
		readOnlyFolder(t, filepath.Dir(recordPath(root)))
		before := compact(t, "claude", "pre-compact", root, settings, nil)
		requireText(t, "pre-compact", string(before.Stdout), []string{"-ledger-limit-", "no command was started"}, nil)
		_, restored := delivered(t, compact(t, "claude", "compact-restore", root, settings, restoreFields))
		requireText(t, "restore", restored, []string{plantedTask, "-ledger-limit-", "no command was started"}, nil)
		if lines := sentLines(t, sent); len(lines) != 0 {
			t.Fatalf("command ran %d times", len(lines))
		}
	})
}

// TestLedgerOverTheReadLimitRaisesANamedLine: the rows of a ledger past its read limit still
// return, and one named line says it is over.
func TestLedgerOverTheReadLimitRaisesANamedLine(t *testing.T) {
	root := compactionRepository(t)
	filler := make([]string, 0, 6000)
	for i := range 6000 {
		filler = append(filler, fmt.Sprintf("filler %d %s", i, strings.Repeat("f", 180)))
	}
	openRows(t, root, append(filler, plantedTask)...)
	settings, sent := escalateSettings(t)
	compact(t, "claude", "pre-compact", root, settings, nil)
	_, text := delivered(t, compact(t, "claude", "compact-restore", root, settings, restoreFields))
	requireText(t, "restore", text, []string{plantedTask, "over its read limit"}, []string{"could not be read"})
	compact(t, "claude", "pre-compact", root, settings, nil)
	lines := sentLines(t, sent)
	if len(lines) != 1 || !strings.Contains(lines[0], "-ledger-limit-") || !strings.Contains(lines[0], "1048576") {
		t.Fatalf("lines %q", lines)
	}
}

// TestManualCompactionAtLowFillRaisesNothing: the token count before a manual compaction is
// no window, so a small session is not a loop.
func TestManualCompactionAtLowFillRaisesNothing(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	settings, sent := escalateSettings(t)
	path := filepath.Join(t.TempDir(), compactionSession+".jsonl")
	transcript := &claudeTranscript{t: t, path: path}
	fields := map[string]any{"transcript_path": path, "trigger": "manual"}
	for i := range 5 {
		compact(t, "claude", "pre-compact", root, settings, fields)
		transcript.add(fmt.Sprintf(`{"sessionId":"session-compaction","timestamp":"2026-12-25T10:00:00Z","type":"system","subtype":"compact_boundary","uuid":"m%d","compactMetadata":{"trigger":"manual","preTokens":50000}}`, i),
			usageRow(false, 1, 35000, 1))
		compact(t, "claude", "post-compact", root, settings, map[string]any{"compact_summary": "s"})
	}
	if lines := sentLines(t, sent); len(lines) != 0 || storedRecord(t, root).Loop.Run != 0 {
		t.Fatalf("lines %q, %+v", lines, storedRecord(t, root).Loop)
	}
}

// TestLineStaysOneLine: a repository folder with a line break in its name cannot split the
// line. The record writer refuses such a path, so no command starts and the answer holds it.
func TestLineStaysOneLine(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows folder names hold no line break")
	}
	plain := compactionRepository(t, plantedTask)
	root := filepath.Join(filepath.Dir(plain), "split\nFACT forged: name")
	if err := os.Rename(plain, root); err != nil {
		t.Fatal(err)
	}
	settings, sent := escalateSettings(t)
	settings.SummaryMaxChars = 1
	var answer map[string]string
	if err := json.Unmarshal(summaryOver(t, root, settings).Stdout, &answer); err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, line := range strings.Split(answer["systemMessage"], "\n") {
		if strings.HasPrefix(line, "FACT ") {
			t.Fatalf("the folder name forged a line: %q", line)
		}
		if strings.Contains(line, "-compact-loop-") && strings.Contains(line, "split FACT forged: name") {
			found++
		}
	}
	if lines := sentLines(t, sent); found != 1 || len(lines) != 0 {
		t.Fatalf("found %d, sent %q: %q", found, lines, answer)
	}
}

// TestStagedCopiesDoNotPileUp: the staged copies failed writes leave in the checkpoints
// folder are removed again.
func TestStagedCopiesDoNotPileUp(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	dir := filepath.Dir(recordPath(root))
	foreign := filepath.Join(dir, "notes.pending")
	writeFile(t, foreign, "keep")
	for i := range 20 {
		writeFile(t, filepath.Join(dir, fmt.Sprintf(".praetor-%cAAAAAAAAAA.pending", 'A'+i)), "x")
	}
	compact(t, "claude", "pre-compact", root, config.CompactionSettings{}, nil)
	staged, err := filepath.Glob(filepath.Join(dir, ".praetor-*.pending"))
	if err != nil || len(staged) > 2 {
		t.Fatalf("%d staged copies left, %v", len(staged), err)
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Errorf("a file the hook did not write is gone: %v", err)
	}
}

// TestRecordIsKeptAfterTheBudgetIsSpent: what an event found is still recorded when reading
// it used up the event's time; a plain update is not.
func TestRecordIsKeptAfterTheBudgetIsSpent(t *testing.T) {
	root := compactionRepository(t)
	store, err := openCompactionStore(t.Context(), root, compactionSession, true)
	if err != nil {
		t.Fatal(err)
	}
	spent, cancel := context.WithCancel(t.Context())
	cancel()
	count := func(record *compactionRecord) bool {
		record.Loop.Compactions++
		return true
	}
	if err := store.update(spent, count); err == nil {
		t.Fatal("an update ran on a spent budget")
	}
	if err := store.keep(spent, count); err != nil {
		t.Fatal(err)
	}
	if record := storedRecord(t, root); record.Loop.Compactions != 1 {
		t.Fatalf("%+v", record.Loop)
	}
}

// TestDirtyPathsAreSkippedWithoutTimeLeft: the walk takes no time the rest of the call needs.
func TestDirtyPathsAreSkippedWithoutTimeLeft(t *testing.T) {
	root := compactionRepository(t)
	for left, skipped := range map[time.Duration]bool{recordReserve / 2: true, 8 * time.Second: false} {
		ctx, cancel := context.WithTimeout(t.Context(), left)
		point := compactionCheckpoint{}
		compactionCall{root: root}.addDirty(ctx, &point)
		cancel()
		if got := strings.Contains(strings.Join(point.Notes, " "), "no time left"); got != skipped {
			t.Errorf("%s left: %+v", left, point)
		}
		if !skipped && point.DirtyCount == 0 {
			t.Errorf("%s left: no dirty path read: %+v", left, point)
		}
	}
}

// TestCompactionClaimRejectsMalformedRecord: a corrupt record cannot look like an empty queue.
func TestCompactionClaimRejectsMalformedRecord(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	store, err := openCompactionStore(t.Context(), root, compactionSession, true)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, recordPath(root), "{")
	call := compactionCall{store: store}
	line, changed, err := call.peekClaim(t.Context())
	if err == nil || changed || line != "" {
		t.Fatalf("malformed record: line %q, changed %v, error %v", line, changed, err)
	}
}
