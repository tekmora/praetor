//go:build unix

package agenthook

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

// processGone reports that pid no longer runs: the kernel does not know it, or it is a zombie
// nobody has reaped yet.
func processGone(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return true
	}
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	_, state, found := bytes.Cut(stat, []byte(") "))
	return found && len(state) > 0 && state[0] == 'Z'
}

// TestCommandThatLeavesAChild: exit status 0 sends the line although a child still holds
// the command's output, and the process group takes the child with it.
func TestCommandThatLeavesAChild(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	sent := filepath.Join(t.TempDir(), "sent")
	script := `(sleep 30; echo woke >> "$1.woke") & echo $! >> "$1.child"; printf '%s\n' "$0" >> "$1"`
	settings := config.CompactionSettings{SummaryMaxChars: 1, EscalateCommand: []string{"sh", "-c", script, "{line}", sent}}
	response := summaryOver(t, root, settings)
	if woke := sentLines(t, sent+".woke"); len(woke) != 0 {
		t.Errorf("the hook waited for the child: %q", woke)
	}
	requireText(t, "stderr", string(response.Stderr), []string{"line sent"}, []string{"not sent"})
	pid, err := strconv.Atoi(strings.TrimSpace(strings.Join(sentLines(t, sent+".child"), "")))
	if err != nil {
		t.Fatal(err)
	}
	for range 40 {
		if processGone(pid) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !processGone(pid) {
		t.Errorf("child %d still runs", pid)
	}
	compact(t, "claude", "pre-compact", root, settings, nil)
	if lines := sentLines(t, sent); len(lines) != 1 {
		t.Fatalf("sent %q, want once", lines)
	}
}

// fifoRead is what the FIFO of one command held.
type fifoRead struct {
	lines []string
	err   error
}

// linesUntilClosed reads fifo until every process that holds it open is gone.
func linesUntilClosed(fifo string) (lines []string, err error) {
	file, err := os.Open(fifo)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	return lines, scanner.Err()
}

// TestAStubbornCommandIsKilledAfterTheKillDelay: the command and its child go on after SIGTERM
// and both hold a FIFO open. Asked to stop, the command says so and, 3 seconds later, that it
// still runs. The kill comes escalateKillDelay (1 second) after the request, so the second
// line is never written; util.CommandWaitDelay (5 seconds), the delay a command gets without
// one of its own, would let it through. The FIFO closes only once the child is gone too.
func TestAStubbornCommandIsKilledAfterTheKillDelay(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	fifo := filepath.Join(t.TempDir(), "events")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	script := `exec 3>"$0"; (trap '' TERM; sleep 30) & asked=0; trap 'asked=1; echo asked >&3' TERM
n=0; while [ "$asked" = 0 ] && [ "$n" -lt 30 ]; do sleep 1; n=$((n+1)); done; sleep 3; echo outlived >&3`
	settings := config.CompactionSettings{SummaryMaxChars: 1, EscalateCommand: []string{"sh", "-c", script, fifo, "{line}"}}
	compact(t, "claude", "pre-compact", root, settings, nil)
	events := make(chan fifoRead, 1)
	go func() {
		lines, err := linesUntilClosed(fifo)
		events <- fifoRead{lines, err}
	}()
	compact(t, "claude", "post-compact", root, settings, map[string]any{"compact_summary": "too long"})
	select {
	case got := <-events:
		if got.err != nil || !slices.Equal(got.lines, []string{"asked"}) {
			t.Errorf("the command reported %q, %v: want the request to stop and nothing after it", got.lines, got.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the command never opened the FIFO, or it or its child still runs")
	}
}

// TestACommandFitsIntoPostCompact: the command's limit, its kill delay and the write of its
// outcome fit the post-compact budget, and that budget and the floor of the record write after
// it fit 5 seconds.
func TestACommandFitsIntoPostCompact(t *testing.T) {
	if need := escalateTimeout + escalateKillDelay + outcomeReserve; need > postCompactBudget {
		t.Errorf("a try needs %s, post-compact has %s", need, postCompactBudget)
	}
	if most := postCompactBudget + recordFloor; most > 5*time.Second {
		t.Errorf("post-compact may take %s, want at most 5s", most)
	}
}

// TestRestoreKeepsItsCheckpointOnASlowRepository: where every git call is slow and the status
// walk hangs, the restore still returns the tasks and records them, so this compaction's
// checkpoint is not called an earlier one.
func TestRestoreKeepsItsCheckpointOnASlowRepository(t *testing.T) {
	root := compactionRepository(t, plantedTask)
	compact(t, "claude", "pre-compact", root, config.CompactionSettings{}, nil)
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	stubs := t.TempDir()
	script := "#!/bin/sh\nsleep 0.4\ncase \" $* \" in *\" status \"*) exec sleep 20;; esac\nexec " + gitPath + " \"$@\"\n"
	if err := util.WriteFileNoFollow(filepath.Join(stubs, "git"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", stubs+string(os.PathListSeparator)+os.Getenv("PATH"))
	_, text := delivered(t, compact(t, "claude", "compact-restore", root, config.CompactionSettings{}, restoreFields))
	requireText(t, "restore", text, []string{plantedTask, "Last saved checkpoint", "dirty paths"},
		[]string{"earlier compaction", "could not be written"})
}
