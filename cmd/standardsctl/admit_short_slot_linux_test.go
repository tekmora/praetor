// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/hiss"
)

// localStepArgs builds local admit CLI arguments with an explicit step timeout and poll interval.
func localStepArgs(wait, poll, timeout string, argv ...string) []string {
	return append([]string{"--local", "--min-available-gib=0", "--min-swap-free-gib=0", "--max-load=0",
		"--poll=" + poll, "--wait=" + wait, "--timeout=" + timeout, "--"}, argv...)
}

// startLocalStepWithTimeout starts a child admit process with explicit wait, poll, and timeout bounds,
// waits until match appears in its output, and returns its output buffer and a stop closure.
func startLocalStepWithTimeout(t *testing.T, wait, poll, timeout, match string, argv ...string) (*localBuilderOutput, func()) {
	t.Helper()
	return startLocalStep(t, 20*time.Second, localStepArgs(wait, poll, timeout, argv...), match)
}

// holdLongLocalBuilder starts a 30-minute local builder holding one ordinary slot until stopped.
func holdLongLocalBuilder(t *testing.T) func() {
	t.Helper()
	_, stop := startLocalStepWithTimeout(t, "20s", "15ms", "30m", "holding slot", "sh", "-ec", "echo 'holding slot'; cat >/dev/null")
	return stop
}

// TestLocalShortSlot_NeverFourBehindThreeLongBuilders proves a 10-minute short step behind three 30-minute long steps
// waits (never a fourth builder) and starts as soon as one long step ends (order engine-short-slot-within-limit-20261213).
func TestLocalShortSlot_NeverFourBehindThreeLongBuilders(t *testing.T) {
	localBuilderFixture(t, "3")
	first := holdLongLocalBuilder(t)
	defer first()
	defer holdLongLocalBuilder(t)()
	defer holdLongLocalBuilder(t)()

	// The first builder releases its lease before its test process exits. Count leases inside
	// the short step so race-detector shutdown time cannot be mistaken for a fourth builder.
	const inspect = `set -- "$XDG_RUNTIME_DIR"/praetor-admit-leases/local/*.lock
test "$#" -eq 3
echo short-ran`
	out, stop := startLocalStepWithTimeout(t, "5s", "15ms", "10m", localBusyMessage+"; short step", "sh", "-ec", inspect)
	first()
	stop()
	if !strings.Contains(out.log.String(), "short-ran\n") {
		t.Fatalf("short step after one release: %s", out.log.String())
	}
}

// TestLocalShortSlot_LongStepQueuedBehindThreeLongBuildersStillWaits proves a fourth long step waits and its wait
// line names the busy builders, not a short step.
func TestLocalShortSlot_LongStepQueuedBehindThreeLongBuildersStillWaits(t *testing.T) {
	localBuilderFixture(t, "3")
	defer holdLongLocalBuilder(t)()
	defer holdLongLocalBuilder(t)()
	defer holdLongLocalBuilder(t)()

	out, log, code := runAdmitCaptured(t, localStepArgs("300ms", "15ms", "30m", "sh", "-c", "echo long-fourth-ran")...)
	if code == 0 || out != "" || !strings.Contains(log, localBusyMessage) || strings.Contains(log, "short step") {
		t.Fatalf("fourth long step: exit %d, stdout %q, stderr %q", code, out, log)
	}
}

// TestLocalShortSlot_TwoShortStepsQueueOldestFirst proves that with every slot busy, queued short steps take the
// freed slot oldest first.
func TestLocalShortSlot_TwoShortStepsQueueOldestFirst(t *testing.T) {
	localBuilderFixture(t, "3")
	defer holdLongLocalBuilder(t)()
	defer holdLongLocalBuilder(t)()

	_, releaseShort := startLocalStepWithTimeout(t, "20s", "15ms", "10m", "holding short",
		"sh", "-ec", "echo 'holding short'; cat >/dev/null")
	defer releaseShort()

	orderFile := filepath.Join(t.TempDir(), "order")
	olderOut, stopOlder := startLocalStepWithTimeout(t, "20s", "350ms", "10m", "short step",
		"sh", "-ec", `printf 'older\n' >> "$1"; echo older-admitted`, "older", orderFile)
	newerOut, stopNewer := startLocalStepWithTimeout(t, "20s", "15ms", "10m", "1 earlier waiters first",
		"sh", "-ec", `printf 'newer\n' >> "$1"; echo newer-admitted`, "newer", orderFile)

	releaseShort()
	stopOlder()
	stopNewer()

	if !strings.Contains(newerOut.log.String(), "short step") || !strings.Contains(olderOut.log.String(), "short step") {
		t.Fatalf("short wait lines missing the short-step marker:\nolder: %s\nnewer: %s", olderOut.log.String(), newerOut.log.String())
	}
	if got := readFixtureFile(t, filepath.Dir(orderFile), filepath.Base(orderFile)); got != "older\nnewer\n" {
		t.Fatalf("short admission order = %q, want older then newer", got)
	}
}

// TestLocalShortSlot_ShortStepTimeoutFreesSlot proves an overrunning short step is ended by its declared --timeout
// and frees its slot for the next short step while two long builders keep theirs.
func TestLocalShortSlot_ShortStepTimeoutFreesSlot(t *testing.T) {
	localBuilderFixture(t, "3")
	defer holdLongLocalBuilder(t)()
	defer holdLongLocalBuilder(t)()

	start := time.Now()
	out, log, code := runAdmitCaptured(t, localStepArgs("2s", "15ms", "150ms", "sh", "-c", "echo started; exec sleep 15")...)
	elapsed := time.Since(start)
	if code == 0 || !strings.Contains(out, "started\n") || elapsed >= 5*time.Second {
		t.Fatalf("overrunning short step: exit %d, elapsed %s, stdout %q, stderr %q", code, elapsed, out, log)
	}
	nextOut, nextLog, nextCode := runAdmitCaptured(t, localStepArgs("1s", "15ms", "10m", "sh", "-c", "echo freed")...)
	if nextCode != 0 || nextOut != "freed\n" || strings.Contains(nextLog, "admission wait") {
		t.Fatalf("short step after timeout release: exit %d, stdout %q, stderr %q", nextCode, nextOut, nextLog)
	}
}

// TestLocalShortSlot_HISS04AndDocstrings enforces HISS-04 complexity, length, and doc-comment bounds on touched files.
func TestLocalShortSlot_HISS04AndDocstrings(t *testing.T) {
	files := []string{
		"admit.go",
		"admit_local_test.go",
		"admit_short_slot_linux_test.go",
		"../../internal/admission/local_lease.go",
		"../../internal/admission/local_queue.go",
		"../../internal/admission/local_marker_unix.go",
		"../../internal/admission/local_roots_unix.go",
		"../../internal/admission/remote_lease.go",
		"../../internal/admission/remote_lease_other.go",
		"../../internal/admission/local_short_slot_test.go",
	}
	for _, path := range files {
		assertFileHISS04AndDocstrings(t, path)
	}
}

// assertFileHISS04AndDocstrings verifies every function declaration in path has a doc comment and stays within HISS-04 caps.
func assertFileHISS04AndDocstrings(t *testing.T, path string) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	for _, unit := range hiss.MeasureFile(fset, file) {
		m := unit.Metrics
		if m.LOC > hiss.DefaultMaxFuncLOC || m.Cyclomatic > hiss.DefaultMaxCyclomatic ||
			m.Cognitive > hiss.DefaultMaxCognitive || m.Statements > hiss.DefaultMaxStatements {
			t.Errorf("%s:%s metrics %+v exceed HISS-04", path, unit.Name, m)
		}
		if decl, ok := unit.Node.(*ast.FuncDecl); ok && decl.Doc == nil {
			t.Errorf("%s:%s missing doc comment", path, unit.Name)
		}
	}
}
