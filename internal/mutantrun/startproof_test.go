// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mutantrun

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/sandbox"
	"github.com/cordanaLLM/praetor/internal/util"
)

// The start script runs in every shell that a host may have as /bin/sh, hands on each word and the input, and keeps the exit code. Planted (CI on
// 2428): the shell of BusyBox takes a setsid of its own, which has no --wait, and the box did not start.
func TestBoxStartScript(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the box needs Linux, and this host has no setsid of util-linux")
	}
	ran := 0
	for _, shell := range [][]string{{"/bin/sh"}, {"/bin/dash"}, {"/bin/bash"}, {"/usr/bin/busybox", "sh"}} {
		if _, err := os.Stat(shell[0]); err == nil {
			ran++
			assertStartScript(t, shell)
		}
	}
	if ran == 0 {
		t.Fatal("no shell ran the start script")
	}
}

// assertStartScript runs a wrapped command under one shell and checks that its words, exit code and both streams come through, with the
// token line taken out.
func assertStartScript(t *testing.T, shell []string) {
	t.Helper()
	proof, err := newStartProof()
	if err != nil {
		t.Fatal(err)
	}
	argv := append(slices.Clone(shell), proof.command([]string{"/bin/sh", "-c", `cat; printf '%s|' "$@"; echo loud >&2; exit 7`, "x", "a b", "", "*"})[1:]...)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	ctx, err = util.WithCommandStdin(ctx, []byte("in|"))
	if err != nil {
		t.Fatal(err)
	}
	result, runErr := util.RunCommandBytes(ctx, "", argv[0], maxOutputBytes, argv[1:]...)
	watch := proof.watch(&util.TailBuffer{Limit: maxOutputBytes})
	if _, err := watch.Write(result.Stderr); err != nil {
		t.Fatal(err)
	}
	var exit exitCodeError
	if !errors.As(runErr, &exit) || exit.ExitCode() != 7 || string(result.Stdout) != "in|a b||*|" || !watch.started || !watch.ended || watch.text() != "loud\n" {
		t.Errorf("%v: err=%v out=%q started=%t ended=%t stderr=%q", shell, runErr, result.Stdout, watch.started, watch.ended, watch.text())
	}
	assertSignalledCommand(ctx, t, shell, proof)
}

// assertSignalledCommand ends a command by a signal under one shell: its exit code comes through, and the shell outlives it.
func assertSignalledCommand(ctx context.Context, t *testing.T, shell []string, proof startProof) {
	t.Helper()
	argv := append(slices.Clone(shell), proof.command([]string{"/bin/sh", "-c", "kill -9 $$"})[1:]...)
	result, err := util.RunCommandBytes(ctx, "", argv[0], maxOutputBytes, argv[1:]...)
	var exit exitCodeError
	if !errors.As(err, &exit) || exit.ExitCode() != 137 || !strings.Contains(string(result.Stderr), proof.token+" ended\n") {
		t.Errorf("%v: a command that a signal ended: %v, %q, want exit code 137 and the line of the shell", shell, err, result.Stderr)
	}
}

// Planted (review): a command that a shell starts in the background ignores SIGINT and SIGQUIT, so a case that should die of one of them survived.
// The command ignores what a command without the start script ignores.
func TestBoxStartScript_KeepsTheSignals(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the box needs Linux")
	}
	proof, err := newStartProof()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	mask := []string{"/bin/sh", "-c", "grep '^Sig[BI]' /proc/self/status"}
	plain, err := util.RunCommandBytes(ctx, "", mask[0], maxOutputBytes, mask[1:]...)
	if err != nil || !strings.Contains(string(plain.Stdout), "SigIgn:") {
		t.Fatalf("%v, %q", err, plain.Stdout)
	}
	argv := proof.command(mask)
	if started, err := util.RunCommandBytes(ctx, "", argv[0], maxOutputBytes, argv[1:]...); err != nil || string(started.Stdout) != string(plain.Stdout) {
		t.Errorf("signals of the command: %v, %q, want %q", err, started.Stdout, plain.Stdout)
	}
}

// A command word that starts with a dash is no option of setsid: nothing of that name runs. Planted: --version printed the one of setsid
// and ended with 0, so the case counted as survived.
func TestBoxStartScript_Boundary_DashedCommand(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the box needs Linux")
	}
	proof, err := newStartProof()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	argv := proof.command([]string{"--version"})
	result, runErr := util.RunCommandBytes(ctx, "", argv[0], maxOutputBytes, argv[1:]...)
	if runErr == nil || !strings.Contains(string(result.Stderr), proof.token) {
		t.Errorf("err=%v out=%q err=%q", runErr, result.Stdout, result.Stderr)
	}
}

// Without setsid the box did not start: a command that could not run is no killed case.
func TestBoxStartScript_Negative_NoSetsid(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the box needs Linux")
	}
	proof, err := newStartProof()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	argv := append([]string{"-i", "PATH=" + t.TempDir()}, proof.command([]string{"/bin/echo", "ran"})...)
	result, runErr := util.RunCommandBytes(ctx, "", "/usr/bin/env", maxOutputBytes, argv...)
	if runErr == nil || strings.Contains(string(result.Stderr), proof.token) || strings.Contains(string(result.Stdout), "ran") {
		t.Errorf("err=%v out=%q err=%q", runErr, result.Stdout, result.Stderr)
	}
}

// TestStartWatch proves that the token line is found whole, split or behind much output, and that a wrong or unfinished line leaves the
// command not started.
func TestStartWatch(t *testing.T) {
	proof, err := newStartProof()
	if err != nil {
		t.Fatal(err)
	}
	line, end := proof.token+"\n", proof.token+" ended\n"
	for name, tc := range map[string]struct {
		writes  []string
		started bool
		text    string
	}{
		"in one piece":         {[]string{line + "red"}, true, "red"},
		"in two pieces":        {[]string{"noise " + line[:9], line[9:], "red"}, true, "noise red"},
		"after much noise":     {[]string{strings.Repeat("x", maxOutputBytes+500), line[:20], line[20:] + "red"}, true, strings.Repeat("x", maxOutputBytes-3) + "red"},
		"both lines":           {[]string{line + "red" + end}, true, "red"},
		"end in two pieces":    {[]string{line, "red" + end[:30], end[30:] + "late"}, true, "redlate"},
		"end half written":     {[]string{line + "red" + end[:30]}, true, "red" + end[:30]},
		"all of a full tail":   {[]string{line + strings.Repeat("x", maxOutputBytes), end}, true, strings.Repeat("x", maxOutputBytes)},
		"never":                {[]string{"bwrap: no room"}, false, "bwrap: no room"},
		"another token":        {[]string{boxStartName + "-00\n"}, false, boxStartName + "-00\n"},
		"the line is not over": {[]string{proof.token}, false, proof.token},
	} {
		watch := proof.watch(&util.TailBuffer{Limit: maxOutputBytes})
		for _, text := range tc.writes {
			if n, err := io.WriteString(watch, text); n != len(text) || err != nil {
				t.Fatalf("%s: wrote %d, %v", name, n, err)
			}
		}
		if watch.started != tc.started || watch.text() != tc.text {
			t.Errorf("%s: started=%t text of %d bytes, want %t and %d", name, watch.started, len(watch.text()), tc.started, len(tc.text))
		}
	}
}

// The shell of a command writes a line behind it. Without that line the reason says that the shell ended first, for a case and for the control run;
// with it nothing is said, however much output is around it. Planted: a command that signals its parent ended the box,
// and the report held its exit code alone.
func TestRunnerNamesTheEndedParent(t *testing.T) {
	for name, tc := range map[string]struct {
		behind string
		code   int
		named  bool
	}{
		"parent ended":       {"", 143, true},
		"killed in the box":  {"", 137, true},
		"command failed":     {"TOKEN ended\n", 1, false},
		"late output":        {"TOKEN ended\nlate\n", 1, false},
		"glued to a message": {"noTOKEN ended\n", 1, false},
		"behind much output": {strings.Repeat("x", maxOutputBytes+500) + "TOKEN ended\n" + strings.Repeat("y", maxOutputBytes+500), 1, false},
		"much output alone":  {strings.Repeat("x", maxOutputBytes+500), 143, true},
	} {
		runner, _ := newRecordingRunner(t, "procs=2\nns=pid:[4026539001]\noutside=refused\n", nil)
		probe, red := runner.runSandbox, 2
		runner.runSandbox = func(ctx context.Context, spec sandbox.Spec, stdout, stderr io.Writer) error {
			if slices.Contains(spec.Command, "mutant-box-probe") {
				return probe(ctx, spec, stdout, stderr)
			}
			red--
			behind, result := "TOKEN ended\n", error(nil)
			if red == 0 {
				behind, result = tc.behind, stubExitError{code: tc.code}
			}
			_, err := io.WriteString(stderr, spec.Command[4]+"\n"+strings.ReplaceAll(behind, "TOKEN", spec.Command[4]))
			return errors.Join(result, err)
		}
		spec := validSpecFixture()
		spec.Cases = spec.Cases[:1]
		rep, err := runner.Run(t.Context(), createFixtureRepo(t), spec)
		if err != nil || len(rep.Cases) != 1 || strings.Contains(rep.Cases[0].Reason, boxParentEnded) != tc.named || strings.Contains(rep.Cases[0].Reason, boxStartName) {
			t.Errorf("%s: %+v, %v, want the ended parent named: %t", name, rep.Cases, err, tc.named)
		}
		red = 1
		if _, err := runner.Run(t.Context(), createFixtureRepo(t), spec); err == nil || strings.Contains(err.Error(), boxParentEnded) != tc.named {
			t.Errorf("%s, control run: %v, want the ended parent named: %t", name, err, tc.named)
		}
	}
}

// A box that does not start is no verdict on the tests: before the first case the run ends as one without a box.
func TestRunnerControlWithoutBoxStart(t *testing.T) {
	runner, _ := newRecordingRunner(t, "procs=2\nns=pid:[4026539001]\noutside=refused\n", nil)
	stub := runner.runSandbox
	runner.runSandbox = func(ctx context.Context, spec sandbox.Spec, stdout, stderr io.Writer) error {
		if len(spec.Command) > 3 && spec.Command[3] == boxStartName {
			return errors.Join(stubExitError{code: 1}, func() error { _, err := io.WriteString(stderr, "bwrap: no room"); return err }())
		}
		return stub(ctx, spec, stdout, stderr)
	}
	_, err := runner.Run(t.Context(), createFixtureRepo(t), validSpecFixture())
	if !errors.Is(err, ErrNoBox) || !strings.Contains(err.Error(), "bwrap: no room") {
		t.Fatalf("err = %v, want no box with its words", err)
	}
	// Planted: the error of a box that does not start left out the devices it was to have, and no report follows that names them.
	spec := validSpecFixture()
	spec.Devices = []string{"/dev/planted"}
	repo := createFixtureRepo(t)
	_, caseErr := runner.runMutants(t.Context(), repo, t.TempDir(), spec)
	for name, err := range map[string]error{"control": runner.runControls(t.Context(), repo, t.TempDir(), spec), "first case": caseErr} {
		if !errors.Is(err, ErrNoBox) || !strings.Contains(err.Error(), `with devices ["/dev/planted"]`) {
			t.Errorf("%s: err = %v, want no box and its devices", name, err)
		}
	}
}

// A test may look at the permissions of its files.
func TestCopyKeepsPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no permission bits")
	}
	repo, scratch := t.TempDir(), t.TempDir()
	modes := map[string]os.FileMode{"plain": 0o644, "tool": 0o755, "private": 0o600, "read-only": 0o444}
	for name, mode := range modes {
		if err := os.WriteFile(filepath.Join(repo, name), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(repo, name), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := copyWorkspace(t.Context(), repo, scratch, []string{"."}); err != nil {
		t.Fatal(err)
	}
	if reason, err := applyMutation(scratch, Case{File: "tool", Old: "old", New: "new"}); reason != "" || err != nil {
		t.Fatal(reason, err)
	}
	for name, mode := range modes {
		if info, err := os.Stat(filepath.Join(scratch, name)); err != nil || info.Mode().Perm() != mode|0o600 {
			t.Errorf("%s: %v, %v, want %v", name, info.Mode(), err, mode|0o600)
		}
	}
}
