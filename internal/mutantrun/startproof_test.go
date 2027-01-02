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
	if !errors.As(runErr, &exit) || exit.ExitCode() != 7 || string(result.Stdout) != "in|a b||*|" || !watch.started || watch.text() != "loud\n" {
		t.Errorf("%v: err=%v out=%q started=%t stderr=%q", shell, runErr, result.Stdout, watch.started, watch.text())
	}
	argv = append(slices.Clone(shell), proof.command([]string{"/bin/sh", "-c", "kill -9 $$"})[1:]...)
	if _, runErr = util.RunCommandBytes(ctx, "", argv[0], maxOutputBytes, argv[1:]...); !errors.As(runErr, &exit) || exit.ExitCode() != 137 {
		t.Errorf("%v: a command that a signal ended: %v, want exit code 137", shell, runErr)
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
	line := proof.token + "\n"
	for name, tc := range map[string]struct {
		writes  []string
		started bool
		text    string
	}{
		"in one piece":         {[]string{line + "red"}, true, "red"},
		"in two pieces":        {[]string{"noise " + line[:9], line[9:], "red"}, true, "noise red"},
		"after much noise":     {[]string{strings.Repeat("x", maxOutputBytes+500), line[:20], line[20:] + "red"}, true, strings.Repeat("x", maxOutputBytes-3) + "red"},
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
