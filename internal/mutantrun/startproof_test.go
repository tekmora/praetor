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

// The start script runs in every shell that a host may have as /bin/sh, hands on each word and keeps the exit code.
func TestBoxStartScript(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the box needs Linux, and this host has no /bin/sh")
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
	argv := append(slices.Clone(shell), proof.command([]string{"/bin/sh", "-c", `printf '%s|' "$@"; echo loud >&2; exit 7`, "x", "a b", "", "*"})[1:]...)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	result, runErr := util.RunCommandBytes(ctx, "", argv[0], maxOutputBytes, argv[1:]...)
	watch := proof.watch(&util.TailBuffer{Limit: maxOutputBytes})
	if _, err := watch.Write(result.Stderr); err != nil {
		t.Fatal(err)
	}
	var exit exitCodeError
	if !errors.As(runErr, &exit) || exit.ExitCode() != 7 || string(result.Stdout) != "a b||*|" || !watch.started || watch.text() != "loud\n" {
		t.Errorf("%v: err=%v out=%q started=%t stderr=%q", shell, runErr, result.Stdout, watch.started, watch.text())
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
