// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// plantStart writes a program that notes each start in a file beside it and sleeps for the first slow ones; count reads the notes.
func plantStart(t *testing.T, slow int, end string) (program string, count func() int) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the planted programs are shell scripts of a Linux sandbox")
	}
	program = filepath.Join(t.TempDir(), "planted")
	script := fmt.Sprintf("#!/bin/sh\necho >> \"$0.starts\"\n[ \"$(wc -l < \"$0.starts\")\" -gt %d ] || exec sleep 60\n%s\n", slow, end)
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the test executes this stub, so it needs the owner execute bit
	if err := os.WriteFile(program, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return program, func() int {
		data, err := os.ReadFile(program + ".starts")
		if err != nil {
			t.Fatal(err)
		}
		return strings.Count(string(data), "\n")
	}
}

// startProbes are the three probes that start a trivial command, each with program in the place of the one it starts.
func startProbes(program string, limits [2]time.Duration) map[string]func(context.Context) error {
	runner := Runner{GOOS: "linux", ContainerSocket: noContainer, startLimits: limits, Lookup: func(name string) (string, error) {
		if name == "true" {
			return "/bin/true", nil
		}
		return program, nil
	}}
	return map[string]func(context.Context) error{
		"loopback": func(ctx context.Context) error {
			_, err := runner.LoopbackCommand(ctx, []string{"/test"})
			return err
		},
		"bwrap":        func(ctx context.Context) error { return runner.probeBwrap(ctx, program) },
		"user manager": runner.checkManager,
	}
}

// TestStartProbes_Positive_SecondTryOnALoadedHost passes a start that is late once and in time under the longer limit.
func TestStartProbes_Positive_SecondTryOnALoadedHost(t *testing.T) {
	for name := range startProbes("", [2]time.Duration{}) {
		program, count := plantStart(t, 1, "exit 0")
		if err := startProbes(program, [2]time.Duration{time.Second, 20 * time.Second})[name](t.Context()); err != nil || count() != 2 {
			t.Errorf("%s: %v after %d starts", name, err, count())
		}
	}
}

// TestStartProbes_Negative_NoAnswerFailsClosed ends after the second try, and the message names the time and the limit.
func TestStartProbes_Negative_NoAnswerFailsClosed(t *testing.T) {
	for name := range startProbes("", [2]time.Duration{}) {
		program, count := plantStart(t, 9, "exit 0")
		err := startProbes(program, [2]time.Duration{time.Second, 1500 * time.Millisecond})[name](t.Context())
		if err == nil || count() != 2 || !strings.Contains(err.Error(), "no answer within the limit of 1s, nor within 1.5s in a second try, ") {
			t.Errorf("%s: %v after %d starts", name, err, count())
		}
		if name == "loopback" && !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: %v is no unavailable sandbox", name, err)
		}
	}
}

// TestStartProbes_Boundary_OtherErrorsAreFinal starts a program that fails by itself once, and none again where the caller's own time is up.
func TestStartProbes_Boundary_OtherErrorsAreFinal(t *testing.T) {
	limits := [2]time.Duration{20 * time.Second, 20 * time.Second}
	for name := range startProbes("", limits) {
		program, count := plantStart(t, 0, "echo planted refusal >&2; exit 1")
		if err := startProbes(program, limits)[name](t.Context()); err == nil || count() != 1 || strings.Contains(err.Error(), "no answer within") {
			t.Errorf("%s: %v after %d starts", name, err, count())
		}
		program, count = plantStart(t, 9, "exit 0")
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		err := startProbes(program, limits)[name](ctx)
		cancel()
		if err == nil || count() != 1 || !strings.Contains(err.Error(), "ended by the caller after ") || strings.Contains(err.Error(), "limit") {
			t.Errorf("%s at the end of the caller's time: %v after %d starts", name, err, count())
		}
	}
}

// TestStartLimits_Boundary_TheSecondIsLonger keeps the first try short and the second able to outlast a loaded start.
func TestStartLimits_Boundary_TheSecondIsLonger(t *testing.T) {
	if got := (Runner{}).probeLimits(); got != startLimits || got[1] < 4*got[0] {
		t.Errorf("limits %v", got)
	}
}
