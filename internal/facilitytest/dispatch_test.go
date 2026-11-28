// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package facilitytest

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	runDispatchRoot     = "github.com/cordanaLLM/praetor"
	ordinaryTestPackage = runDispatchRoot + "/internal/ordinary"
	runDispatchRepair   = runDispatchRoot + "/internal/repairrun"
	runDispatchSandbox  = runDispatchRoot + "/internal/sandbox"
	runDispatchBoth     = ordinaryTestPackage + "\n" + runDispatchRepair + "\n" + runDispatchSandbox
)

const runDispatchGo = `
if [ -n "${GOFLAGS-}" ]; then
  printf '%s\n' "$GOFLAGS" > "$TEST_TRACE.ambient"
fi
case "$1" in
  env) exit 0 ;;
  list) printf '%s\n' "$TEST_DISCOVERY" ;;
  test) printf '%s\n' "$@" > "$TEST_TRACE.test" ;;
  *) exit 97 ;;
esac
`

type runDispatchCase struct {
	name, discovery                            string
	badFlag, noRunner, noWrap, cover, full, ok bool
}

type runDispatchTools struct {
	goExe, runner, wrap string
}

// runDispatchTable returns the RunIfSelected dispatch cases covering package selection,
// missing tools, a malformed flag and ordinary-only selections.
func runDispatchTable() []runDispatchCase {
	return []runDispatchCase{
		{name: "malformed flag", discovery: ordinaryTestPackage, badFlag: true},
		{name: "missing runner", discovery: runDispatchRepair + "\n" + runDispatchSandbox, noRunner: true},
		{name: "missing wrap", discovery: runDispatchRepair + "\n" + runDispatchSandbox, noWrap: true},
		{name: "repair only", discovery: runDispatchRepair},
		{name: "sandbox only", discovery: runDispatchSandbox},
		{name: "missing both required packages", discovery: ordinaryTestPackage, full: true},
		{name: "ordinary only", discovery: ordinaryTestPackage, ok: true},
		{name: "ordinary with coverage", discovery: ordinaryTestPackage, cover: true, ok: true},
		{name: "both targets without ordinary evidence", discovery: runDispatchBoth},
	}
}

// runDispatchScript writes an executable shell script with the given body into dir and
// returns its path, failing the test on a write error.
func runDispatchScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := util.WriteFileExclusive(p, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

// runDispatchSetup creates fake go, runner and wrap scripts, blanking the runner or wrap
// path when the case requires it.
func runDispatchSetup(t *testing.T, dir string, tc runDispatchCase) runDispatchTools {
	t.Helper()
	tools := runDispatchTools{
		goExe:  runDispatchScript(t, dir, "go", runDispatchGo),
		runner: runDispatchScript(t, dir, "runner", `printf '%s\n' "$@" > "$TEST_TRACE.runner"`),
		wrap:   runDispatchScript(t, dir, "wrap", `exit 98`),
	}
	if tc.noRunner {
		tools.runner = ""
	}
	if tc.noWrap {
		tools.wrap = ""
	}
	return tools
}

// runDispatchArgs builds the go test arguments for a case, adding coverage flags or an
// invalid flag as requested.
func runDispatchArgs(dir string, tc runDispatchCase) []string {
	args := []string{"-v", "-race", "-timeout", "30m"}
	if tc.cover {
		args = append(args, "-covermode=atomic", "-coverprofile="+filepath.Join(dir, "cover.out"))
	}
	if tc.badFlag {
		args = append(args, "-not-a-valid-test-flag")
	}
	return append(args, "./internal/...")
}

// runDispatchAbsent asserts that no trace file with the given suffix exists.
func runDispatchAbsent(t *testing.T, trace, suffix string) {
	t.Helper()
	if _, err := os.Stat(trace + suffix); !os.IsNotExist(err) {
		t.Errorf("expected no %s trace, stat error = %v", suffix, err)
	}
}

// runDispatchAssert checks that failing cases leave no go test trace (except the
// both-targets case) and that ok cases are not handled and leave no go test trace.
func runDispatchAssert(t *testing.T, trace string, tc runDispatchCase, handled bool) {
	t.Helper()
	if !tc.ok {
		if tc.discovery != runDispatchBoth {
			runDispatchAbsent(t, trace, ".test")
		}
		return
	}
	if handled {
		t.Errorf("unrelated selection did not defer to the ordinary Go command")
	}
	runDispatchAbsent(t, trace, ".test")
}

// runDispatchSubtest runs RunIfSelected with fake tools and checks the expected success or
// failure and the absence of ambient and runner traces.
func runDispatchSubtest(t *testing.T, tc runDispatchCase) {
	t.Helper()
	dir := t.TempDir()
	tools := runDispatchSetup(t, dir, tc)
	trace := filepath.Join(dir, "trace")
	t.Setenv("TEST_TRACE", trace)
	t.Setenv("TEST_DISCOVERY", tc.discovery)
	t.Setenv("GOFLAGS", "")
	handled, err := RunIfSelected(t.Context(), tools.runner, tools.goExe, tools.wrap, tc.full, runDispatchArgs(dir, tc), io.Discard, io.Discard)
	if (err == nil) != tc.ok {
		t.Errorf("Run error = %v, want success = %v", err, tc.ok)
	}
	runDispatchAbsent(t, trace, ".ambient")
	runDispatchAbsent(t, trace, ".runner")
	runDispatchAssert(t, trace, tc, handled)
}

// TestRunDispatch runs each dispatch table case as a subtest.
func TestRunDispatch(t *testing.T) {
	for _, tc := range runDispatchTable() {
		t.Run(tc.name, func(t *testing.T) {
			runDispatchSubtest(t, tc)
		})
	}
}

// TestRunRefusesInjectedSelection asserts RunIfSelected returns an error mentioning GOFLAGS
// when GOFLAGS injects a test selection.
func TestRunRefusesInjectedSelection(t *testing.T) {
	t.Setenv("GOFLAGS", "-run=^$")
	_, err := RunIfSelected(t.Context(), "/unused", "go", "wrapper", true,
		[]string{"-v", "-race", "-timeout", "30m", "./..."}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "GOFLAGS") {
		t.Fatalf("gate accepted injected test selection: %v", err)
	}
}
