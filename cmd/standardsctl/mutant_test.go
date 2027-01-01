// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/cordanaLLM/praetor/internal/mutantrun"
	"github.com/cordanaLLM/praetor/internal/sandbox"
	"github.com/cordanaLLM/praetor/internal/util"
)

// writeMutantCLIFixture writes a repository with one Go file and a spec with one case, and returns both paths. With escape set, the spec
// copies a path outside the repository.
func writeMutantCLIFixture(t *testing.T, escape bool) (repoDir, specPath string) {
	t.Helper()
	dir := t.TempDir()
	repoDir = filepath.Join(dir, "repo")
	if err := util.MkdirSecure(repoDir, 0); err != nil {
		t.Fatal(err)
	}
	if err := util.WriteFileSecure(filepath.Join(repoDir, "target.go"), []byte("package p\nfunc V() int { return 1 }\n"), 0); err != nil {
		t.Fatal(err)
	}
	copyPath := "target.go"
	if escape {
		copyPath = "../outside.go"
	}
	spec := mutantrun.Spec{
		Copy:           []string{copyPath},
		TimeoutSeconds: 5,
		Cases: []mutantrun.Case{
			{Name: "m1", File: "target.go", Old: "return 1", New: "return 2", Command: []string{"true"}},
		},
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	specPath = filepath.Join(dir, "spec.json")
	if err := util.WriteFileSecure(specPath, raw, 0); err != nil {
		t.Fatal(err)
	}
	return repoDir, specPath
}

// TestMutantCommandDispatchAndFlags3D proves that `mutant` is registered, answers help words with flag.ErrHelp, refuses bad arguments and
// maps each run outcome to its exit code.
func TestMutantCommandDispatchAndFlags3D(t *testing.T) {
	if commandTable()["mutant"] == nil {
		t.Fatal("mutant command missing from commandTable")
	}
	t.Run("boundary help tokens exit zero without running box", func(t *testing.T) {
		for _, argv := range [][]string{{"--help"}, {"-h"}, {"help"}, {"run", "--help"}, {"run", "-h"}} {
			var out, errOut bytes.Buffer
			var err error
			if argv[0] == "run" {
				err = executeMutantRun(argv[1:], mutantrun.Runner{}, &out, &errOut)
			} else {
				_, err = captureStdout(t, func() error { return runMutant(argv) })
			}
			if !errors.Is(err, flag.ErrHelp) {
				t.Fatalf("mutant %v: got %v, want flag.ErrHelp", argv, err)
			}
		}
	})
	t.Run("negative bad subcommands and flags", func(t *testing.T) {
		for _, argv := range [][]string{
			nil,
			{"unknown"},
			{"run"},
			{"run", "--spec", ""},
			{"run", "--spec", "s.json", "--repo", ""},
			{"run", "--spec", "s.json", "extra"},
			{"run", "--bogus"},
		} {
			if err := runMutant(argv); err == nil {
				t.Fatalf("accepted invalid mutant argv %v", argv)
			}
		}
	})
	t.Run("negative missing bwrap exits 97 and escape spec exits 1", func(t *testing.T) {
		assertMutantCLINoBoxAndEscape(t)
	})
	t.Run("positive all killed exits 0 and survivor exits 1", func(t *testing.T) {
		assertMutantCLIPositiveAndSurvivor(t)
	})
}

// assertMutantCLIPositiveAndSurvivor builds a runner over a fake systemd-run script, which answers the box probe and runs the case check
// with grep, and checks the command outcomes with it. It runs on Linux alone.
func assertMutantCLIPositiveAndSurvivor(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("sandbox.Runner fake systemd-run test requires Linux")
	}
	fakeSystemdRun := filepath.Join(t.TempDir(), "fake-systemd-run")
	// Script emulates systemd-run + bwrap payload for both the start probe and the case check.
	script := "#!/bin/sh\n" +
		"ws=''\n" +
		"while [ \"$#\" -gt 0 ]; do\n" +
		"  if [ \"$1\" = '--chdir' ]; then shift; ws=$1; fi\n" +
		"  if [ \"$1\" = 'mutant-box-probe' ]; then\n" +
		"    printf 'procs=2\\nns=pid:[4026539999]\\noutside=refused\\n'\n" +
		"    exit 0\n" +
		"  fi\n" +
		"  case $1 in praetor-mutant-start) printf '%s\\n' \"$2\" >&2 ;; esac\n" + // the start line of the box
		"  if [ \"$1\" = 'check-target' ]; then\n" +
		"    grep -q 'return 1' \"$ws/target.go\"\n" +
		"    exit $?\n" +
		"  fi\n" +
		"  shift\n" +
		"done\n" +
		"exit 1\n"
	if err := util.WriteFileSecure(fakeSystemdRun, []byte(script), util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	runner := mutantrun.Runner{
		TempDir:          t.TempDir(),
		HostPIDNamespace: func() (string, error) { return "pid:[4026531836]", nil },
		Sandbox: sandbox.Runner{
			GOOS: "linux",
			Lookup: func(name string) (string, error) {
				if name == "systemd-run" {
					return fakeSystemdRun, nil
				}
				return "/usr/bin/" + name, nil
			},
			CheckUserManager: func(context.Context) error { return nil },
			ProbeBwrap:       func(context.Context) error { return nil },
		},
	}
	assertMutantCLIOutcomes(t, runner)
}

// assertMutantCLIOutcomes checks that a killed mutant gives no error, a case line and a summary line, and that a surviving mutant exits 1
// and is named.
func assertMutantCLIOutcomes(t *testing.T, runner mutantrun.Runner) {
	t.Helper()
	repo, _ := writeMutantCLIFixture(t, false)
	killedSpec := writeMutantCasesSpec(t, []mutantrun.Case{
		{Name: "m1", File: "target.go", Old: "return 1", New: "return 2", Command: []string{"check-target"}},
	})
	var stdout, stderr bytes.Buffer
	if err := executeMutantRun([]string{"--spec", killedSpec, "--repo", repo}, runner, &stdout, &stderr); err != nil {
		t.Fatalf("all-killed CLI returned error: %v (%s)", err, stderr.String())
	}
	lines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "killed m1 target.go") || !strings.Contains(lines[1], "killed=1 survived=0") {
		t.Fatalf("unexpected CLI output:\n%s", stdout.String())
	}

	survivedSpec := writeMutantCasesSpec(t, []mutantrun.Case{
		{Name: "m-surv", File: "target.go", Old: "package p", New: "package q", Command: []string{"check-target"}},
	})
	stdout.Reset()
	stderr.Reset()
	err := executeMutantRun([]string{"--spec", survivedSpec, "--repo", repo}, runner, &stdout, &stderr)
	if code := commandExitCode(&stderr, err); code != mutantrun.ExitFailed || !strings.Contains(stdout.String(), "survived m-surv") {
		t.Fatalf("survivor CLI exit=%d stdout=%s", code, stdout.String())
	}
}

// writeMutantCasesSpec writes a spec file that copies target.go and holds the given cases, and returns its path.
func writeMutantCasesSpec(t *testing.T, cases []mutantrun.Case) string {
	t.Helper()
	specPath := filepath.Join(t.TempDir(), "cases.json")
	raw, err := json.Marshal(mutantrun.Spec{Copy: []string{"target.go"}, TimeoutSeconds: 5, Cases: cases})
	if err != nil {
		t.Fatal(err)
	}
	if err := util.WriteFileSecure(specPath, raw, 0); err != nil {
		t.Fatal(err)
	}
	return specPath
}

// assertMutantCLINoBoxAndEscape proves that a host without bwrap exits 97, names bwrap on standard error and reports code 97 as JSON, and
// that a spec which leaves the repository exits 1.
func assertMutantCLINoBoxAndEscape(t *testing.T) {
	t.Helper()
	repo, spec := writeMutantCLIFixture(t, false)
	noBoxRunner := mutantrun.Runner{
		TempDir: t.TempDir(),
		Sandbox: sandbox.Runner{
			GOOS: "linux",
			Lookup: func(name string) (string, error) {
				if name == "bwrap" {
					return "", os.ErrNotExist
				}
				return "/usr/bin/" + name, nil
			},
		},
	}
	var stdout, stderr bytes.Buffer
	err := executeMutantRun([]string{"--spec", spec, "--repo", repo, "--json"}, noBoxRunner, &stdout, &stderr)
	if code := commandExitCode(&stderr, err); code != mutantrun.ExitNoBox {
		t.Fatalf("missing bwrap exit = %d, want 97 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "bwrap") || !strings.Contains(stdout.String(), `"exit_code":97`) {
		t.Fatalf("missing bwrap reason not named: stdout=%s stderr=%s", stdout.String(), stderr.String())
	}

	escapeRepo, escapeSpec := writeMutantCLIFixture(t, true)
	stdout.Reset()
	stderr.Reset()
	err = executeMutantRun([]string{"--spec", escapeSpec, "--repo", escapeRepo}, noBoxRunner, &stdout, &stderr)
	if code := commandExitCode(&stderr, err); code != mutantrun.ExitFailed {
		t.Fatalf("escape spec exit = %d, want 1", code)
	}
}

// Planted: a folder or spec named help printed the usage and ended with 0, and no case ran. A help word in the place of an argument still
// asks for the usage, behind other flags too.
func TestParseMutantRunFlags_HelpAsAValue(t *testing.T) {
	for _, args := range [][]string{{"--spec", "help", "--repo", "help"}, {"--spec=help", "--repo=help"}, {"--repo", "-h", "--spec", "help"}} {
		opts, err := parseMutantRunFlags(args, &bytes.Buffer{}, &bytes.Buffer{})
		if err != nil || opts.specPath != "help" || (opts.repoDir != "help" && opts.repoDir != "-h") {
			t.Errorf("%v: %+v, %v", args, opts, err)
		}
	}
	for _, args := range [][]string{{"help"}, {"--spec", "cases.json", "--help"}, {"--json", "-h"}, {"--spec", "cases.json", "help"}} {
		var stdout, stderr bytes.Buffer
		if _, err := parseMutantRunFlags(args, &stdout, &stderr); !errors.Is(err, flag.ErrHelp) || stdout.String() != mutantUsage+"\n" || stderr.Len() != 0 {
			t.Errorf("%v: %v, stdout %q, stderr %q", args, err, stdout.String(), stderr.String())
		}
	}
}

// Planted: a run that SIGTERM ended had exit status 1, the one of a living mutant. Negative: a missing box and another failure keep theirs.
func TestMutantFailureCode_SignalKeepsItsStatus(t *testing.T) {
	stopped, cancel := context.WithCancelCause(t.Context())
	cancel(&util.SignalError{Signal: syscall.SIGTERM})
	for _, tc := range []struct {
		ctx  context.Context
		err  error
		want int
	}{{stopped, context.Canceled, 143}, {stopped, mutantrun.ErrNoBox, 143}, {t.Context(), mutantrun.ErrNoBox, 97}, {t.Context(), context.Canceled, 1}} {
		err := reportMutantError(&bytes.Buffer{}, &bytes.Buffer{}, false, mutantFailureCode(tc.ctx, tc.err), tc.err)
		if got := commandExitCode(&bytes.Buffer{}, interruptedError(tc.ctx, err)); got != tc.want {
			t.Errorf("%v: exit status %d, want %d", tc.err, got, tc.want)
		}
	}
}
