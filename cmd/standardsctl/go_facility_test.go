// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// TestGoFixtureOrdinaryCommand checks that an ordinary package selection runs go test
// directly, propagates its exit status 42, and passes the expected arguments for CI true
// and false.
func TestGoFixtureOrdinaryCommand(t *testing.T) {
	const pkg = "github.com/cordanaLLM/praetor/internal/control"
	for _, ci := range []string{"true", "false"} {
		t.Run("CI="+ci, func(t *testing.T) {
			dir := t.TempDir()
			trace := filepath.Join(dir, "args")
			setFacilityOrdinaryInput(t, dir)
			setFacilityOrdinaryEnv(t, dir, trace, ci)
			writeFacilityOrdinaryGo(t, dir, pkg)
			err := runGoTest([]string{"-v", "-race", "-timeout", "30m", pkg})
			var status exitStatusError
			if !errors.As(err, &status) || status.code != 42 {
				t.Fatalf("ordinary exit = %v, want 42", err)
			}
			assertFacilityOrdinaryArgs(t, trace, pkg, ci)
		})
	}
}

// setFacilityOrdinaryEnv installs the fixture-gate environment and fake go on PATH.
func setFacilityOrdinaryEnv(t *testing.T, dir, trace, ci string) {
	t.Helper()
	t.Setenv("CI", ci)
	t.Setenv("GITHUB_ACTIONS", "")
	t.Setenv("GOFLAGS", "-mod=vendor")
	t.Setenv("PRAETOR_NATIVE_FIXTURE_GATE", "selected")
	t.Setenv("PRAETOR_GO_TEST_FACILITY_RUNNER", "")
	if err := os.Unsetenv("PRAETOR_GO_TEST_FACILITY_RUNNER"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TRACE", trace)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// writeFacilityOrdinaryGo writes a fake Go command that checks stdin, working directory and
// environment, records the test arguments and exits 42.
func writeFacilityOrdinaryGo(t *testing.T, dir, pkg string) {
	t.Helper()
	cmd := "#!/bin/sh\nset -eu\ncase $1 in\nlist) test -z \"$GOFLAGS\"; echo " + pkg + ";;\ntest) IFS= read -r input; test \"$input\" = fixture-stdin; test \"$PWD\" = \"$EXPECT_PWD\"; test \"$GOFLAGS\" = -mod=vendor; test -z \"${PRAETOR_NATIVE_FIXTURE_GATE+x}\"; test -z \"${PRAETOR_GO_TEST_FACILITY_RUNNER+x}\"; printf '%s\\n' \"$@\" > \"$TRACE\"; exit 42;;\n*) exit 43;;\nesac\n"
	if err := util.WriteFileExclusive(filepath.Join(dir, "go"), []byte(cmd), 0o700); err != nil {
		t.Fatal(err)
	}
}

// assertFacilityOrdinaryArgs checks the recorded flags and package, including the loopback
// wrapper only outside CI.
func assertFacilityOrdinaryArgs(t *testing.T, trace, pkg, ci string) {
	t.Helper()
	data, err := os.ReadFile(trace)
	if err != nil {
		t.Fatal(err)
	}
	args := string(data)
	if !strings.Contains(args, "-v\n-race\n-timeout\n30m\n"+pkg+"\n") || strings.Contains(args, "-count") || strings.Contains(args, "-exec") != (ci == "false") {
		t.Fatalf("ordinary argv changed: %q", args)
	}
}

// TestGoFixtureUnknownScope checks that an unrecognized native fixture gate scope makes
// runGoTest return an unknown scope error.
func TestGoFixtureUnknownScope(t *testing.T) {
	t.Setenv("PRAETOR_NATIVE_FIXTURE_GATE", "typo")
	if err := runGoTest(nil); err == nil || !strings.Contains(err.Error(), "unknown native fixture gate scope") {
		t.Fatalf("unknown scope = %v", err)
	}
}

// setFacilityOrdinaryInput sets up a logical PWD symlink alias and a stdin file for the
// test, restoring os.Stdin on cleanup.
func setFacilityOrdinaryInput(t *testing.T, dir string) {
	t.Helper()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "logical")
	if err := os.Symlink(cwd, alias); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PWD", alias)
	t.Setenv("EXPECT_PWD", alias)
	path := filepath.Join(dir, "stdin")
	if err := os.WriteFile(path, []byte("fixture-stdin\n"), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	prior := os.Stdin
	os.Stdin = file
	t.Cleanup(func() {
		os.Stdin = prior
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	})
}
