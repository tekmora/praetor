// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

const fixtureScopeModule = "github.com/cordanaLLM/praetor/internal/"

// TestGoFixtureNativeFullRequiresBothPackages checks that full discovery rejects a
// selection lacking the required fixtures.
func TestGoFixtureNativeFullRequiresBothPackages(t *testing.T) {
	checkFixtureScope(t, "full", "", "", false,
		fixtureScopeModule+"gating", "full gate requires both")
}

// TestGoFixtureExplicitFullRejectsUnrelatedSelectionInCI checks that an explicit offline
// fixture gate in CI rejects a selection of only an unrelated package.
func TestGoFixtureExplicitFullRejectsUnrelatedSelectionInCI(t *testing.T) {
	checkFixtureScope(t, "", "true", "", true,
		fixtureScopeModule+"gating", "full gate requires both")
}

// TestGoFixtureSelectedRequiresLoopbackWrapperInCI checks that selecting the fixture packages in CI
// still requires the ordinary loopback wrapper.
func TestGoFixtureSelectedRequiresLoopbackWrapperInCI(t *testing.T) {
	checkFixtureScope(t, "selected", "true", "missing-runner", false,
		fixtureScopeModule+"repairrun\n"+fixtureScopeModule+"sandbox",
		"loopback test wrapper is required")
}

// checkFixtureScope runs runGoTest against a fake go under the given gate settings and
// asserts it returns the wanted error without executing go test.
func checkFixtureScope(t *testing.T, gate, ci, runner string, explicit bool, packages, want string) {
	t.Helper()
	dir := t.TempDir()
	marker := filepath.Join(dir, "forbidden-go-test")
	writeFixtureScopeGo(t, dir)
	t.Setenv("PATH", dir)
	t.Setenv("GOFLAGS", "")
	t.Setenv("GOENV", "off")
	t.Setenv("CI", ci)
	t.Setenv("GITHUB_ACTIONS", "")
	t.Setenv("PRAETOR_SCOPE_TEST_PACKAGES", packages)
	t.Setenv("PRAETOR_SCOPE_TEST_MARKER", marker)
	t.Setenv("PRAETOR_NATIVE_FIXTURE_GATE", gate)
	t.Setenv("PRAETOR_GO_TEST_FACILITY_RUNNER", runner)
	if runner == "" {
		if err := os.Unsetenv("PRAETOR_GO_TEST_FACILITY_RUNNER"); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"-v", "-race", "-timeout", "30m", "./..."}
	if explicit {
		args = append([]string{"--offline-fixture-gate"}, args...)
	}
	if err := runGoTest(args); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("err=%v, expected %q", err, want)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("unexpected go test execution: %v", err)
	}
}

// writeFixtureScopeGo writes a fake go script that lists configured packages, answers go
// env GOFLAGS, and records a marker file if go test is run.
func writeFixtureScopeGo(t *testing.T, dir string) {
	t.Helper()
	const script = `#!/bin/sh
case "$1" in
  list) printf '%s\n' "$PRAETOR_SCOPE_TEST_PACKAGES" ;;
  env)
    if [ "$#" -eq 2 ] && [ "$2" = GOFLAGS ]; then
      printf '\n'
    else
      exit 98
    fi ;;
  test) printf '%s\n' forbidden > "$PRAETOR_SCOPE_TEST_MARKER"; exit 97 ;;
  *) exit 98 ;;
esac
`
	if err := util.WriteFileExclusive(filepath.Join(dir, "go"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}
