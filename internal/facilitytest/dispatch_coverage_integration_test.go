// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//go:build linux && cgo

package facilitytest

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

const dispatchCoverageModule = "github.com/cordanaLLM/praetor"

// TestRunIfSelectedCoverageIntegration exercises RunIfSelected with a fixture runner,
// checking that coverage merges into a profile and that coverage paired with the wrong
// package is rejected.
func TestRunIfSelectedCoverageIntegration(t *testing.T) {
	goExe, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	goExe, err = filepath.Abs(goExe)
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile("testdata/coverage-runner.sh")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	runner, wrap := filepath.Join(root, "runner"), filepath.Join(root, "wrap")
	writeDispatchCoverageFile(t, runner, string(script), 0700)
	writeDispatchCoverageFile(t, wrap, "#!/bin/sh\nexport COVERAGE_TEST_ORDINARY=1\nexec \"$@\"\n", 0700)
	configureDispatchCoverageEnv(t, goExe)
	mod := filepath.Join(root, "module")
	generateDispatchCoverageModule(t, mod)
	t.Chdir(mod)

	t.Run("merge", func(t *testing.T) {
		profile := filepath.Join(t.TempDir(), "coverage.out")
		if err := invokeDispatchCoverage(t, runner, goExe, wrap, profile); err != nil {
			t.Fatal(err)
		}
		assertDispatchCoverageProfile(t, profile)
	})
	t.Run("reject_wrong_package", func(t *testing.T) {
		t.Setenv("COVERAGE_TEST_SWAP", "1")
		assertDispatchCoverageMismatch(t, runner, goExe, wrap)
	})
}

// configureDispatchCoverageEnv sets a hermetic Go environment and the COVERAGE_TEST
// variables used by the dispatch coverage test.
func configureDispatchCoverageEnv(t *testing.T, goExe string) {
	t.Helper()
	for k, v := range map[string]string{
		"GOENV": "off", "GOWORK": "off", "GOTOOLCHAIN": "local",
		"GOPROXY": "off", "GOSUMDB": "off", "GOVCS": "*:off",
		"GOFLAGS": "", "GOOS": "linux", "GOARCH": "", "CGO_ENABLED": "1",
		"GORACE": "atexit_sleep_ms=0", "COVERAGE_TEST_GO": goExe,
		"COVERAGE_TEST_SWAP": "", "COVERAGE_TEST_ORDINARY": "",
		"COVERAGE_TEST_FACILITY": "", "GOCOVERDIR": "",
	} {
		t.Setenv(k, v)
	}
}

// writeDispatchCoverageFile writes a file with the given mode, creating parent directories
// and failing the test on error.
func writeDispatchCoverageFile(t *testing.T, path, text string, mode os.FileMode) {
	t.Helper()
	if err := util.MkdirSecure(filepath.Dir(path), util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
}

// generateDispatchCoverageModule writes a fixture module with calc packages,
// ordinary-marker test packages, and an untested package for the dispatch coverage test.
func generateDispatchCoverageModule(t *testing.T, root string) {
	t.Helper()
	write := func(path, text string) {
		writeDispatchCoverageFile(t, filepath.Join(root, path), text, 0600)
	}
	write("go.mod", "module "+dispatchCoverageModule+"\n\ngo 1.23\n")
	for _, target := range []struct{ pkg, first, second string }{
		{"repairrun", "TestRunRealBubblewrapRepairAndReadback", "TestRunRejectsInitExitZeroAsVerification"},
		{"sandbox", "TestSandboxRealNetworkRefusal", "TestSandboxPublishReachesContainerPorts"},
	} {
		prefix := "internal/" + target.pkg + "/"
		write(prefix+"calc.go", "package "+target.pkg+`

func calc(fixture bool) int {
	if fixture {
		return 10
	}
	return 20
}
`)
		write(prefix+"calc_test.go", fmt.Sprintf(`package %s
import ("os"; "testing")
func %s(t *testing.T) { fixtureBranch(t) }
func %s(t *testing.T) { fixtureBranch(t) }
func fixtureBranch(t *testing.T) {
	if os.Getenv("COVERAGE_TEST_FACILITY") != "1" || os.Getenv("COVERAGE_TEST_ORDINARY") != "" { t.Fatal("not fixture runner") }
	if calc(true) != 10 { t.Fatal("fixture branch") }
}
func TestOrdinary(t *testing.T) {
	if os.Getenv("COVERAGE_TEST_ORDINARY") != "1" || os.Getenv("COVERAGE_TEST_FACILITY") != "" { t.Fatal("not ordinary wrapper") }
	if calc(false) != 20 { t.Fatal("ordinary branch") }
}
`, target.pkg, target.first, target.second))
	}
	write("internal/gating/gating_test.go", dispatchOrdinaryMarkerTest("gating", "TestGoRaceRealNamespacePlanted"))
	write("internal/unrelated/unrelated_test.go", dispatchOrdinaryMarkerTest("unrelated", "TestRunRealBubblewrapRepairAndReadback"))
	write("internal/notests/unused.go", "package notests\n\nfunc Unused() int { return 42 }\n")
}

// dispatchOrdinaryMarkerTest returns Go test source whose named test fails unless it runs
// under the ordinary wrapper environment.
func dispatchOrdinaryMarkerTest(pkg, name string) string {
	return fmt.Sprintf(`package %s
import ("os"; "testing")
func %s(t *testing.T) {
	if os.Getenv("COVERAGE_TEST_ORDINARY") != "1" || os.Getenv("COVERAGE_TEST_FACILITY") != "" { t.Fatal("not ordinary wrapper") }
}
`, pkg, name)
}

// invokeDispatchCoverage runs RunIfSelected with race and atomic coverprofile arguments,
// requires the fixture to be handled, and returns its error, checking ordinary-run output
// on success.
func invokeDispatchCoverage(t *testing.T, runner, goExe, wrap, profile string) error {
	t.Helper()
	var stdout, stderr bytes.Buffer
	handled, err := RunIfSelected(t.Context(), runner, goExe, wrap, true, []string{
		"-v", "-race", "-timeout", "30m", "-covermode=atomic", "-coverprofile=" + profile, "./...",
	}, &stdout, &stderr)
	if !handled {
		t.Fatalf("dispatch did not select fixture transport: %v\nstdout:\n%s\nstderr:\n%s", err, &stdout, &stderr)
	}
	if err != nil {
		t.Logf("dispatch output:\n%s\n%s", &stdout, &stderr)
	} else {
		for _, name := range []string{"TestGoRaceRealNamespacePlanted", "TestRunRealBubblewrapRepairAndReadback"} {
			if !strings.Contains(stdout.String(), "=== RUN   "+name+"\n") {
				t.Errorf("ordinary output missing %s:\n%s", name, &stdout)
			}
		}
	}
	return err
}

// assertDispatchCoverageMismatch asserts that a wrong-package coverage pairing is rejected
// with a mismatch diagnostic and that the existing profile is left unchanged.
func assertDispatchCoverageMismatch(t *testing.T, runner, goExe, wrap string) {
	t.Helper()
	profile := filepath.Join(t.TempDir(), "coverage.out")
	old := []byte("mode: atomic\nold.go:1.1,1.2 1 7\n")
	writeDispatchCoverageFile(t, profile, string(old), 0600)
	err := invokeDispatchCoverage(t, runner, goExe, wrap, profile)
	if err == nil {
		t.Error("dispatch accepted coverage paired with the wrong package")
	} else {
		msg := strings.ToLower(err.Error())
		if !isCoverageMismatchDiagnostic(msg) {
			t.Errorf("expected coverage build mismatch diagnostic, got %v", err)
		}
	}
	got, readErr := os.ReadFile(profile)
	if readErr != nil || !bytes.Equal(got, old) {
		t.Errorf("old profile not retained: got %q, read error %v", got, readErr)
	}
}

// isCoverageMismatchDiagnostic reports whether a lowercase message mentions cover along
// with a mismatch marker phrase.
func isCoverageMismatchDiagnostic(msg string) bool {
	if !strings.Contains(msg, "cover") {
		return false
	}
	for _, marker := range []string{"mismatch", "does not match", "do not match", "metadata differs"} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// assertDispatchCoverageProfile asserts the profile has the atomic header and the expected
// single-statement counts for the fixture calc and unused blocks.
func assertDispatchCoverageProfile(t *testing.T, profile string) {
	t.Helper()
	data, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if lines[0] != "mode: atomic" {
		t.Fatalf("unexpected profile header: %q", lines[0])
	}
	want := expectedDispatchCoverageBlocks()
	for _, line := range lines[1:] {
		assertDispatchCoverageRecord(t, line, want)
	}
	if len(want) != 0 {
		t.Errorf("missing coverage blocks %v in:\n%s", want, data)
	}
}

// expectedDispatchCoverageBlocks returns the expected statement counts keyed by file:line for
// the fixture repairrun, sandbox, and untested packages.
func expectedDispatchCoverageBlocks() map[string]int {
	want := map[string]int{
		dispatchCoverageModule + "/internal/notests/unused.go:3": 0,
	}
	for _, pkg := range []string{"repairrun", "sandbox"} {
		prefix := dispatchCoverageModule + "/internal/" + pkg + "/calc.go:"
		want[prefix+"5"] = 2
		want[prefix+"7"] = 1
	}
	return want
}

// assertDispatchCoverageRecord validates one coverage profile line and verifies and removes
// any tracked block from want.
func assertDispatchCoverageRecord(t *testing.T, line string, want map[string]int) {
	t.Helper()
	fields := strings.Fields(line)
	if len(fields) != 3 {
		t.Fatalf("invalid coverage record: %q", line)
	}
	file, pos, _ := strings.Cut(fields[0], ":")
	lineNo, _, _ := strings.Cut(pos, ".")
	key := file + ":" + lineNo
	n, ok := want[key]
	if !ok {
		return
	}
	got, err := strconv.Atoi(fields[2])
	if err != nil || got != n || fields[1] != "1" {
		t.Errorf("record %q: want one statement with count %d", line, n)
	}
	delete(want, key)
}
