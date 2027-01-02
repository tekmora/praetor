// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mutantrun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/sandbox"
	"github.com/cordanaLLM/praetor/internal/util"
)

type stubExitError struct {
	code int
}

// Error words the planted exit status like the error of a finished process.
func (e stubExitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

// ExitCode returns the planted code, which the runner reads to classify the case.
func (e stubExitError) ExitCode() int { return e.code }

// createFixtureRepo writes a small Go module with an Add function and its test into a temporary directory.
func createFixtureRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	files := map[string]string{
		"go.mod":       "module example.com/calc\n\ngo 1.24\n",
		"calc.go":      "package calc\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n",
		"calc_test.go": "package calc\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 {\n\t\tt.Fatal(\"bad\")\n\t}\n}\n",
	}
	for name, body := range files {
		if err := util.WriteFileSecure(filepath.Join(repo, name), []byte(body), 0); err != nil {
			t.Fatal(err)
		}
	}
	return repo
}

// newRecordingRunner returns a runner over a fake box and the list of commands it gets. The box checks the mutant profile, answers the
// probe with probeOut, writes the start token, hands each command to eval and writes that the shell outlived it.
func newRecordingRunner(t *testing.T, probeOut string, eval func(ws string, cmd []string) error) (Runner, *[][]string) {
	t.Helper()
	var calls [][]string
	runner := Runner{
		TempDir:          t.TempDir(),
		ProbeHome:        func() (string, error) { return t.TempDir(), nil },
		HostPIDNamespace: func() (string, error) { return "pid:[4026531836]", nil },
		runSandbox: func(ctx context.Context, spec sandbox.Spec, stdout, stderr io.Writer) error {
			if !spec.HostReadOnly || spec.Network != sandbox.NetworkNone {
				t.Fatalf("runner bypassed mutant sandbox profile: %+v", spec)
			}
			if slices.Contains(spec.Command, "mutant-box-probe") {
				_, err := io.WriteString(stdout, probeOut)
				return err
			}
			if len(spec.Command) < 6 {
				t.Fatalf("missing start-proof wrapper: %v", spec.Command)
			}
			if _, err := io.WriteString(stderr, spec.Command[4]+"\n"); err != nil {
				return err
			}
			command := slices.Clone(spec.Command[5:])
			calls = append(calls, command)
			if err := ctx.Err(); err != nil {
				return err
			}
			result := eval(spec.Workspace, command)
			_, err := io.WriteString(stderr, spec.Command[4]+" ended\n")
			return errors.Join(result, err)
		},
	}
	return runner, &calls
}

// TestRunnerPositiveAllKilledAndRepoUntouched proves that two killed mutants give exit 0 after one control run per distinct command and
// that the repository file stays unchanged.
func TestRunnerPositiveAllKilledAndRepoUntouched(t *testing.T) {
	repo := createFixtureRepo(t)
	origBytes, err := os.ReadFile(filepath.Join(repo, "calc.go"))
	if err != nil {
		t.Fatal(err)
	}
	var recordedSignals []string
	runner, calls := newRecordingRunner(t, "procs=2\nns=pid:[4026539001]\noutside=refused\n",
		evalRecordingSignalStub(&recordedSignals))
	spec := Spec{
		Copy:           []string{"go.mod", "calc.go", "calc_test.go"},
		TimeoutSeconds: 10,
		Cases: []Case{
			{Name: "sub", File: "calc.go", Old: "a + b", New: "a - b", Command: []string{"go", "test", "./..."}},
			{Name: "sig-stub", File: "calc.go", Old: "return a + b", New: "return 0", Command: []string{"record-signal-stub", "group-1-recorded-only"}},
		},
	}
	rep, err := runner.Run(t.Context(), repo, spec)
	if err != nil {
		t.Fatalf("Runner.Run failed: %v", err)
	}
	if rep.ExitCode != ExitOK || rep.Summary != (Summary{Total: 2, Killed: 2}) {
		t.Fatalf("unexpected report: %+v", rep)
	}
	// 2 distinct commands -> 2 unchanged control runs + 2 mutant runs = 4 calls.
	if len(*calls) != 4 || len(recordedSignals) != 2 {
		t.Fatalf("calls = %d, recordedSignals = %v", len(*calls), recordedSignals)
	}
	afterBytes, err := os.ReadFile(filepath.Join(repo, "calc.go"))
	if err != nil || string(afterBytes) != string(origBytes) {
		t.Fatalf("repository file was modified: %q", afterBytes)
	}
}

// evalRecordingSignalStub returns a stand-in for case commands that records signal requests without sending any, and passes only while
// calc.go is unmutated.
func evalRecordingSignalStub(recordedSignals *[]string) func(string, []string) error {
	return func(ws string, cmd []string) error {
		if len(cmd) >= 2 && cmd[0] == "record-signal-stub" {
			// Signal tests use a recording stub only; never send a real signal to 0, 1 or -1.
			*recordedSignals = append(*recordedSignals, cmd[1])
		}
		data, readErr := os.ReadFile(filepath.Join(ws, "calc.go"))
		if readErr != nil {
			return readErr
		}
		if strings.Contains(string(data), "return a + b") {
			return nil
		}
		return stubExitError{code: 1}
	}
}

// TestRunnerNegativeSurvivorInvalidTimeoutAndControlFailure proves that a survivor, cases that cannot be applied and a timeout each give
// exit 1, and that a red control stops the run before any mutant.
func TestRunnerNegativeSurvivorInvalidTimeoutAndControlFailure(t *testing.T) {
	t.Run("surviving mutant gives exit 1", func(t *testing.T) {
		assertRunnerSurvivor(t)
	})
	t.Run("old text found 0 or 2 times marks case invalid with exit 1", func(t *testing.T) {
		assertRunnerInvalidCases(t)
	})
	t.Run("timeout produces timeout status never killed", func(t *testing.T) {
		assertRunnerTimeoutStatus(t)
	})
	t.Run("red control command stops before running mutants", func(t *testing.T) {
		assertRunnerControlFailureStops(t)
	})
}

// assertRunnerSurvivor checks that a mutant which keeps the command green counts as survived, and that a command shared by two cases gets
// one control run.
func assertRunnerSurvivor(t *testing.T) {
	t.Helper()
	repo := createFixtureRepo(t)
	runner, calls := newRecordingRunner(t, "procs=3\nns=pid:[4026539001]\noutside=refused\n", func(ws string, _ []string) error {
		data, err := os.ReadFile(filepath.Join(ws, "calc.go"))
		if err != nil {
			return err
		}
		if strings.Contains(string(data), "a - b") {
			return stubExitError{code: 1}
		}
		return nil
	})
	spec := validSpecFixture()
	rep, err := runner.Run(t.Context(), repo, spec)
	if err != nil {
		t.Fatal(err)
	}
	// Same command shared by both cases -> 1 control run + 2 mutant runs = 3 calls.
	if len(*calls) != 3 {
		t.Fatalf("calls = %d, want 3 (1 control + 2 cases)", len(*calls))
	}
	if rep.ExitCode != ExitFailed || rep.Summary.Killed != 1 || rep.Summary.Survived != 1 {
		t.Fatalf("expected 1 killed and 1 survived with exit 1, got %+v", rep)
	}
}

// assertRunnerInvalidCases checks that old text found never or twice, and equal old and new text, mark a case invalid without running its
// command.
func assertRunnerInvalidCases(t *testing.T) {
	t.Helper()
	repo := createFixtureRepo(t)
	runner, calls := newRecordingRunner(t, "procs=2\nns=pid:[4026539001]\noutside=refused\n", func(string, []string) error {
		return nil
	})
	spec := Spec{
		Copy:           []string{"calc.go"},
		TimeoutSeconds: 5,
		Cases: []Case{
			{Name: "zero-matches", File: "calc.go", Old: "absent_token", New: "x", Command: []string{"check"}},
			{Name: "two-matches", File: "calc.go", Old: "int", New: "int64", Command: []string{"check"}},
			{Name: "same-text", File: "calc.go", Old: "a + b", New: "a + b", Command: []string{"check"}},
		},
	}
	rep, err := runner.Run(t.Context(), repo, spec)
	if err != nil {
		t.Fatal(err)
	}
	// Only the 1 control command ran; none of the 3 invalid cases started a command.
	if len(*calls) != 1 || rep.ExitCode != ExitFailed || rep.Summary.Invalid != 3 {
		t.Fatalf("calls=%d report=%+v", len(*calls), rep)
	}
}

// A command that runs too long is one result among the others: the case behind it still runs.
func assertRunnerTimeoutStatus(t *testing.T) {
	t.Helper()
	repo := createFixtureRepo(t)
	runner, _ := newRecordingRunner(t, "procs=2\nns=pid:[4026539001]\noutside=refused\n", nil)
	stub := runner.runSandbox
	runner.runSandbox = func(ctx context.Context, spec sandbox.Spec, stdout, stderr io.Writer) error {
		if slices.Contains(spec.Command, "mutant-box-probe") {
			return stub(ctx, spec, stdout, stderr)
		}
		if _, err := io.WriteString(stderr, spec.Command[4]+"\n"); err != nil {
			return err
		}
		data, err := os.ReadFile(filepath.Join(spec.Workspace, "calc.go"))
		switch {
		case err != nil || strings.Contains(string(data), "return a + b"):
			return err
		case strings.Contains(string(data), "a - b"):
			<-ctx.Done()
			return stubExitError{code: -1} // what a box killed at its deadline gives
		}
		return stubExitError{code: 1}
	}
	spec := Spec{
		Copy:           []string{"calc.go"},
		TimeoutSeconds: 1,
		Cases: []Case{
			{Name: "hang", File: "calc.go", Old: "a + b", New: "a - b", Command: []string{"check"}},
			{Name: "next", File: "calc.go", Old: "a + b", New: "a * b", Command: []string{"check"}},
		},
	}
	rep, err := runner.Run(t.Context(), repo, spec)
	if err != nil {
		t.Fatal(err)
	}
	if rep.ExitCode != ExitFailed || rep.Summary.Timeout != 1 || rep.Summary.Killed != 1 || rep.Cases[0].Status != StatusTimeout {
		t.Fatalf("timeout misclassified: %+v", rep)
	}
}

// assertRunnerControlFailureStops checks that a command which is red on the unchanged copy ends the run with an error after that one call.
func assertRunnerControlFailureStops(t *testing.T) {
	t.Helper()
	repo := createFixtureRepo(t)
	runner, calls := newRecordingRunner(t, "procs=2\nns=pid:[4026539001]\noutside=refused\n", func(string, []string) error {
		return stubExitError{code: 2}
	})
	_, err := runner.Run(t.Context(), repo, validSpecFixture())
	if err == nil || !strings.Contains(err.Error(), "unchanged control command") {
		t.Fatalf("expected control failure, got %v", err)
	}
	if len(*calls) != 1 {
		t.Fatalf("mutant cases ran despite red control: calls = %d", len(*calls))
	}
}

// TestRunnerNoBoxAndProbeFailuresRefuseWithExit97AndStartNoCase proves that a missing bwrap, a host other than Linux and each bad probe
// answer give ErrNoBox, the error behind exit 97, and start no case command.
func TestRunnerNoBoxAndProbeFailuresRefuseWithExit97AndStartNoCase(t *testing.T) {
	repo := createFixtureRepo(t)
	marker := filepath.Join(t.TempDir(), "case-ran")
	spec := Spec{
		Copy:           []string{"calc.go"},
		TimeoutSeconds: 5,
		Cases:          []Case{{Name: "m1", File: "calc.go", Old: "a + b", New: "a - b", Command: []string{"touch", marker}}},
	}

	// Planted 1: missing bwrap via real sandbox.Runner -> ErrNoBox, zero cases started.
	missingBwrap := Runner{
		TempDir:   t.TempDir(),
		ProbeHome: func() (string, error) { return t.TempDir(), nil },
		Sandbox: sandbox.Runner{
			GOOS: "linux",
			Lookup: func(name string) (string, error) {
				if name == "bwrap" {
					return "", errors.New("bwrap not found")
				}
				return "/usr/bin/" + name, nil
			},
		},
	}
	_, err := missingBwrap.Run(t.Context(), repo, spec)
	assertNoBoxAndNoCaseStarted(t, err, "bwrap", marker)

	// Planted 2: non-Linux OS via real sandbox.Runner -> ErrNoBox, zero cases started.
	nonLinux := Runner{TempDir: t.TempDir(), ProbeHome: func() (string, error) { return t.TempDir(), nil }, Sandbox: sandbox.Runner{GOOS: "darwin"}}
	_, err = nonLinux.Run(t.Context(), repo, spec)
	assertNoBoxAndNoCaseStarted(t, err, "Linux", marker)

	// Boundary & negative start-probe verdicts: procs=10 passes, procs=11 fails, same PID ns fails, outside=writable fails.
	assertProbeBoundaryAndFailures(t, repo, spec, marker)
}

// TestRunnerBoxStartFailureAfterFirstCaseIsReported proves that a box lost after the first case keeps that result and reports the next case
// as box_failure with a reason.
func TestRunnerBoxStartFailureAfterFirstCaseIsReported(t *testing.T) {
	repo := createFixtureRepo(t)
	calls := 0
	runner := Runner{
		TempDir:          t.TempDir(),
		ProbeHome:        func() (string, error) { return t.TempDir(), nil },
		HostPIDNamespace: func() (string, error) { return "pid:[4026531836]", nil },
		runSandbox:       midRunBoxLossSandbox(&calls),
	}
	spec := validSpecFixture()
	spec.Cases = []Case{
		{Name: "first", File: "calc.go", Old: "a + b", New: "a - b", Command: []string{"go", "test"}},
		{Name: "second", File: "calc.go", Old: "return a + b", New: "return 0", Command: []string{"go", "test"}},
	}
	rep, err := runner.Run(t.Context(), repo, spec)
	if err != nil || rep.ExitCode != ExitFailed || rep.Summary.BoxFailure != 1 || len(rep.Cases) != 2 {
		t.Fatalf("mid-run box loss: report=%+v err=%v", rep, err)
	}
	if rep.Cases[0].Status != StatusKilled || rep.Cases[1].Status != StatusBoxFailure || rep.Cases[1].Reason == "" {
		t.Fatalf("mid-run statuses: %+v", rep.Cases)
	}
}

// TestRunnerFirstCaseWithoutBoxRunsNothing: the control ran, the first case found no box, so no case has a result and the run ends
// like one without a box.
func TestRunnerFirstCaseWithoutBoxRunsNothing(t *testing.T) {
	calls := 1 // the stub loses the box at its third count
	runner := Runner{
		TempDir:          t.TempDir(),
		ProbeHome:        func() (string, error) { return t.TempDir(), nil },
		HostPIDNamespace: func() (string, error) { return "pid:[4026531836]", nil },
		runSandbox: func(ctx context.Context, spec sandbox.Spec, stdout, stderr io.Writer) error {
			err := midRunBoxLossSandbox(&calls)(ctx, spec, stdout, stderr)
			if calls == 2 { // the control passes
				return nil
			}
			return err
		},
	}
	rep, err := runner.Run(t.Context(), createFixtureRepo(t), validSpecFixture())
	if !errors.Is(err, ErrNoBox) || len(rep.Cases) != 0 {
		t.Fatalf("first case without a box: report=%+v err=%v", rep, err)
	}
}

// TestRunnerRemovesFoldersWithoutWriteRight: a command that takes the right to write from a folder costs no result and leaves nothing.
func TestRunnerRemovesFoldersWithoutWriteRight(t *testing.T) {
	runner, _ := newRecordingRunner(t, "procs=2\nns=pid:[4026539001]\noutside=refused\n", func(ws string, _ []string) error {
		locked := filepath.Join(ws, "locked", "deep")
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a folder needs the owner search bit; 0o700 is least privilege
		if err := errors.Join(os.MkdirAll(locked, 0o700), os.WriteFile(filepath.Join(locked, "f"), nil, 0o600),
			os.Chmod(locked, 0o500), os.Chmod(filepath.Dir(locked), 0o500)); err != nil {
			t.Error(err)
		}
		data, err := os.ReadFile(filepath.Join(ws, "calc.go"))
		if err != nil {
			t.Error(err)
		}
		if strings.Contains(string(data), "a - b") {
			return stubExitError{code: 1}
		}
		return nil
	})
	runner.TempDir = t.TempDir()
	spec := validSpecFixture()
	spec.Cases = []Case{{Name: "first", File: "calc.go", Old: "a + b", New: "a - b", Command: []string{"go", "test"}},
		{Name: "second", File: "calc.go", Old: "a + b", New: "a - b - 0", Command: []string{"go", "test"}}}
	rep, err := runner.Run(t.Context(), createFixtureRepo(t), spec)
	if err != nil || rep.Summary.Killed != 2 {
		t.Fatalf("report=%+v err=%v", rep, err)
	}
	if left, err := os.ReadDir(runner.TempDir); err != nil || len(left) != 0 {
		t.Errorf("scratch folders left: %v, %v", left, err)
	}
}

// TestExcerptKeepsTheEnd: a report line shows why a long run failed, which stands at its end.
func TestExcerptKeepsTheEnd(t *testing.T) {
	_, _, reason := classifyExit(1, "", strings.Repeat("noise ", 5000)+"FAIL the reason")
	if !strings.HasSuffix(reason, "FAIL the reason") || len(reason) > excerptBytes+100 {
		t.Errorf("reason of %d bytes: %q", len(reason), reason)
	}
}

// midRunBoxLossSandbox answers the probe, passes the control, kills the first case and loses the box before the next.
func midRunBoxLossSandbox(calls *int) func(context.Context, sandbox.Spec, io.Writer, io.Writer) error {
	return func(_ context.Context, spec sandbox.Spec, stdout, stderr io.Writer) error {
		if slices.Contains(spec.Command, "mutant-box-probe") {
			_, err := io.WriteString(stdout, "procs=2\nns=pid:[4026539001]\noutside=refused\n")
			return err
		}
		*calls = *calls + 1
		if len(spec.Command) < 6 {
			return errors.New("missing proof wrapper")
		}
		if *calls == 3 {
			return errors.New("scope disappeared before command start")
		}
		if _, err := io.WriteString(stderr, spec.Command[4]+"\n"); err != nil {
			return err
		}
		if *calls == 2 {
			return stubExitError{code: 1}
		}
		return nil
	}
}

// TestTailBufferAndCopyBudgetBoundaries proves that the tail buffer keeps at most its limit of a larger write and that the copy budget
// allows its exact total and refuses one byte more.
func TestTailBufferAndCopyBudgetBoundaries(t *testing.T) {
	var tail util.TailBuffer
	tail.Limit = maxOutputBytes
	chunk := []byte(strings.Repeat("x", maxOutputBytes+1024))
	if n, err := tail.Write(chunk); err != nil || n != len(chunk) || len(tail.String()) != maxOutputBytes {
		t.Fatalf("tail buffer = n:%d err:%v len:%d", n, err, len(tail.String()))
	}
	budget := &copyBudget{remaining: 3}
	if err := budget.consume(3); err != nil || budget.remaining != 0 {
		t.Fatalf("copy budget consumed incorrectly: %v %d", err, budget.remaining)
	}
	if err := budget.consume(1); err == nil {
		t.Fatal("copy budget accepted bytes past total cap")
	}
}

// assertProbeBoundaryAndFailures checks that 10 visible processes pass, and that 11 or 0 processes, the host PID namespace and a writable
// outside path each refuse the box before any command.
func assertProbeBoundaryAndFailures(t *testing.T, repo string, spec Spec, marker string) {
	t.Helper()
	boundaryRunner, boundaryCalls := newRecordingRunner(t, "procs=10\nns=pid:[4026539001]\noutside=refused\n", func(ws string, _ []string) error {
		data, err := os.ReadFile(filepath.Join(ws, "calc.go"))
		if err != nil || strings.Contains(string(data), "a + b") {
			return err
		}
		return stubExitError{code: 1}
	})
	rep, err := boundaryRunner.Run(t.Context(), repo, spec)
	if err != nil || rep.ExitCode != ExitOK || len(*boundaryCalls) != 2 {
		t.Fatalf("procs=10 boundary rejected: rep=%+v err=%v", rep, err)
	}

	probeFailures := []struct {
		probeOut string
		want     string
	}{
		{"procs=11\nns=pid:[4026539001]\noutside=refused\n", "11 visible processes"},
		{"procs=0\nns=pid:[4026539001]\noutside=refused\n", "0 visible processes"},
		{"procs=2\nns=pid:[4026531836]\noutside=refused\n", "PID namespace"},
		{"procs=2\nns=pid:[4026539001]\noutside=writable\n", "write outside workspace"},
	}
	for i := 0; i < len(probeFailures); i++ {
		runner, calls := newRecordingRunner(t, probeFailures[i].probeOut, func(string, []string) error {
			t.Fatal("case executed after failed start probe")
			return nil
		})
		_, runErr := runner.Run(t.Context(), repo, spec)
		assertNoBoxAndNoCaseStarted(t, runErr, probeFailures[i].want, marker)
		if len(*calls) != 0 {
			t.Fatalf("probe failure %d executed %d commands", i, len(*calls))
		}
	}
}

// assertNoBoxAndNoCaseStarted checks that err is ErrNoBox with wantReason in its text and that the marker file of the case command does not
// exist.
func assertNoBoxAndNoCaseStarted(t *testing.T, err error, wantReason, marker string) {
	t.Helper()
	var noBox *NoBoxError
	if !errors.Is(err, ErrNoBox) || !errors.As(err, &noBox) || !strings.Contains(err.Error(), wantReason) {
		t.Fatalf("err = %v; want ErrNoBox containing %q", err, wantReason)
	}
	if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("case command started without box: marker stat = %v", statErr)
	}
}

// TestRunnerCancelledRunHasNoVerdict: a run that its caller ends while a case runs is an error, although the command ended like one that
// caught its mutant.
func TestRunnerCancelledRunHasNoVerdict(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	runner, calls := newRecordingRunner(t, "procs=2\nns=pid:[4026539001]\noutside=refused\n", func(ws string, _ []string) error {
		data, err := os.ReadFile(filepath.Join(ws, "calc.go"))
		if err != nil || strings.Contains(string(data), "return a + b") {
			return err
		}
		cancel()
		return stubExitError{code: 1}
	})
	spec := validSpecFixture()
	spec.Cases = spec.Cases[:1] // nothing behind the last case asks for the end of the run
	rep, err := runner.Run(ctx, createFixtureRepo(t), spec)
	if !errors.Is(err, context.Canceled) || rep.Summary.Killed != 0 || len(*calls) != 2 {
		t.Errorf("cancelled run: %d calls, report %+v, error %v", len(*calls), rep, err)
	}
}

// What a command writes never makes its end a limit: a test that fails with such words killed the mutant.
func TestClassifyExecution_Limits(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want Status
	}{
		"words of a limit": {fmt.Errorf("%w: no room: memory limit, out of memory, open files", stubExitError{1}), StatusKilled},
		"killed":           {stubExitError{137}, StatusLimit},
		"terminated":       {stubExitError{143}, StatusLimit},
		"processor time":   {stubExitError{152}, StatusLimit},
		"file size":        {stubExitError{153}, StatusLimit},
		"box killed":       {stubExitError{-1}, StatusLimit},
		"plain failure":    {stubExitError{2}, StatusKilled},
	} {
		if got, _, _, err := classifyExecution(t.Context(), tc.err, 5, "", "", nil); got != tc.want || err != nil {
			t.Errorf("%s: %q, %v, want %q", name, got, err, tc.want)
		}
	}
	if _, _, _, err := classifyExecution(t.Context(), errors.New("out of memory"), 5, "", "", nil); err == nil {
		t.Error("an error without a status is no verdict")
	}
}

// modeOf returns the mode of path.
func modeOf(t *testing.T, path string) fs.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode()
}

// TestRemoveScratch_LeavesWhatLinksName proves that removing a folder that a command closed, its own top included, touches nothing a link
// in it names: the folder outside keeps its file and its mode.
func TestRemoveScratch_LeavesWhatLinksName(t *testing.T) {
	outside, base := t.TempDir(), t.TempDir()
	closed := filepath.Join(base, "case", "closed")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a folder needs the owner search bit; 0o700 is least privilege
	if err := errors.Join(os.WriteFile(filepath.Join(outside, "kept"), []byte("x"), 0o600), os.MkdirAll(closed, 0o700)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(closed, "link")); err != nil {
		t.Skipf("no link here: %v", err)
	}
	if err := errors.Join(os.Chmod(outside, 0o500), os.Chmod(closed, 0), os.Chmod(filepath.Dir(closed), 0)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission, go_file-permissions_rule-fileperm -- a folder needs the owner search bit; 0o700 is least privilege
		if err := os.Chmod(outside, 0o700); err != nil {
			t.Error(err)
		}
	})
	before := modeOf(t, outside) // Windows keeps one bit of the mode, so the folder is compared with itself
	if err := removeScratch(filepath.Join(base, "case")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(base, "case")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the scratch folder is left: %v", err)
	}
	if after := modeOf(t, outside); after != before {
		t.Errorf("the folder behind the link changed: %v, was %v", after, before)
	}
	if _, err := os.Stat(filepath.Join(outside, "kept")); err != nil {
		t.Errorf("the file behind the link is gone: %v", err)
	}
}

// TestRemoveScratch_NamesThatAreNoText proves that a folder whose name is no UTF-8 is opened as well, with a closed folder in it and one beside
// it. A walk through fs.FS stopped there and left both.
func TestRemoveScratch_NamesThatAreNoText(t *testing.T) {
	top := filepath.Join(t.TempDir(), "case")
	closed := []string{filepath.Join(top, "\xff", "inner"), filepath.Join(top, "z")}
	for _, folder := range closed {
		if err := util.MkdirSecure(folder, 0); err != nil {
			t.Skipf("no such name here: %v", err)
		}
		if err := errors.Join(os.WriteFile(filepath.Join(folder, "f"), nil, 0o600), os.Chmod(folder, 0o500)); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeScratch(top); err != nil {
		t.Error(err)
	}
	if _, err := os.Lstat(top); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the scratch folder is left: %v", err)
	}
}
