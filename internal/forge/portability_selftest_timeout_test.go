// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
)

// selftestTimeoutProblem requires a literal step bound below the enclosing job's bound.
func selftestTimeoutProblem(workflow string) string {
	spec, err := ghworkflow.Parse([]byte(workflow))
	if err != nil {
		return err.Error()
	}
	found := false
	for _, jobID := range ghworkflow.SortedJobIDs(spec.Jobs) {
		job := spec.Jobs[jobID]
		for _, step := range job.Steps {
			if step.Name != "Harness Self-Tests" {
				continue
			}
			found = true
			minutes, stepErr := strconv.Atoi(step.TimeoutMinutes.Value)
			jobMinutes, jobErr := strconv.Atoi(job.TimeoutMinutes.Value)
			if stepErr != nil || jobErr != nil || minutes < 30 || minutes > 60 || minutes >= jobMinutes {
				return "Harness Self-Tests needs timeout-minutes in [30, 60] below the job timeout"
			}
		}
	}
	if !found {
		return "no Harness Self-Tests step"
	}
	return ""
}

func TestPortability_SelftestTimeout(t *testing.T) {
	if problem := selftestTimeoutProblem(readPortability(t)); problem != "" {
		t.Fatal(problem)
	}
}

const (
	selftestRegressionCommand = `"$PYTHON" -u -B scripts/test_portability_selftest.py`
	selftestDriverCommand     = `"$PYTHON" -u -B scripts/portability_selftest.py`
)

// selftestProgressProblem keeps the timeout regression on every platform before real suites.
func selftestProgressProblem(workflow string) string {
	spec, err := ghworkflow.Parse([]byte(workflow))
	if err != nil {
		return err.Error()
	}
	found := false
	for _, jobID := range ghworkflow.SortedJobIDs(spec.Jobs) {
		job := spec.Jobs[jobID]
		for _, step := range job.Steps {
			if step.Name == "Harness Self-Tests" {
				found = true
				regression := strings.Index(step.Run, selftestRegressionCommand)
				driver := strings.Index(step.Run, selftestDriverCommand)
				if regression < 0 || driver < regression {
					return "run timeout regressions before the driver, both unbuffered"
				}
			}
		}
	}
	if !found {
		return "no Harness Self-Tests step"
	}
	return ""
}

func TestPortability_SelftestRegressionsAndDriverRunUnbuffered(t *testing.T) {
	workflow := readPortability(t)
	if problem := selftestProgressProblem(workflow); problem != "" {
		t.Fatal(problem)
	}
	for _, command := range []string{selftestRegressionCommand, selftestDriverCommand} {
		planted := strings.Replace(workflow, command, strings.Replace(command, " -u", "", 1), 1)
		if planted == workflow || selftestProgressProblem(planted) == "" {
			t.Fatalf("planted buffered or missing command accepted: %s", command)
		}
	}
}

// The audit reads a Go test call only where it stands by itself, so this one writes a file for the printer.
const (
	schemaTest   = `go -C tools/schemacheck test -json -timeout 30m ./... > ` + schemaOutput + ` 2>&1 || status=$?`
	schemaOutput = `"$RUNNER_TEMP/schemacheck.json"`
)

const interfigSyncTest = `-- "$PYTHON" -B scripts/test_sync_interfig.py`

// testOutputProblem names the first step of the platform jobs that prints test output past the printer.
func testOutputProblem(workflow string) string {
	const printer = `"$PYTHON" -B scripts/print_test_output.py `
	spec, err := ghworkflow.Parse([]byte(workflow))
	if err != nil {
		return err.Error()
	}
	for _, jobID := range []string{"harness", "windows-shard"} {
		for _, test := range []struct{ step, line string }{
			{"Test Every Package", "show() {\n  " + printer + `"$1"` + "\n  cat \"$1\" >> \"$json\"\n}\n"},
			{"Test The Client Schema Oracle Module", schemaTest + "\n" + printer + schemaOutput + "\nexit \"$status\"\n"},
			{"Harness Self-Tests", printer + "-- " + selftestRegressionCommand + " || status=$?\n"},
			{"Markdown Gate Self-Test", printer + "-- node tools/markdownlint/verify.mjs --self-test\n"},
			{"Figure Build Check", printer + "-- npm --prefix tools/figures test\n"},
			{"Interfig Verify Gate", printer + interfigSyncTest + "\n"},
			{"Interfig Verify Gate", printer + "-- node --test 'tools/figures/third_party/interfig/upstream/src/*.test.ts'\n"},
		} {
			step, ok := findJobStep(spec.Jobs[jobID], test.step)
			if !ok || !strings.Contains(step.Run, test.line) {
				return jobID + ": " + test.step + " does not print through scripts/print_test_output.py"
			}
		}
	}
	return ""
}

func TestPortability_TestOutputIssuesNoWorkflowCommand(t *testing.T) {
	workflow := readPortability(t)
	if problem := testOutputProblem(workflow); problem != "" {
		t.Fatal(problem)
	}
	for _, planted := range []struct{ from, to string }{
		{`"$PYTHON" -B scripts/print_test_output.py "$1"`, `cat "$1"`},
		{`"$PYTHON" -B scripts/print_test_output.py ` + schemaOutput, `cat ` + schemaOutput},
		{schemaTest, `go -C tools/schemacheck test -json -timeout 30m ./... || status=$?`},
		{`"$PYTHON" -B scripts/print_test_output.py -- ` + selftestRegressionCommand, selftestRegressionCommand},
		{`"$PYTHON" -B scripts/print_test_output.py -- node tools/markdownlint/`, `node tools/markdownlint/`},
		{`"$PYTHON" -B scripts/print_test_output.py -- npm --prefix tools/figures test`, `npm --prefix tools/figures test`},
		{`"$PYTHON" -B scripts/print_test_output.py ` + interfigSyncTest, strings.TrimPrefix(interfigSyncTest, "-- ")},
		{`"$PYTHON" -B scripts/print_test_output.py -- node --test`, `node --test`},
		{"upstream/src/*.test.ts'\n", "upstream/src/*.test.ts' || true\n"},
		{`cat "$1" >> "$json"`, `cat "$1"; cat "$1" >> "$json"`},
	} {
		for index := range 2 { // the Linux and macOS job, then the Windows shards
			parts := strings.Split(workflow, planted.from)
			if len(parts) != 3 {
				t.Fatalf("%q stands %d times; want one per job", planted.from, len(parts)-1)
			}
			text := parts[0] + planted.to + parts[1] + planted.from + parts[2]
			if index == 1 {
				text = parts[0] + planted.from + parts[1] + planted.to + parts[2]
			}
			if testOutputProblem(text) == "" {
				t.Errorf("job %d without the printer passes: %q", index, planted.to)
			}
		}
	}
}

func TestPortability_SelftestTimeoutBoundariesAndPlantedDefects(t *testing.T) {
	for _, tc := range []struct {
		name, step, job string
		wantOK          bool
	}{
		{"lower boundary", "30", "180", true},
		{"upper boundary", "60", "180", true},
		{"missing", "", "180", false},
		{"too short", "29", "180", false},
		{"too long", "61", "180", false},
		{"equal to job", "40", "40", false},
		{"above job", "40", "39", false},
		{"missing job bound", "40", "", false},
		{"expression", "${{ inputs.timeout }}", "180", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := fmt.Sprintf("jobs:\n  test:\n    timeout-minutes: %s\n    steps:\n      - name: Harness Self-Tests\n        timeout-minutes: %s\n", tc.job, tc.step)
			if problem := selftestTimeoutProblem(text); (problem == "") != tc.wantOK {
				t.Fatalf("problem = %q, want accepted = %t", problem, tc.wantOK)
			}
		})
	}
	workflow := readPortability(t)
	planted := strings.Replace(workflow, "        timeout-minutes: 40\n", "", 1)
	if planted == workflow {
		t.Fatal("planted removal did not apply")
	}
	if selftestTimeoutProblem(planted) == "" {
		t.Fatal("workflow without the step timeout passed")
	}
}
