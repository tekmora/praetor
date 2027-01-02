// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package ghworkflow

import (
	"fmt"
	"strings"
	"testing"
)

const runPositions = `on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - run: |

          echo one
          echo two
      - name: Folded
        run: >
          echo a
          echo b
      - run: echo plain
      - run: "   "
`

// Positive: a literal block records the line of its indicator, so script line n sits on document
// line RunLine+n, a blank first line included; a folded and a plain value record the line they
// start on and are not literal.
func TestParse_RecordsRunPositions(t *testing.T) {
	spec, err := Parse([]byte(runPositions))
	if err != nil {
		t.Fatal(err)
	}
	steps := spec.Jobs["build"].Steps
	want := []struct {
		line    int
		literal bool
	}{{0, false}, {7, true}, {12, false}, {15, false}, {16, false}}
	if len(steps) != len(want) {
		t.Fatalf("decoded %d steps, want %d", len(steps), len(want))
	}
	for i, w := range want {
		if steps[i].RunLine != w.line || steps[i].RunLiteral != w.literal {
			t.Errorf("step %d: line %d literal %t, want line %d literal %t", i, steps[i].RunLine, steps[i].RunLiteral, w.line, w.literal)
		}
	}
	if first, _, _ := strings.Cut(steps[1].Run, "echo one"); strings.Count(first, "\n") != 1 {
		t.Errorf("the literal block must keep its blank first line, got %q", steps[1].Run)
	}
	if steps[0].UsesLine != 6 || steps[1].UsesLine != 0 {
		t.Errorf("uses lines = %d, %d; want 6, 0", steps[0].UsesLine, steps[1].UsesLine)
	}
}

// jobsDocument returns a workflow with n jobs of steps steps each.
func jobsDocument(n, steps int) string {
	var sb strings.Builder
	sb.WriteString("jobs:\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, "  job%03d:\n    runs-on: ubuntu-latest\n    steps:\n", i)
		for j := 0; j < steps; j++ {
			sb.WriteString("      - run: echo step\n")
		}
	}
	return sb.String()
}

// Negative and boundary: a malformed document and one past the job bound are refused, one at
// the bound is read.
func TestParse_RefusesMalformedAndOversizedDocuments(t *testing.T) {
	if _, err := Parse([]byte("jobs: [unclosed\n")); err == nil || !strings.Contains(err.Error(), "parse workflow") {
		t.Errorf("a malformed document must be refused as unparsable, got %v", err)
	}
	if _, err := Parse([]byte(jobsDocument(MaxJobsPerFile+1, 1))); err == nil {
		t.Error("a document past the job bound must be refused")
	}
	if spec, err := Parse([]byte(jobsDocument(MaxJobsPerFile, 1))); err != nil || len(spec.Jobs) != MaxJobsPerFile {
		t.Errorf("a document at the job bound must be read, got %d jobs, %v", len(spec.Jobs), err)
	}
}

// Positive: RunSteps lists the steps that run a script, jobs in ID order and steps in file
// order, each with its index among all steps of its job. Negative: a uses: step and a blank
// run: are left out.
func TestRunSteps_OrderAndIndex(t *testing.T) {
	spec, err := Parse([]byte("jobs:\n  zeta:\n    steps:\n      - run: echo z\n  alpha:\n    steps:\n" +
		"      - uses: actions/checkout@v7\n      - run: ''\n      - run: echo a\n"))
	if err != nil {
		t.Fatal(err)
	}
	runs, err := RunSteps(&spec)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(runs))
	for _, run := range runs {
		got = append(got, fmt.Sprintf("%s/%d=%s", run.JobID, run.Index, strings.TrimSpace(run.Step.Run)))
	}
	if strings.Join(got, " ") != "alpha/2=echo a zeta/0=echo z" {
		t.Errorf("run steps %v", got)
	}
}

// Boundary: a job at the step bound is read; one past it is refused rather than read in part.
func TestRunSteps_StepBound(t *testing.T) {
	for steps, refused := range map[int]bool{MaxStepsPerJob: false, MaxStepsPerJob + 1: true} {
		spec, err := Parse([]byte(jobsDocument(1, steps)))
		if err != nil {
			t.Fatal(err)
		}
		runs, err := RunSteps(&spec)
		if (err != nil) != refused || (!refused && len(runs) != steps) {
			t.Errorf("%d steps: %d runs, error %v, want refused %t", steps, len(runs), err, refused)
		}
	}
}

// Positive and negative: only a YAML document directly in .github/workflows is a workflow.
func TestIsWorkflowPath(t *testing.T) {
	for rel, want := range map[string]bool{
		".github/workflows/ci.yml": true, ".github/workflows/release.yaml": true,
		".github/workflows/nested/ci.yml": false, "sub/.github/workflows/ci.yml": false,
		".github/workflows/README.md": false, ".github/ci.yml": false, ".github/workflows/": false,
	} {
		if got := IsWorkflowPath(rel); got != want {
			t.Errorf("IsWorkflowPath(%q) = %t, want %t", rel, got, want)
		}
	}
}

// NeverRuns is true only for the literal false, bare or as an expression (positive), false for a
// condition that may hold, one that merely mentions false or an expression with blanks around it (negative), and
// tolerant of the spacing GitHub accepts around a bare condition and inside the expression (boundary).
func TestNeverRuns(t *testing.T) {
	for condition, want := range map[string]bool{
		"false":                        true,
		"${{ false }}":                 true,
		"  ${{false}}  ":               false, // a text with blanks around the expression
		"${{ false }} ":                false,
		"${{ false }}\t":               false,
		"${{\n  false\n}}":             true,
		"false\n":                      true, // a bare condition as a block scalar
		" false ":                      true,
		"":                             false,
		"true":                         false,
		"${{ github.ref == 'false' }}": false,
		"github.event_name == 'push'":  false,
		"${{ false }} && always()":     false,
		"${{ false":                    false,
		"${{ false }}\n":               false, // a block scalar: a text with a line break, which is not false
	} {
		if got := NeverRuns(condition); got != want {
			t.Errorf("NeverRuns(%q) = %t, want %t", condition, got, want)
		}
	}
}

// CanRun is false for a condition that is the same on every run and is not true (negative), true for one that reads a context or
// calls a function (positive), and true for an empty one and a text around an expression (boundary).
func TestCanRun(t *testing.T) {
	for condition, want := range map[string]bool{
		"false": false, "False": false, "FALSE": false, "${{ false }}": false, "${{ 'false' }}": false, "'false'": true, "false\n": false,
		"${{ '' }}": true, "${{ ' ' }}": true, "${{ ' False ' }}": false, "${{ '''''' }}": false, "${{ 'false' }} ": true, "${{ ('false') }}": true, // quotes off once
		"${{\n  False\n}}": false, "!true": false, "${{ !true }}": false, "0": false, "${{ 0 }}": false, "${{ null }}": false, "''": false,
		"(false)": false, "${{ (false) }}": false, "false && always()": false, "always() && (false)": false, "false || null": false,
		"!false": true, "1": true, "${{ 1 == 1 }}": true, "${{ 'github.ref' }}": true, "'it''s github.ref'": true, // a text that is not empty
		"": true, "true": true, "True": true, "${{ true }}": true, "(true) && always()": true, "always()": true, "github.ref == 'false'": true,
		"!cancelled()": true, "false || always()": true, "false && github.actor || always()": true, "needs.plan.outputs.go == 'true' && github.event_name != 'x && false'": true,
		"${{ false }} ": true, " ${{ false }}": true, "${{ false }} && false": true, "${{ false }}${{ false }}": true, // texts
	} {
		if got := CanRun(condition); got != want {
			t.Errorf("CanRun(%q) = %t, want %t", condition, got, want)
		}
		if NeverRuns(condition) && CanRun(condition) {
			t.Errorf("%q never runs and can run", condition)
		}
	}
}

// NeedIDs reads the two shapes of needs: in document order. Positive: one id and a list. Negative:
// an absent key, a mapping and blank or non-scalar entries need nothing. Boundary: a list at the
// job bound is read whole and one past it is cut at the bound.
func TestJob_NeedIDs(t *testing.T) {
	cases := []struct {
		name, needs string
		want        []string
	}{
		{"positive scalar", "needs: plan", []string{"plan"}},
		{"positive list", "needs: [plan, go]", []string{"plan", "go"}},
		{"negative absent", "name: Gate", nil},
		{"negative mapping", "needs: {plan: true}", nil},
		{"negative blank and nested entries", "needs: ['', [go], ' lint ']", []string{"lint"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := Parse([]byte("jobs:\n  gate:\n    " + tc.needs + "\n    runs-on: ubuntu-latest\n"))
			if err != nil {
				t.Fatal(err)
			}
			gate := spec.Jobs["gate"]
			if got := gate.NeedIDs(); fmt.Sprint(got) != fmt.Sprint(tc.want) {
				t.Fatalf("NeedIDs() = %q, want %q", got, tc.want)
			}
		})
	}
	ids := make([]string, MaxJobsPerFile+1)
	for i := range ids {
		ids[i] = fmt.Sprintf("job%03d", i)
	}
	for _, n := range []int{MaxJobsPerFile, MaxJobsPerFile + 1} {
		spec, err := Parse([]byte("jobs:\n  gate:\n    needs: [" + strings.Join(ids[:n], ", ") + "]\n"))
		if err != nil {
			t.Fatal(err)
		}
		gate := spec.Jobs["gate"]
		if got := gate.NeedIDs(); len(got) != MaxJobsPerFile || got[MaxJobsPerFile-1] != ids[MaxJobsPerFile-1] {
			t.Fatalf("a list of %d ids read %d, want the first %d", n, len(got), MaxJobsPerFile)
		}
	}
}

// Step continue-on-error decodes as written, a literal or an expression, and is empty when absent.
func TestParse_StepContinueOnError(t *testing.T) {
	spec, err := Parse([]byte("jobs:\n  gate:\n    steps:\n      - run: exit 1\n        continue-on-error: true\n" +
		"      - run: exit 1\n        continue-on-error: ${{ matrix.experimental }}\n      - run: exit 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	steps := spec.Jobs["gate"].Steps
	if steps[0].ContinueOnError != "true" || steps[1].ContinueOnError != "${{ matrix.experimental }}" || steps[2].ContinueOnError != "" {
		t.Fatalf("continue-on-error = %q, %q, %q", steps[0].ContinueOnError, steps[1].ContinueOnError, steps[2].ContinueOnError)
	}
}

const envScopes = `on: push
env:
  RUSTFLAGS: -D warnings
  CFLAGS: -O2
jobs:
  build:
    runs-on: ubuntu-latest
    env:
      CFLAGS: -Werror
    steps:
      - run: cargo build
        continue-on-error: true
        env:
          RUSTFLAGS: ""
      - run: cargo build
      - run: cargo build
        env: ${{ fromJSON(vars.BUILD_ENV) }}
      - run: cargo build
        env:
`

// EnvValue reads a variable from the innermost scope that declares it (positive), reports a
// variable no scope declares as unset (negative), and treats an env: that is one expression as
// unknown and an empty or null env: as declaring nothing (boundary). A step's continue-on-error
// is read as written.
func TestEnvValue(t *testing.T) {
	spec, err := Parse([]byte(envScopes))
	if err != nil {
		t.Fatal(err)
	}
	job := spec.Jobs["build"]
	cases := []struct {
		step           int
		name, value    string
		wantSet, known bool
	}{
		{0, "RUSTFLAGS", "", true, true},
		{1, "RUSTFLAGS", "-D warnings", true, true},
		{1, "CFLAGS", "-Werror", true, true},
		{1, "CARGO_ENCODED_RUSTFLAGS", "", false, true},
		{2, "RUSTFLAGS", "", false, false},
		{3, "RUSTFLAGS", "-D warnings", true, true},
	}
	for _, tc := range cases {
		value, set, known := EnvValue(tc.name, &job.Steps[tc.step].Env, &job.Env, &spec.Env)
		if value != tc.value || set != tc.wantSet || known != tc.known {
			t.Errorf("step %d EnvValue(%s) = %q, set %t, known %t; want %q, %t, %t",
				tc.step, tc.name, value, set, known, tc.value, tc.wantSet, tc.known)
		}
	}
	if _, set, known := EnvValue("RUSTFLAGS"); set || !known {
		t.Errorf("EnvValue with no scope = set %t, known %t; want unset and known", set, known)
	}
	if got := job.Steps[0].ContinueOnError; got != "true" {
		t.Errorf("step continue-on-error = %q, want true", got)
	}
}

// EnvNames lists each name the scopes declare once, innermost scope first (positive), reports an
// env: that is one expression as unknown (negative), and reads no scope as no names (boundary).
// A step's and the defaults' working-directory are read as written.
func TestEnvNames(t *testing.T) {
	spec, err := Parse([]byte(envScopes + "defaults:\n  run:\n    working-directory: crates/core\n"))
	if err != nil {
		t.Fatal(err)
	}
	job := spec.Jobs["build"]
	names, known := EnvNames(&job.Steps[0].Env, &job.Env, &spec.Env)
	if got := strings.Join(names, " "); got != "RUSTFLAGS CFLAGS" || !known {
		t.Errorf("EnvNames = %q, known %t; want RUSTFLAGS CFLAGS, known", got, known)
	}
	if _, known := EnvNames(&job.Steps[2].Env, &job.Env); known {
		t.Error("EnvNames over an expression env: is known; want unknown")
	}
	if names, known := EnvNames(&job.Steps[3].Env); len(names) != 0 || !known {
		t.Errorf("EnvNames of an empty env: = %q, known %t; want none, known", names, known)
	}
	if got := spec.Defaults.Run.WorkingDirectory; got != "crates/core" {
		t.Errorf("defaults.run.working-directory = %q, want crates/core", got)
	}
	step, err := Parse([]byte("on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - run: make\n        working-directory: sub\n"))
	if err != nil || step.Jobs["b"].Steps[0].WorkingDirectory != "sub" {
		t.Errorf("step working-directory = %+v, %v; want sub", step.Jobs["b"].Steps, err)
	}
}

// Job with decodes caller inputs passed to a reusable workflow.
func TestJob_With(t *testing.T) {
	doc := "on: pull_request\njobs:\n  call:\n    uses: ./.github/workflows/called.yml\n    with:\n      root: sub\n"
	spec, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if got := spec.Jobs["call"].With["root"]; got != "sub" {
		t.Fatalf("job with = %v, want sub", got)
	}
}

// Positive: literal integer timeout-minutes. Negative: missing. Boundary: expression value.
func TestJob_TimeoutMinutes(t *testing.T) {
	doc := "on: push\njobs:\n  a:\n    timeout-minutes: 60\n  b:\n    runs-on: ubuntu-latest\n  c:\n    timeout-minutes: ${{ inputs.timeout }}\n"
	spec, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if got := spec.Jobs["a"].TimeoutMinutes.Value; got != "60" {
		t.Errorf("job a timeout-minutes = %q, want 60", got)
	}
	if got := spec.Jobs["b"].TimeoutMinutes.Kind; got != 0 {
		t.Errorf("job b timeout-minutes kind = %v, want 0", got)
	}
	if got := spec.Jobs["c"].TimeoutMinutes.Value; got != "${{ inputs.timeout }}" {
		t.Errorf("job c timeout-minutes = %q, want expression", got)
	}
}

// The step bound retains literal, absent and expression values just like the job bound.
func TestStep_TimeoutMinutes(t *testing.T) {
	doc := "jobs:\n  a:\n    steps:\n      - timeout-minutes: 40\n      - run: true\n      - timeout-minutes: ${{ inputs.timeout }}\n"
	spec, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	steps := spec.Jobs["a"].Steps
	if steps[0].TimeoutMinutes.Value != "40" || steps[1].TimeoutMinutes.Kind != 0 || steps[2].TimeoutMinutes.Value != "${{ inputs.timeout }}" {
		t.Fatalf("step timeout-minutes values not preserved: %+v", steps)
	}
}

// TestOptionalCallSecret reads a secret as optional only when the workflow is called alone and declares it so.
func TestOptionalCallSecret(t *testing.T) {
	const declared = "on:\n  workflow_call:\n    secrets:\n      KEY:\n        required: "
	cases := []struct {
		name, doc string
		want      bool
	}{
		{"declared optional", declared + "false\n", true},
		{"required", declared + "true\n", false},
		{"text instead of a boolean", declared + "'false'\n", false},
		{"a word YAML 1.1 reads as false", declared + "no\n", false},
		{"nothing stated", "on:\n  workflow_call:\n    secrets:\n      KEY:\n", false},
		{"another secret", strings.Replace(declared, "KEY", "OTHER", 1) + "false\n", false},
		{"no secrets", "on:\n  workflow_call:\n", false},
		{"called and pushed", declared + "false\n  push:\n", false},
		{"trigger as text", "on: workflow_call\n", false},
		{"no trigger", "jobs: {}\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := Parse([]byte(tc.doc + "jobs: {}\n"))
			if strings.HasPrefix(tc.doc, "jobs") {
				spec, err = Parse([]byte(tc.doc))
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := spec.OptionalCallSecret("KEY"); got != tc.want {
				t.Errorf("OptionalCallSecret(KEY) = %v; want %v", got, tc.want)
			}
		})
	}
}
