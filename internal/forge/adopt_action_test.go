package forge

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/gomanifest"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

const (
	// The composite action adopters are told to call (docs/adoption.md). Its steps run on a
	// runner with the caller's inputs in hand, so they are asserted here, not left to review.
	adoptActionPath  = ".github/actions/praetor-adopt/action.yml"
	adoptRunStepID   = "run-praetor"
	adoptBuildStepID = "build-standardsctl"
	adoptModule      = "github.com/cordanaLLM/praetor"
	// adoptLockSourceVariable carries the build step's source_root output, the praetor checkout
	// the binary was built from, into the run step, which passes it to a forced adoption.
	adoptLockSourceVariable = "PRAETOR_LOCK_SOURCE"
	// adoptLockSourceFixture is the source_root a runner's build step publishes: three levels
	// above the action inside the praetor checkout GitHub resolved the caller's ref to.
	adoptLockSourceFixture = "/runner/_actions/cordanaLLM/praetor/v1/.github/actions/praetor-adopt/../../.."
	maxOutputLines         = 4096
	adoptStepTimeout       = 2 * time.Minute
)

// adoptStubSource stands in for the executables the steps call: it records the argument vector it
// was handed, so a test asserts what the script passed rather than what the script looks like,
// prints a line the report output must carry (or PRAETOR_STUB_STDOUT verbatim when the test sets
// it, which is how a stub gh answers an API query), and exits with a code the test chooses. Each name
// listed in PRAETOR_STUB_ENV is recorded after the arguments as NAME=value, so a caller can assert
// on the environment a step exported as well as on its argv.
const adoptStubSource = `package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

func main() {
	log, err := os.OpenFile(os.Getenv("PRAETOR_STUB_LOG"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Fprintln(os.Stderr, "stub:", err)
		os.Exit(70)
	}
	fields := os.Args[1:]
	for _, name := range strings.Split(os.Getenv("PRAETOR_STUB_ENV"), ",") {
		if name != "" {
			fields = append(fields, name+"="+os.Getenv(name))
		}
	}
	if _, err := fmt.Fprintln(log, strings.Join(fields, "\t")); err != nil {
		fmt.Fprintln(os.Stderr, "stub:", err)
		os.Exit(70)
	}
	if err := log.Close(); err != nil {
		fmt.Fprintln(os.Stderr, "stub:", err)
		os.Exit(70)
	}
	if out, set := os.LookupEnv("PRAETOR_STUB_STDOUT"); set {
		fmt.Println(out)
	} else {
		fmt.Println("standardsctl-stub:", strings.Join(os.Args[1:], " "))
	}
	code, err := strconv.Atoi(os.Getenv("PRAETOR_STUB_EXIT"))
	if err != nil {
		code = 0
	}
	os.Exit(code)
}
`

// compositeAction is the subset of an action definition these tests decide on.
type compositeAction struct {
	Inputs map[string]struct {
		Default string `yaml:"default"`
	} `yaml:"inputs"`
	Outputs map[string]struct {
		Value string `yaml:"value"`
	} `yaml:"outputs"`
	Runs struct {
		Using string          `yaml:"using"`
		Steps []compositeStep `yaml:"steps"`
	} `yaml:"runs"`
}

// compositeStep is one step of a composite action.
type compositeStep struct {
	Name string            `yaml:"name"`
	ID   string            `yaml:"id"`
	Uses string            `yaml:"uses"`
	With map[string]string `yaml:"with"`
	Env  map[string]string `yaml:"env"`
	Run  string            `yaml:"run"`
}

// loadAdoptAction parses this repository's own praetor-adopt action.
func loadAdoptAction(t *testing.T) compositeAction {
	t.Helper()
	path := filepath.Join(engineRoot, filepath.FromSlash(adoptActionPath))
	data, err := os.ReadFile(path) //nolint:gosec // a fixed path inside the repository under test
	if err != nil {
		t.Fatalf("read praetor-adopt action: %v", err)
	}
	var action compositeAction
	if err := yaml.Unmarshal(data, &action); err != nil {
		t.Fatalf("parse praetor-adopt action: %v", err)
	}
	if action.Runs.Using != "composite" || len(action.Runs.Steps) == 0 {
		t.Fatalf("praetor-adopt is not a composite action with steps: %+v", action.Runs)
	}
	return action
}

// adoptStep returns the step carrying the given id.
func adoptStep(t *testing.T, action compositeAction, id string) compositeStep {
	t.Helper()
	for i := 0; i < len(action.Runs.Steps) && i < maxJobsPerFile; i++ {
		if action.Runs.Steps[i].ID == id {
			return action.Runs.Steps[i]
		}
	}
	t.Fatalf("praetor-adopt has no step with id %q", id)
	return compositeStep{}
}

// TestPraetorAdoptAction_Negative_NoRunBodyCarriesAnExpression is the regression guard for the
// injection itself. GitHub substitutes an expression into the script text before bash parses it,
// so an input reaching a run body is executed rather than passed. No body may contain one.
func TestPraetorAdoptAction_Negative_NoRunBodyCarriesAnExpression(t *testing.T) {
	action := loadAdoptAction(t)
	for i := 0; i < len(action.Runs.Steps) && i < maxJobsPerFile; i++ {
		step := action.Runs.Steps[i]
		if step.Run == "" {
			continue
		}
		if strings.Contains(step.Run, "${{") {
			t.Errorf("step %q interpolates an expression into its shell body:\n%s", step.Name, step.Run)
		}
	}
}

// TestPraetorAdoptAction_Positive_EveryRuntimeInputArrivesThroughEnv pairs the guard above: the
// values still have to reach the script, and env is the only route left.
func TestPraetorAdoptAction_Positive_EveryRuntimeInputArrivesThroughEnv(t *testing.T) {
	run := adoptStep(t, loadAdoptAction(t), adoptRunStepID)
	for _, name := range []string{"path", "mode", "dry-run", "force", "record-baseline"} {
		variable := envVariableFor(run.Env, "${{ inputs."+name+" }}")
		if variable == "" {
			t.Errorf("input %q reaches no environment variable of the run step: %v", name, run.Env)
			continue
		}
		if !strings.Contains(run.Run, variable) {
			t.Errorf("environment variable %q is declared but never read by the run step", variable)
		}
	}
	if envVariableFor(run.Env, "${{ steps."+adoptBuildStepID+".outputs.binary }}") == "" {
		t.Errorf("the run step does not take its binary from the build step: %v", run.Env)
	}
	if envVariableFor(run.Env, "${{ steps."+adoptBuildStepID+".outputs.source_root }}") != adoptLockSourceVariable {
		t.Errorf("the run step does not take its lock source from the build step as %s: %v", adoptLockSourceVariable, run.Env)
	}
}

// TestPraetorAdoptAction_Positive_DeclaredOutputNamesAStepThatWritesIt closes the second defect
// statically: outputs.report pointed at a step output nothing produced.
func TestPraetorAdoptAction_Positive_DeclaredOutputNamesAStepThatWritesIt(t *testing.T) {
	action := loadAdoptAction(t)
	declared, ok := action.Outputs["report"]
	if !ok {
		t.Fatal("praetor-adopt no longer declares a report output")
	}
	if declared.Value != "${{ steps."+adoptRunStepID+".outputs.report }}" {
		t.Fatalf("report output reads an unexpected step: %q", declared.Value)
	}
	body := adoptStep(t, action, adoptRunStepID).Run
	if !strings.Contains(body, `"$GITHUB_OUTPUT"`) || !strings.Contains(body, "report<<") {
		t.Errorf("the run step never writes a report to GITHUB_OUTPUT:\n%s", body)
	}
	if !strings.Contains(adoptStep(t, action, adoptBuildStepID).Run, "binary=") {
		t.Error("the build step never writes the binary output the run step consumes")
	}
	// adopt.yml's debt ratchet runs the binary the action built, through this output, rather
	// than compiling a second standardsctl of its own.
	binary, ok := action.Outputs["binary"]
	if !ok || binary.Value != "${{ steps."+adoptBuildStepID+".outputs.binary }}" {
		t.Errorf("the binary output does not read the build step's binary: %+v (declared %v)", binary, ok)
	}
}

// envVariableFor returns the name of the variable in a step's env block that carries
// expression, or "". Action steps and workflow steps (adopt_workflow_test.go) both pass their
// env block here.
func envVariableFor(env map[string]string, expression string) string {
	for key := range env {
		if env[key] == expression {
			return key
		}
	}
	return ""
}

// stepOutcome is what one execution of a step produced.
type stepOutcome struct {
	exitCode    int
	outputs     map[string]string
	invocations [][]string
	workDir     string
	runnerTemp  string
	combined    string
	summary     string
}

// adoptShell resolves the interpreter the action declares, or skips with the reason.
func adoptShell(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the action declares shell: bash; a Windows host has no bash to execute the body with")
	}
	shell, err := exec.LookPath("bash")
	if err != nil {
		t.Skipf("bash is not available to execute the action's shell body: %v", err)
	}
	return shell
}

// executeAdoptBody runs one step's own shell body with a stub for the executable it calls, a
// private GITHUB_OUTPUT and the extra environment the caller supplies, so every assertion is about
// the shipped script rather than about a copy of it.
func executeAdoptBody(t *testing.T, stepID, stub string, extra func(binDir, temp string) []string) stepOutcome {
	t.Helper()
	return executeShellBody(t, adoptStep(t, loadAdoptAction(t), stepID).Run, stub, extra)
}

// executeShellBody runs a shell body read out of a shipped action or workflow file the way
// executeAdoptBody describes. It is the one runner for both, so a workflow step's script is
// exercised under exactly the stub, PATH and GITHUB_OUTPUT the action's steps are.
func executeShellBody(t *testing.T, body, stub string, extra func(binDir, temp string) []string) stepOutcome {
	t.Helper()
	shell := adoptShell(t)
	work, binDir, temp := t.TempDir(), t.TempDir(), t.TempDir()
	log := filepath.Join(t.TempDir(), "calls.log")
	outputFile := filepath.Join(t.TempDir(), "github_output")
	summaryFile := filepath.Join(t.TempDir(), "github_step_summary")
	testsupport.BuildExecutable(t, binDir, stub, adoptStubSource)
	env := []string{
		"PATH=" + binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + t.TempDir(), "RUNNER_TEMP=" + temp,
		"GITHUB_OUTPUT=" + outputFile, "PRAETOR_STUB_LOG=" + log,
		"GITHUB_STEP_SUMMARY=" + summaryFile,
	}
	ctx, cancel := context.WithTimeout(t.Context(), adoptStepTimeout)
	defer cancel()
	cmdEnv := append(env, extra(binDir, temp)...)
	cmdCtx, err := util.WithCommandEnvironment(ctx, cmdEnv)
	if err != nil {
		t.Fatal(err)
	}
	res, runErr := util.RunCommandBytes(cmdCtx, work, shell, util.MaxCommandOutputBytes, "-c", body)
	combined := append(res.Stdout, res.Stderr...)
	return stepOutcome{
		exitCode: exitCodeOf(t, runErr), outputs: parseStepOutputs(t, outputFile),
		invocations: readInvocations(t, log), workDir: work, runnerTemp: temp,
		combined: string(combined), summary: readOptionalFile(t, summaryFile),
	}
}

// readOptionalFile returns the contents of a file a step may or may not have written.
func readOptionalFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // the path is this test's own temporary file
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		t.Fatalf("read %s: %v", filepath.Base(path), err)
	}
	return string(data)
}

// runAdoptStep executes the run step's own shell body with the supplied input values.
func runAdoptStep(t *testing.T, values map[string]string) stepOutcome {
	t.Helper()
	return executeAdoptBody(t, adoptRunStepID, "standardsctl",
		func(binDir, _ string) []string { return adoptStepEnv(t, values, binDir) })
}

// actionSource is where GitHub loaded the action from: the repository and the ref the caller's
// `uses:` named. It is the github context a step's env block can bind, as github.action_repository
// and github.action_ref.
type actionSource struct {
	repository string
	ref        string
}

// runAdoptBuildStep executes the build step's own shell body with the action checked out at
// actionPath, loaded from source, and whatever else the runner would export. An empty actionPath
// stands for a runner that exported no GITHUB_ACTION_PATH at all.
func runAdoptBuildStep(t *testing.T, actionPath string, source actionSource, runner ...string) stepOutcome {
	t.Helper()
	bound := buildStepContextEnv(t, source)
	return executeAdoptBody(t, adoptBuildStepID, "go", func(_, _ string) []string {
		env := append([]string{"PRAETOR_STUB_ENV=GOBIN", "PRAETOR_STUB_EXIT=0"}, bound...)
		if actionPath != "" {
			env = append(env, "GITHUB_ACTION_PATH="+actionPath)
		}
		return append(env, runner...)
	})
}

// buildStepContextEnv resolves the build step's env block the way GitHub would for an action loaded
// from source, with every input at the default action.yml declares, so the tests hand the step
// exactly what it asked the runner for. A test overrides an input by passing NAME=value through
// runAdoptBuildStep's runner list, which exec applies after these (the last value of a key wins).
func buildStepContextEnv(t *testing.T, source actionSource) []string {
	t.Helper()
	action := loadAdoptAction(t)
	contextValues := map[string]string{
		"${{ github.action_repository }}": source.repository,
		"${{ github.action_ref }}":        source.ref,
	}
	for name := range action.Inputs {
		contextValues["${{ inputs."+name+" }}"] = action.Inputs[name].Default
	}
	step := adoptStep(t, action, adoptBuildStepID)
	env := make([]string, 0, len(step.Env))
	for key := range step.Env {
		value, modelled := contextValues[step.Env[key]]
		if !modelled {
			t.Fatalf("the build step binds %s=%s, which these tests do not model", key, step.Env[key])
		}
		env = append(env, key+"="+value)
	}
	return env
}

// adoptStepEnv builds the environment GitHub would hand the run step, defaulting every input the
// caller did not override to the default the action file itself declares.
func adoptStepEnv(t *testing.T, values map[string]string, binDir string) []string {
	t.Helper()
	declared := adoptRunDefaults(t)
	declared["PRAETOR_BIN"] = filepath.Join(binDir, testsupport.ExecutableName("standardsctl"))
	declared[adoptLockSourceVariable] = adoptLockSourceFixture
	declared["PRAETOR_STUB_EXIT"] = "0"
	for key := range values {
		if _, ok := declared[key]; !ok {
			t.Fatalf("test sets %q, which the action does not declare", key)
		}
		declared[key] = values[key]
	}
	env := make([]string, 0, len(declared))
	for key := range declared {
		env = append(env, key+"="+declared[key])
	}
	return env
}

// adoptRunDefaults reads the run step's env block and pairs every variable it maps from an input
// with that input's declared default, so a default changed in action.yml changes what these tests
// assert instead of being re-certified by a copy of it kept here.
func adoptRunDefaults(t *testing.T) map[string]string {
	t.Helper()
	action := loadAdoptAction(t)
	run := adoptStep(t, action, adoptRunStepID)
	defaults := make(map[string]string, len(run.Env))
	for key := range run.Env {
		name, mapped := strings.CutPrefix(run.Env[key], "${{ inputs.")
		if !mapped {
			continue
		}
		name = strings.TrimSuffix(name, " }}")
		input, declared := action.Inputs[name]
		if !declared {
			t.Fatalf("the run step maps input %q, which the action does not declare", name)
		}
		defaults[key] = input.Default
	}
	if len(defaults) == 0 {
		t.Fatal("the run step maps no input into its environment")
	}
	return defaults
}

// exitCodeOf maps a command error onto the exit code the step reported.
func exitCodeOf(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("run step could not be executed: %v", err)
	}
	return exit.ExitCode()
}

// parseStepOutputs reads a GITHUB_OUTPUT file, including the multiline heredoc form.
func parseStepOutputs(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // the path is this test's own temporary file
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]string{}
		}
		t.Fatalf("read GITHUB_OUTPUT: %v", err)
	}
	if len(data) == 0 {
		return map[string]string{}
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) > maxOutputLines {
		t.Fatalf("GITHUB_OUTPUT carries %d lines, beyond the %d this test reads", len(lines), maxOutputLines)
	}
	return collectOutputs(lines)
}

// collectOutputs folds GITHUB_OUTPUT lines into name/value pairs.
func collectOutputs(lines []string) map[string]string {
	outputs := make(map[string]string, len(lines))
	for i := 0; i < len(lines); i++ {
		name, delimiter, heredoc := strings.Cut(lines[i], "<<")
		if !heredoc {
			if key, value, ok := strings.Cut(lines[i], "="); ok {
				outputs[key] = value
			}
			continue
		}
		body := make([]string, 0, len(lines))
		for i+1 < len(lines) && lines[i+1] != delimiter {
			i++
			body = append(body, lines[i])
		}
		i++
		outputs[name] = strings.Join(body, "\n")
	}
	return outputs
}

// readInvocations returns one argument vector per call the stub recorded.
func readInvocations(t *testing.T, path string) [][]string {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // the path is this test's own temporary file
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read stub log: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	calls := make([][]string, 0, len(lines))
	for i := 0; i < len(lines) && i < maxOutputLines; i++ {
		if lines[i] != "" {
			calls = append(calls, strings.Split(lines[i], "\t"))
		}
	}
	return calls
}

// TestPraetorAdoptAction_Positive_AdoptRunWritesANonEmptyReport is the case the declared output
// promised and never delivered. The argv it expects is the one the action's own declared defaults
// produce, so a default edited in action.yml fails here rather than being certified unchanged.
func TestPraetorAdoptAction_Positive_AdoptRunWritesANonEmptyReport(t *testing.T) {
	got := runAdoptStep(t, nil)
	if got.exitCode != 0 {
		t.Fatalf("a successful run exited %d:\n%s", got.exitCode, got.combined)
	}
	want := [][]string{
		{"adopt", "--path=.", "--dry-run=false", "--force=false", "--record-baseline=true"},
		{"compile-context", "--verify", "--source=./AGENTS.md", "--target-dir=."},
	}
	if !equalInvocations(got.invocations, want) {
		t.Errorf("run step called %v, want %v", got.invocations, want)
	}
	report := got.outputs["report"]
	if report == "" {
		t.Fatalf("report output is empty; GITHUB_OUTPUT held %v", got.outputs)
	}
	if !strings.Contains(report, "standardsctl-stub: adopt --path=.") {
		t.Errorf("report output does not carry the run's own output:\n%s", report)
	}
	if !strings.Contains(got.summary, "standardsctl-stub: adopt --path=.") {
		t.Errorf("the job summary did not receive the report: %q", got.summary)
	}
}

// TestPraetorAdoptAction_Negative_BooleanOptOutsReachTheCommand pins the opt-out half of every
// boolean input. dogfood's --dry-run (cmd/standardsctl/dogfood.go) and adopt's --record-baseline
// (cmd/standardsctl/adopt.go) default to true inside standardsctl, so a flag merely left off the
// argv is an opt-in: each value has to be passed explicitly to mean anything.
func TestPraetorAdoptAction_Negative_BooleanOptOutsReachTheCommand(t *testing.T) {
	cases := map[string]struct {
		values map[string]string
		want   []string
	}{
		"dogfood dry-run off": {
			values: map[string]string{"PRAETOR_MODE": "dogfood", "PRAETOR_DRY_RUN": "false"},
			want:   []string{"dogfood", "--path=.", "--dry-run=false"},
		},
		"record-baseline off": {
			values: map[string]string{"PRAETOR_RECORD_BASELINE": "false"},
			want:   []string{"adopt", "--path=.", "--dry-run=false", "--force=false", "--record-baseline=false"},
		},
		"force on": {
			values: map[string]string{"PRAETOR_FORCE": "true"},
			want: []string{
				"adopt", "--path=.", "--dry-run=false", "--force=true", "--record-baseline=true",
				"--lock-source-root=" + adoptLockSourceFixture,
			},
		},
	}
	for name := range cases {
		t.Run(name, func(t *testing.T) {
			got := runAdoptStep(t, cases[name].values)
			if got.exitCode != 0 {
				t.Fatalf("run step exited %d:\n%s", got.exitCode, got.combined)
			}
			if !equalInvocations(got.invocations[:min(len(got.invocations), 1)], [][]string{cases[name].want}) {
				t.Errorf("run step called %v, want %v first", got.invocations, cases[name].want)
			}
		})
	}
}

// TestPraetorAdoptAction_Negative_RejectedInputsRunNothingButStillReport covers every value the
// step refuses. An unrecognised mode used to fall through to the mutating adopt branch, so a
// caller's typo wrote .standards.yaml into a repository that asked for a read-only benchmark.
func TestPraetorAdoptAction_Negative_RejectedInputsRunNothingButStillReport(t *testing.T) {
	cases := map[string]struct {
		values  map[string]string
		message string
	}{
		"unknown mode":      {map[string]string{"PRAETOR_MODE": "Dogfood"}, "takes adopt or dogfood"},
		"non-boolean force": {map[string]string{"PRAETOR_FORCE": "yes"}, "'force' input takes true or false"},
		"empty path":        {map[string]string{"PRAETOR_PATH": ""}, "must not be empty"},
	}
	for name := range cases {
		t.Run(name, func(t *testing.T) {
			got := runAdoptStep(t, cases[name].values)
			if got.exitCode == 0 {
				t.Fatalf("the step accepted the input:\n%s", got.combined)
			}
			if len(got.invocations) != 0 {
				t.Errorf("a rejected input still ran %v", got.invocations)
			}
			if !strings.Contains(got.combined, cases[name].message) {
				t.Errorf("the failure does not name the input:\n%s", got.combined)
			}
			if !strings.Contains(got.outputs["report"], cases[name].message) {
				t.Errorf("the report output lost the rejection: %q", got.outputs["report"])
			}
			if !strings.Contains(got.summary, cases[name].message) {
				t.Errorf("the job summary lost the rejection: %q", got.summary)
			}
		})
	}
}

// TestPraetorAdoptAction_Negative_FailingRunStillPublishesItsReport keeps the report from being
// lost exactly when a consumer needs it, and keeps the failure visible.
func TestPraetorAdoptAction_Negative_FailingRunStillPublishesItsReport(t *testing.T) {
	got := runAdoptStep(t, map[string]string{"PRAETOR_STUB_EXIT": "3"})
	if got.exitCode != 3 {
		t.Fatalf("the step hid the command's exit status: got %d, want 3\n%s", got.exitCode, got.combined)
	}
	if len(got.invocations) != 1 {
		t.Errorf("a failed adopt must not be followed by compile-context: %v", got.invocations)
	}
	if !strings.Contains(got.outputs["report"], "standardsctl-stub: adopt") {
		t.Errorf("report output lost the failing run: %q", got.outputs["report"])
	}
	// docs/adoption.md tells a reader to recover the report of a failed run from the job summary,
	// because whether the declared output still reaches the caller is undocumented. That recovery
	// path is asserted here rather than left to review.
	if !strings.Contains(got.summary, "standardsctl-stub: adopt") {
		t.Errorf("the job summary lost the failing run: %q", got.summary)
	}
}

// TestPraetorAdoptAction_Boundary_PendingBaselineReachesReportAndSummary: an adoption that keeps a
// baseline its rescan rejects exits 0 and closes with three lines in place of the success line
// (TestAdoptRejectedKeptBaseline_3D in cmd/standardsctl pins the command printing them). The
// action shows that verdict and no other: every closing line reaches the report output and the
// job summary unchanged, and the step keeps the command's exit status.
func TestPraetorAdoptAction_Boundary_PendingBaselineReachesReportAndSummary(t *testing.T) {
	closing := []string{
		"Repository onboarded: example/adopted; not ready yet: Debt Baseline. See the warnings above.",
		"  Debt Baseline: Baseline kept, not re-recorded; HISS-13 ratchet rejects: 1 active infractions against 0 recorded, 1 not in the baseline",
		"  Resolve: fix the findings, or accept them deliberately with 'praetorctl adopt --rerecord-baseline --allow-increase --reason=<why>'",
	}
	got := executeAdoptBody(t, adoptRunStepID, "standardsctl", func(binDir, _ string) []string {
		return append(adoptStepEnv(t, nil, binDir), "PRAETOR_STUB_STDOUT="+strings.Join(closing, "\n"))
	})
	if got.exitCode != 0 {
		t.Fatalf("a run with a pending baseline exited %d, want the command's 0:\n%s", got.exitCode, got.combined)
	}
	for _, line := range closing {
		if !strings.Contains(got.outputs["report"], line) {
			t.Errorf("report output lost %q:\n%s", line, got.outputs["report"])
		}
		if !strings.Contains(got.summary, line) {
			t.Errorf("the job summary lost %q:\n%s", line, got.summary)
		}
	}
	if strings.Contains(got.outputs["report"], "successfully onboarded") {
		t.Errorf("the action added a success line of its own:\n%s", got.outputs["report"])
	}
}

// TestPraetorAdoptAction_Negative_ShellMetacharactersInPathStayOneArgument is the defect's own
// payload: a path that used to become script text now reaches the binary as data.
func TestPraetorAdoptAction_Negative_ShellMetacharactersInPathStayOneArgument(t *testing.T) {
	payload := `.";touch pwned;echo "`
	got := runAdoptStep(t, map[string]string{"PRAETOR_PATH": payload})
	if got.exitCode != 0 {
		t.Fatalf("run step exited %d:\n%s", got.exitCode, got.combined)
	}
	want := [][]string{
		{"adopt", "--path=" + payload, "--dry-run=false", "--force=false", "--record-baseline=true"},
		{"compile-context", "--verify", "--source=" + payload + "/AGENTS.md", "--target-dir=" + payload},
	}
	if !equalInvocations(got.invocations, want) {
		t.Errorf("run step called %v, want %v", got.invocations, want)
	}
	if _, err := os.Stat(filepath.Join(got.workDir, "pwned")); err == nil {
		t.Fatal("the path input ran a command of its own")
	}
}

// TestPraetorAdoptAction_Boundary_EmptyBinaryIsRefused covers the one value the build step cannot
// supply. Resolving `standardsctl` from PATH instead would run whatever a previous job left on a
// self-hosted runner -- a praetor unrelated to the ref the caller pinned, which is the defect the
// build step exists to close -- so the step has to fail closed and say so.
func TestPraetorAdoptAction_Boundary_EmptyBinaryIsRefused(t *testing.T) {
	got := runAdoptStep(t, map[string]string{"PRAETOR_BIN": ""})
	if got.exitCode == 0 {
		t.Fatalf("the step ran an unpinned binary:\n%s", got.combined)
	}
	if len(got.invocations) != 0 {
		t.Errorf("the step still ran a command from PATH: %v", got.invocations)
	}
	if !strings.Contains(got.outputs["report"], "refusing to resolve one from PATH") {
		t.Errorf("the report output does not say why nothing ran: %q", got.outputs["report"])
	}
}

// TestPraetorAdoptAction_Boundary_DryRunSkipsCompileContext covers the two runs that end at the
// command itself. dogfood has no follow-up; an adopt dry run writes nothing, so the verify would
// check a tree it did not touch, and on a repository not yet adopted it fails reading an
// AGENTS.md that only a real adopt writes.
func TestPraetorAdoptAction_Boundary_DryRunSkipsCompileContext(t *testing.T) {
	cases := map[string]struct {
		mode string
		want []string
	}{
		"dogfood dry run": {"dogfood", []string{"dogfood", "--path=repo", "--dry-run=true"}},
		"adopt dry run":   {"adopt", []string{"adopt", "--path=repo", "--dry-run=true", "--force=false", "--record-baseline=true"}},
	}
	for name := range cases {
		t.Run(name, func(t *testing.T) {
			got := runAdoptStep(t, map[string]string{
				"PRAETOR_MODE": cases[name].mode, "PRAETOR_DRY_RUN": "true", "PRAETOR_PATH": "repo",
			})
			if got.exitCode != 0 {
				t.Fatalf("run step exited %d:\n%s", got.exitCode, got.combined)
			}
			if want := [][]string{cases[name].want}; !equalInvocations(got.invocations, want) {
				t.Errorf("run step called %v, want %v", got.invocations, want)
			}
			if got.outputs["report"] == "" {
				t.Errorf("%s wrote no report output", name)
			}
		})
	}
}

// TestPraetorAdoptAction_ForcedRunCarriesTheLockSource (#502): --force rebuilds .standards.lock, and
// the rebuild needs a lock source, so a forced adopt run without one always stopped at the lock
// step, praetor's own adopt.yml included. Positive: a forced run passes the checkout the build step
// compiled as --lock-source-root and still verifies the context after it. Negative: a forced run
// with no checkout to pass is refused before anything runs, with the reason in the report.
// Boundary: a checkout path carrying spaces and shell metacharacters stays one argument, and
// dogfood, which takes no --force, gets no lock source either.
func TestPraetorAdoptAction_ForcedRunCarriesTheLockSource(t *testing.T) {
	forced := map[string]string{"PRAETOR_FORCE": "true", "PRAETOR_PATH": "repo"}
	t.Run("positive: forced adopt", func(t *testing.T) {
		got := runAdoptStep(t, forced)
		want := [][]string{
			{"adopt", "--path=repo", "--dry-run=false", "--force=true", "--record-baseline=true", "--lock-source-root=" + adoptLockSourceFixture},
			{"compile-context", "--verify", "--source=repo/AGENTS.md", "--target-dir=repo"},
		}
		if got.exitCode != 0 || !equalInvocations(got.invocations, want) {
			t.Fatalf("forced run exited %d calling %v, want %v:\n%s", got.exitCode, got.invocations, want, got.combined)
		}
	})
	t.Run("negative: no checkout to pass", func(t *testing.T) {
		got := runAdoptStep(t, map[string]string{"PRAETOR_FORCE": "true", adoptLockSourceVariable: ""})
		if got.exitCode == 0 || len(got.invocations) != 0 {
			t.Fatalf("a forced run without a lock source exited %d calling %v", got.exitCode, got.invocations)
		}
		if !strings.Contains(got.outputs["report"], "--force needs a lock source") {
			t.Errorf("the report does not say why nothing ran: %q", got.outputs["report"])
		}
	})
	t.Run("boundary: metacharacters stay one argument", func(t *testing.T) {
		source := `/runner/a b/";touch pwned;echo "`
		got := runAdoptStep(t, map[string]string{"PRAETOR_FORCE": "true", adoptLockSourceVariable: source})
		if got.exitCode != 0 || len(got.invocations) == 0 || got.invocations[0][len(got.invocations[0])-1] != "--lock-source-root="+source {
			t.Fatalf("forced run exited %d calling %v", got.exitCode, got.invocations)
		}
		if _, err := os.Stat(filepath.Join(got.workDir, "pwned")); err == nil {
			t.Fatal("the lock source ran a command of its own")
		}
	})
	t.Run("boundary: dogfood takes no lock source", func(t *testing.T) {
		got := runAdoptStep(t, map[string]string{"PRAETOR_FORCE": "true", "PRAETOR_MODE": "dogfood"})
		want := [][]string{{"dogfood", "--path=.", "--dry-run=false"}}
		if got.exitCode != 0 || !equalInvocations(got.invocations, want) {
			t.Fatalf("dogfood exited %d calling %v, want %v", got.exitCode, got.invocations, want)
		}
	})
}

// adoptCheckoutFixture writes the directory layout GitHub creates for this action and returns the
// action's own path inside it together with the checkout root. module is the path the go.mod above
// the action declares; "" writes no module at all, which is the copy of the action vendored outside
// a praetor checkout. A module path other than praetor's is the local-`uses:` layout, where the
// directory above the action is the adopter's own workspace rather than this repository.
func adoptCheckoutFixture(t *testing.T, module string) (actionPath, root string) {
	t.Helper()
	root = t.TempDir()
	actionPath = filepath.Join(root, ".github", "actions", "praetor-adopt")
	if err := os.MkdirAll(actionPath, 0o750); err != nil {
		t.Fatalf("create action directory: %v", err)
	}
	if module == "" {
		return actionPath, root
	}
	if err := os.MkdirAll(filepath.Join(root, "cmd", "standardsctl"), 0o750); err != nil {
		t.Fatalf("create command directory: %v", err)
	}
	contents := []byte("module " + module + "\n\ngo 1.27\n")
	if err := os.WriteFile(filepath.Join(root, "go.mod"), contents, 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	return actionPath, root
}

// TestPraetorAdoptBuild_Positive_BuildsTheCheckoutTheCallerPinned is the pin itself: the binary is
// built from the praetor checkout the action was resolved from, so praetor-adopt@<ref> runs the
// standardsctl of that ref rather than whatever the module proxy currently calls latest. `latest`
// is included because this repository publishes a moving tag of that name, and a go install of
// @latest would resolve the proxy's newest release instead of the commit the tag points at.
func TestPraetorAdoptBuild_Positive_BuildsTheCheckoutTheCallerPinned(t *testing.T) {
	for _, ref := range []string{"v1.2.3", "latest"} {
		t.Run(ref, func(t *testing.T) {
			actionPath, root := adoptCheckoutFixture(t, adoptModule)
			got := runAdoptBuildStep(t, actionPath, actionSource{repository: "cordanaLLM/praetor", ref: ref})
			if got.exitCode != 0 {
				t.Fatalf("build step exited %d:\n%s", got.exitCode, got.combined)
			}
			if len(got.invocations) != 1 || len(got.invocations[0]) != 7 {
				t.Fatalf("build step ran go %v, want one build call", got.invocations)
			}
			binary := filepath.Join(got.runnerTemp, "standardsctl")
			call := got.invocations[0]
			call[2] = filepath.Clean(call[2])
			want := []string{"build", "-C", root, "-o", binary, "./cmd/standardsctl", "GOBIN="}
			if !equalInvocations([][]string{call}, [][]string{want}) {
				t.Errorf("build step ran go %v, want %v", call, want)
			}
			if got.outputs["binary"] != binary {
				t.Errorf("binary output is %q, want %q", got.outputs["binary"], binary)
			}
			// A forced adoption rebuilds the lock from this same checkout (run step).
			if source := got.outputs["source_root"]; filepath.Clean(source) != root {
				t.Errorf("source_root output is %q, want the checkout %q", source, root)
			}
		})
	}
}

// TestPraetorAdoptBuild_Negative_ActionOutsideAPraetorCheckoutBuildsNothing covers every layout in
// which the directory three levels above the action is not praetor: a local
// `uses: ./.github/actions/praetor-adopt` in an adopter repository, a copy of the action kept in
// another repository, and a go.mod that names praetor without the command it would build. The ref
// GitHub resolved such a copy at names a commit of that other repository, so installing praetor at
// it would run a moving branch tip (`main`), the newest v1.x.x tag (`v1`) or the proxy's newest
// release (`latest`) -- never a praetor the caller pinned. The step has to refuse and say how to
// reference the action instead.
func TestPraetorAdoptBuild_Negative_ActionOutsideAPraetorCheckoutBuildsNothing(t *testing.T) {
	cases := map[string]struct {
		module      string
		dropCommand bool
		source      actionSource
	}{
		"local uses in an adopter workspace": {module: "example.test/adopter"},
		"copy with no ref to resolve":        {},
		"copy kept in another repository":    {source: actionSource{repository: "acme/ci", ref: "main"}},
		"copy at a major-version tag":        {source: actionSource{repository: "acme/ci", ref: "v1"}},
		"copy at a moving latest tag":        {source: actionSource{repository: "acme/ci", ref: "latest"}},
		"praetor go.mod without the command": {module: adoptModule, dropCommand: true, source: actionSource{repository: "acme/ci", ref: "v1.2.3"}},
	}
	for name := range cases {
		t.Run(name, func(t *testing.T) {
			actionPath, root := adoptCheckoutFixture(t, cases[name].module)
			if cases[name].dropCommand {
				if err := os.RemoveAll(filepath.Join(root, "cmd")); err != nil {
					t.Fatalf("remove command directory: %v", err)
				}
			}
			got := runAdoptBuildStep(t, actionPath, cases[name].source)
			assertBuildRefused(t, got, "tekmora/praetor/.github/actions/praetor-adopt@")
		})
	}
}

// assertBuildRefused checks that a build step failed, ran no go command, published no binary and
// said why in a message carrying want.
func assertBuildRefused(t *testing.T, got stepOutcome, want string) {
	t.Helper()
	if got.exitCode == 0 {
		t.Fatalf("the build step resolved a binary it cannot vouch for:\n%s", got.combined)
	}
	if len(got.invocations) != 0 {
		t.Errorf("the build step still ran go %v", got.invocations)
	}
	if _, published := got.outputs["binary"]; published {
		t.Errorf("a failed build still published a binary output: %v", got.outputs)
	}
	if _, published := got.outputs["source_root"]; published {
		t.Errorf("a failed build still published a lock source: %v", got.outputs)
	}
	if !strings.Contains(got.combined, want) {
		t.Errorf("the failure does not carry %q:\n%s", want, got.combined)
	}
}

// TestPraetorAdoptBuild_Negative_MissingActionPathRunsNothing removes the one variable the step
// derives its source root from. Defaulting it to the working directory would put source_root three
// levels above the runner's checkout, where any module with a cmd/standardsctl would be built as
// praetor -- the opposite of the refusal the step exists to make.
func TestPraetorAdoptBuild_Negative_MissingActionPathRunsNothing(t *testing.T) {
	got := runAdoptBuildStep(t, "", actionSource{repository: "cordanaLLM/praetor", ref: "v1.2.3"})
	assertBuildRefused(t, got, "GITHUB_ACTION_PATH")
}

// TestPraetorAdoptAction_Boundary_GoVersionDefaultBuildsThisModule pins the toolchain input to the
// module the build step compiles. The step no longer installs a published version; it builds this
// checkout, so a default below go.mod's own directive only works while GOTOOLCHAIN may download
// one, and fails outright under GOTOOLCHAIN=local. The repository-wide sweep of toolchain pins,
// AuditGoToolchain (toolchain_checks.go), reports only a default below the directive; this test
// asks the one default this action declares to be the directive itself.
func TestPraetorAdoptAction_Boundary_GoVersionDefaultBuildsThisModule(t *testing.T) {
	declared, ok := loadAdoptAction(t).Inputs["go-version"]
	if !ok {
		t.Fatal("praetor-adopt no longer declares a go-version input")
	}
	want := goReleaseOfEngine(t)
	if declared.Default != want {
		t.Errorf("go-version defaults to %q, but the module it builds names Go %q: setup-go keeps the build on the version it installs, "+
			"so a default behind the toolchain directive ships its known vulnerabilities", declared.Default, want)
	}
}

// setupGoCacheGap names why the action's setup-go step would not follow the cache input, or
// returns "". setup-go caches unless its own cache input says false, so a step that does not
// pass the action's input through keeps caching whatever a caller asks for.
func setupGoCacheGap(action compositeAction) string {
	declared, ok := action.Inputs["cache"]
	if !ok {
		return "the action declares no cache input"
	}
	if declared.Default != "true" {
		return "the cache input defaults to " + strconv.Quote(declared.Default) + ", not setup-go's own true"
	}
	for i := 0; i < len(action.Runs.Steps) && i < maxJobsPerFile; i++ {
		step := action.Runs.Steps[i]
		if strings.HasPrefix(step.Uses, setupGoPrefix) && step.With["cache"] != "${{ inputs.cache }}" {
			return "setup-go takes cache " + strconv.Quote(step.With["cache"]) + ", not the cache input"
		}
	}
	return ""
}

// adopt-comment.yml turns the action's Go cache off (adopt_workflow_test.go), which
// only works while the action hands that input to setup-go. Positive: the shipped action does,
// and keeps setup-go's default for every other caller. Negative: the pass-through dropped or
// hard-coded, or the input undeclared. Boundary: a default that flips caching off for adopters
// who never asked.
func TestPraetorAdoptAction_Positive_CacheInputReachesSetupGo(t *testing.T) {
	if gap := setupGoCacheGap(loadAdoptAction(t)); gap != "" {
		t.Fatal(gap)
	}
	setupGo := func(action compositeAction) *compositeStep {
		for i := range action.Runs.Steps {
			if strings.HasPrefix(action.Runs.Steps[i].Uses, setupGoPrefix) {
				return &action.Runs.Steps[i]
			}
		}
		t.Fatal("praetor-adopt has no setup-go step")
		return nil
	}
	cases := []struct {
		name   string
		mutate func(action compositeAction)
		want   string
	}{
		{"negative: the pass-through dropped", func(action compositeAction) { delete(setupGo(action).With, "cache") }, `setup-go takes cache ""`},
		{"negative: cache hard-coded", func(action compositeAction) { setupGo(action).With["cache"] = "true" }, `setup-go takes cache "true"`},
		{"negative: the input undeclared", func(action compositeAction) { delete(action.Inputs, "cache") }, "declares no cache input"},
		{"boundary: caching off by default", func(action compositeAction) {
			action.Inputs["cache"] = struct {
				Default string `yaml:"default"`
			}{Default: "false"}
		}, `defaults to "false"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			action := loadAdoptAction(t)
			tc.mutate(action)
			if gap := setupGoCacheGap(action); !strings.Contains(gap, tc.want) {
				t.Fatalf("gap = %q, want containing %q", gap, tc.want)
			}
		})
	}
}

// goReleaseOfEngine returns the Go release the action default must name: the toolchain directive, or without one the go directive.
func goReleaseOfEngine(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(engineRoot, "go.mod")) //nolint:gosec // the module under test
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	if release, declared := gomanifest.ToolchainDirective(data); declared {
		return strings.TrimPrefix(release, "go")
	}
	directive, declared := gomanifest.GoDirective(data)
	if !declared {
		t.Fatal("go.mod declares no go directive")
	}
	return directive
}

// TestPraetorAdoptBuild_Boundary_WindowsRunnerGetsAnExeSuffix keeps the published path executable
// on a Windows runner: go build -o writes exactly the name it is handed, so the .exe a Windows
// executable carries has to be in that name, and the run step executes whatever path this step
// published.
func TestPraetorAdoptBuild_Boundary_WindowsRunnerGetsAnExeSuffix(t *testing.T) {
	actionPath, _ := adoptCheckoutFixture(t, adoptModule)
	source := actionSource{repository: "cordanaLLM/praetor", ref: "v1.2.3"}
	got := runAdoptBuildStep(t, actionPath, source, "RUNNER_OS=Windows")
	if got.exitCode != 0 {
		t.Fatalf("build step exited %d:\n%s", got.exitCode, got.combined)
	}
	binary := filepath.Join(got.runnerTemp, "standardsctl.exe")
	if got.outputs["binary"] != binary {
		t.Errorf("binary output is %q, want %q", got.outputs["binary"], binary)
	}
	if len(got.invocations) != 1 || len(got.invocations[0]) < 5 || got.invocations[0][4] != binary {
		t.Errorf("build step ran go %v, want it to build %q", got.invocations, binary)
	}
}

// equalInvocations compares two recorded argument-vector sequences.
func equalInvocations(got, want [][]string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := 0; i < len(got) && i < maxOutputLines; i++ {
		if strings.Join(got[i], "\t") != strings.Join(want[i], "\t") {
			return false
		}
	}
	return true
}
