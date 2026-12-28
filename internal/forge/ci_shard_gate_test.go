// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// ciGateContext is the required check of ci.yml, and ciGateJob the job that reports it.
	ciGateContext = "Standards & Invariant Verification Gate"
	ciGateJob     = "verify"
	// ciHarnessRun is how the harness job, and nothing else, leaves the sharded packages out.
	ciHarnessRun = "packages=\"$(make -s --no-print-directory harness-test-packages)\"\nmake verify-all TEST_PACKAGES=\"$packages\""
)

// ciGateParts are the jobs whose success the required check of ci.yml stands for.
var ciGateParts = []string{"coverage", "harness", "race-shard"}

// engineCI parses the committed ci.yml.
func engineCI(t *testing.T) workflowSpec {
	t.Helper()
	workflows, _ := engineWorkflows(t)
	spec, err := ghworkflow.Parse(workflows["ci.yml"])
	if err != nil {
		t.Fatalf("parse ci.yml: %v", err)
	}
	return *codeCheckJobs(&spec)
}

// ciGateGap says how the gate job of spec could pass while a part did not succeed, or "".
func ciGateGap(spec workflowSpec) string {
	gate := spec.Jobs[ciGateJob]
	needs := gate.NeedIDs()
	if got := slices.Sorted(slices.Values(needs)); !slices.Equal(got, ciGateParts) {
		return "needs " + strings.Join(got, ",")
	}
	if covered := provenAggregateNeeds(&spec, &gate); !slices.Equal(covered, needs) {
		return "not a proven aggregate of every part: covers " + strings.Join(covered, ",")
	}
	steps, _, _ := aggregateShape(&spec, &gate)
	for _, part := range needs {
		for _, result := range []string{needsResultFailure, needsResultCancelled, needsResultSkipped} {
			if fails, known := aggregateFails(steps, needsResults(needs, part, result)); !known || !fails {
				return "passes while " + part + " reports " + result
			}
		}
	}
	return ""
}

// Positive: the job that reports the required check needs every part, is proven to fail on each of
// them, fails on a failed, cancelled or skipped part and begins with the draft step, so a draft
// reads as draft pending. No part is a required check of its own. Negative, planted: a gate that
// lets a skipped part pass, forgets a part or does not run after a failure has a gap. Boundary:
// with every part successful it passes.
func TestCIGateFailsOnEveryPart(t *testing.T) {
	spec := engineCI(t)
	gate := spec.Jobs[ciGateJob]
	if gate.Name != ciGateContext || !beginsWithDraftStep(&gate) {
		t.Fatalf("job %s = %q, draft step %v", ciGateJob, gate.Name, beginsWithDraftStep(&gate))
	}
	if gap := ciGateGap(spec); gap != "" {
		t.Fatalf("job %s %s", ciGateJob, gap)
	}
	steps, _, _ := aggregateShape(&spec, &gate)
	if fails, known := aggregateFails(steps, needsResults(gate.NeedIDs(), "", "")); !known || fails {
		t.Fatalf("the gate fails with every part successful: fails=%v known=%v", fails, known)
	}
	contexts, err := RequiredStatusContexts(t.Context(), engineRoot)
	if err != nil {
		t.Fatalf("RequiredStatusContexts: %v", err)
	}
	requireContexts(t, "canonical", contexts, []string{ciGateContext}, []string{"Verification Harness",
		"Go Race Tests (shard 1)", "Go Race Tests (shard 4)", "Go Test Count And Coverage Floor"})
	for name, plant := range map[string]func(*workflowJob){
		"a skipped part passes": func(job *workflowJob) {
			job.Steps[1].If = "contains(needs.*.result, 'failure') || contains(needs.*.result, 'cancelled')"
		},
		"one part forgotten": func(job *workflowJob) {
			job.Needs = yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "harness"}
		},
		"no always": func(job *workflowJob) { job.If = renovateBranchSkip },
	} {
		planted := engineCI(t)
		job := planted.Jobs[ciGateJob]
		plant(&job)
		planted.Jobs[ciGateJob] = job
		if ciGateGap(planted) == "" {
			t.Errorf("planted %q: no gap found", name)
		}
	}
}

// runsStep reports whether a step of job runs a script holding command.
func runsStep(job workflowJob, command string) bool {
	return slices.ContainsFunc(job.Steps, func(step workflowStep) bool { return strings.Contains(step.Run, command) })
}

// toolchainInputs returns what job passes to the test toolchain action, or nil without that step.
func toolchainInputs(job workflowJob) map[string]any {
	for _, step := range job.Steps {
		if step.Uses == "./.github/actions/test-toolchain" {
			return step.With
		}
	}
	return nil
}

// Positive: only the harness leaves the sharded packages out, the shards run them, and the count
// check runs after both.
func TestCIShardsRunWhatTheHarnessLeavesOut(t *testing.T) {
	spec := engineCI(t)
	for id, job := range spec.Jobs {
		if got := runsStep(job, "harness-test-packages"); got != (id == "harness") {
			t.Errorf("job %s leaves the sharded packages out = %v", id, got)
		}
	}
	for id, command := range map[string]string{
		"harness": ciHarnessRun, "race-shard": "make test-shard ", "coverage": "make test-shard-check ",
	} {
		if !runsStep(spec.Jobs[id], command) {
			t.Errorf("job %s does not run %q", id, command)
		}
	}
	coverage := spec.Jobs["coverage"]
	if got := coverage.NeedIDs(); !slices.Equal(got, []string{"harness", "race-shard"}) {
		t.Errorf("coverage needs %v", got)
	}
}

// Positive: the shard step takes its number from the matrix and its count from the job total.
// Boundary: the matrix names every shard from 1 once, so that total is the shard count.
func TestCIShardMatrixNamesEveryShard(t *testing.T) {
	shard := engineCI(t).Jobs["race-shard"]
	var matrix struct {
		Shard []int `yaml:"shard"`
	}
	if err := shard.Strategy.Matrix.Decode(&matrix); err != nil || len(matrix.Shard) < 2 {
		t.Fatalf("race-shard matrix = %v, %v", matrix.Shard, err)
	}
	for i, number := range matrix.Shard {
		if number != i+1 {
			t.Fatalf("race-shard matrix = %v, want 1 to %d", matrix.Shard, len(matrix.Shard))
		}
	}
	takes := slices.ContainsFunc(shard.Steps, func(step workflowStep) bool {
		var env map[string]string
		return strings.Contains(step.Run, "make test-shard ") && step.Env.Decode(&env) == nil &&
			env["SHARDS"] == "${{ strategy.job-total }}" && env["SHARD"] == "${{ matrix.shard }}"
	})
	if !takes {
		t.Error("the shard step does not take its number and count from the matrix")
	}
}

// Positive: the harness and the shards set up the same test tools with the same inputs, so a shard
// cannot run with fewer tools than the harness and skip a test.
func TestCIShardsHaveTheHarnessTools(t *testing.T) {
	spec := engineCI(t)
	harness, shard := toolchainInputs(spec.Jobs["harness"]), toolchainInputs(spec.Jobs["race-shard"])
	if len(harness) != 4 || !maps.Equal(harness, shard) {
		t.Errorf("toolchain inputs: harness %v, shards %v", harness, shard)
	}
}

// makeOutput runs make in the engine with no inherited make settings.
func makeOutput(t *testing.T, args ...string) string {
	t.Helper()
	root, err := filepath.Abs(engineRoot)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"MAKEFILES", "MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS"} {
		t.Setenv(key, "")
	}
	args = append([]string{"--no-print-directory", "HOOK_GO_SOURCES="}, args...)
	out, err := util.RunCommand(t.Context(), root, testsupport.GNUMake(t), args...)
	if err != nil {
		t.Fatalf("make %v: %v\n%s", args, err, out)
	}
	return out
}

// makeTestPackages returns the packages the go test command of `make test` names with settings.
func makeTestPackages(t *testing.T, settings ...string) []string {
	t.Helper()
	out := makeOutput(t, append([]string{"-n", "test", "GO_TEST=go-test", "TEST_COVERPROFILE="}, settings...)...)
	_, packages, found := strings.Cut(out, "go-test -v -race -timeout 30m ")
	if !found {
		t.Fatalf("make test %v runs no go test:\n%s", settings, out)
	}
	return slices.Sorted(slices.Values(strings.Fields(packages)))
}

// goPackages lists the packages of patterns in the engine.
func goPackages(t *testing.T, patterns ...string) []string {
	t.Helper()
	out, err := util.RunCommand(t.Context(), engineRoot, "go", append([]string{"list"}, patterns...)...)
	if err != nil {
		t.Fatalf("go list %v: %v", patterns, err)
	}
	return slices.Sorted(slices.Values(strings.Fields(out)))
}

// Positive: make test, and so a local make verify-all, runs every package. Negative: the harness
// list leaves out exactly the sharded packages, and make test with it runs the rest. Boundary: the
// shard targets plan and run exactly the packages the harness leaves out.
func TestMakeLeavesOutOnlyTheShardedPackages(t *testing.T) {
	all := goPackages(t, "./...")
	sharded := goPackages(t, "./cmd/standardsctl", "./internal/adopt")
	if got := makeTestPackages(t); !slices.Equal(got, all) {
		t.Fatalf("make test selects %d packages, want all %d", len(got), len(all))
	}
	harness := makeOutput(t, "-s", "harness-test-packages")
	rest := slices.DeleteFunc(slices.Clone(all), func(pkg string) bool { return slices.Contains(sharded, pkg) })
	if got := slices.Sorted(slices.Values(strings.Fields(harness))); len(sharded) != 2 || !slices.Equal(got, rest) {
		t.Fatalf("harness-test-packages names %d packages, want %d of %d", len(got), len(rest), len(all))
	}
	if got := makeTestPackages(t, "TEST_PACKAGES="+strings.Join(strings.Fields(harness), " ")); !slices.Equal(got, rest) {
		t.Fatalf("make test with the harness list selects %d packages, want %d", len(got), len(rest))
	}
	out := makeOutput(t, "-n", "test-shard", "TEST_SHARD=1", "TEST_SHARDS="+strconv.Itoa(2), "TEST_SHARD_DIR=results")
	if strings.Count(out, "./cmd/standardsctl ./internal/adopt") != 2 {
		t.Fatalf("make test-shard does not plan and run the sharded packages:\n%s", out)
	}
}

// Positive: an aggregate that begins with the rendered draft step is proven. Negative: a first
// step that only looks like it, one that can change the later steps, and the draft step anywhere
// else are refused. Boundary: the draft step alone, with no result step, covers nothing.
func TestAggregateMayBeginWithTheDraftStep(t *testing.T) {
	results := strings.TrimPrefix(provenGateSteps, "    steps:\n")
	draft := ghworkflow.HostedGateDraftStep
	covered := func(steps string) []string {
		spec, err := ghworkflow.Parse([]byte(skippedLaneWorkflow(allNeeds, "    steps:\n"+steps)))
		if err != nil {
			t.Fatalf("parse: %v\n%s", err, steps)
		}
		job := spec.Jobs["merge-gate"]
		return provenAggregateNeeds(&spec, &job)
	}
	want := []string{"impact-plan", "go", "test"}
	if got := covered(draft + results); !slices.Equal(got, want) {
		t.Fatalf("with the draft step the gate covers %v, want %v", got, want)
	}
	for name, steps := range map[string]string{
		"writes an environment variable": strings.Replace(draft, "exit 1", "echo X=1 >> \"$GITHUB_ENV\"\n          exit 1", 1) + results,
		"passes on a draft":              strings.Replace(draft, "exit 1", "exit 0", 1) + results,
		"runs on ready pull requests":    strings.Replace(draft, ghworkflow.HostedGateDraft, ghworkflow.HostedGateNotDraft, 1) + results,
		"draft step last":                results + draft,
		"two draft steps":                draft + draft + results,
		"draft step alone":               draft,
	} {
		if got := covered(steps); len(got) != 0 {
			t.Errorf("%s: the gate covers %v, want nothing", name, got)
		}
	}
}
