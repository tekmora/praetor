// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package apicompat

import (
	"bytes"
	"fmt"
	"go/build/constraint"
	"go/format"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
)

// Positive: the inventory is the gate program alone and reads its exact embedded bytes.
// Negative: an unknown name is refused. Boundary: the returned inventory is a private copy.
func TestLockedAssetInventory(t *testing.T) {
	names := Names()
	if !slices.Equal(names, []string{GateFile, PlaceholderFile}) {
		t.Fatalf("asset names = %v, want [%s %s]", names, GateFile, PlaceholderFile)
	}
	for _, name := range []string{GateFile, PlaceholderFile} {
		if _, err := Read(name); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Read("gate/other.go"); err == nil {
		t.Fatal("unknown asset accepted")
	}
	names[0] = "mutated"
	if Names()[0] != GateFile {
		t.Fatal("Names exposed the inventory for mutation")
	}
}

// Positive: the gate's build constraint is BuildTag alone, so no ./... pattern of an adopting
// module builds it, and the program is gofmt-formatted with LF endings. Negative: the
// constraint does not hold without the tag. Boundary: it holds with exactly that tag.
func TestGateSourceStaysOutOfPackagePatterns(t *testing.T) {
	source, err := Read(GateFile)
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := bytes.Cut(source, []byte("\n"))
	expr, err := constraint.Parse(string(first))
	if err != nil {
		t.Fatalf("the gate does not open with a build constraint: %v", err)
	}
	if expr.Eval(func(string) bool { return false }) {
		t.Fatalf("constraint %q holds without any tag", first)
	}
	if !expr.Eval(func(tag string) bool { return tag == BuildTag }) {
		t.Fatalf("constraint %q does not hold with %s", first, BuildTag)
	}
	formatted, err := format.Source(source)
	if err != nil || !bytes.Equal(formatted, source) || bytes.Contains(source, []byte("\r")) {
		t.Fatalf("the gate is not gofmt-formatted LF text (format error %v)", err)
	}
}

// Positive: this repository's own hosted gate is the locked text, in the hosted gate shape
// (ghworkflow.HostedGateFault), and its last step runs the gate. Negative: the text carries no
// expression in its run line, where the shell would execute it. Boundary: the base reaches the
// gate through env, the step names the gate program by its asset path, and the only other
// command is the draft step's.
func TestWorkflowRunsTheGate(t *testing.T) {
	// Callers can assign the untyped constant directly to their own string type.
	type workflowText string
	const _ workflowText = Workflow

	copyBytes, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(WorkflowFile)))
	if err != nil {
		t.Fatal(err)
	}
	if string(copyBytes) != Workflow {
		t.Fatalf("%s differs from the locked workflow in %s", WorkflowFile, SourceFile)
	}
	spec, err := ghworkflow.Parse([]byte(Workflow))
	if err != nil {
		t.Fatal(err)
	}
	if err := ghworkflow.HostedGateFault(&spec, "api-compatibility", ghworkflow.HostedGateDefaultBranch); err != nil {
		t.Fatalf("the workflow departs from the hosted gate shape: %v", err)
	}
	if got := spec.Jobs["api-compatibility"].TimeoutMinutes.Value; got != strconv.Itoa(baseJobMinutes) {
		t.Errorf("api-compatibility job timeout-minutes = %q, want %d", got, baseJobMinutes)
	}
	assertGateRun(t)
}

// assertGateRun checks the gate step's script and that both bases reach it through env.
func assertGateRun(t *testing.T) {
	t.Helper()
	runs, err := forge.WorkflowRuns([]byte(Workflow))
	if err != nil {
		t.Fatal(err)
	}
	want := "\ngo run " + Directory + "/" + GateFile + " -base=\"$base\""
	if len(runs) != 2 || runs[0].Name != ghworkflow.HostedGateDraftStepName || !strings.HasSuffix(strings.TrimSpace(runs[1].Script), want) {
		t.Fatalf("workflow runs %+v, want the draft step and the one gate step ending in %q", runs, want)
	}
	if strings.Contains(runs[1].Script, "${{") {
		t.Fatalf("the gate step interpolates a GitHub expression into run: %q", runs[1].Script)
	}
	if !strings.Contains(Workflow, "BASE: ${{ github.event.pull_request.base.sha }}") {
		t.Fatal("the pull request base does not reach the gate through env")
	}
	if !strings.Contains(Workflow, "MERGE_GROUP_BASE: ${{ github.event.merge_group.base_sha }}") {
		t.Fatal("the merge group base does not reach the gate through env")
	}
}

// Positive: the job has no condition and reports StatusContext on every pull request, so the
// rendered ruleset requires it; on a draft it reports a failure by design. Negative: a job
// condition, the draft skip included, removes it from the required set, since GitHub reports the
// skipped job as successful. Boundary: an advisory job (continue-on-error) is not required
// either, and dropping ready_for_review keeps the job required while the shape check refuses it.
func TestWorkflowIsARequiredCheck(t *testing.T) {
	contexts, err := forge.RequiredStatusContextsPlanned(t.Context(), t.TempDir(), map[string][]byte{WorkflowFile: []byte(Workflow)})
	if err != nil || !slices.Equal(contexts, []string{StatusContext}) {
		t.Fatalf("required status contexts = %v, %v; want [%s]", contexts, err, StatusContext)
	}
	job := "    name: " + StatusContext + "\n"
	for name, mutated := range map[string]string{
		"conditional": strings.Replace(Workflow, job, job+"    if: github.actor != 'bot'\n", 1),
		"draft skip":  strings.Replace(Workflow, job, job+"    if: "+ghworkflow.HostedGateNotDraft+"\n", 1),
		"advisory":    strings.Replace(Workflow, job, job+"    continue-on-error: true\n", 1),
	} {
		if mutated == Workflow {
			t.Fatalf("%s: the mutation did not change the workflow", name)
		}
		contexts, err := forge.RequiredStatusContextsPlanned(t.Context(), t.TempDir(), map[string][]byte{WorkflowFile: []byte(mutated)})
		if err != nil || len(contexts) != 0 {
			t.Fatalf("%s job: required status contexts = %v, %v; want none", name, contexts, err)
		}
	}
	noReady := strings.Replace(Workflow, ", ready_for_review]", "]", 1)
	spec, err := ghworkflow.Parse([]byte(noReady))
	if err != nil || ghworkflow.HostedGateFault(&spec, "api-compatibility", ghworkflow.HostedGateDefaultBranch) == nil {
		t.Fatalf("a gate that never reruns on ready_for_review holds the hosted gate shape (%v)", err)
	}
}

// PriorDigests. Positive: every file under testdata/prior reproduces one digest, each digest is
// reproduced by one file, and the file maps to the path it was shipped at: the workflow, or the
// gate program (api-gate-main*.go.txt). Negative: the current texts are no Prior text, and the
// returned map is a private copy, so a caller cannot add a digest the family then accepts.
// Boundary: a CRLF checkout of a prior text reproduces the same digest.
func TestPriorDigests(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join("testdata", "prior"))
	if err != nil {
		t.Fatal(err)
	}
	digests := PriorDigests()
	if len(entries) != len(digests) {
		t.Fatalf("testdata/prior holds %d texts for %d digests", len(entries), len(digests))
	}
	total := len(digests)
	reproduced := map[string]bool{}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join("testdata", "prior", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		want := priorTextPath(entry.Name())
		for _, text := range [][]byte{data, bytes.ReplaceAll(data, []byte("\n"), []byte("\r\n"))} {
			digest, _, err := util.CanonicalTextDigest(text)
			if err != nil || digests[digest] != want {
				t.Fatalf("%s: digest %s maps to %q (%v), want %s", entry.Name(), digest, digests[digest], err, want)
			}
			reproduced[digest] = true
		}
	}
	if len(reproduced) != total {
		t.Fatalf("testdata/prior reproduces %d of %d digests", len(reproduced), total)
	}
	current, _, err := util.CanonicalTextDigest([]byte(Workflow))
	if err != nil || digests[current] != "" {
		t.Fatalf("the current workflow is listed as a Prior text (%v)", err)
	}
	digests["x"] = WorkflowFile
	if len(PriorDigests()) != total {
		t.Fatal("PriorDigests exposed the map for mutation")
	}
}

// priorTextPath is the managed path a testdata/prior fixture was shipped at, named by its file
// name prefix: api-gate-main for the gate program, api-gate-placeholder for its placeholder,
// anything else for the workflow.
func priorTextPath(name string) string {
	switch {
	case strings.HasPrefix(name, "api-gate-main"):
		return Directory + "/" + GateFile
	case strings.HasPrefix(name, "api-gate-placeholder"):
		return Directory + "/" + PlaceholderFile
	default:
		return WorkflowFile
	}
}

// Positive: the placeholder holds exactly the negation of the gate's constraint, so with the
// tag off the gate directory has one buildable file, which a directory-level vet or lint finds,
// and with it on only the gate is built. Negative: it does not hold with the tag, and it is not
// the gate. Boundary: it holds without any tag, and it exits nonzero, so a run of the directory
// is never a silent success.
func TestPlaceholderStandsInOnlyWithoutTheGateTag(t *testing.T) {
	source, err := Read(PlaceholderFile)
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := bytes.Cut(source, []byte("\n"))
	expr, err := constraint.Parse(string(first))
	if err != nil {
		t.Fatalf("the placeholder does not open with a build constraint: %v", err)
	}
	if !expr.Eval(func(string) bool { return false }) {
		t.Fatalf("constraint %q does not hold without a tag", first)
	}
	if expr.Eval(func(tag string) bool { return tag == BuildTag }) {
		t.Fatalf("constraint %q holds with %s, so the directory would hold two main functions", first, BuildTag)
	}
	if !bytes.Contains(source, []byte("os.Exit(1)")) || !bytes.Contains(source, []byte(Directory+"/"+GateFile)) {
		t.Fatal("the placeholder neither fails nor names the file that runs the gate")
	}
	gate, err := Read(GateFile)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(gate, source) {
		t.Fatal("the placeholder is the gate")
	}
}

func assertSetupGoStep(t *testing.T, step *ghworkflow.Step) {
	t.Helper()
	if step == nil {
		t.Fatal("workflow lacks actions/setup-go step")
	}
	if got := step.With["go-version"]; got != "stable" {
		t.Errorf("setup-go step go-version = %v, want %q", got, "stable")
	}
	if val, exists := step.With["go-version-file"]; exists {
		t.Errorf("setup-go step carries go-version-file: %v, want none", val)
	}
	if got := step.With["cache"]; got != false {
		t.Errorf("setup-go step cache = %v, want false", got)
	}
}

// compareStepEnv reports whether env is the hosted compare step environment (#1037, #1907).
func compareStepEnv(env map[string]string) error {
	if got := env["GOTOOLCHAIN"]; got != "auto" {
		return fmt.Errorf("compare step GOTOOLCHAIN = %v, want %q", got, "auto")
	}
	if got := env["BASE"]; got != "${{ github.event.pull_request.base.sha }}" {
		return fmt.Errorf("compare step BASE = %v, want ${{ github.event.pull_request.base.sha }}", got)
	}
	if got := env["MERGE_GROUP_BASE"]; got != "${{ github.event.merge_group.base_sha }}" {
		return fmt.Errorf("compare step MERGE_GROUP_BASE = %v, want ${{ github.event.merge_group.base_sha }}", got)
	}
	if got := env["TMPDIR"]; got != "${{ runner.temp }}" {
		return fmt.Errorf("compare step TMPDIR = %v, want ${{ runner.temp }}", got)
	}
	return nil
}

// assertCompareStep requires the hosted compare step to carry both bases, GOTOOLCHAIN and TMPDIR (#1907).
func assertCompareStep(t *testing.T, step *ghworkflow.Step) {
	t.Helper()
	if step == nil {
		t.Fatal("workflow lacks compare step")
	}
	var env map[string]string
	if err := step.Env.Decode(&env); err != nil {
		t.Fatalf("decode compare step env: %v", err)
	}
	if err := compareStepEnv(env); err != nil {
		t.Error(err)
	}
}

// Positive: setup-go exports GOTOOLCHAIN=local unconditionally, so the rendered workflow
// pins go-version: stable in setup-go and sets GOTOOLCHAIN: auto and TMPDIR to the runner
// temp directory in the compare step env (#1037, #1907). Negative: the compare step does
// not leave GOTOOLCHAIN unset or local, and compareStepEnv rejects env without TMPDIR.
// Boundary: setup-go keeps cache: false, and the compare step env passes BASE, GOTOOLCHAIN
// and TMPDIR.
func TestWorkflowToolchainConfiguration(t *testing.T) {
	spec, err := ghworkflow.Parse([]byte(Workflow))
	if err != nil {
		t.Fatal(err)
	}
	job, ok := spec.Jobs["api-compatibility"]
	if !ok {
		t.Fatal("workflow lacks api-compatibility job")
	}
	var setupGoStep *ghworkflow.Step
	var compareStep *ghworkflow.Step
	for i := range job.Steps {
		if strings.HasPrefix(job.Steps[i].Uses, "actions/setup-go@") {
			setupGoStep = &job.Steps[i]
		}
		if job.Steps[i].Name == "Compare the API of every Go module" {
			compareStep = &job.Steps[i]
		}
	}
	assertSetupGoStep(t, setupGoStep)
	assertCompareStep(t, compareStep)
}

// Negative: an environment without TMPDIR is not the hosted compare step (#1907).
func TestWorkflowCompareStepEnvNegative(t *testing.T) {
	t.Parallel()
	env := map[string]string{
		"BASE":             "${{ github.event.pull_request.base.sha }}",
		"MERGE_GROUP_BASE": "${{ github.event.merge_group.base_sha }}",
		"GOTOOLCHAIN":      "auto",
	}
	if err := compareStepEnv(env); err == nil || !strings.Contains(err.Error(), "TMPDIR") {
		t.Fatalf("compareStepEnv = %v, want error naming TMPDIR", err)
	}
}
