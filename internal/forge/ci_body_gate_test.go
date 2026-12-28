// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
)

// TestBodyGateTriggers keeps edits away from the long-running checks.
func TestBodyGateTriggers(t *testing.T) {
	workflows, _ := engineWorkflows(t)
	for _, file := range []string{"ci.yml", "pull-request-governance.yml"} {
		spec, err := ghworkflow.Parse(workflows[file])
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		var events map[string]struct {
			Types    []string
			Branches []string
		}
		if err := spec.On.Decode(&events); err != nil {
			t.Fatal(err)
		}
		want := []string{"opened", "synchronize", "reopened", "ready_for_review", "edited"}
		if file == "pull-request-governance.yml" {
			if len(spec.Jobs) != 1 {
				t.Fatal("extra jobs on body edits")
			}
		}
		if !slices.Equal(events["pull_request"].Types, want) || !slices.Equal(events["pull_request"].Branches, []string{"main", "lts-*"}) {
			t.Errorf("%s: wrong pull request events: %+v", file, events["pull_request"])
		}
		if !slices.Equal(events["merge_group"].Types, []string{"checks_requested"}) ||
			!slices.Equal(events["push"].Branches, []string{"main", "lts-*", "checkpoint/**"}) {
			t.Errorf("%s: queue or checkpoint triggers missing", file)
		}
	}
}

// TestBodyGateHeadBinding checks that current PR text and its exact head feed both validators.
func TestBodyGateHeadBinding(t *testing.T) {
	workflows, _ := engineWorkflows(t)
	body, err := ghworkflow.Parse(workflows["pull-request-governance.yml"])
	if err != nil {
		t.Fatal(err)
	}
	job := body.Jobs["config-validation"]
	if len(body.Jobs) != 1 || job.Name != "Release & Bot Configuration Validation" || job.If != "" {
		t.Fatalf("expected the required configuration job, got %q", job.Name)
	}
	var commands []string
	for _, step := range job.Steps {
		if step.ContinueOnError != "" {
			t.Fatalf("%s could ignore a failure", step.Name)
		}
		commands = append(commands, step.Run)
	}
	script := strings.Join(commands, "\n")
	for _, want := range []string{
		"gh api", ".head.sha == $head", ".body // \"\"", "forge validate-pr",
		`--head-sha="$PR_HEAD_SHA"`, "docs references", `--pr-body-file="$RUNNER_TEMP/pr_body.txt"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("missing required operation %q", want)
		}
	}
	if strings.Contains(string(workflows["ci.yml"]), "pull_request.body") {
		t.Fatal("code gate still consumes mutable text")
	}
}

// TestBodyGateCurrentText runs the workflow reader with a fixture forge response.
// An old event payload, a retargeted pull or a failed read must never certify a new head.
func TestBodyGateCurrentText(t *testing.T) {
	reader := bodyGateReader(t)
	const fixture = `gh() { test "$*" = "api repos/owner/repo/pulls/7" || return 1; cat response; }
GITHUB_REPOSITORY=owner/repo PR_NUMBER=7 PR_HEAD_SHA=current BASE_REF=main RUNNER_TEMP=.
`
	const current = `{"state":"open","draft":false,"head":{"sha":"current"},"base":{"ref":"main"},"body":"fresh\nbody"}`
	dir := t.TempDir()
	for _, tc := range []struct {
		response string
		allow    bool
	}{
		{current, true},
		{strings.Replace(current, "current", "prior", 1), false},
		{strings.Replace(current, "main", "other", 1), false},
		{strings.Replace(current, "false", "true", 1), false},
		{"{}", false},
	} {
		if err := os.WriteFile(filepath.Join(dir, "response"), []byte(tc.response), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := util.RunCommand(t.Context(), dir, "bash", "-c", fixture+reader)
		if (err == nil) != tc.allow {
			t.Errorf("response %s: %v", tc.response, err)
		}
		if tc.allow {
			got, err := os.ReadFile(filepath.Join(dir, "pr_body.txt"))
			if err != nil || string(got) != "fresh\nbody" {
				t.Errorf("unexpected body %q: %v", got, err)
			}
		}
	}
}

// bodyGateReader returns the live workflow step after checking its Linux dependencies.
func bodyGateReader(t *testing.T) string {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the workflow runs on Linux")
	}
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("workflow tooling unavailable: %v", err)
		}
	}
	workflows, _ := engineWorkflows(t)
	spec, err := ghworkflow.Parse(workflows["pull-request-governance.yml"])
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range spec.Jobs["config-validation"].Steps {
		if step.ID == "proof" {
			return step.Run
		}
	}
	t.Fatal("missing proof reader")
	return ""
}

// TestBodyGateRetarget keeps the full run on a base change, including edits that also changed text.
func TestBodyGateRetarget(t *testing.T) {
	workflows, _ := engineWorkflows(t)
	spec, err := ghworkflow.Parse(workflows["ci.yml"])
	if err != nil {
		t.Fatal(err)
	}
	for id, job := range spec.Jobs {
		if !strings.HasPrefix(job.Name, ghworkflow.TextEditName) || !strings.HasSuffix(job.If, ghworkflow.TextEditSkip) {
			t.Errorf("job %s can shadow a code check", id)
		}
	}
	if !strings.Contains(ghworkflow.TextEdit, "!github.event.changes.base") {
		t.Fatal("retargets must run code checks")
	}
}

// TestBodyGatePartialGuard prevents a skipped job from masking a required check.
func TestBodyGatePartialGuard(t *testing.T) {
	workflows, _ := engineWorkflows(t)
	spec, err := ghworkflow.Parse(workflows["ci.yml"])
	if err != nil {
		t.Fatal(err)
	}
	for id, job := range spec.Jobs {
		if codeCheckJobs(&spec).Jobs[id].Name == job.Name {
			t.Fatalf("unrecognized check %s", id)
		}
		for _, field := range []string{"name", "guard", "extra"} {
			changed := job
			switch field {
			case "name":
				changed.Name = strings.TrimPrefix(job.Name, ghworkflow.TextEditName)
			case "guard":
				changed.If = strings.TrimSuffix(job.If, ghworkflow.TextEditSkip)
			case "extra":
				changed.If = "false || " + job.If
			}
			spec.Jobs[id] = changed
			got := codeCheckJobs(&spec).Jobs[id]
			if got.Name != changed.Name || got.If != changed.If {
				t.Errorf("normalized %s with invalid %s", id, field)
			}
			spec.Jobs[id] = job
		}
	}
}

// TestBodyGateRuleset verifies the complete rendering, including the discovered check order.
func TestBodyGateRuleset(t *testing.T) {
	path := filepath.Join(engineRoot, ".standards.yaml")
	m, err := config.LoadManifest(path)
	if err != nil {
		t.Fatal(err)
	}
	policy, _, err := config.ResolveRepositoryPolicy(t.Context(), path, m)
	if err != nil {
		t.Fatal(err)
	}
	_, contexts, err := RenderRulesetForRepository(t.Context(), engineRoot, policy.BranchProtection, nil)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(filepath.Join(engineRoot, ".github", "rulesets", "main.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateRepositoryRuleset(stored, "main", policy.BranchProtection, contexts); err != nil {
		t.Fatalf("ruleset for %v: %v", contexts, err)
	}
}

// TestBodyGateMixedCoverage requires every dependency that runs while the aggregate skips.
func TestBodyGateMixedCoverage(t *testing.T) {
	workflows, _ := engineWorkflows(t)
	spec, err := ghworkflow.Parse(workflows["ci.yml"])
	if err != nil {
		t.Fatal(err)
	}
	harness := spec.Jobs["harness"]
	harness.Name = strings.TrimPrefix(harness.Name, ghworkflow.TextEditName)
	harness.If = strings.TrimSuffix(harness.If, ghworkflow.TextEditSkip)
	spec.Jobs["harness"] = harness
	if !provenDraftStepAggregate(codeCheckJobs(&spec), "verify") {
		t.Error("text edits on ready pulls cannot change the draft proof")
	}
	jobs, err := provenContextJobs(&spec, "tekmora/praetor", calledWorkflows{}, nil)
	if err != nil || len(jobs["harness"]) == 0 || len(jobs["verify"]) == 0 {
		t.Fatalf("mixed guards dropped an independent check: %v, %v", jobs, err)
	}
}

// TestBodyGateOwnership keeps the required context unambiguous and its own pin covered.
func TestBodyGateOwnership(t *testing.T) {
	workflows, _ := engineWorkflows(t)
	const body = "pull-request-governance.yml"
	if !ownsBodyGate(workflows) {
		t.Fatal("expected one independent configuration gate with both workflow paths")
	}
	workflows["duplicate.yml"] = workflows[body]
	if ownsBodyGate(workflows) {
		t.Fatal("accepted a duplicate required job")
	}
	delete(workflows, "duplicate.yml")
	workflows[body] = []byte(strings.ReplaceAll(string(workflows[body]), " .github/workflows/"+body, ""))
	if ownsBodyGate(workflows) {
		t.Fatal("accepted a changed job that leaves a Renovate pin update unchecked")
	}
}

// ownsBodyGate checks the configuration job and every possible second publisher.
func ownsBodyGate(workflows map[string][]byte) bool {
	found := false
	for file, data := range workflows {
		spec, err := ghworkflow.Parse(data)
		if err != nil {
			return false
		}
		for id, job := range spec.Jobs {
			if job.Name != "Release & Bot Configuration Validation" {
				continue
			}
			if file != "pull-request-governance.yml" || id != "config-validation" || found {
				return false
			}
			found = slices.ContainsFunc(job.Steps, coversConfigurationPins)
		}
	}
	return found
}

// coversConfigurationPins checks the actual configuration filter, including its own workflow.
func coversConfigurationPins(step ghworkflow.Step) bool {
	return step.ID == "changed" && step.Uses == "./.github/actions/changed-paths" &&
		step.With["paths"] == ".goreleaser.yaml renovate.json .github/workflows/ci.yml .github/workflows/pull-request-governance.yml"
}
