// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"fmt"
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
		want := []string{"opened", "synchronize", "reopened", "ready_for_review"}
		if file == "pull-request-governance.yml" {
			want = append(want, "edited")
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
	reader := bodyGateReader(t, "proof")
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
func bodyGateReader(t *testing.T, id string) string {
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
		if step.ID == id {
			return step.Run
		}
	}
	t.Fatal("missing proof reader")
	return ""
}

// TestBodyGateIdentity checks the event and the values passed to the live shell guard.
func TestBodyGateIdentity(t *testing.T) {
	workflows, _ := engineWorkflows(t)
	const title = "format('CI PR {0} from {1} to {2}', github.event.pull_request.number, github.event.pull_request.head.repo.id, github.base_ref)"
	if !strings.Contains(string(workflows["ci.yml"]), "run-name: ${{ github.event_name == 'pull_request' && "+title+" || github.ref_name }}") {
		t.Fatal("missing PR, fork or base in the native run name")
	}
	spec, err := ghworkflow.Parse(workflows["pull-request-governance.yml"])
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range spec.Jobs["config-validation"].Steps {
		if step.ID != "code-run" {
			continue
		}
		if step.If != "github.event_name == 'pull_request' && github.event.action == 'edited'" {
			t.Fatal("every edit requires code-run proof")
		}
		var env map[string]string
		if err := step.Env.Decode(&env); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(env["HISTORY_QUERY"], "timelineItems(last:1,itemTypes:[BASE_REF_CHANGED_EVENT])") {
			t.Fatal("missing most recent retarget query")
		}
		for name, value := range map[string]string{
			"PR_NUMBER":    "github.event.pull_request.number",
			"PR_HEAD_SHA":  "github.event.pull_request.head.sha",
			"BASE_CHANGED": "github.event.changes.base != null",
			"HEAD_REPO":    "github.event.pull_request.head.repo.id",
			"BASE_REF":     "github.base_ref",
		} {
			if env[name] != "${{ "+value+" }}" {
				t.Errorf("unbound %s", name)
			}
		}
		return
	}
	t.Fatal("missing native run proof")
}

// TestBodyGateRetarget checks the actual edit guard, including a fork with no linked PRs.
func TestBodyGateRetarget(t *testing.T) {
	reader := bodyGateReader(t, "code-run")
	const fixture = `GITHUB_REPOSITORY=owner/repo PR_NUMBER=7 PR_HEAD_SHA=current HEAD_REPO=99 BASE_REF=main BASE_CHANGED=false HISTORY_QUERY=query
gh() {
  if [[ "$1 $2" == "api graphql" ]]; then cat history; return; fi
  case "$*" in
    "api repos/owner/repo/actions/workflows/ci.yml") echo '{"id":12,"path":".github/workflows/ci.yml"}' ;;
    "api repos/owner/repo/actions/workflows/12/runs?event=pull_request&head_sha=current&per_page=100") cat response ;;
    *) return 1 ;;
  esac
}
`
	const good = `{"created_at":"2026-01-02T03:04:05Z","workflow_id":12,"path":".github/workflows/ci.yml","run_number":4,"event":"pull_request","head_sha":"current","head_repository":{"id":99},"display_title":"CI PR 7 from 99 to main","status":"completed","conclusion":"success","pull_requests":[]}`
	const running = `"status":"in_progress","conclusion":null`
	dir := t.TempDir()
	for _, tc := range []struct {
		run   string
		allow bool
	}{
		{good, true},
		{strings.Replace(good, `"status":"completed","conclusion":"success"`, running, 1), true},
		{strings.Replace(good, "[]", `[{"number":7}]`, 1), true},
		{strings.Replace(good, "[]", `[{"number":8}]`, 1), false},
		{strings.Replace(good, "main", "lts-old", 1), false},
		{strings.Replace(good, "PR 7", "PR 8", 1), false},
		{strings.Replace(good, "current", "old", 1), false},
		{strings.Replace(good, "pull_request", "push", 1), false},
		{strings.Replace(good, "12", "13", 1), false},
		{strings.Replace(good, "99", "100", 1), false},
		{strings.Replace(good, "success", "failure", 1), false},
		{"{}", false},
		{"", false},
		{good + "," + good, false},
		{good + "," + strings.NewReplacer("success", "failure", "4", "5").Replace(good), false},
	} {
		count := 1 + strings.Count(tc.run, "},{")
		response := fmt.Sprintf(`{"total_count":%d,"workflow_runs":[%s]}`, count, tc.run)
		if err := os.WriteFile(filepath.Join(dir, "response"), []byte(response), 0o600); err != nil {
			t.Fatal(err)
		}
		checkTargetRun(t, dir, fixture+reader, "[]", tc.allow)
	}
	if err := os.WriteFile(filepath.Join(dir, "response"), []byte(`{"total_count":1,"workflow_runs":[`+good+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	checkTargetRun(t, dir, strings.Replace(fixture, "BASE_CHANGED=false", "BASE_CHANGED=true", 1)+reader, "[]", false)
	checkTargetRun(t, dir, fixture+reader, `[{"createdAt":"2026-01-02T03:04:04Z"}]`, true)
	checkTargetRun(t, dir, fixture+reader, `[{"createdAt":"2026-01-02T03:04:05Z"}]`, false)
	checkTargetRun(t, dir, fixture+reader, `[{"createdAt":"2026-01-02T03:04:06Z"}]`, false)
	checkTargetRun(t, dir, fixture+reader, "[{}]", false)
	checkTargetRun(t, dir, fixture+reader, "null", false)
}

// checkTargetRun checks the most recent retarget, including a round trip back to the original branch.
func checkTargetRun(t *testing.T, dir, script, nodes string, allow bool) {
	t.Helper()
	history := `{"data":{"repository":{"pullRequest":{"timelineItems":{"nodes":` + nodes + `}}}}}`
	if err := os.WriteFile(filepath.Join(dir, "history"), []byte(history), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := util.RunCommand(t.Context(), dir, "bash", "-c", script); (err == nil) != allow {
		t.Errorf("expected allow=%v for retargets %s: %v", allow, nodes, err)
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
