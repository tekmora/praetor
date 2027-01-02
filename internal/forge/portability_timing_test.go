// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"bytes"
	"cmp"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

// timingActionPath is the local action both platform jobs hand their per-test timing file to.
const timingActionPath = ".github/actions/per-test-timing/action.yml"

// timingFile is the per-test timing file of a platform job, as a script and as an expression of the workflow names its folder and system.
func timingFile(folder, system string) string { return folder + "/go-test-" + system + ".json" }

// timingRules are what the three steps of the action must say, each with the problem it stands for.
var timingRules = []struct {
	problem string
	holds   func(require, upload, warn ghworkflow.Step) bool
}{
	{"a missing timing file does not fail the job", func(require, _, _ ghworkflow.Step) bool {
		return require.ContinueOnError == "" && strings.Contains(require.Run, `[ -f "$json" ] ||`) && strings.Contains(require.Run, "exit 1")
	}},
	{"the upload runs without the file", func(require, upload, _ ghworkflow.Step) bool {
		return require.ID != "" && upload.If == "${{ !cancelled() && steps."+require.ID+".outcome == 'success' }}"
	}},
	{"a failed upload fails the job", func(_, upload, _ ghworkflow.Step) bool {
		return strings.HasPrefix(upload.Uses, "actions/upload-artifact@") && upload.ContinueOnError == "true"
	}},
	{"a failed upload is not named", func(_, upload, warn ghworkflow.Step) bool {
		return upload.ID != "" && warn.If == "${{ !cancelled() && steps."+upload.ID+".outcome == 'failure' }}" && strings.Contains(warn.Run, "::warning::")
	}},
	{"another file is uploaded than the one checked", func(require, upload, _ ghworkflow.Step) bool {
		return strings.Contains(require.Run, timingFile("$RUNNER_TEMP", "$RUNNER_OS")) &&
			upload.With["path"] == timingFile("${{ runner.temp }}", "${{ runner.os }}")
	}},
	{"a failed test ends the action", func(require, _, _ ghworkflow.Step) bool { return require.If == "${{ !cancelled() }}" }},
}

// timingAction returns the steps of the action with from replaced by to.
func timingAction(t *testing.T, from, to string) []ghworkflow.Step {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(timingActionPath)))
	if err != nil {
		t.Fatal(err)
	}
	if from != "" && strings.Count(string(raw), from) != 1 {
		t.Fatalf("%q does not stand once in the action", from)
	}
	var action struct {
		Runs struct {
			Steps []ghworkflow.Step `yaml:"steps"`
		} `yaml:"runs"`
	}
	if err := yaml.Unmarshal([]byte(strings.Replace(string(raw), from, to, 1)), &action); err != nil {
		t.Fatal(err)
	}
	if len(action.Runs.Steps) != 3 {
		t.Fatalf("%d steps, want the check, the upload and the warning", len(action.Runs.Steps))
	}
	return action.Runs.Steps
}

// timingProblem returns "" or what is wrong with the steps of the action.
func timingProblem(steps []ghworkflow.Step) string {
	for _, rule := range timingRules {
		if !rule.holds(steps[0], steps[1], steps[2]) {
			return rule.problem
		}
	}
	return ""
}

// Positive: the action as it is, and both platform jobs, which hand their file to it and upload nothing themselves.
// Planted: a check that is forgiven, an upload without the check or one that fails the job, and a warning for another step are reported.
func TestPortabilityTiming_UploadIsForgivenAndTheFileIsNot(t *testing.T) {
	for name, tc := range map[string]struct{ from, to, want string }{
		"as it is":           {},
		"no failure":         {"; exit 1; }", "; }", "a missing timing file"},
		"check is dropped":   {" && steps.file.outcome == 'success'", "", "without the file"},
		"upload fails again": {"      continue-on-error: true\n", "", "a failed upload fails"},
		"another file sent":  {".json\n        if-no-files-found", ".jsonl\n        if-no-files-found", "another file is uploaded"},
		"another step named": {"steps.upload.outcome", "steps.file.outcome", "is not named"},
		"after failed tests": {"if: ${{ !cancelled() }}", "if: ${{ success() }}", "a failed test ends"},
	} {
		if got := timingProblem(timingAction(t, tc.from, tc.to)); (got == "") != (tc.want == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	workflows, _ := engineWorkflows(t)
	spec, err := ghworkflow.Parse(workflows["portability.yml"])
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"harness", "windows-shard"} {
		step, _ := findJobStep(spec.Jobs[id], "Upload Per-Test Timing")
		direct := slices.ContainsFunc(spec.Jobs[id].Steps, func(step ghworkflow.Step) bool { return strings.Contains(step.Uses, "upload-artifact") })
		tests, _ := findJobStep(spec.Jobs[id], "Test Every Package")
		if want := `json="` + timingFile("$RUNNER_TEMP", "$RUNNER_OS") + `"`; !strings.Contains(tests.Run, want) {
			t.Errorf("%s does not write %s", id, want)
		}
		if step.Uses != "./"+strings.TrimSuffix(timingActionPath, "/action.yml") || direct {
			t.Errorf("%s hands its file to %q, own upload %t", id, step.Uses, direct)
		}
	}
}

// Positive: the check itself passes for a file with a line, and for an empty one, which a shard without a package leaves. Negative: it fails,
// with an error for the run, for none.
func TestPortabilityTiming_CheckReadsTheFile(t *testing.T) {
	check := timingAction(t, "", "")[0].Run
	for name, tc := range map[string]struct {
		files map[string]string
		want  bool
	}{
		"a line": {map[string]string{"go-test-Planted.json": "{}\n"}, true}, "empty": {map[string]string{"go-test-Planted.json": ""}, true}, "none": {nil, false},
	} {
		folder := t.TempDir()
		for file, text := range tc.files {
			if err := os.WriteFile(filepath.Join(folder, file), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var out bytes.Buffer
		script := "RUNNER_OS=Planted RUNNER_TEMP='" + filepath.ToSlash(folder) + "'\n" + check
		_, err := util.RunCommandStream(t.Context(), "", "bash", nil, &out, 1<<20, "-c", script)
		if (err == nil) != tc.want || strings.Contains(out.String(), "::error::") == tc.want {
			t.Errorf("%s: %v\n%s", name, err, out.String())
		}
	}
}

// establishedActions are the local actions from before this rule. The youngest is test-toolchain, on main since 25 December 2026: a branch from
// before it has to take main in. No later action belongs here.
var establishedActions = []string{".github/actions/changed-paths", ".github/actions/go-cache", ".github/actions/praetor-adopt", ".github/actions/test-toolchain"}

// asksForAction tells whether a condition has the one accepted form: a single expression without "|", with "&&" and the question for the file of the
// local action in folder at its end, and no text around it. Such a step runs nowhere without the file.
func asksForAction(condition, folder string) bool {
	form := regexp.MustCompile(`\A\$\{\{ [^|}]+ && ` + regexp.QuoteMeta("hashFiles('"+folder+"/action.yml') != '' }}") + `\z`)
	return form.MatchString(condition)
}

// olderBranchProblems names each step of a job that ends it on a branch without one of its local actions. The workflow of a pull request comes from
// the merge with main, and the files from the head where the checkout names one. So an action that is new on main is missing on each branch from
// before, unless the step asks for its file first. Any checkout with a ref counts, since an output can hold the head as well.
func olderBranchProblems(job ghworkflow.Job) (problems []string) {
	pinned := false
	for _, step := range job.Steps {
		ref := step.With["ref"]
		pinned = pinned || strings.HasPrefix(step.Uses, "actions/checkout@") && ref != nil && ref != ""
		folder, local := strings.CutPrefix(step.Uses, "./")
		if !pinned || !local || slices.Contains(establishedActions, folder) {
			continue
		}
		if !asksForAction(step.If, folder) {
			problems = append(problems, cmp.Or(step.Name, step.Uses))
		}
	}
	return problems
}

// Planted: #2421 gave both platform jobs a new local action, and pull requests from before it turned red at that step, with all their tests passed.
// Positive: every job of the engine asks first, or uses an established action.
func TestWorkflowsKeepOlderBranchesGreen(t *testing.T) {
	checkout := ghworkflow.Step{Uses: "actions/checkout@v7", With: map[string]any{"ref": "${{ github.event.pull_request.head.sha || github.sha }}"}}
	asks := "${{ !cancelled() && hashFiles('.github/actions/fresh/action.yml') != '' }}"
	for name, tc := range map[string]struct {
		steps []ghworkflow.Step
		want  string // the problems, a blank between two
	}{
		"a new action":              {[]ghworkflow.Step{checkout, {Name: "x", Uses: "./.github/actions/fresh"}}, "x"},
		"asks for another file":     {[]ghworkflow.Step{checkout, {Name: "x", Uses: "./.github/actions/other", If: asks}}, "x"},
		"asks first":                {[]ghworkflow.Step{checkout, {Name: "x", Uses: "./.github/actions/fresh", If: asks}}, ""},
		"an established one":        {[]ghworkflow.Step{checkout, {Name: "x", Uses: "./.github/actions/go-cache"}}, ""},
		"a step without a name":     {[]ghworkflow.Step{checkout, {Uses: "./.github/actions/fresh"}, {Name: "x", Uses: "./.github/actions/other"}}, "./.github/actions/fresh x"},
		"a head from an output":     {[]ghworkflow.Step{{Uses: "actions/checkout@v7", With: map[string]any{"ref": "${{ steps.head.outputs.sha }}"}}, {Name: "x", Uses: "./.github/actions/fresh"}}, "x"},
		"an action elsewhere":       {[]ghworkflow.Step{checkout, {Name: "x", Uses: "./tools/fresh"}}, "x"},
		"a negated question":        {[]ghworkflow.Step{checkout, {Name: "x", Uses: "./.github/actions/fresh", If: "${{ !(!cancelled() && hashFiles('.github/actions/fresh/action.yml') != '') }}"}}, "x"},
		"a compared question":       {[]ghworkflow.Step{checkout, {Name: "x", Uses: "./.github/actions/fresh", If: "${{ (!cancelled() && hashFiles('.github/actions/fresh/action.yml') != '') == false }}"}}, "x"},
		"two expressions":           {[]ghworkflow.Step{checkout, {Name: "x", Uses: "./.github/actions/fresh", If: "${{ !cancelled() }} && ${{ true && hashFiles('.github/actions/fresh/action.yml') != '' }}"}}, "x"},
		"text after the question":   {[]ghworkflow.Step{checkout, {Name: "x", Uses: "./.github/actions/fresh", If: asks + "\n"}}, "x"},
		"text before the question":  {[]ghworkflow.Step{checkout, {Name: "x", Uses: "./.github/actions/fresh", If: "success() && " + asks}}, "x"},
		"an old name elsewhere":     {[]ghworkflow.Step{checkout, {Name: "x", Uses: "./go-cache"}}, "x"},
		"another way in":            {[]ghworkflow.Step{checkout, {Name: "x", Uses: "./.github/actions/fresh", If: strings.Replace(asks, "!cancelled()", "always() || x", 1)}}, "x"},
		"files of the merge itself": {[]ghworkflow.Step{{Uses: "actions/checkout@v7"}, {Name: "x", Uses: "./.github/actions/fresh"}}, ""},
	} {
		if got := strings.Join(olderBranchProblems(ghworkflow.Job{Steps: tc.steps}), " "); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	workflows, _ := engineWorkflows(t)
	for file, text := range workflows {
		spec, err := ghworkflow.Parse(text)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for id, job := range spec.Jobs {
			for _, step := range olderBranchProblems(job) {
				t.Errorf("%s, job %s, step %q: its action is missing on older branches: make its condition one ${{ }} without || that ends with && hashFiles('.github/actions/NAME/action.yml') != ''", file, id, step)
			}
		}
	}
}
