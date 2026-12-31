// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"bytes"
	"os"
	"path/filepath"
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
