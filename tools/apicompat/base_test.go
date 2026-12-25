// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package apicompat

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// The base the compare step hands the gate, per event (order engine-apicompat-merge-group-base-20261225): the step's
// own script runs with the step's env, expressions evaluated against a planted event, and a stub go that records the
// call. The cases use only what the parent commit has, so this file can be planted there.

const (
	prBaseKey    = "github.event.pull_request.base.sha"
	groupBaseKey = "github.event.merge_group.base_sha"
	prBase       = "1111111111111111111111111111111111111111"
	groupBase    = "2222222222222222222222222222222222222222"
	noBaseText   = "event names no base revision"
)

// renderedCompareSteps returns the compare step of every shape the workflow is rendered in.
func renderedCompareSteps(t *testing.T) map[string]*ghworkflow.Step {
	t.Helper()
	settings, err := RenderWorkflow(Workflow, Settings{SystemPackages: []string{"libfixture-dev"},
		Exceptions: []ModuleException{{Path: "sub/go.mod", Reason: "fixture", Expires: "2099-01-01"}}})
	if err != nil {
		t.Fatal(err)
	}
	skip, _, err := ghworkflow.RenderDraftSkip(Workflow)
	if err != nil {
		t.Fatal(err)
	}
	steps := map[string]*ghworkflow.Step{}
	for shape, text := range map[string]string{"plain": Workflow, "with settings": settings, "draft skip": skip} {
		spec, err := ghworkflow.Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		for i, step := range spec.Jobs["api-compatibility"].Steps {
			if step.Name == "Compare the API of every Go module" {
				steps[shape] = &spec.Jobs["api-compatibility"].Steps[i]
			}
		}
		if steps[shape] == nil {
			t.Fatalf("%s: no compare step", shape)
		}
	}
	return steps
}

// evaluate resolves a step env value as the runner does for the expressions the step may use: one expression of
// event paths joined by ||, of which the first that is set wins.
func evaluate(t *testing.T, value string, event map[string]string) string {
	t.Helper()
	inner, opens := strings.CutPrefix(value, "${{")
	inner, closes := strings.CutSuffix(inner, "}}")
	if !opens || !closes {
		return value
	}
	for _, path := range strings.Split(inner, "||") {
		path = strings.TrimSpace(path)
		if !slices.Contains([]string{prBaseKey, groupBaseKey, "runner.temp"}, path) {
			t.Fatalf("the step reads %q, which this test cannot evaluate", path)
		}
		if event[path] != "" {
			return event[path]
		}
	}
	return ""
}

// runCompareStep runs the step's script for eventName and returns the go call it made, or "", with its output and error.
func runCompareStep(t *testing.T, step *ghworkflow.Step, eventName string, event map[string]string) (string, string, error) {
	t.Helper()
	dir := t.TempDir()
	record := filepath.Join(dir, "go-call")
	stub := filepath.Join(dir, "go")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nprintf '%s ' \"$@\" > \"$GO_CALL\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a stub run through PATH needs the owner execute bit
	if err := os.Chmod(stub, 0o700); err != nil {
		t.Fatal(err)
	}
	var env map[string]string
	if err := step.Env.Decode(&env); err != nil {
		t.Fatal(err)
	}
	event["runner.temp"] = dir
	entries := []string{"PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH"), "GO_CALL=" + record,
		"GITHUB_EVENT_NAME=" + eventName}
	for name, value := range env {
		entries = append(entries, name+"="+evaluate(t, value, event))
	}
	ctx, err := util.WithCommandEnvironment(testsupport.DeadlineContext(t), entries)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	runErr := util.RunCommandPassthrough(ctx, dir, "bash", nil, &output, &output,
		"--noprofile", "--norc", "-eo", "pipefail", "-c", step.Run)
	call, err := os.ReadFile(record)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(call)), output.String(), runErr
}

// Positive: a pull request compares against its base and a merge group against the group's base. Boundary: a push names
// no base and hands the gate an empty one, which selects the newest release tag. Negative: a pull request, a merge group
// or any other event without a base fails by name, and the gate is not started.
func TestCompareStepBasePerEvent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the compare step is a bash script for the Linux runner the workflow names")
	}
	const gate = "run tools/apicompat/gate/main.go -base="
	for shape, step := range renderedCompareSteps(t) {
		for _, tc := range []struct {
			name, event string
			payload     map[string]string
			call        string
		}{
			{"pull request", "pull_request", map[string]string{prBaseKey: prBase}, gate + prBase},
			{"merge group", "merge_group", map[string]string{groupBaseKey: groupBase}, gate + groupBase},
			{"push", "push", map[string]string{}, gate},
			{"pull request without a base", "pull_request", map[string]string{}, ""},
			{"merge group without a base", "merge_group", map[string]string{}, ""},
			{"another event without a base", "workflow_dispatch", map[string]string{}, ""},
		} {
			t.Run(shape+"/"+tc.name, func(t *testing.T) {
				call, output, err := runCompareStep(t, step, tc.event, tc.payload)
				refused := tc.call == ""
				if call != tc.call || (err != nil) != refused {
					t.Fatalf("go called %q, want %q; error %v; output %q", call, tc.call, err, output)
				}
				if refused && !strings.Contains(output, "::error::The "+tc.event+" "+noBaseText) {
					t.Fatalf("the refusal does not name the failure: %q", output)
				}
			})
		}
	}
}
