// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package flavor_test

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/flavor"
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// The baseline the Rust library CI hands cargo semver-checks, per event (order
// engine-apicompat-merge-group-base-20261225): the step's own script runs with its env evaluated against a planted
// event, and a stub cargo records the call. The cases use only what the parent commit has.

// rustCompareStep scaffolds the rust-library CI workflow and returns its API compatibility step.
func rustCompareStep(t *testing.T) ghworkflow.Step {
	t.Helper()
	repo := t.TempDir()
	writeRustFile(t, repo, "Cargo.toml", "[package]\nname = \"library\"\n")
	writeRustFile(t, repo, "src/lib.rs", "pub fn value() {}\n")
	if _, err := flavor.ApplyFlavor(testsupport.DeadlineContext(t), repo, "rust-library", false); err != nil {
		t.Fatalf("apply Rust library flavor: %v", err)
	}
	text, err := os.ReadFile(filepath.Join(repo, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	spec, err := ghworkflow.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range spec.Jobs["test"].Steps {
		if step.Name == "Check API compatibility against the base revision" {
			return step
		}
	}
	t.Fatal("the workflow has no API compatibility step")
	return ghworkflow.Step{}
}

// runRustCompareStep runs the step for eventName and returns the cargo call it made, or "", its output and error.
func runRustCompareStep(t *testing.T, step *ghworkflow.Step, eventName string, event map[string]string) (string, string, error) {
	t.Helper()
	dir := t.TempDir()
	record := filepath.Join(dir, "cargo-call")
	stub := filepath.Join(dir, "cargo")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nprintf '%s ' \"$@\" > \"$CARGO_CALL\"\n"), 0o600); err != nil {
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
	ctx, err := util.WithCommandEnvironment(testsupport.DeadlineContext(t), []string{
		"PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH"), "CARGO_CALL=" + record,
		"GITHUB_EVENT_NAME=" + eventName, "BASELINE_REV=" + rustBaseline(t, env["BASELINE_REV"], event)})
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

// rustBaseline evaluates the step's one expression of event paths joined by ||: the first that is set wins.
func rustBaseline(t *testing.T, value string, event map[string]string) string {
	t.Helper()
	inner, opens := strings.CutPrefix(value, "${{")
	inner, closes := strings.CutSuffix(inner, "}}")
	if !opens || !closes {
		t.Fatalf("BASELINE_REV is no single expression: %q", value)
	}
	known := []string{"github.event.pull_request.base.sha", "github.event.merge_group.base_sha", "github.event.before"}
	for _, path := range strings.Split(inner, "||") {
		path = strings.TrimSpace(path)
		if !slices.Contains(known, path) {
			t.Fatalf("the step reads %q, which this test cannot evaluate", path)
		}
		if event[path] != "" {
			return event[path]
		}
	}
	return ""
}

// Positive: pull request, merge group and push each compare against their own base. Boundary: a push of a new branch
// names none and skips with a notice. Negative: a pull request or merge group without a base fails by name.
func TestRustLibraryBaselinePerEvent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the step is a bash script for the Linux runner the workflow names")
	}
	const (
		base  = "1111111111111111111111111111111111111111"
		zeros = "0000000000000000000000000000000000000000"
		call  = "semver-checks --workspace --baseline-rev " + base
	)
	step := rustCompareStep(t)
	for _, tc := range []struct {
		name, event  string
		payload      map[string]string
		call, output string
		refused      bool
	}{
		{"pull request", "pull_request", map[string]string{"github.event.pull_request.base.sha": base}, call, "", false},
		{"merge group", "merge_group", map[string]string{"github.event.merge_group.base_sha": base}, call, "", false},
		{"push", "push", map[string]string{"github.event.before": base}, call, "", false},
		{"push of a new branch", "push", map[string]string{"github.event.before": zeros}, "", "::notice::No baseline revision", false},
		{"pull request without a base", "pull_request", nil, "", "::error::The pull_request event names no base revision", true},
		{"merge group without a base", "merge_group", nil, "", "::error::The merge_group event names no base revision", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, output, err := runRustCompareStep(t, &step, tc.event, tc.payload)
			if got != tc.call || (err != nil) != tc.refused || !strings.Contains(output, tc.output) {
				t.Fatalf("cargo called %q, want %q; error %v; output %q, want %q", got, tc.call, err, output, tc.output)
			}
		})
	}
}
