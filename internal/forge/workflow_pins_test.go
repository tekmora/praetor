// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
)

// TestPinnedWorkflowCommitsAreReviewed: every pinned commit is on the reviewed list of its workflow, so a raised pin stays red until someone has read
// the file there. The Compliance job runs it on the update bot's pull request (TestComplianceRunsTheReviewedCommitTest).
func TestPinnedWorkflowCommitsAreReviewed(t *testing.T) {
	if len(reviewedWorkflowCommits) != len(knownPinnedExternalWorkflows) {
		t.Errorf("%d workflows listed, %d pinned", len(reviewedWorkflowCommits), len(knownPinnedExternalWorkflows))
	}
	for action, entry := range knownPinnedExternalWorkflows {
		if !reviewedWorkflowCommit(util.PinnedAction{Action: action, SHA: entry.sha}) {
			t.Errorf("%s is pinned at %s, which is not on its reviewed list: read the file at the pin, carry its inputs and job names into the mirror "+
				"with the read date, add the commit to reviewedWorkflowCommits and drop each listed commit whose file differs from the mirror",
				action, entry.sha)
		}
	}
}

// TestComplianceRunsTheReviewedCommitTest: CI skips the test jobs on the update bot's pull request, so a required job that runs there too runs the
// reviewed-commit test, by the name it has.
func TestComplianceRunsTheReviewedCommitTest(t *testing.T) {
	name := runtime.FuncForPC(reflect.ValueOf(TestPinnedWorkflowCommitsAreReviewed).Pointer()).Name()
	command := "go test -count=1 -timeout 5m -run '^" + name[strings.LastIndex(name, ".")+1:] + "$' ./internal/forge"
	workflow, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "compliance.yml"))
	if err != nil {
		t.Fatal(err)
	}
	spec, err := ghworkflow.Parse(workflow)
	if err != nil {
		t.Fatal(err)
	}
	ruleset, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(RepositoryRulesetPath)))
	if err != nil {
		t.Fatal(err)
	}
	required, err := RulesetStatusContexts(ruleset)
	if err != nil {
		t.Fatal(err)
	}
	job := spec.Jobs["compliance"]
	if job.If != "" || !slices.Contains(required, job.Name) {
		t.Errorf("job %q: skipped on some pull requests (if: %q) or not a required check", job.Name, job.If)
	}
	runs := func(step ghworkflow.Step) bool {
		return step.If == "" && step.ContinueOnError == "" && strings.TrimSpace(step.Run) == command
	}
	if !slices.ContainsFunc(job.Steps, runs) {
		t.Errorf("job %q has no unconditional step that runs %q", job.Name, command)
	}
}

// pinFile holds the pins of the shared workflows.
const pinFile = "workflow_reusable_contexts.go"

// renovateManager is the part of a custom manager of renovate.json that says what it reads and what it raises it to.
type renovateManager struct {
	Files      []string `json:"managerFilePatterns"`
	Match      []string `json:"matchStrings"`
	Branch     string   `json:"currentValueTemplate"`
	Package    string   `json:"packageNameTemplate"`
	Datasource string   `json:"datasourceTemplate"`
}

// renovateAgeRule is the part of a package rule of renovate.json that says how old an update of a package must be.
type renovateAgeRule struct {
	Datasources []string        `json:"matchDatasources"`
	Packages    []string        `json:"matchPackageNames"`
	Age         json.RawMessage `json:"minimumReleaseAge"`
}

// reads reports whether one of the file patterns of manager, a /re2/ literal as Renovate spells it, matches path.
func (manager renovateManager) reads(path string) bool {
	return slices.ContainsFunc(manager.Files, func(pattern string) bool { return regexp.MustCompile(strings.Trim(pattern, "/")).MatchString(path) })
}

// pinRenovate returns the custom managers of renovate.json that read the file of the pins, and its package rules.
func pinRenovate(t *testing.T) (managers []renovateManager, rules []renovateAgeRule) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "renovate.json"))
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Managers []renovateManager `json:"customManagers"`
		Rules    []renovateAgeRule `json:"packageRules"`
	}
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	managers = slices.DeleteFunc(config.Managers, func(manager renovateManager) bool { return !manager.reads("internal/forge/" + pinFile) })
	return managers, config.Rules
}

// TestRenovateRaisesTheWorkflowPins: one custom manager reads the file of the pins and no other, finds each pin and nothing else there, and raises it
// to the head of the branch the callers take theirs from.
func TestRenovateRaisesTheWorkflowPins(t *testing.T) {
	managers, _ := pinRenovate(t)
	if len(managers) != 1 || len(managers[0].Match) != 1 {
		t.Fatalf("want one custom manager with one pattern for %s, got %+v", pinFile, managers)
	}
	manager := managers[0]
	requireReadsNoOtherFile(t, manager)
	if manager.Datasource != "git-refs" || manager.Package != "https://github.com/plurano/horistes" || manager.Branch != PluranoHoristesPinBranch {
		t.Errorf("manager raises %q of %q from %q", manager.Branch, manager.Package, manager.Datasource)
	}
	source, err := os.ReadFile(pinFile)
	if err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(manager.Match[0])
	var found, pinned []string
	for _, match := range pattern.FindAllSubmatch(source, len(knownPinnedExternalWorkflows)+1) {
		found = append(found, string(match[pattern.SubexpIndex("currentDigest")]))
	}
	for _, entry := range knownPinnedExternalWorkflows {
		pinned = append(pinned, entry.sha)
	}
	slices.Sort(found)
	slices.Sort(pinned)
	if !slices.Equal(found, pinned) {
		t.Errorf("Renovate finds %q, the engine pins %q", found, pinned)
	}
}

// requireReadsNoOtherFile fails when manager also reads a file beside the one of the pins, the list of reviewed commits above all.
func requireReadsNoOtherFile(t *testing.T, manager renovateManager) {
	t.Helper()
	for _, other := range []string{"internal/forge/workflow_reviewed.go", "internal/forge/workflow_audit.go", "cmd/standardsctl/audit.go",
		"internal/forge/" + pinFile + ".orig", "other/internal/forge/" + pinFile} {
		if manager.reads(other) {
			t.Errorf("the pin manager also reads %s", other)
		}
	}
}

// TestRenovateRaisesTheWorkflowPinsAtOnce: a commit of a branch carries no release date, so a rule lifts the fleet preset's minimum release age from
// the shared workflows, without which Renovate proposes no update of a pin, and from no other package.
func TestRenovateRaisesTheWorkflowPinsAtOnce(t *testing.T) {
	managers, rules := pinRenovate(t)
	lifted := func(rule renovateAgeRule) bool {
		return string(rule.Age) == "null" && len(managers) == 1 && slices.Equal(rule.Packages, []string{managers[0].Package}) &&
			slices.Equal(rule.Datasources, []string{managers[0].Datasource})
	}
	if !slices.ContainsFunc(rules, lifted) {
		t.Errorf("no package rule sets minimumReleaseAge null for the package of the pin manager alone: %+v", managers)
	}
}
