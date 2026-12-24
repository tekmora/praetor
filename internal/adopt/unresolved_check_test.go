// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
)

// matrixExpressionWorkflow has the shape of tomli's tests.yaml (#2250): one job whose matrix
// name the file shows, and one named by an expression only a workflow run can evaluate.
const matrixExpressionWorkflow = `name: Tests
on:
  push:
  pull_request:
jobs:
  tests:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, windows-latest]
    steps:
      - run: python -m unittest
  binary-wheels:
    name: Binary wheels for ${{ startsWith(matrix.os, 'macos-') && 'macOS' || 'Linux' }}
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, macos-latest]
    steps:
      - run: python -m build
`

// warningsNaming returns the warnings of rep that hold every one of words.
func warningsNaming(rep *AdoptReport, words ...string) []string {
	var named []string
	for _, warning := range rep.Warnings {
		held := true
		for _, word := range words {
			held = held && strings.Contains(warning, word)
		}
		if held {
			named = append(named, warning)
		}
	}
	return named
}

// adoptMatrixExpression adopts a repository carrying matrixExpressionWorkflow and returns it,
// its report and the lock source adopted from.
func adoptMatrixExpression(t *testing.T) (repo, source string, rep *AdoptReport) {
	t.Helper()
	repo, source = newTestRepo(t, "tomli-shape"), newAdoptLockSource(t)
	mustWrite(t, filepath.Join(repo, ".github", "workflows", "tests.yaml"), matrixExpressionWorkflow)
	rep, err := Adopt(context.Background(), AdoptOptions{Path: repo, LockSourceRoot: source})
	if err != nil {
		t.Fatalf("Adopt: %v", err)
	}
	assertNoIssues(t, rep)
	return repo, source, rep
}

// Positive (#2250): a job name only a workflow run can resolve is left out of the required
// checks with one warning, and every file adoption writes is written.
func TestAdopt_Positive_UnresolvableJobNameIsLeftOutWithOneWarning(t *testing.T) {
	repo, _, rep := adoptMatrixExpression(t)
	if named := warningsNaming(rep, "tests.yaml", `"binary-wheels"`); len(named) != 1 {
		t.Fatalf("warnings naming the workflow and the job = %d, want 1: %q", len(named), rep.Warnings)
	}
	ruleset := mustRead(t, filepath.Join(repo, filepath.FromSlash(rulesetFile)))
	for _, context := range []string{`"tests (ubuntu-latest)"`, `"tests (windows-latest)"`} {
		if !strings.Contains(ruleset, context) {
			t.Errorf("the ruleset lacks %s:\n%s", context, ruleset)
		}
	}
	if strings.Contains(ruleset, "Binary wheels") {
		t.Errorf("the ruleset requires a check no run is known to report:\n%s", ruleset)
	}
	for _, rel := range []string{lefthookFile, ".git/hooks/pre-commit", ".claude/settings.json", ".codex/hooks.json", paperclipFile} {
		if !fileExists(filepath.Join(repo, filepath.FromSlash(rel))) {
			t.Errorf("%s was not written", rel)
		}
	}
}

// Positive and Negative (#2250): the audit accepts the ruleset adoption wrote and notes the job
// left out; once the file shows every required name it notes nothing.
func TestAuditBranchProtection_PositiveNegative_NotesTheJobLeftOut(t *testing.T) {
	repo, _, rep := adoptMatrixExpression(t)
	manifest, err := config.LoadManifest(filepath.Join(repo, manifestFile))
	if err != nil {
		t.Fatalf("load the adopted manifest: %v", err)
	}
	audit := func() (string, error) {
		return AuditBranchProtectionWithPolicy(t.Context(), manifest, repo, &rep.EffectivePolicy.Policy)
	}
	summary, err := audit()
	if err != nil || !strings.Contains(summary, `tests.yaml: job "binary-wheels" is not a required status check`) {
		t.Fatalf("audit: %q, %v; want a pass that names the job left out", summary, err)
	}
	mustWrite(t, filepath.Join(repo, ".github", "workflows", "tests.yaml"), strings.Replace(matrixExpressionWorkflow,
		"    name: Binary wheels for ${{ startsWith(matrix.os, 'macos-') && 'macOS' || 'Linux' }}\n",
		"    if: github.event_name == 'push'\n", 1))
	if summary, err = audit(); err != nil || strings.Contains(summary, "[NOTE]") {
		t.Errorf("a workflow the file shows: %q, %v", summary, err)
	}
}

// Boundary (#2250): a second adoption changes nothing and still warns once.
func TestAdopt_Boundary_UnresolvableJobNameSecondRunIsANoOp(t *testing.T) {
	repo, source, _ := adoptMatrixExpression(t)
	before := snapshotTree(t, repo)
	again, err := Adopt(context.Background(), AdoptOptions{Path: repo, LockSourceRoot: source})
	if err != nil {
		t.Fatalf("second Adopt: %v", err)
	}
	assertTreeUnchanged(t, before, snapshotTree(t, repo))
	if named := warningsNaming(again, "tests.yaml", `"binary-wheels"`); len(named) != 1 {
		t.Errorf("second adoption: warnings = %d, want 1: %q", len(named), again.Warnings)
	}
}

// Boundary (#2250): an offline audit that leaves a call uncompared reports the skip and still
// notes the job left out.
func TestAuditBranchProtection_Boundary_SkipLineStillNotesTheJobLeftOut(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, ".github", "workflows", "ci.yml"), "on: pull_request\njobs:\n  lint:\n    name: Licence\n    uses: "+
		forge.PluranoHoristesLicenceAction+"@1111222233334444555566667777888899990000\n  wheels:\n    name: Build ${{ github.ref }}\n")
	policy := config.DefaultPolicy()
	data, err := forge.RenderRepositoryRuleset("main", policy.BranchProtection, []string{"Licence / REUSE lint"})
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(root, filepath.FromSlash(rulesetFile)), string(data))

	ctx := forge.WithOfflineWorkflowAudit(t.Context(), "--offline")
	summary, err := AuditBranchProtectionWithPolicy(ctx, &config.Manifest{}, root, policy)
	if err != nil || !RulesetSkipped(summary) || !strings.Contains(summary, `[NOTE] .github/workflows/ci.yml: job "wheels"`) {
		t.Errorf("summary %q, %v; want a skip line that names the job left out", summary, err)
	}
}
