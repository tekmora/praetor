// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/managedasset"
)

// hostedGatePriors maps each hosted gate adoption writes to the committed texts the earlier
// Praetor shipped there.
var hostedGatePriors = map[string][]string{
	APICompatibilityWorkflowFile: {
		"../../tools/apicompat/testdata/prior/praetor-api.every-branch-and-draft.yml",
		"../../tools/apicompat/testdata/prior/praetor-api.toolchain-local.yml",
		"../../tools/apicompat/testdata/prior/praetor-api.toolchain-local-draft-skip.yml",
		"../../tools/apicompat/testdata/prior/praetor-api.before-tmpdir.yml",
		"../../tools/apicompat/testdata/prior/praetor-api.before-tmpdir-draft-skip.yml",
		"../../tools/apicompat/testdata/prior/praetor-api.before-timeout.yml",
		"../../tools/apicompat/testdata/prior/praetor-api.before-timeout-draft-skip.yml",
	},
	DocumentationWorkflowFile: {
		"../../tools/markdownlint/testdata/prior/praetor-docs.every-branch-and-draft.yml",
	},
}

// adoptHostedGates adopts the framework profile, which enables both hosted gates, into a fresh
// repository whose git tracks a go.mod; head, when not empty, is the origin HEAD the checkout
// records.
func adoptHostedGates(t *testing.T, name, head string) (string, AdoptOptions) {
	t.Helper()
	root := newTestRepo(t, name)
	if head != "" {
		recordOriginHead(t, root, head)
	}
	trackGoModule(t, root, "go.mod")
	opts := AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)}
	if _, err := Adopt(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	return root, opts
}

// hostedGateRenderings returns each hosted gate's workflow rendered for branch.
func hostedGateRenderings(t *testing.T, branch string) map[string]string {
	t.Helper()
	renderings := map[string]string{}
	for _, family := range managedasset.Families() {
		if family.WorkflowFile == "" {
			continue
		}
		rendered, err := family.ForBranch(branch)
		if err != nil {
			t.Fatal(err)
		}
		renderings[family.WorkflowFile] = rendered.Workflow
	}
	if len(renderings) != len(hostedGatePriors) {
		t.Fatalf("hosted gates = %d, want %d", len(renderings), len(hostedGatePriors))
	}
	return renderings
}

// assertHostedGates fails unless every hosted gate in root holds the expected text for its path.
func assertHostedGates(t *testing.T, root string, want map[string]string) {
	t.Helper()
	for rel, text := range want {
		if got := mustRead(t, filepath.Join(root, filepath.FromSlash(rel))); got != text {
			t.Fatalf("%s is not the expected rendering:\n%s", rel, got)
		}
	}
}

// Positive: a repository whose default branch is master gets both hosted gates rendered for
// master, and a rerun changes nothing. Boundary: without the origin HEAD, as CI checks out, the
// manifest adoption created still renders master, and the main rendering refreshes to it.
func TestAdoptRendersHostedGatesForTheDefaultBranch(t *testing.T) {
	root, opts := adoptHostedGates(t, "gates-master", "master")
	master := hostedGateRenderings(t, "master")
	assertHostedGates(t, root, master)
	for rel, text := range master {
		if !strings.Contains(text, "branches: ['master']") {
			t.Fatalf("%s rendering names no master push branch", rel)
		}
	}
	before := snapshotTree(t, root)
	if _, err := hostedGatesAdoptOrStep(t, opts, false); err != nil {
		t.Fatal(err)
	}
	assertTreeUnchanged(t, before, snapshotTree(t, root))
	removeOriginHead(t, root)
	for rel, text := range hostedGateRenderings(t, managedasset.WorkflowBranch) {
		mustWrite(t, filepath.Join(root, filepath.FromSlash(rel)), text)
	}
	report, err := Adopt(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	assertHostedGates(t, root, master)
	assertRefreshed(t, report, master)
}

// Positive: the earlier gates that ran on every branch, tag and draft, LF or CRLF, refresh to
// the current rendering without --force. Negative: a hand-edited gate is kept without --force
// and replaced with it.
func TestAdoptRefreshesPriorHostedGatesAndKeepsEditedOnes(t *testing.T) {
	root, opts := adoptHostedGates(t, "gates-prior", "")
	current := hostedGateRenderings(t, managedasset.WorkflowBranch)
	styles := []struct {
		name    string
		convert func(string) string
	}{
		{"LF", func(text string) string { return text }},
		{"CRLF", func(text string) string { return strings.ReplaceAll(text, "\n", "\r\n") }},
	}
	rels := slices.Sorted(maps.Keys(hostedGatePriors))
	whole := true
	for _, style := range styles {
		for _, rel := range rels {
			for _, prior := range hostedGatePriors[rel] {
				assertPriorRefreshes(t, root, opts, style.name, rel, prior, style.convert(current[rel]), style.convert, whole)
				whole = false
			}
		}
	}
	assertHandEditedGatesKept(t, root, opts, current)
}

// hostedGateStep selects the appropriate adoption step for a hosted workflow gate file.
func hostedGateStep(rel string) adoptStep {
	if rel == APICompatibilityWorkflowFile {
		return reconcileAPICompatibilityGate
	}
	return reconcileDocumentationGate
}

// assertPriorRefreshes verifies that prior hosted gate workflows refresh to the current locked text.
func assertPriorRefreshes(t *testing.T, root string, opts AdoptOptions, name, rel, prior, want string, convert func(string) string, whole bool) {
	t.Helper()
	data, err := os.ReadFile(prior)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(root, filepath.FromSlash(rel)), convert(string(data)))
	// The first prior workflow runs a whole adoption; every other one runs its hosted-gate step
	// alone on the prepared session (#1381).
	report, err := adoptOrStep(t, opts, whole, hostedGateStep(rel))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	assertRefreshed(t, report, map[string]string{rel: want})
	if got := mustRead(t, filepath.Join(root, filepath.FromSlash(rel))); got != want {
		t.Fatalf("%s: %s did not refresh in its line-ending style:\n%s", name, rel, got)
	}
}

func assertHandEditedGatesKept(t *testing.T, root string, opts AdoptOptions, current map[string]string) {
	t.Helper()
	edited := map[string]string{}
	for rel, text := range current {
		edited[rel] = strings.Replace(text, "branches: ['main']", "branches: ['main', 'release/**']", 1)
		mustWrite(t, filepath.Join(root, filepath.FromSlash(rel)), edited[rel])
	}
	if _, err := Adopt(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	assertHostedGates(t, root, edited)
	opts.Force = true
	if _, err := Adopt(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	assertHostedGates(t, root, current)
}

// gatesWithoutRulesetManifest is an existing manifest that enables both hosted gates, declines
// the branch ruleset and declares no default branch.
const gatesWithoutRulesetManifest = "version: 1\nrepository:\n  owner: acme\n  name: gates\nprofiles: [framework]\n" +
	"facets: [\"api:public-contract\", \"docs:seo-portal\"]\nadoption:\n  decline: [branch-ruleset]\n"

// adoptDeclinedRulesetGates adopts gatesWithoutRulesetManifest into a fresh repository whose git
// tracks a go.mod and whose checkout records head as origin HEAD, and returns the root and the
// default-branch warnings.
func adoptDeclinedRulesetGates(t *testing.T, name, head string) (string, []string) {
	t.Helper()
	root := newTestRepo(t, name)
	recordOriginHead(t, root, head)
	trackGoModule(t, root, "go.mod")
	mustWrite(t, filepath.Join(root, config.ManifestFileName), gatesWithoutRulesetManifest)
	return root, undeclaredBranchWarnings(adoptForRuleset(t, root, false))
}

// Negative: the hosted gates render for the default branch even when the manifest declines the
// branch ruleset, so a master checkout whose existing manifest declares no default branch is
// warned once, naming both workflows and not the ruleset it does not write: a checkout without
// the origin HEAD, as CI checks out, renders them for main and audit fails there. Boundary: a
// main checkout of the same manifest draws no warning.
func TestAdoptWarnsAnUndeclaredBranchTheHostedGatesRenderFor(t *testing.T) {
	root, warnings := adoptDeclinedRulesetGates(t, "gates-declined-master", "master")
	if len(warnings) != 1 || !strings.Contains(warnings[0], "Declare repository.default_branch: master") ||
		strings.Contains(warnings[0], rulesetFile) {
		t.Fatalf("one warning naming master and not the declined ruleset expected, got %v", warnings)
	}
	for rel := range hostedGatePriors {
		if !strings.Contains(warnings[0], rel) {
			t.Fatalf("the warning must name %s: %s", rel, warnings[0])
		}
	}
	assertHostedGates(t, root, hostedGateRenderings(t, "master"))
	removeOriginHead(t, root)
	for _, family := range managedasset.Families() {
		if !family.BranchDependent() {
			continue
		}
		rendered, err := FamilyForRepository(t.Context(), root, family)
		if err != nil {
			t.Fatal(err)
		}
		canonical, err := ManagedFileIsCanonical(rendered, rendered.WorkflowFile, []byte(mustRead(t, filepath.Join(root, filepath.FromSlash(rendered.WorkflowFile)))))
		if err != nil || canonical || rendered.Branch() != managedasset.WorkflowBranch {
			t.Fatalf("%s: a checkout without origin HEAD must resolve main and find the master rendering stale: canonical %v, branch %s, %v",
				rendered.WorkflowFile, canonical, rendered.Branch(), err)
		}
	}
	if _, quiet := adoptDeclinedRulesetGates(t, "gates-declined-main", managedasset.WorkflowBranch); len(quiet) != 0 {
		t.Fatalf("a main checkout renders what CI renders and must not be warned: %v", quiet)
	}
}

// assertRefreshed fails unless report refreshed every path of want as an earlier Praetor text.
func assertRefreshed(t *testing.T, report *AdoptReport, want map[string]string) {
	t.Helper()
	for rel := range want {
		if !slices.ContainsFunc(report.ActionDetails, func(action ActionDetail) bool {
			return action.Path == rel && strings.Contains(action.Details, refreshedFamilyDetail)
		}) {
			t.Fatalf("%s was not refreshed as an earlier Praetor text: %+v", rel, report.ActionDetails)
		}
	}
}

// Positive: the harness and the actionlint labels read each hosted gate as the family's step
// writes it, rendered for the repository's default branch: master for a checkout whose origin
// HEAD is master. Boundary: a checkout recording no origin HEAD reads the main rendering.
// Negative: a manifest declaring a branch config.ValidBranchName refuses is an error, not a main
// rendering read in its place.
func TestFamilyWorkflowsReadTheDefaultBranchRendering(t *testing.T) {
	for branch, head := range map[string]string{"master": "master", managedasset.WorkflowBranch: ""} {
		root := newTestRepo(t, "harness-"+branch)
		if head != "" {
			recordOriginHead(t, root, head)
		}
		files, err := familyWorkflows(t.Context(), root, managedasset.Families())
		if err != nil {
			t.Fatal(err)
		}
		want := hostedGateRenderings(t, branch)
		if len(files) != len(want) {
			t.Fatalf("%s: familyWorkflows returned %d workflows, want %d", branch, len(files), len(want))
		}
		for _, file := range files {
			if file.Content != want[file.Path] {
				t.Fatalf("%s: %s is not the %s rendering:\n%s", branch, file.Path, branch, file.Content)
			}
		}
	}
	root := newTestRepo(t, "harness-invalid")
	mustWrite(t, filepath.Join(root, config.ManifestFileName), "version: 1\nrepository:\n  owner: acme\n  name: gates\n  default_branch: \"a b\"\n")
	if files, err := familyWorkflows(t.Context(), root, managedasset.Families()); err == nil {
		t.Fatalf("an invalid declared default branch rendered %d workflows", len(files))
	}
}

// TestEmittedWorkflowConcurrency audits managed gates, flavor variants and both licence gates.
func TestEmittedWorkflowConcurrency(t *testing.T) {
	workflows := emittedWorkflows(t)
	if len(workflows) > ghworkflow.MaxFiles {
		t.Fatalf("too many emitted workflows to audit: %d", len(workflows))
	}
	for i := 0; i < len(workflows) && i < ghworkflow.MaxFiles; i++ {
		checkEmittedConcurrency(t, workflows[i].Path, workflows[i].Content)
	}
	checkEmittedConcurrency(t, "reuse", mustReuseWorkflow(t, forge.FallbackDefaultBranch))
	checkEmittedConcurrency(t, "licence", renderPluranoLicenceWorkflow(forge.FallbackDefaultBranch, forge.PluranoHoristesLicenceWorkflowSHA))
}

// checkEmittedConcurrency runs the offline trigger audit on one adopter workflow.
func checkEmittedConcurrency(t *testing.T, name, workflow string) {
	t.Helper()
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, ghworkflow.Dir, "gate.yml"), workflow)
	out, err := forge.AuditWorkflowTriggers(t.Context(), forge.WorkflowTriggerOptions{Root: root})
	if err != nil || strings.Contains(out, "concurrency group") {
		t.Errorf("%s: %v\n%s", name, err, out)
	}
}
