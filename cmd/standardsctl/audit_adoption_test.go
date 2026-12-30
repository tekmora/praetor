// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/adopt"
)

// adoptionAnswers says for each gate of runAuditGates, by the function it calls as the source spells it, whether an adoption judges it at its
// end, and as which of adopt.WorkflowGateNames, or why not.
var adoptionAnswers = map[string]string{
	"auditWorkflowTriggers": adoptionRuns + "Workflow triggers", "auditTestTimeouts": adoptionRuns + "Test timeouts",
	"auditBuildWarnings": adoptionRuns + "Build warnings (HISS-10)", "auditReleaseToken": adoptionRuns + "Release token",
	"auditDeclaredLinters": adoptionRuns + "Declared linters",

	"auditJobTimeouts": "warns and never refuses", "auditReleaseE2E": "judges a release", "auditReleaseTestLevels": "judges a release",
	"auditLiveForge": "reads the forge", "auditExpiredExceptions": "judges the day", "auditExceptionsExpiry": "judges the day",
	"auditModelCatalog": "judges the day", "auditPreMigrationTracking": "judges the Git index after a commit",

	"auditRepoIdentity": adoptionWrites, "adopt.AuditEditorSelection": adoptionWrites, "adopt.AuditRenovateEngineBumps": adoptionWrites,
	"auditLockDigestsContext": adoptionWrites, "auditBaselineAndInvariants": adoptionWrites, "auditReadmeGovernance": adoptionWrites,
	"auditReadmePresentation": adoptionWrites, "auditTidyCoverage": adoptionWrites, "auditLicensing": adoptionWrites,
	"auditAgentContextAndDevcontainer": adoptionWrites, "auditAgentProjections": adoptionWrites, "auditCavemanAgentSurfaces": adoptionWrites,
	"auditBranchProtectionAndSupplyChain": adoptionWrites, "auditPaperclipHarness": adoptionWrites, "auditCavemanConfiguredSources": adoptionWrites,
	"auditAgentDefinitions": adoptionWrites, "auditGitHooks": adoptionWrites, "auditCheckpointBundle": adoptionWrites,

	"adopt.AuditRustMSRV": adoptionLeaves, "bestpractices.Audit": adoptionLeaves, "auditMutationExclusions": adoptionLeaves, "auditDocumentationGate": adoptionLeaves,
	"auditAPICompatibilityGate": adoptionLeaves, "auditRunnerMatrix": adoptionLeaves, "auditPinnedFixturesEOL": adoptionLeaves,
	"auditBacklogCaps": adoptionLeaves, "auditUIGates": adoptionLeaves,
}

const (
	adoptionRuns   = "judged at the end of an adoption as "
	adoptionWrites = "judges what the adoption writes or records"
	adoptionLeaves = "judges what a repository declares by itself later"
)

// auditGateNames are the functions that the gates of runAuditGates call, read from its source.
func auditGateNames(t *testing.T) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "audit.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	at := slices.IndexFunc(file.Decls, func(declaration ast.Decl) bool {
		function, ok := declaration.(*ast.FuncDecl)
		return ok && function.Name.Name == "runAuditGates"
	})
	if at < 0 {
		t.Fatal("audit.go has no runAuditGates")
	}
	var names []string
	for gate := range ast.Preorder(file.Decls[at]) {
		if literal, ok := gate.(*ast.FuncLit); ok {
			names = append(names, calledIn(literal)...)
		}
	}
	return names
}

// calledIn are the functions a gate calls, without the ones that only print or give it a value.
func calledIn(gate *ast.FuncLit) []string {
	var names []string
	for node := range ast.Preorder(gate) {
		if call, ok := node.(*ast.CallExpr); ok && !slices.Contains([]string{"printRepositoryAudit", "Now", "runningBuild"}, calledName(call)) {
			names = append(names, types.ExprString(call.Fun))
		}
	}
	return names
}

// TestRunAuditGates_EveryGateHasAnAnswerForAdoption reads the gates from the source of runAuditGates: a new one needs a decision whether a
// first adoption has to name its refusal, and one that is gone leaves the list. Those an adoption judges are the ones it really runs.
func TestRunAuditGates_EveryGateHasAnAnswerForAdoption(t *testing.T) {
	gates := auditGateNames(t)
	if len(gates) < 30 {
		t.Fatalf("only %d gates found in runAuditGates", len(gates))
	}
	for _, name := range gates {
		if adoptionAnswers[name] == "" {
			t.Errorf("the audit runs %s: say in adoptionAnswers whether an adoption names its refusal", name)
		}
	}
	var judged []string
	for name, answer := range adoptionAnswers {
		if !slices.Contains(gates, name) {
			t.Errorf("adoptionAnswers names %s, which the audit does not run", name)
		}
		if gate, ok := strings.CutPrefix(answer, adoptionRuns); ok {
			judged = append(judged, gate)
		}
	}
	slices.Sort(judged)
	if run := slices.Sorted(slices.Values(adopt.WorkflowGateNames())); !slices.Equal(judged, run) {
		t.Errorf("an adoption judges %q, and adoptionAnswers says %q", run, judged)
	}
}
