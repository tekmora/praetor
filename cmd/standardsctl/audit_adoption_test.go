// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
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
	source, err := os.ReadFile("audit.go")
	if err != nil {
		t.Fatal(err)
	}
	names, err := gateNamesIn(source)
	if err != nil {
		t.Fatal(err)
	}
	return names
}

// gateNamesIn reads what the function literals of runAuditGates in source call. A gate that is no function literal is an error, since what it
// calls stands elsewhere, and so is an append, which could bring one.
func gateNamesIn(source []byte) ([]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), "audit.go", source, 0)
	if err != nil {
		return nil, err
	}
	at := slices.IndexFunc(file.Decls, func(declaration ast.Decl) bool {
		function, ok := declaration.(*ast.FuncDecl)
		return ok && function.Name.Name == "runAuditGates"
	})
	if at < 0 {
		return nil, errors.New("audit.go has no runAuditGates")
	}
	var names []string
	for node := range ast.Preorder(file.Decls[at]) {
		switch node := node.(type) {
		case *ast.FuncLit:
			names = append(names, calledIn(node)...)
		case *ast.CallExpr:
			if calledName(node) == "append" {
				return nil, errors.New("runAuditGates appends to a list: write every gate into the list itself")
			}
		case *ast.CompositeLit:
			if err := literalGates(node); err != nil {
				return nil, err
			}
		}
	}
	return names, nil
}

// literalGates refuses a list of functions that holds anything but function literals.
func literalGates(list *ast.CompositeLit) error {
	array, ok := list.Type.(*ast.ArrayType)
	if !ok {
		return nil
	}
	if _, ok := array.Elt.(*ast.FuncType); !ok {
		return nil
	}
	for _, gate := range list.Elts {
		if _, ok := gate.(*ast.FuncLit); !ok {
			return fmt.Errorf("the gate %s is no function literal: write func() error { return %[1]s() }", types.ExprString(gate))
		}
	}
	return nil
}

// Planted: a gate that stands in the list by its name, or that an append adds, needed no answer. Now both are refused.
func TestGateNamesIn_Negative_GateOutOfSight(t *testing.T) {
	const source = "package main\nfunc runAuditGates() {\n\tgates := []func() error{\n\t\tfunc() error { return auditOld() },\n%s\t}\n%s\t_ = gates\n}\n"
	if names, err := gateNamesIn(fmt.Appendf(nil, source, "", "\tlater := func() error { return auditLater() }\n\t_ = later\n")); err != nil ||
		!slices.Equal(names, []string{"auditOld", "auditLater"}) {
		t.Errorf("read %q, %v", names, err)
	}
	for _, planted := range [][3]string{
		{"\t\tauditNewGate,\n", "", "auditNewGate"},
		{"", "\tgates = append(gates, func() error { return auditNewGate() })\n", "appends"},
		{"", "\tgates = append(gates, auditNewGate)\n", "appends"},
	} {
		if _, err := gateNamesIn(fmt.Appendf(nil, source, planted[0], planted[1])); err == nil || !strings.Contains(err.Error(), planted[2]) {
			t.Errorf("%q: %v", planted, err)
		}
	}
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
