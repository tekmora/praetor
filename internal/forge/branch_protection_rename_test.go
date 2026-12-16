// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
)

func TestStatusCheckRenameAllowance(t *testing.T) {
	rename := StatusContextRename{Old: "Old", New: "New"}
	for _, tc := range []struct {
		name     string
		declared []string
		live     map[string][]string
		renames  []StatusContextRename
		want     ProtectionVerdict
	}{
		{"pending", []string{"New"}, map[string][]string{"Old": {"ruleset"}}, []StatusContextRename{rename}, ProtectionPending},
		{"applied", []string{"New"}, map[string][]string{"New": {"ruleset"}}, []StatusContextRename{rename}, ProtectionEnforced},
		{"no predecessor", []string{"New"}, nil, []StatusContextRename{rename}, ProtectionDrift},
		{"no proof", []string{"New"}, map[string][]string{"Old": {"ruleset"}}, nil, ProtectionDrift},
		{"old still declared", []string{"Old", "New"}, map[string][]string{"Old": {"ruleset"}}, []StatusContextRename{rename}, ProtectionDrift},
		{"another missing", []string{"New", "Missing"}, map[string][]string{"Old": {"ruleset"}}, []StatusContextRename{rename}, ProtectionDrift},
		{"multiple windows", []string{"New"}, map[string][]string{"Old": {"ruleset"}}, []StatusContextRename{rename, {Old: "Other", New: "Another"}}, ProtectionDrift},
	} {
		t.Run(tc.name, func(t *testing.T) {
			finding := checksFindingWithRenames(tc.declared, tc.live, tc.renames)
			if finding.Verdict != tc.want {
				t.Fatalf("finding = %+v, want %s", finding, tc.want)
			}
			if tc.live != nil && tc.name == "pending" && len(tc.live["New"]) != 0 {
				t.Fatal("comparison mutated live state")
			}
		})
	}
}

func TestRequiredStatusContextRenamesInvalidInputs(t *testing.T) {
	var missing context.Context
	if _, err := RequiredStatusContextRenames(missing, t.TempDir(), "HEAD", "acme/widgets"); err == nil {
		t.Fatal("nil context accepted")
	}
	if _, err := RequiredStatusContextRenames(t.Context(), t.TempDir(), "HEAD", "invalid"); err == nil {
		t.Fatal("invalid repository accepted")
	}
}

func TestSingleContextRenameRejectsSeveralChanges(t *testing.T) {
	old := map[string]contextRenameJob{"ci.yml/build": {names: []string{"Build"}}, "ci.yml/test": {names: []string{"Test"}}}
	newJobs := map[string]contextRenameJob{"ci.yml/build": {names: []string{"Compile"}}, "ci.yml/test": {names: []string{"Tests"}}}
	if renames := singleContextRename(old, newJobs); len(renames) != 0 {
		t.Fatalf("several renames granted a window: %+v", renames)
	}
	if renames := singleContextRename(nil, newJobs); len(renames) != 0 {
		t.Fatalf("new jobs granted a window: %+v", renames)
	}
}

func TestRequiredStatusContextRenames_ReusableCallerProof(t *testing.T) {
	inline := strings.Replace(prWorkflow("Licence / REUSE lint"), "  job:", "  other:", 1)
	caller := "on: pull_request\njobs:\n  licence:\n    name: Licence\n    uses: " +
		PluranoHoristesLicenceAction + "@" + PluranoHoristesLicenceWorkflowSHA + "\n"
	for _, tc := range []struct {
		name, before, after string
		want                int
	}{
		{"positive reusable caller", prWorkflow("REUSE lint"), caller, 1},
		{"negative inline suffix", prWorkflow("REUSE lint"), inline, 0},
		{"negative inline unwrapping", caller, prWorkflow("REUSE lint"), 0},
		{"boundary stable inline job", prWorkflow("REUSE lint"), prWorkflow("Licence / REUSE lint"), 1},
		{"boundary unrelated inline job", prWorkflow("REUSE lint"), strings.Replace(inline, "Licence / REUSE lint", "Other", 1), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, base := committedWorkflowRepo(t, map[string]string{".github/workflows/ci.yml": tc.before})
			writeWorkflowFixture(t, root, "ci.yml", tc.after)
			got, err := RequiredStatusContextRenames(t.Context(), root, base, "acme/widgets")
			if err != nil || len(got) != tc.want {
				t.Fatalf("renames = %+v, %v; want %d", got, err, tc.want)
			}
		})
	}
}

func TestRequiredStatusContextRenames_FileChangeBoundary(t *testing.T) {
	old := prWorkflow("Build") + "  reuse:\n    name: REUSE lint\n"
	for _, tc := range []struct {
		name, before, after string
		want                int
	}{
		{"positive one rename", old, strings.Replace(old, "Build", "Compile", 1), 1},
		{"negative two renames with changed ID", old, prWorkflow("Compile") + "  licence:\n    name: Licence / REUSE lint\n", 0},
		{"negative rename plus addition", prWorkflow("Build"), prWorkflow("Compile") + "  extra:\n    name: Extra\n", 0},
		{"negative rename plus removal", old, prWorkflow("Compile"), 0},
		{"boundary unchanged", old, old, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, base := committedWorkflowRepo(t, map[string]string{".github/workflows/ci.yml": tc.before})
			writeWorkflowFixture(t, root, "ci.yml", tc.after)
			got, err := RequiredStatusContextRenames(t.Context(), root, base, "acme/widgets")
			if err != nil || len(got) != tc.want {
				t.Fatalf("renames = %+v, %v; want %d", got, err, tc.want)
			}
		})
	}
}

// TestUnreportedStatusContexts pins discovery of unreported status checks from a base commit or workflow run report.
func TestUnreportedStatusContexts(t *testing.T) {
	var missing context.Context
	if _, err := UnreportedStatusContexts(missing, t.TempDir(), "HEAD", "acme/widgets", nil); err == nil {
		t.Fatal("nil context accepted")
	}
	if _, err := UnreportedStatusContexts(t.Context(), t.TempDir(), "HEAD", "invalid", nil); err == nil {
		t.Fatal("invalid repository accepted")
	}
	if got, err := UnreportedStatusContexts(t.Context(), t.TempDir(), "", "acme/widgets", nil); err != nil || len(got) != 0 {
		t.Fatalf("empty commit and nil report = %v, %v; want empty", got, err)
	}

	root, base := committedWorkflowRepo(t, map[string]string{".github/workflows/ci.yml": prWorkflow("CI")})
	writeWorkflowFixture(t, root, "codeql.yml", prWorkflow("analyze (python)"))
	got, err := UnreportedStatusContexts(t.Context(), root, base, "acme/widgets", nil)
	if err != nil || !slices.Equal(got, []string{"analyze (python)"}) {
		t.Fatalf("unreported from commit = %v, %v; want [analyze (python)]", got, err)
	}

	for _, tc := range []struct {
		health WorkflowHealth
		want   []string
	}{
		{WorkflowUnknown, []string{"analyze (python)"}},
		{WorkflowNeverRun, []string{"analyze (python)"}},
		{WorkflowNoCompletedRun, []string{"analyze (python)"}},
		{WorkflowHealthy, nil},
	} {
		t.Run(string(tc.health), func(t *testing.T) {
			report := &WorkflowRunReport{Branch: "main", Findings: []WorkflowRunFinding{
				{Workflow: "ci.yml", Health: WorkflowHealthy},
				{Workflow: "codeql.yml", Health: tc.health},
			}}
			got, err := UnreportedStatusContexts(t.Context(), root, "", "acme/widgets", report)
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("unreported from runs = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

// TestUnreportedStatusContexts_RunEvidenceOverridesCommit pins positive run precedence,
// negative run evidence and absent report findings against a stale fetched commit.
func TestUnreportedStatusContexts_RunEvidenceOverridesCommit(t *testing.T) {
	root, base := committedWorkflowRepo(t, map[string]string{".github/workflows/ci.yml": prWorkflow("CI")})
	writeWorkflowFixture(t, root, "codeql.yml", prWorkflow("analyze (python)"))
	for _, tc := range []struct {
		health WorkflowHealth
		want   []string
	}{
		{WorkflowUnknown, []string{"analyze (python)"}},
		{WorkflowNeverRun, []string{"analyze (python)"}},
		{WorkflowNoCompletedRun, []string{"analyze (python)"}},
		{WorkflowHealthy, nil},
		{WorkflowFailing, nil},
		{WorkflowUndecided, nil},
		{WorkflowCalledOnly, nil},
		{WorkflowSelf, nil},
		{"absent finding", []string{"analyze (python)"}},
	} {
		t.Run(string(tc.health), func(t *testing.T) {
			report := &WorkflowRunReport{Branch: "main", Findings: []WorkflowRunFinding{
				{Workflow: "ci.yml", Health: WorkflowHealthy},
			}}
			if tc.health != "absent finding" {
				report.Findings = append(report.Findings, WorkflowRunFinding{Workflow: "codeql.yml", Health: tc.health})
			}
			got, err := UnreportedStatusContexts(t.Context(), root, base, "acme/widgets", report)
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("unreported with stale commit = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

// TestUnreportedStatusContexts_RemovedCommittedContext denies commit-based allowances
// when the current workflow removes or replaces a committed required context.
func TestUnreportedStatusContexts_RemovedCommittedContext(t *testing.T) {
	for _, tc := range []struct {
		name, before, after string
	}{
		{"removed", prWorkflow("CI") + "  old:\n    name: Old\n", prWorkflow("CI")},
		{"replaced", prWorkflow("CI"), prWorkflow("Compile")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, base := committedWorkflowRepo(t, map[string]string{".github/workflows/ci.yml": tc.before})
			writeWorkflowFixture(t, root, "ci.yml", tc.after)
			got, err := UnreportedStatusContexts(t.Context(), root, base, "acme/widgets", nil)
			if err != nil || len(got) != 0 {
				t.Fatalf("removed committed context = %v, %v; want empty", got, err)
			}
		})
	}
}

// TestUnreportedStatusContexts_AbsentObject pins error handling when a committed workflow git object is absent.
func TestUnreportedStatusContexts_AbsentObject(t *testing.T) {
	root, base := committedWorkflowRepo(t, map[string]string{".github/workflows/ci.yml": prWorkflow("CI")})
	removeLooseObject(t, root, base, ".github/workflows/ci.yml")
	if got, err := UnreportedStatusContexts(t.Context(), root, base, "acme/widgets", nil); !errors.Is(err, ErrCommittedWorkflowAbsent) || got != nil {
		t.Fatalf("absent committed workflow = %v, %v; want ErrCommittedWorkflowAbsent", got, err)
	}
}

// TestUnreportedStatusContexts_InFlightJob compares job names across all default-branch workflows.
func TestUnreportedStatusContexts_InFlightJob(t *testing.T) {
	root, base := committedWorkflowRepo(t, map[string]string{
		".github/workflows/ci.yml":    prWorkflow("CI"),
		".github/workflows/other.yml": prWorkflow("Shared"),
	})
	testsupport.RunFixtureGit(t, root, []string{"switch", "-c", "feature"})
	writeWorkflowFixture(t, root, "ci.yml", prWorkflow("CI")+"  shared:\n    name: Shared\n  windows:\n    name: Windows\n")
	testsupport.RunFixtureGit(t, root, []string{"add", "-A"}, []string{"commit", "-m", "add jobs"},
		[]string{"update-ref", "refs/remotes/origin/feature", "HEAD"})
	report := &WorkflowRunReport{Branch: "main", Findings: []WorkflowRunFinding{
		{Workflow: "ci.yml", Health: WorkflowHealthy},
		{Workflow: "other.yml", Health: WorkflowHealthy},
	}}
	got, err := UnreportedStatusContexts(t.Context(), root, base, "acme/widgets", report,
		WithDeclaredStatusContexts([]string{"Windows", "external"}))
	if err != nil || !slices.Equal(got, []string{"Windows"}) {
		t.Fatalf("unreported = %v, %v; want only Windows", got, err)
	}
	report.Branch = "feature"
	got, err = UnreportedStatusContexts(t.Context(), root, base, "acme/widgets", report)
	if err != nil || len(got) != 0 {
		t.Fatalf("default branch excused %v, %v", got, err)
	}
	testsupport.RecordOriginHead(t, root, "feature")
	got, err = UnreportedStatusContexts(t.Context(), root, base, "acme/widgets", nil)
	if err != nil || len(got) != 0 {
		t.Fatalf("default branch without run evidence excused %v, %v", got, err)
	}
	report.Branch = "main"
	testsupport.RunFixtureGit(t, root, []string{"switch", "-c", "local-only"})
	got, err = UnreportedStatusContexts(t.Context(), root, base, "acme/widgets", report)
	if err != nil || len(got) != 0 {
		t.Fatalf("unpushed checkout excused %v, %v", got, err)
	}
}

// TestLiveRequiredStatusContexts covers the exact live union used by the audit and merge queue.
func TestLiveRequiredStatusContexts(t *testing.T) {
	live := matchingRuleset(t)
	live.Legacy = &LegacyBranchProtection{RequiredStatusChecks: &LegacyStatusChecks{Contexts: []string{"CI", "Build"}}}
	got, err := live.RequiredStatusContexts()
	if err != nil || !slices.Equal(got, []string{"Build", "CI"}) {
		t.Fatalf("live union = %v, %v", got, err)
	}
	live = &LiveBranchProtection{}
	if got, err := live.RequiredStatusContexts(); err != nil || len(got) != 0 {
		t.Fatalf("unprotected branch = %v, %v", got, err)
	}
	live.Rules = []LiveBranchRule{{Type: "required_status_checks", Parameters: []byte("{")}}
	if got, err := live.RequiredStatusContexts(); err == nil || got != nil {
		t.Fatalf("malformed status rule = %v, %v", got, err)
	}
}

// TestUnreportedStatusContexts_ExistingWorkflowJoinsQueue distinguishes a new trigger from a new file.
func TestUnreportedStatusContexts_ExistingWorkflowJoinsQueue(t *testing.T) {
	root, base := committedWorkflowRepo(t, map[string]string{".github/workflows/ci.yml": prWorkflow("CI")})
	testsupport.RunFixtureGit(t, root, []string{"branch", "-M", "main"})
	testsupport.RecordOriginHead(t, root, "main")
	queued := strings.Replace(prWorkflow("CI"), "  pull_request:", "  pull_request:\n  merge_group:", 1)
	writeWorkflowFixture(t, root, "ci.yml", queued+"  windows:\n    name: Windows\n")
	testsupport.RunFixtureGit(t, root, []string{"add", "-A"}, []string{"commit", "-m", "join queue"})
	for _, checkout := range []string{"main", "--detach"} {
		testsupport.RunFixtureGit(t, root, []string{"switch", checkout})
		got, err := UnreportedStatusContexts(t.Context(), root, base, "acme/widgets", nil, ForMergeQueue(true))
		if err != nil || len(got) != 0 {
			t.Errorf("%s excused existing workflow checks %v, %v", checkout, got, err)
		}
	}
}

// TestUnreportedStatusContexts_UnpushedHead requires a named branch pushed at the checkout commit.
func TestUnreportedStatusContexts_UnpushedHead(t *testing.T) {
	root, base := committedWorkflowRepo(t, map[string]string{".github/workflows/ci.yml": prWorkflow("CI")})
	testsupport.RunFixtureGit(t, root, []string{"switch", "-c", "feature"})
	writeWorkflowFixture(t, root, "ci.yml", prWorkflow("CI")+"  windows:\n    name: Windows\n")
	testsupport.RunFixtureGit(t, root, []string{"add", "-A"}, []string{"commit", "-m", "add Windows"},
		[]string{"update-ref", "refs/remotes/origin/feature", base})
	report := &WorkflowRunReport{Branch: "main"}
	got, err := UnreportedStatusContexts(t.Context(), root, base, "acme/widgets", report)
	if err != nil || len(got) != 0 {
		t.Errorf("tracking ref behind HEAD excused %v, %v", got, err)
	}
	testsupport.RunFixtureGit(t, root, []string{"update-ref", "refs/remotes/origin/feature", "HEAD"},
		[]string{"switch", "--detach"})
	got, err = UnreportedStatusContexts(t.Context(), root, base, "acme/widgets", report)
	if err != nil || len(got) != 0 {
		t.Errorf("detached HEAD excused %v, %v", got, err)
	}
}

// TestUnreportedStatusContexts_MatrixBoundary covers additions across two existing workflows.
func TestUnreportedStatusContexts_MatrixBoundary(t *testing.T) {
	for _, total := range []int{256, 257, 258} {
		t.Run(strconv.Itoa(total), func(t *testing.T) {
			root, base := committedWorkflowRepo(t, map[string]string{
				".github/workflows/a.yml": prWorkflow("A"),
				".github/workflows/b.yml": prWorkflow("B"),
			})
			testsupport.RunFixtureGit(t, root, []string{"switch", "-c", "feature"})
			for name, legs := range map[string]int{"A": total / 2, "B": total - total/2} {
				body := prWorkflow(name) + "  matrix:\n    name: " + name + " ${{ matrix.os }}\n" +
					"    strategy:\n      matrix:\n        os: " + axisValues(legs) + "\n"
				writeWorkflowFixture(t, root, strings.ToLower(name)+".yml", body)
			}
			testsupport.RunFixtureGit(t, root, []string{"add", "-A"}, []string{"commit", "-m", "add matrix jobs"},
				[]string{"update-ref", "refs/remotes/origin/feature", "HEAD"})
			report := &WorkflowRunReport{Branch: "main"}
			got, err := UnreportedStatusContexts(t.Context(), root, base, "acme/widgets", report)
			if err != nil || len(got) != total || !slices.Contains(got, "B v"+strconv.Itoa(total-total/2-1)) {
				t.Fatalf("got %d additions, %v; want %d including last B leg", len(got), err, total)
			}
		})
	}
}
