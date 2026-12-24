// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// workflowRepository is a repository holding one workflow per entry of files.
func workflowRepository(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, ".github", "workflows")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// unresolvedShapes are the jobs whose check name only a workflow run knows (#2250), each beside
// the job "gate", which the file does name.
var unresolvedShapes = map[string]string{
	"expression in a matrix name": "    name: Wheels ${{ startsWith(matrix.os, 'mac') && 'macOS' || 'Linux' }}\n    strategy:\n      matrix:\n        os: [a]\n",
	"expression without a matrix": "    name: Build ${{ github.ref }}\n",
	"dynamic matrix":              "    strategy:\n      matrix: ${{ fromJSON(needs.plan.outputs.matrix) }}\n",
	"dynamic axis":                "    strategy:\n      matrix:\n        os: ${{ fromJSON(vars.IMAGES) }}\n",
}

// Positive: the job only a run can name is left out and every other required job stays.
func TestRequiredStatusContexts_Positive_LeavesOutWhatOnlyARunCanName(t *testing.T) {
	for label, body := range unresolvedShapes {
		t.Run(label, func(t *testing.T) {
			root := workflowRepository(t, map[string]string{
				"ci.yml": "on: pull_request\njobs:\n  wheels:\n" + body + "  gate:\n    name: CI success\n",
			})
			got, err := RequiredStatusContexts(t.Context(), root)
			if err != nil || !slices.Equal(got, []string{"CI success"}) {
				t.Errorf("contexts %q, %v; want only the gate", got, err)
			}
		})
	}
}

// Negative: a workflow GitHub itself would reject is still refused.
func TestRequiredStatusContexts_Negative_StillRefusesARejectedMatrix(t *testing.T) {
	root := workflowRepository(t, map[string]string{
		"ci.yml": "on: pull_request\njobs:\n  test:\n    strategy:\n      matrix:\n        os: [a]\n        exclude:\n          - build: false\n",
	})
	if got, err := RequiredStatusContexts(t.Context(), root); err == nil || !strings.Contains(err.Error(), "which no axis declares") {
		t.Errorf("contexts %q, %v; want the refusal", got, err)
	}
}

// Boundary: an aggregate that only a run can name covers nothing, so the jobs it needs stay
// required; leaving both out would drop the branch's only gate. A called workflow that holds only
// such a job adds no check for the calling job.
func TestRequiredStatusContexts_Boundary_UnnamedAggregateAndReusableCall(t *testing.T) {
	aggregate := workflowRepository(t, map[string]string{"ci.yml": "on: pull_request\njobs:\n  lint:\n    name: Lint\n" +
		"  gate:\n    name: Gate ${{ github.ref }}\n    if: always()\n    needs: [lint]\n    runs-on: ubuntu-latest\n    steps:\n" +
		"      - if: contains(needs.*.result, 'failure') || contains(needs.*.result, 'cancelled')\n        run: exit 1\n"})
	if got, err := RequiredStatusContexts(t.Context(), aggregate); err != nil || !slices.Equal(got, []string{"Lint"}) {
		t.Errorf("unnamed aggregate: %q, %v; want the job it needs", got, err)
	}
	reusable := workflowRepository(t, map[string]string{
		"ci.yml":     "on: pull_request\njobs:\n  call:\n    uses: ./.github/workflows/called.yml\n  gate:\n    name: Gate\n",
		"called.yml": "on: workflow_call\njobs:\n  build:\n    name: Build ${{ github.ref }}\n",
	})
	if got, err := RequiredStatusContexts(t.Context(), reusable); err != nil || !slices.Equal(got, []string{"Gate"}) {
		t.Errorf("reusable call: %q, %v; want only the gate", got, err)
	}
}

// Positive and Negative: the selection names each job it leaves out once, with its workflow, and
// names nothing where the file shows every check.
func TestOnUnresolvedCheck_PositiveNegative_NamesWorkflowAndJob(t *testing.T) {
	root := workflowRepository(t, map[string]string{
		"ci.yml": "on: pull_request\njobs:\n  wheels:\n    name: Build ${{ github.ref }}\n  gate:\n    name: CI success\n",
	})
	var named []string
	report := OnUnresolvedCheck(func(check UnresolvedCheck) { named = append(named, check.String()) })
	if _, err := RequiredStatusContexts(t.Context(), root, report); err != nil {
		t.Fatal(err)
	}
	if len(named) != 1 || !strings.HasPrefix(named[0], `.github/workflows/ci.yml: job "wheels" is not a required status check`) ||
		!strings.Contains(named[0], "status_contexts") {
		t.Errorf("reported %q", named)
	}
	named = nil
	shown := workflowRepository(t, map[string]string{"ci.yml": "on: pull_request\njobs:\n  gate:\n    name: CI success\n"})
	if _, err := RequiredStatusContexts(t.Context(), shown, report); err != nil || len(named) != 0 {
		t.Errorf("a workflow the file shows: reported %q, %v", named, err)
	}
}

// unresolvedNames runs the repository-wide selection over files and returns its contexts and one
// line per job it left out.
func unresolvedNames(t *testing.T, files map[string]string) (contexts, named []string, err error) {
	t.Helper()
	root := workflowRepository(t, files)
	contexts, err = RequiredStatusContexts(t.Context(), root, OnUnresolvedCheck(func(check UnresolvedCheck) {
		named = append(named, check.String())
	}))
	return contexts, named, err
}

// gateSteps are the steps of an aggregate the file proves (provenAggregateNeeds).
const unresolvedGateSteps = "    if: always()\n    needs: [lint]\n    runs-on: ubuntu-latest\n    steps:\n" +
	"      - if: contains(needs.*.result, 'failure') || contains(needs.*.result, 'cancelled')\n        run: exit 1\n"

// Positive and Boundary: an aggregate of a reusable workflow that the call's inputs name covers
// the jobs it needs; one the call leaves to the run covers none of them.
func TestRequiredStatusContexts_PositiveBoundary_AggregateNamedByCallInputs(t *testing.T) {
	called := "on:\n  workflow_call:\n    inputs:\n      flavour:\n        type: string\njobs:\n" +
		"  lint:\n    name: Lint\n  gate:\n    name: Gate ${{ inputs.flavour }}\n" + unresolvedGateSteps
	caller := "on: pull_request\njobs:\n  ci:\n    name: CI\n    uses: ./.github/workflows/reuse.yml\n    with:\n      flavour: "

	got, named, err := unresolvedNames(t, map[string]string{"ci.yml": caller + "full\n", "reuse.yml": called})
	if err != nil || !slices.Equal(got, []string{"CI / Gate full"}) || len(named) != 0 {
		t.Errorf("literal input: contexts %q, left out %q, %v; want only the aggregate", got, named, err)
	}
	got, named, err = unresolvedNames(t, map[string]string{"ci.yml": caller + "${{ github.ref }}\n", "reuse.yml": called})
	if err != nil || !slices.Equal(got, []string{"CI / Lint"}) || len(named) != 1 {
		t.Errorf("run-time input: contexts %q, left out %q, %v; want the job the aggregate needs", got, named, err)
	}
}

// Negative: a matrix GitHub rejects is refused, also when another part of it holds a value only a
// run knows, whichever of the two the file spells first.
func TestRequiredStatusContexts_Negative_RejectedMatrixBesideARunTimeValue(t *testing.T) {
	cases := map[string]struct{ matrix, want string }{
		"bad exclude beside an expression value":  {"        os: [a]\n        ref: ['${{ github.ref }}']\n        exclude:\n          - build: false\n", "which no axis declares"},
		"bad exclude beside an expression axis":   {"        ref: ${{ fromJSON(vars.X) }}\n        exclude:\n          - build: false\n", "which no axis declares"},
		"empty axis after an expression axis":     {"        ref: ${{ fromJSON(vars.X) }}\n        os: []\n", "has no values"},
		"empty axis beside an expression value":   {"        os: []\n        ref: ['${{ github.ref }}']\n", "has no values"},
		"scalar axis after an expression axis":    {"        ref: ${{ fromJSON(vars.X) }}\n        os: linux\n", "not a list"},
		"scalar axis before an expression axis":   {"        os: linux\n        ref: ${{ fromJSON(vars.X) }}\n", "not a list"},
		"empty axis beside an expression include": {"        os: []\n        include: ${{ fromJSON(vars.X) }}\n", "has no values"},
		"scalar entry after an expression entry":  {"        os: [a]\n        include:\n          - ${{ fromJSON(vars.X) }}\n          - b\n", "not a mapping"},
		"scalar list beside an expression axis":   {"        os: ${{ fromJSON(vars.X) }}\n        exclude: none\n", "not a list"},
	}
	for label, tc := range cases {
		t.Run(label, func(t *testing.T) {
			got, named, err := unresolvedNames(t, map[string]string{
				"ci.yml": "on: pull_request\njobs:\n  test:\n    strategy:\n      matrix:\n" + tc.matrix,
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("contexts %q, left out %q, %v; want the refusal %q", got, named, err, tc.want)
			}
		})
	}
}

// Boundary: an exclude that only a run can decide leaves the job out instead of refusing it.
func TestRequiredStatusContexts_Boundary_ExcludeOnlyARunCanDecide(t *testing.T) {
	got, named, err := unresolvedNames(t, map[string]string{"ci.yml": "on: pull_request\njobs:\n  test:\n    strategy:\n" +
		"      matrix:\n        os: ['${{ github.ref }}', b]\n        exclude:\n          - os: b\n  gate:\n    name: Gate\n"})
	if err != nil || !slices.Equal(got, []string{"Gate"}) || len(named) != 1 {
		t.Errorf("contexts %q, left out %q, %v; want only the gate", got, named, err)
	}
}

// Positive and Boundary: one job of a reusable workflow that only a run can name is left out and
// named with its workflow; the other jobs of the same workflow stay required.
func TestRequiredStatusContexts_PositiveBoundary_ReusableKeepsItsOtherJobs(t *testing.T) {
	got, named, err := unresolvedNames(t, map[string]string{
		"ci.yml": "on: pull_request\njobs:\n  ci:\n    name: CI\n    uses: ./.github/workflows/reuse.yml\n",
		"reuse.yml": "on: workflow_call\njobs:\n  lint:\n    name: Lint\n  report:\n    name: Report ${{ github.run_id }}\n" +
			"  unit:\n    name: Unit\n",
	})
	if err != nil || !slices.Equal(got, []string{"CI / Lint", "CI / Unit"}) {
		t.Fatalf("contexts %q, %v; want the two jobs the file names", got, err)
	}
	if len(named) != 1 || !strings.HasPrefix(named[0], `.github/workflows/reuse.yml: job "report" is not a required status check`) ||
		!strings.Contains(named[0], `job "ci" of .github/workflows/ci.yml`) {
		t.Errorf("left out %q", named)
	}
}

// Negative: a job name GitHub rejects is refused, not left out: a context that jobs.<job_id>.name
// does not get, a function it may not call, or an expression or string that is not closed.
func TestRequiredStatusContexts_Negative_NameGitHubRejects(t *testing.T) {
	names := []string{
		"Env ${{ env.X }}", "${{ secrets.TOKEN }}", "On ${{ runner.os }}", "${{ format('{0}', job.status) }}",
		"${{ steps.a.outputs.b }}", "${{ always() }}", "Files ${{ hashFiles('go.sum') }}", "${{ nosuch.value }}",
		"Broken ${{ github.ref", "${{ format('{0}, github.ref) }}", "Two ${{ github.ref }} ${{ env.X }}",
	}
	for _, name := range names {
		for _, matrix := range []string{"", "    strategy:\n      matrix:\n        os: [a]\n"} {
			got, named, err := unresolvedNames(t, map[string]string{
				"ci.yml": "on: pull_request\njobs:\n  test:\n    name: \"" + name + "\"\n" + matrix,
			})
			if err == nil || !strings.Contains(err.Error(), "GitHub rejects") {
				t.Errorf("name %q, matrix %t: contexts %q, left out %q, %v; want the refusal", name, matrix != "", got, named, err)
			}
		}
	}
}

// Boundary: an expression GitHub accepts in a job name is left out, not refused: every context the
// name may read, a property or string that only spells another one, functions and literals.
func TestRequiredStatusContexts_Boundary_NameGitHubAccepts(t *testing.T) {
	names := []string{
		"${{ needs.plan-job.outputs.env }}", "${{ vars.X }}", "${{ inputs.runner }}", "${{ strategy.job-index }}",
		"${{ github.event.env }}", "${{ github.ref == 'env.X }}' }}", "${{ fromJSON(vars.X).secrets }}",
		"${{ contains(github.ref, 'a') && 1e3 || -0xff }}", "${{ !true || null != NaN }}", "${{ GitHub.ref }}",
		"${{ github.event.pull_request.labels.*.name }}", "${{ join(matrix['os'], ', ') }}",
	}
	for _, name := range names {
		got, named, err := unresolvedNames(t, map[string]string{
			"ci.yml": "on: pull_request\njobs:\n  test:\n    name: \"" + name + "\"\n  gate:\n    name: Gate\n",
		})
		if err != nil || !slices.Equal(got, []string{"Gate"}) || len(named) != 1 {
			t.Errorf("name %q: contexts %q, left out %q, %v; want it left out", name, got, named, err)
		}
	}
}

// Boundary: a job of a workflow that a shared workflow calls by "./" lives in that repository, so
// the job left out is named with it and its commit, not with a path of this repository.
func TestOnUnresolvedCheck_Boundary_NamesTheForeignSiblingWorkflow(t *testing.T) {
	bodies := map[string]string{
		"/repos/plurano/horistes":                                `{"default_branch":"trunk"}`,
		"/repos/plurano/horistes/compare/trunk..." + rawForgeSHA: `{"status":"behind"}`,
		"/repos/plurano/horistes/contents/.github/workflows/licence.yml": "on: workflow_call\njobs:\n  nested:\n" +
			"    name: Nested\n    uses: ./.github/workflows/sibling.yml\n",
		"/repos/plurano/horistes/contents/.github/workflows/sibling.yml": "on: workflow_call\njobs:\n  lint:\n" +
			"    name: Lint\n  report:\n    name: Report ${{ github.run_id }}\n",
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := w.Write([]byte(bodies[r.URL.Path])); err != nil {
			t.Errorf("reply: %v", err)
		}
	}))
	defer server.Close()
	ctx := WithWorkflowAudit(t.Context(), func(context.Context) (*GitHubDriver, string) {
		return NewGitHubDriver("test-token", server.URL), ""
	})
	root := workflowRepository(t, map[string]string{"ci.yml": unreadCallWorkflow("Licence")})
	var left []UnresolvedCheck
	got, err := RequiredStatusContexts(ctx, root, OnUnresolvedCheck(func(check UnresolvedCheck) { left = append(left, check) }))
	if err != nil || !slices.Equal(got, []string{"Licence / Nested / Lint"}) || len(left) != 1 {
		t.Fatalf("contexts %q, left out %v, %v; want the named job of the sibling", got, left, err)
	}
	want := "plurano/horistes/.github/workflows/sibling.yml@" + rawForgeSHA
	if left[0].Workflow != want || left[0].Job != "report" || left[0].CallerJob != "licence" {
		t.Errorf("left out %s job %q under %q, want %s job report under licence", left[0].Workflow, left[0].Job, left[0].CallerJob, want)
	}
}

// unresolvedAggregate is one aggregate job named name over needs, in the proven shape.
func unresolvedAggregate(id, name, needs string) string {
	return "  " + id + ":\n    name: " + name + "\n" + strings.Replace(unresolvedGateSteps, "[lint]", "["+needs+"]", 1)
}

// Positive, Negative and Boundary: an aggregate only a run can name still covers what it needs
// while a named aggregate covers it, however long that chain is; with no named aggregate above,
// it covers nothing. A reusable workflow reads the same.
func TestRequiredStatusContexts_PositiveNegativeBoundary_UnnamedAggregateUnderANamedOne(t *testing.T) {
	const lint = "  lint:\n    name: Lint\n"
	cases := map[string]struct {
		jobs        string
		want        []string
		leftOutJobs int
	}{
		"under a named one": {unresolvedAggregate("inner", "Inner ${{ github.ref }}", "lint") +
			unresolvedAggregate("outer", "Gate", "inner"), []string{"Gate"}, 0},
		"two unnamed under a named one": {unresolvedAggregate("a", "A ${{ github.ref }}", "lint") +
			unresolvedAggregate("b", "B ${{ github.ref }}", "a") + unresolvedAggregate("c", "Gate", "b"), []string{"Gate"}, 0},
		"under an unnamed one": {unresolvedAggregate("inner", "Inner ${{ github.ref }}", "lint") +
			unresolvedAggregate("outer", "Outer ${{ github.ref }}", "inner"), []string{"Lint"}, 2},
	}
	for label, tc := range cases {
		t.Run(label, func(t *testing.T) {
			got, named, err := unresolvedNames(t, map[string]string{"ci.yml": "on: pull_request\njobs:\n" + lint + tc.jobs})
			if err != nil || !slices.Equal(got, tc.want) || len(named) != tc.leftOutJobs {
				t.Errorf("contexts %q, left out %q, %v; want %q", got, named, err, tc.want)
			}
			got, named, err = unresolvedNames(t, map[string]string{
				"ci.yml":    "on: pull_request\njobs:\n  ci:\n    name: CI\n    uses: ./.github/workflows/reuse.yml\n",
				"reuse.yml": "on: workflow_call\njobs:\n" + lint + tc.jobs,
			})
			want := []string{"CI / " + tc.want[0]}
			if err != nil || !slices.Equal(got, want) || len(named) != tc.leftOutJobs {
				t.Errorf("called: contexts %q, left out %q, %v; want %q", got, named, err, want)
			}
		})
	}
}

// Positive and Boundary: an input the call leaves to the run does not stop a name that reads
// only literal ones; a name that reads it stays unnamed, its default notwithstanding.
func TestRequiredStatusContexts_PositiveBoundary_EachCallInputSettlesAlone(t *testing.T) {
	got, named, err := unresolvedNames(t, map[string]string{
		"ci.yml": "on: pull_request\njobs:\n  ci:\n    name: CI\n    uses: ./.github/workflows/reuse.yml\n" +
			"    with:\n      flavour: x\n      sha: ${{ github.sha }}\n",
		"reuse.yml": "on:\n  workflow_call:\n    inputs:\n      flavour:\n        type: string\n      sha:\n        type: string\n" +
			"        default: head\njobs:\n  unit:\n    name: Unit ${{ inputs.flavour }}\n  at:\n    name: At ${{ inputs.sha }}\n",
	})
	if err != nil || !slices.Equal(got, []string{"CI / Unit x"}) {
		t.Fatalf("contexts %q, %v; want the name the literal input settles", got, err)
	}
	if len(named) != 1 || !strings.Contains(named[0], `job "at"`) {
		t.Errorf("left out %q, want the job that reads the run-time input", named)
	}
}

// Boundary: a called job reached through two nested calls of one calling job is named once.
func TestOnUnresolvedCheck_Boundary_OneWarningPerCalledJob(t *testing.T) {
	_, named, err := unresolvedNames(t, map[string]string{
		"ci.yml": "on: pull_request\njobs:\n  call:\n    name: CI\n    uses: ./.github/workflows/mid.yml\n",
		"mid.yml": "on: workflow_call\njobs:\n  one:\n    uses: ./.github/workflows/leaf.yml\n" +
			"  two:\n    uses: ./.github/workflows/leaf.yml\n",
		"leaf.yml": "on: workflow_call\njobs:\n  report:\n    name: Report ${{ github.run_id }}\n",
	})
	if err != nil || len(named) != 1 {
		t.Errorf("left out %q, %v; want one line", named, err)
	}
}

// Positive and Negative: behind a merge queue a job of a workflow without merge_group that only a
// run can name is warned about too, although no queue omission line can list it.
func TestOnUnresolvedCheck_PositiveNegative_WorkflowTheQueueLeavesOut(t *testing.T) {
	root := workflowRepository(t, map[string]string{"ci.yml": "on: pull_request\njobs:\n  wheels:\n    name: Build ${{ github.ref }}\n"})
	var left []string
	report := OnUnresolvedCheck(func(check UnresolvedCheck) { left = append(left, check.Job) })
	got, err := RequiredStatusContexts(t.Context(), root, ForMergeQueue(true), report)
	if err != nil || len(got) != 0 || !slices.Equal(left, []string{"wheels"}) {
		t.Errorf("contexts %q, left out %q, %v; want the job named", got, left, err)
	}
	if omissions, err := QueueOmissions(t.Context(), root, nil, true); err != nil || len(omissions) != 0 {
		t.Errorf("queue omissions %q, %v; want none for a job with no name to list", omissions, err)
	}
	if got, err := RequiredStatusContexts(t.Context(), root, OnUnresolvedCheck(nil)); err != nil || len(got) != 0 {
		t.Errorf("without a report: contexts %q, %v; want the job left out in silence", got, err)
	}
}
