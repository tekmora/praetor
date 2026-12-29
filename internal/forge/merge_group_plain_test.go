// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package forge

import "testing"

// publishedWorkflows is a checkout whose default branch holds the named workflows.
func publishedWorkflows(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		writeWorkflow(t, root, name, body)
	}
	publishCheckout(t, root)
	return root
}

// plainWorkflow is a workflow of a merge group with one job, written as job after its key.
func plainWorkflow(job string) string {
	return "on: [pull_request, merge_group]\njobs:\n  a:\n" + job
}

// plainJob is a job of the plain form named A.
const plainJob = "    name: A\n    runs-on: x\n"

// proofState judges check against the default branch of the workflows in files.
func proofState(t *testing.T, files map[string]string, check StatusCheckRef) (checkState, string) {
	t.Helper()
	root := publishedWorkflows(t, files)
	proof, err := readMergeGroupProof(t.Context(), root, "main", false, forgeStateOf(t, root))
	if err != nil {
		t.Fatal(err)
	}
	proof.app = 15368
	state, word, _ := proof.judge(check)
	return state, word
}

// The plain forms are a closed list: a job of them is reported, and every other shape is unknown under one word,
// whatever a run would make of it.
func TestMergeGroupProof_PlainForms(t *testing.T) {
	const called = "on: workflow_call\njobs:\n  i: {name: I, if: \"github.event_name == 'pull_request'\", runs-on: x}\n"
	for name, tc := range map[string]struct {
		workflow, check string
		state           checkState
		word            string
	}{
		"plain":             {plainWorkflow(plainJob), "A", checkReported, ""},
		"plain, id as name": {plainWorkflow("    runs-on: x\n"), "a", checkReported, ""},
		"plain, every listed key": {"name: n\nrun-name: r\npermissions: {}\nenv: {A: b}\ndefaults: {}\n" + plainWorkflow(plainJob+
			"    permissions: {}\n    timeout-minutes: 5\n    env: {A: b}\n    defaults: {}\n    outputs: {o: x}\n    container: alpine\n    services: {}\n    steps: [{if: false, run: x}]\n"), "A", checkReported, ""},
		"plain, types":            {"on:\n  merge_group:\n    types: [checks_requested]\njobs:\n  a: {name: A, runs-on: x}\n", "A", checkReported, ""},
		"plain, runner list":      {plainWorkflow("    name: A\n    runs-on: [self-hosted, linux]\n"), "A", checkReported, ""},
		"branches filter":         {"on:\n  merge_group:\n    branches: [main]\njobs:\n  a: {name: A, runs-on: x}\n", "A", checkHidden, "filter"},
		"paths filter":            {"on:\n  merge_group:\n    paths: ['src/**']\njobs:\n  a: {name: A, runs-on: x}\n", "A", checkHidden, "filter"},
		"other type":              {"on:\n  merge_group:\n    types: [destroyed]\njobs:\n  a: {name: A, runs-on: x}\n", "A", checkHidden, "filter"},
		"workflow concurrency":    {"concurrency: ci\n" + plainWorkflow(plainJob), "A", checkHidden, "concurrency"},
		"job concurrency":         {plainWorkflow(plainJob + "    concurrency: ci\n"), "A", checkHidden, "concurrency"},
		"if true":                 {plainWorkflow(plainJob + "    if: always()\n"), "A", checkHidden, "if"},
		"negated comparison":      {plainWorkflow(plainJob + "    if: \"!github.head_ref == 'x'\"\n"), "A", checkHidden, "if"},
		"needs":                   {plainWorkflow(plainJob+"    needs: p\n") + "  p: {name: P, runs-on: x}\n", "A", checkHidden, "needs"},
		"continue-on-error":       {plainWorkflow(plainJob + "    continue-on-error: false\n"), "A", checkHidden, "continue-on-error"},
		"environment":             {plainWorkflow(plainJob + "    environment: production\n"), "A", checkHidden, "environment"},
		"matrix leg":              {plainWorkflow("    name: A\n    strategy: {matrix: {os: [l]}}\n    runs-on: x\n"), "A (l)", checkHidden, "matrix"},
		"matrix skipped once":     {plainWorkflow("    name: A\n    strategy: {matrix: {os: [l]}}\n    runs-on: x\n"), "A", checkHidden, "matrix"},
		"matrix no such leg":      {plainWorkflow("    name: A\n    strategy: {matrix: {os: [l, w], exclude: [{os: w}]}}\n    runs-on: x\n"), "A (w)", checkStalled, ""},
		"matrix run-time, shared": {plainWorkflow("    name: A ${{ matrix.t }}\n    strategy: {matrix: \"${{ fromJSON(needs.p.outputs.m) }}\"}\n    runs-on: x\n"), "A linux", checkHidden, "matrix"},
		"run-time name alone":     {plainWorkflow("    name: ${{ matrix.t }}\n    strategy: {matrix: \"${{ fromJSON(needs.p.outputs.m) }}\"}\n    runs-on: x\n"), "linux", checkStalled, ""},
		"run-time name":           {plainWorkflow("    name: A ${{ github.run_id }}\n    runs-on: x\n"), "A 7", checkHidden, "name"},
		"run-time runner":         {plainWorkflow("    name: A\n    runs-on: ${{ vars.RUNNER }}\n"), "A", checkHidden, "runs-on"},
		"runner group":            {plainWorkflow("    name: A\n    runs-on: {group: g}\n"), "A", checkHidden, "runs-on"},
		"call":                    {plainWorkflow("    name: C\n    uses: ./.github/workflows/called.yml\n"), "C / I", checkHidden, "uses"},
		"call, own name":          {plainWorkflow("    name: C\n    uses: ./.github/workflows/called.yml\n"), "C", checkHidden, "uses"},
		"call, run-time caller":   {plainWorkflow("    name: C ${{ github.run_id }}\n    uses: ./.github/workflows/called.yml\n"), "C 7 / I", checkHidden, "uses"},
		"other call":              {plainWorkflow("    name: C\n    uses: other/repo/.github/workflows/w.yml@v1\n"), "Callers / I", checkStalled, ""},
		"no trigger":              {"on: pull_request\njobs:\n  a: {name: A, runs-on: x}\n", "A", checkStalled, ""},
		"no such job":             {plainWorkflow(plainJob), "codecov/project", checkStalled, ""},
		"alias anywhere":          {"env: {X: &x y, Z: *x}\n" + plainWorkflow(plainJob), "A", checkHidden, "alias"},
		"merge key":               {"on: [merge_group]\njobs:\n  a: {<<: {if: \"false\"}, name: A, runs-on: x}\n", "A", checkHidden, "alias"},
		"alias, no trigger":       {"env: {K: &k merge_group}\non: *k\njobs:\n  a: {name: A, runs-on: x}\n", "A", checkHidden, "alias"},
		"anchor without alias":    {plainWorkflow("    name: &n A\n    runs-on: x\n"), "A", checkReported, ""},
		"constant name":           {plainWorkflow("    name: ${{ 'A' }}\n    runs-on: x\n"), "A", checkHidden, "name"},
		"constant number":         {plainWorkflow("    name: ${{ 7 }}\n    runs-on: x\n"), "7", checkHidden, "name"},
		"constant in a matrix":    {plainWorkflow("    name: ${{ 'A' }}\n    strategy: {matrix: {os: [l]}}\n    runs-on: x\n"), "A (l)", checkHidden, "matrix"},
		"another constant name":   {plainWorkflow("    name: ${{ 'A' }}\n    runs-on: x\n"), "B", checkStalled, ""},
	} {
		if state, word := proofState(t, map[string]string{"ci.yml": tc.workflow, "called.yml": called}, StatusCheckRef{Context: tc.check}); state != tc.state || word != tc.word {
			t.Errorf("%s: state %d %q, want %d %q", name, state, word, tc.state, tc.word)
		}
	}
	if state, _ := proofState(t, map[string]string{"ci.yml": plainWorkflow(plainJob)}, StatusCheckRef{Context: "A", IntegrationID: 254}); state != checkStalled {
		t.Errorf("a check of another app: state %d", state)
	}
}

// One plain job proves a check whatever else names it, and a plain job of a workflow without the trigger proves nothing.
func TestMergeGroupProof_AnyPlainJobProves(t *testing.T) {
	files := map[string]string{"a.yml": "on: pull_request\njobs:\n  a: {name: A, runs-on: x}\n", "b.yml": plainWorkflow(plainJob + "    if: always()\n")}
	if state, word := proofState(t, files, StatusCheckRef{Context: "A"}); state != checkHidden || word != "if" {
		t.Errorf("unknown beside a workflow without the trigger: %d %q", state, word)
	}
	files["c.yml"] = plainWorkflow(plainJob)
	if state, _ := proofState(t, files, StatusCheckRef{Context: "A"}); state != checkReported {
		t.Errorf("a plain job did not prove the check: %d", state)
	}
}

// A plain job of a workflow GitHub does not report as active proves nothing: disabled and unlisted are unknown.
func TestMergeGroupProof_WorkflowState(t *testing.T) {
	root := publishedWorkflows(t, map[string]string{"ci.yml": plainWorkflow(plainJob)})
	for word, states := range map[string]map[string]string{
		"":         {".github/workflows/ci.yml": "active"},
		"disabled": {".github/workflows/ci.yml": "disabled_inactivity"},
		"unread":   {".github/workflows/other.yml": "active"},
	} {
		state := forgeStateOf(t, root)
		state.Workflows = states
		proof, err := readMergeGroupProof(t.Context(), root, "main", false, state)
		if err != nil {
			t.Fatal(err)
		}
		got, why, _ := proof.judge(StatusCheckRef{Context: "A"})
		if why != word || (got == checkReported) != (word == "") {
			t.Errorf("%q: state %d %q", word, got, why)
		}
	}
}
