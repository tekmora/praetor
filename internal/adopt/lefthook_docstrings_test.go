// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const customPush = "# local policy\npre-push:\n  parallel: false\n  commands:\n    gate: # keep\n      run: make verify\n"
const pushCheck = "sh .config/lefthook/engine.sh docstrings check --pre-push"

// adoptPush runs just the hooks step and checks the report for adoption errors.
func adoptPush(t *testing.T, opts AdoptOptions) *AdoptReport {
	t.Helper()
	rep, err := adoptOrStep(t, opts, false, reconcileGitHooks)
	if err != nil {
		t.Fatal(err)
	}
	assertNoIssues(t, rep)
	return rep
}

// TestAdoptDocstringsMerge checks the preview, actual content, activation boundary and repeat run.
func TestAdoptDocstringsMerge(t *testing.T) {
	root := newTestRepo(t, "custom-push")
	path := filepath.Join(root, lefthookFile)
	original := crlfText(customPush + "post-commit:\n  commands:\n    notify: {run: make notify}\n")
	mustWrite(t, path, original)
	opts := AdoptOptions{Path: root, LockSourceRoot: newAdoptLockSource(t), DryRun: true}
	preview := adoptPush(t, opts)
	if !hasAction(preview, lefthookFile, actionMerge) || !strings.Contains(lefthookDetails(preview), "docstrings") {
		t.Errorf("missing planned docstrings merge: %s", lefthookDetails(preview))
	}
	if mustRead(t, path) != original {
		t.Fatal("preview edited the repository")
	}
	opts.DryRun = false
	rep := adoptPush(t, opts)
	got := mustRead(t, path)
	assertPushMerge(t, rep, got)
	opts.Force = true
	again := adoptPush(t, opts)
	if hasAction(again, lefthookFile, actionMerge) || mustRead(t, path) != got || installedHook(t, root) != "none" {
		t.Fatal("repeat adoption changed or activated repository hooks")
	}
}

// assertPushMerge checks both the exact surrounding text and the decoded command.
func assertPushMerge(t *testing.T, rep *AdoptReport, got string) {
	t.Helper()
	if !hasAction(rep, lefthookFile, actionMerge) || !strings.HasPrefix(got, crlfText(customPush)) ||
		strings.Contains(strings.ReplaceAll(got, "\r\n", ""), "\n") || !strings.HasSuffix(got, "    notify: {run: make notify}\r\n") {
		t.Fatalf("expected a targeted merge retaining repository text: %s", got)
	}
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(got), &parsed); err != nil {
		t.Fatal(err)
	}
	job := decodedJob(t, parsed, "pre-push", "docstrings")
	if job["use_stdin"] != true || job["run"] != pushCheck {
		t.Fatalf("wrong docstrings job: %v", job)
	}
}

// TestAdoptDocstringsEffective checks direct, inherited and local jobs under repository names.
func TestAdoptDocstringsEffective(t *testing.T) {
	const own = "pre-push:\n  jobs:\n    - name: coverage\n      run: praetorctl docstrings check --pre-push\n"
	for _, tc := range []struct {
		name, main string
		files      map[string]string
	}{
		{"own", own, nil},
		{"explicit flag", customPush + "    own: {run: standardsctl docstrings check --path . --pre-push=true}\n", nil},
		{"group sibling", "pre-push:\n  jobs:\n    - name: checks\n      group:\n        jobs:\n" +
			"          - {name: coverage, run: praetorctl docstrings check --pre-push}\n",
			map[string]string{"lefthook-local.yml": "pre-push:\n  jobs:\n    - name: checks\n" +
				"      group: {jobs: [{name: lint, run: make lint}]}\n"}},
		{"extends", "extends: [policy.yml]\n" + customPush, map[string]string{"policy.yml": own}},
		{"nested", "extends: [policy.yml]\n", map[string]string{"policy.yml": "extends: [base.yml]\n", "base.yml": own}},
		{"local", customPush, map[string]string{"lefthook-local.yml": own}},
		{"local extends", customPush, map[string]string{".config/lefthook-local.yaml": "extends: [base.yml]\n", "base.yml": own}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, rep := adoptMarkedRepoOrStep(t, "own-push", tc.files, tc.main, false)
			assertLefthookKept(t, root, rep, tc.main)
			if strings.Contains(strings.Join(rep.Warnings, "\n"), pushCheck) {
				t.Fatalf("existing check needs no bridge: %v", rep.Warnings)
			}
			for path, body := range tc.files {
				if mustRead(t, filepath.Join(root, path)) != body {
					t.Fatalf("rewrote %s", path)
				}
			}
		})
	}
}

// TestAdoptDocstringsMissing checks a jobs list, misleading text and a hook defined only in extends.
func TestAdoptDocstringsMissing(t *testing.T) {
	for _, tc := range []struct {
		name, main string
		files      map[string]string
	}{
		{"list", "pre-push:\n  jobs:\n    - run: make verify\n", nil},
		{"manual check", customPush + "    manual: {run: praetorctl docstrings check}\n", nil},
		{"flag off", customPush + "    manual: {run: praetorctl docstrings check --pre-push=false}\n", nil},
		{"path value", customPush + "    manual: {run: praetorctl docstrings check --path --pre-push}\n", nil},
		{"terminator", customPush + "    manual: {run: praetorctl docstrings check -- --pre-push}\n", nil},
		{"other hook", "pre-commit:\n  jobs: [{run: praetorctl docstrings check --pre-push}]\n" + customPush, nil},
		{"echo", customPush + "    example: {run: echo praetorctl docstrings check --pre-push}\n", nil},
		{"inherited push", "extends: [base.yml]\n", map[string]string{"base.yml": customPush}},
		{"overridden", customPush + "    own: {run: praetorctl docstrings check --pre-push}\n",
			map[string]string{"lefthook-local.yml": "pre-push:\n  commands:\n    own: {run: make verify}\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, rep := adoptMarkedRepoOrStep(t, "missing-push", tc.files, tc.main, false)
			got := mustRead(t, filepath.Join(root, lefthookFile))
			if !hasAction(rep, lefthookFile, actionMerge) || strings.Count(got, pushCheck) != 1 || !strings.Contains(got, "use_stdin: true") {
				t.Fatalf("missing managed job: %s", got)
			}
			if !strings.HasPrefix(got, tc.main) {
				t.Fatalf("original jobs changed: %s", got)
			}
		})
	}
}

// TestAdoptDocstringsBridge checks the actionable warning when only the fallback hook is installed.
func TestAdoptDocstringsBridge(t *testing.T) {
	root := newTestRepo(t, "fallback-push")
	useLefthook(t, lefthookMissing)
	rep := adoptPush(t, AdoptOptions{Path: root, LockSourceRoot: newAdoptLockSource(t)})
	if installedHook(t, root) != "fallback" || !strings.Contains(strings.Join(rep.Warnings, "\n"), pushCheck) {
		t.Fatalf("missing pre-push bridge: %v", rep.Warnings)
	}
}

// TestAdoptDocstringsUnsafe leaves unresolved inputs and occupied job names intact with a remedy.
func TestAdoptDocstringsUnsafe(t *testing.T) {
	for _, tc := range []struct {
		name, main string
		files      map[string]string
	}{
		{"collision", customPush + "    docstrings: {run: make local}\n", nil},
		{"flow CRLF", "# keep\r\npre-push: {commands: {gate: {run: make verify}}}\r\n", nil},
		{"only false", "pre-push:\n  only: false\n  commands:\n    gate: {run: make verify}\n", nil},
		{"cycle", "extends: [base.yml]\n" + customPush, map[string]string{"base.yml": "extends: [base.yml]\n"}},
		{"escape", "extends: [../outside.yml]\n" + customPush, nil},
		{"invalid local", customPush, map[string]string{"lefthook-local.yml": "pre-push: [\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, rep := adoptMarkedRepoOrStep(t, "unsafe-push", tc.files, tc.main, false)
			assertLefthookKept(t, root, rep, tc.main)
			if !strings.Contains(strings.Join(rep.Warnings, "\n"), pushCheck) {
				t.Fatalf("missing bridge: %v", rep.Warnings)
			}
		})
	}
}
