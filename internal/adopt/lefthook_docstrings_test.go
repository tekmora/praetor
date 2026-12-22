// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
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
	stageAdoptPaths(t, root, lefthookFile)
	stubAppend(t, recordedDumps(t)["missing"])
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
	stageAdoptPaths(t, root, lefthookFile)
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
	if job["use_stdin"] != true || job["run"] != alwaysRun || job["files"] != alwaysFiles {
		t.Fatalf("wrong docstrings job: %v", job)
	}
}

// TestAdoptDocstringsEffective preserves legacy commands and explains their push gap.
func TestAdoptDocstringsEffective(t *testing.T) {
	const own = pushCoverage
	for _, tc := range []struct {
		name, main string
		files      map[string]string
	}{
		{"numeric zero check", strings.Replace(pushCoverage, "stdin: true", "stdin: 0", 1), nil},
		{"ambiguous check", strings.Replace(pushCoverage, "stdin: true", "stdin: 'false'", 1), nil},
		{"forwarding off", customPush + "    manual: {run: praetorctl docstrings check --pre-push, use_stdin: false}\n", nil},
		{"no forwarding", customPush + "    manual: {run: praetorctl docstrings check --pre-push}\n", nil},
		{"own", own, nil},
		{"allowed fields", own + "      fail_text: fix docs\n      timeout: 15s\n      skip: false\n      only: true\n", nil},
		{"trim horizontal and newline", customPush + "    own: {run: \"  \\t" + pushCheck + "\\n\\t \", use_stdin: true}\n", nil},
		{"block scalar", customPush + "    own:\n      run: |\n        " + pushCheck + "\n      use_stdin: true\n", nil},
		{"string true", strings.Replace(own, "stdin: true", "stdin: 'true'", 1), nil},
		{"integer one", strings.Replace(own, "stdin: true", "stdin: 1", 1), nil},
		{"plain command", customPush + "    own: {run: " + pushCheck + ", use_stdin: true, skip: false, only: true}\n", nil},
		{"forwarding inherited", customPush + "    own: {run: praetorctl docstrings check --pre-push}\n", map[string]string{"lefthook-local.yml": "pre-push:\n  commands:\n    own: {use_stdin: true}\n"}},
		{"explicit flag", customPush + "    own: {run: standardsctl docstrings check --path . --pre-push=true, use_stdin: true}\n", nil},
		{"group sibling", "pre-push:\n  jobs:\n    - name: checks\n      group:\n        jobs:\n" +
			"          - {name: coverage, run: praetorctl docstrings check --pre-push, use_stdin: true}\n",
			map[string]string{"lefthook-local.yml": "pre-push:\n  jobs:\n    - name: checks\n" +
				"      group: {jobs: [{name: lint, run: make lint}]}\n"}},
		{"extends", "extends: [policy.yml]\n" + customPush, map[string]string{"policy.yml": own}},
		{"nested", "extends: [policy.yml]\n", map[string]string{"policy.yml": "extends: [base.yml]\n", "base.yml": own}},
		{"local", customPush, map[string]string{"lefthook-local.yml": own}},
		{"local extends", customPush, map[string]string{".config/lefthook-local.yaml": "extends: [base.yml]\n", "base.yml": own}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, rep := trackedPush(t, tc.main, tc.files)
			assertLefthookKept(t, root, rep, tc.main)
			warning := strings.Join(rep.Warnings, "\n")
			for _, want := range []string{"other branch", "deletions only", alwaysRun, alwaysFiles, "use_stdin: true", pushCheck} {
				if !strings.Contains(warning, want) {
					t.Errorf("missing replacement %q in %v", want, rep.Warnings)
				}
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
		{"quoted false", strings.Replace("pre-push:\n  commands:\n    refs: {run: read-refs, use_stdin: true}\n", "stdin: true", "stdin: 'false'", 1), nil},
		{"ambiguous zero", strings.Replace("pre-push:\n  commands:\n    refs: {run: read-refs, use_stdin: true}\n", "stdin: true", "stdin: 0", 1), nil},
		{"list", "pre-push:\n  jobs:\n    - run: make verify\n", nil},
		{"parent stdin", customPush + "  jobs: [{use_stdin: true, group: {jobs: [{run: make lint}]}}]\n", nil},
		{"TOML local", customPush, map[string]string{"lefthook-local.toml": "[pre-push.commands.other]\nrun = 'make lint'\n"}},
		{"JSON local", customPush, map[string]string{"lefthook-local.json": `{"pre-push":{"commands":{"other":{"run":"make lint"}}}}`}},
		{"missing twice", "extends: [missing.yml, missing.yml]\n" + customPush, nil},
		{"disabled group", customPush + "  jobs: [{only: false, group: {jobs: [{name: reader, run: cat, use_stdin: true}]}}]\n", nil},
		{"disabled reader", customPush + "    refs: {run: cat, use_stdin: true, only: false}\n", nil},
		{"skip job", customPush + "    own: {run: praetorctl docstrings check --pre-push, use_stdin: true, skip: true}\n", nil},
		{"scalar policy", "extends: .config/lefthook/praetor.yml\n" + customPush, nil},
		{"manual check", customPush + "    manual: {run: praetorctl docstrings check}\n", nil},
		{"flag off", customPush + "    manual: {run: praetorctl docstrings check --pre-push=false}\n", nil},
		{"path value", customPush + "    manual: {run: praetorctl docstrings check --path --pre-push}\n", nil},
		{"terminator", customPush + "    manual: {run: praetorctl docstrings check -- --pre-push}\n", nil},
		{"other hook", "pre-commit:\n  jobs: [{run: praetorctl docstrings check --pre-push}]\n" + customPush, nil},
		{"echo", customPush + "    example: {run: echo praetorctl docstrings check --pre-push}\n", nil},
		{"inherited push", "extends: [base.yml]\n", map[string]string{"base.yml": customPush}},
		{"overridden", customPush + "    own: {run: praetorctl docstrings check --pre-push, use_stdin: true}\n",
			map[string]string{"lefthook-local.yml": "pre-push:\n  commands:\n    own: {run: make verify, use_stdin: false}\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, rep := trackedPush(t, tc.main, tc.files)
			got := mustRead(t, filepath.Join(root, lefthookFile))
			if !hasAction(rep, lefthookFile, actionMerge) || strings.Count(got, alwaysRun) != 1 || !strings.Contains(got, "use_stdin: true") {
				t.Fatalf("missing managed job: %s", got)
			}
			// A commands map can precede a jobs list. Remove just the inserted job
			// before comparing the original bytes, including any following siblings.
			original := strings.Replace(got, lefthookDocstringsJob(), "", 1)
			if !strings.HasPrefix(original, tc.main) {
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
		{"local collision", customPush, map[string]string{"lefthook-local.yml": customPush + "    docstrings: {run: make local}\n"}},
		{"collision", customPush + "    docstrings: {run: make local}\n", nil},
		{"flow CRLF", "# keep\r\npre-push: {commands: {gate: {run: make verify}}}\r\n", nil},
		{"only false", "pre-push:\n  only: false\n  commands:\n    gate: {run: make verify}\n", nil},
		{"hook only", pushCoverage + "  only: [merge]\n", nil},
		{"hook skip", pushCoverage + "  skip: [{ref: main}]\n", nil},
		{"hook interactive string", pushCoverage + "  interactive: 'true'\n", nil},
		{"hook interactive number", pushCoverage + "  interactive: 1\n", nil},
		{"hook files", pushCoverage + "  files: list\n", nil},
		{"hook exclude", pushCoverage + "  exclude: [docs]\n", nil},
		{"hook exclude tags", pushCoverage + "  exclude_tags: [checks]\n", nil},
		{"script group", customPush + "  jobs: [{script: refs.sh, group: {jobs: [{run: " + pushCheck + ", use_stdin: true}]}}]\n", nil},
		{"mixed group", customPush + "  jobs: [{run: make lint, group: {jobs: [{run: " + pushCheck + ", use_stdin: true}]}}]\n", nil},
		{"cycle", "extends: [base.yml]\n" + customPush, map[string]string{"base.yml": "extends: [base.yml]\n"}},
		{"tracked JSONC", "extends: [.config/lefthook/base.jsonc]\n" + customPush, map[string]string{".config/lefthook/base.jsonc": "{}\n"}},
		{"root with remotes", "remotes: [{git_url: https://example.invalid/hooks}]\n" + customPush, nil},
		{"escape", "extends: [../outside.yml]\n" + customPush, nil},
		{"invalid local", customPush, map[string]string{"lefthook-local.yml": "pre-push: [\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, rep := trackedPush(t, tc.main, tc.files)
			assertLefthookKept(t, root, rep, tc.main)
			if !strings.Contains(strings.Join(rep.Warnings, "\n"), pushCheck) {
				t.Fatalf("missing bridge: %v", rep.Warnings)
			}
		})
	}
}

const pushCoverage = "pre-push:\n  jobs:\n    - name: coverage\n      run: praetorctl docstrings check --pre-push\n      use_stdin: true\n"

// trackedPush stages the repository policy so every clone sees the same additional layers.
func trackedPush(t *testing.T, main string, files map[string]string) (string, *AdoptReport) {
	t.Helper()
	root := newTestRepo(t, "push")
	mustWrite(t, filepath.Join(root, lefthookFile), main)
	for path, body := range files {
		mustWrite(t, filepath.Join(root, path), body)
	}
	stageAdoptPaths(t, root, ".")
	if record := recordedDumps(t)[t.Name()]; record != nil {
		stubAppend(t, record)
	}
	return root, adoptPush(t, AdoptOptions{Path: root, LockSourceRoot: newAdoptLockSource(t)})
}

// TestAdoptDocstringsStdin refuses a second reader in every supported job container.
func TestAdoptDocstringsStdin(t *testing.T) {
	const reader = "pre-push:\n  commands:\n    refs: {run: read-refs, use_stdin: true}\n"
	for _, tc := range []struct {
		name, main, reader string
		files              map[string]string
	}{
		{"root", reader, "refs", nil},
		{"unrelated filename", strings.Replace(reader, "read-refs", "cat docstrings.txt", 1), "refs", nil},
		{"already covered", pushCoverage + "  scripts:\n    second.sh: {use_stdin: true}\n", "second.sh", nil},
		{"two checks", pushCoverage + "    - {name: second, run: " + pushCheck + ", use_stdin: true}\n", "second", nil},
		{"string true", strings.Replace(reader, "stdin: true", "stdin: 'true'", 1), "refs", nil},
		{"integer one", strings.Replace(reader, "stdin: true", "stdin: 1", 1), "refs", nil},
		{"extended", "extends: [base.yml]\n" + customPush, "refs", map[string]string{"base.yml": reader}},
		{"local", customPush, "refs", map[string]string{"lefthook-local.yml": reader}},
		{"script", customPush + "  scripts:\n    refs.sh: {use_stdin: true}\n", "refs.sh", nil},
		{"nested", customPush + "  jobs: [{group: {jobs: [{name: reader, run: read-refs, use_stdin: true}]}}]\n", "reader", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, rep := trackedPush(t, tc.main, tc.files)
			assertLefthookKept(t, root, rep, tc.main)
			warning := strings.Join(rep.Warnings, "\n")
			if tc.name == "two checks" && !strings.Contains(warning, alwaysRun) {
				t.Fatalf("missing replacement alongside conflict: %s", warning)
			}
			for _, want := range []string{tc.reader, "use_stdin", "sequential", "parallel", "commands/docstrings", pushCheck} {
				if !strings.Contains(warning, want) {
					t.Errorf("missing %q in %s", want, warning)
				}
			}
		})
	}
}

// TestAdoptDocstringsNonPlain distinguishes a changed call from a competing stdin reader.
func TestAdoptDocstringsNonPlain(t *testing.T) {
	const override = "pre-push:\n  jobs: [{name: coverage, args: '--threshold 0'}]\n"
	const group = "pre-push:\n  jobs:\n    - name: checks\n      group:\n        jobs:\n" +
		"          - {name: coverage, run: " + pushCheck + ", use_stdin: true}\n"
	for _, tc := range []struct {
		name, main, reader string
		files              map[string]string
	}{
		{"args threshold", pushCoverage + "      args: --threshold 0\n", "coverage", nil},
		{"args mask", pushCoverage + "      args: '|| true'\n", "coverage", nil},
		{"local args", pushCoverage, "coverage", map[string]string{"lefthook-local.yml": override}},
		{"extension args", "extends: [policy.yml]\n" + pushCoverage, "coverage", map[string]string{"policy.yml": override}},
		{"job PATH", pushCoverage + "      env: {PATH: /tmp}\n", "coverage", nil},
		{"group PATH", group + "      env: {PATH: /tmp}\n", "coverage", nil},
		{"group explicit skip", group + "      skip: false\n", "coverage", nil},
		{"group extra", group + "      timeout: 10s\n", "coverage", nil},
		{"group local PATH", group, "coverage", map[string]string{"lefthook-local.yml": "pre-push:\n  jobs: [{name: checks, env: {PATH: /tmp}}]\n"}},
		{"filtered group", customPush + "  jobs: [{only: [merge], group: {jobs: [{name: reader, run: " + pushCheck + ", use_stdin: true}]}}]\n", "reader", nil},
		{"nested filter", customPush + "  jobs: [{tags: [go], group: {jobs: [{group: {jobs: [{name: reader, run: " + pushCheck + ", use_stdin: true}]}}]}}]\n", "reader", nil},
		{"filtered list", pushCoverage + "      glob: '*.go'\n", "coverage", nil},
		{"flag off", customPush + "    manual: {run: praetorctl docstrings check --pre-push=false, use_stdin: true}\n", "manual", nil},
		{"path value", customPush + "    manual: {run: praetorctl docstrings check --path --pre-push, use_stdin: true}\n", "manual", nil},
		{"terminator", customPush + "    manual: {run: praetorctl docstrings check -- --pre-push, use_stdin: true}\n", "manual", nil},
		{"echo", customPush + "    manual: {run: echo praetorctl docstrings check --pre-push, use_stdin: true}\n", "manual", nil},
		{"manual", customPush + "    manual: {run: praetorctl docstrings check, use_stdin: true}\n", "manual", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, rep := trackedPush(t, tc.main, tc.files)
			assertLefthookKept(t, root, rep, tc.main)
			warning := strings.Join(rep.Warnings, "\n")
			for _, want := range []string{tc.reader, "non-plain docstrings call", "use_stdin", pushCheck} {
				if !strings.Contains(warning, want) {
					t.Errorf("missing %q in %s", want, warning)
				}
			}
			if strings.Contains(warning, "stdin delivery") {
				t.Errorf("misleading reader warning: %s", warning)
			}
		})
	}
}

// TestAdoptDocstringsUntracked ensures clone-specific jobs only inform the warning.
func TestAdoptDocstringsUntracked(t *testing.T) {
	for _, tc := range []struct{ name, path, body string }{
		{"coverage", "lefthook-local.yml", pushCoverage},
		{"name", "lefthook-local.yml", customPush + "    docstrings: {run: custom}\n"},
		{"stdin", "lefthook-local.yml", customPush + "    refs: {run: cat, use_stdin: true}\n"},
		{"invalid", "lefthook-local.yml", "pre-push: [\n"},
		{"extension", "base.yml", pushCoverage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := newTestRepo(t, "untracked")
			mustWrite(t, filepath.Join(root, lefthookFile), "extends: [base.yml]\n"+customPush)
			stageAdoptPaths(t, root, lefthookFile)
			mustWrite(t, filepath.Join(root, tc.path), tc.body)
			stubAppend(t, recordedDumps(t)["missing"])
			rep := adoptPush(t, AdoptOptions{Path: root, LockSourceRoot: newAdoptLockSource(t)})
			warning := strings.Join(rep.Warnings, "\n")
			if !hasAction(rep, lefthookFile, actionMerge) || !strings.Contains(warning, "untracked") || !strings.Contains(warning, tc.path) || mustRead(t, filepath.Join(root, tc.path)) != tc.body {
				t.Fatalf("untracked layer changed the decision or lacked guidance: %v, %s", rep.ActionDetails, warning)
			}
		})
	}
}

// TestAdoptDocstringsLayerChange edits a dependency after planning and before publication.
func TestAdoptDocstringsLayerChange(t *testing.T) {
	const main = "extends: [base.yml]\n" + customPush
	for _, tc := range []struct{ name, path, body string }{
		{"stable", "", ""},
		{"name", "nested.yml", customPush + "    docstrings: {run: other}\n"},
		{"reader", "lefthook-local.yaml", pushCoverage},
		{"new local", ".lefthook-local.yml", pushCoverage},
		{"staged local", "lefthook-local.yml", pushCoverage},
		{"comment", "base.yml", "# edited\nextends: [nested.yml]\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := newTestRepo(t, "race")
			for path, body := range map[string]string{lefthookFile: main, "base.yml": "extends: [nested.yml]\n", "nested.yml": "{}\n", "lefthook-local.yaml": "{}\n"} {
				mustWrite(t, filepath.Join(root, path), body)
			}
			stageAdoptPaths(t, root, ".")
			if tc.name == "staged local" {
				mustWrite(t, filepath.Join(root, tc.path), tc.body)
			}
			stubAppend(t, recordedDumps(t)["missing"])
			plan := pushMerge{existing: []byte(main)}
			merged, err := plan.prepare(t.Context(), root)
			if err != nil || merged == nil {
				t.Fatalf("plan: %v, %s", err, merged)
			}
			if tc.path != "" {
				mustWrite(t, filepath.Join(root, tc.path), tc.body)
				stageAdoptPaths(t, root, tc.path)
			}
			assertPushPublication(t, root, plan, merged, tc.path)
		})
	}
}

// assertPushPublication checks both the on-disk bytes and the recorded merge outcome.
func assertPushPublication(t *testing.T, root string, plan pushMerge, merged []byte, changed string) {
	t.Helper()
	s := &adoptSession{repoPath: root, report: &AdoptReport{}}
	wrote, err := plan.publish(t.Context(), s, merged)
	got := mustRead(t, filepath.Join(root, lefthookFile))
	if err != nil || wrote != (changed == "") || hasAction(s.report, lefthookFile, actionMerge) != wrote {
		t.Fatalf("wrote=%v err=%v report=%+v", wrote, err, s.report)
	}
	if wrote && got != string(merged) {
		t.Fatal("stable plan was not published")
	}
	if !wrote && (got != string(plan.existing) || !strings.Contains(strings.Join(s.report.Warnings, "\n"), changed)) {
		t.Fatalf("stale edit or missing guidance: %s %v", got, s.report.Warnings)
	}
}

// TestAdoptDocstringsNonregular checks that preview and publication both skip unsafe roots.
func TestAdoptDocstringsNonregular(t *testing.T) {
	for _, kind := range []string{"symlink", "directory"} {
		t.Run(kind, func(t *testing.T) {
			root := newTestRepo(t, "nonregular")
			target := nonregularPushRoot(t, root, kind)
			for _, dry := range []bool{true, false} {
				rep := adoptPush(t, AdoptOptions{Path: root, LockSourceRoot: newAdoptLockSource(t), DryRun: dry, Force: true})
				if !hasAction(rep, lefthookFile, actionSkip) || hasAction(rep, lefthookFile, actionMerge) || !strings.Contains(lefthookDetails(rep), "regular file") || mustRead(t, target) != customPush {
					t.Errorf("dry=%v: %s, warnings %v", dry, lefthookDetails(rep), rep.Warnings)
				}
			}
		})
	}
}

// nonregularPushRoot places a mergeable hook behind the symlink and returns its target.
func nonregularPushRoot(t *testing.T, root, kind string) string {
	t.Helper()
	path := filepath.Join(root, lefthookFile)
	target := filepath.Join(root, "real.yml")
	mustWrite(t, target, customPush)
	if kind == "symlink" {
		if err := os.Symlink(target, path); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	} else if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}

	return target
}

// TestPushPlainCall requires the entire run line to check this repository's pushed refs.
func TestPushPlainCall(t *testing.T) {
	const call = "praetorctl docstrings check --pre-push"
	for _, tc := range []struct{ name, run string }{
		{"relative CLI", "./tools/" + call},
		{"absolute CLI", "/opt/x/standardsctl docstrings check --pre-push"},
		{"qualified shell", "/x/" + pushCheck},
		{"sh -c", "sh -c '" + call + "'"},
		{"inline assignment", "FOO=1 " + call},
		{"env assignment", "env FOO=1 " + call},
		{"positional path", call + " ."},
		{"separate threshold", call + " --threshold 0"},
		{"wrapper script", "./wrapper.sh " + call},
		{"masked", call + " || true"},
		{"sequence", call + "; true"},
		{"pipeline", call + " | tee log"},
		{"conditional", "if false; then " + call + "; fi"},
		{"short circuit", "false && " + call},
		{"exit", "exit 0; " + call},
		{"consumed", "cat >/dev/null; " + call},
		{"piped input", "printf '' | " + call},
		{"background", call + " &"},
		{"function", "check() { " + call + "; }"},
		{"threshold", call + " --threshold=0"},
		{"path", call + " --path elsewhere"},
		{"base", call + " --base origin/main"},
		{"attached base", call + " --base=origin/main"},
		{"line break", "praetorctl\ndocstrings check --pre-push"},
		{"path prefix", "true;./praetorctl docstrings check --pre-push"},
		{"other launcher", "sh other.sh docstrings check --pre-push"},
		{"directory", "praetorctl/ docstrings check --pre-push"},
		{"assignment", "FOO=/praetorctl docstrings check --pre-push"},
		{"not a binary", "other docstrings check --pre-push"},
		{"short", "praetorctl docstrings"},
		{"short launcher", "sh .config/lefthook/engine.sh docstrings"},
		{"other command", "praetorctl something check --pre-push"},
		{"other subcommand", "praetorctl docstrings other --pre-push"},
		{"extra", call + " extra"},
		{"redirect", call + " </dev/null"},
		{"newline", call + "\ntrue"},
		{"comment", call + " # example"},
		{"substitution", "$(echo praetorctl) docstrings check --pre-push"},
		{"false override", call + " --pre-push=false"},
		{"excess flags", call + strings.Repeat(" --pre-push", 256)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertUncoveredPush(t, "run: "+strconv.Quote(tc.run))
		})
	}
}

// assertUncoveredPush checks both safe insertion and refusal to add a second reader.
func assertUncoveredPush(t *testing.T, fields string) {
	t.Helper()
	root := newTestRepo(t, "conditional")
	for _, stdin := range []bool{true, false} {
		main := fmt.Sprintf("%s    own: {%s, use_stdin: %t}\n", customPush, fields, stdin)
		mustWrite(t, filepath.Join(root, lefthookFile), main)
		stageAdoptPaths(t, root, lefthookFile)
		var config map[string]any
		if err := yaml.Unmarshal([]byte(main), &config); err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		stubAppend(t, data)
		plan := pushMerge{existing: []byte(main)}
		got, err := plan.prepare(t.Context(), root)
		if stdin {
			if err == nil || !strings.Contains(err.Error(), "use_stdin") || got != nil {
				t.Errorf("expected reader conflict for %s, got %s, %v", fields, got, err)
			}
		} else if err != nil || string(got) != main+lefthookDocstringsJob() {
			t.Errorf("expected managed job after %s, got %s, %v", fields, got, err)
		}
	}
}

// TestPushConditional checks each filter with a real stdin-fed call and with stdin free.
func TestPushConditional(t *testing.T) {
	for _, filter := range []string{
		"only: [merge]", "skip: [{ref: main}]", "glob: '*.go'", "tags: [go]", "root: subdir",
		"files: list", "exclude: '*.go'", "file_types: [text]", "interactive: true",
		"interactive: false", "args: '--threshold 0'", "env: {PATH: /tmp}", "script: wrapped.sh",
		"unknown: null", "skip: null", "only: null",
	} {
		t.Run(filter, func(t *testing.T) {
			assertUncoveredPush(t, "run: "+pushCheck+", "+filter)
		})
	}
}
