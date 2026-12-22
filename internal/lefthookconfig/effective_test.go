// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package lefthookconfig

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeLayer creates a readable configuration for loader and guard cases.
func writeLayer(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestEffectiveHookOverrides verifies precedence, field inheritance, nested groups and disabled jobs.
func TestEffectiveHookOverrides(t *testing.T) {
	root := t.TempDir()
	main := []byte("extends: [base.yml]\npre-push:\n  commands:\n    guard: {run: original}\n" +
		"  jobs:\n    - {name: lint, run: lint}\n    - group: {jobs: [{run: nested}]}\n")
	for name, body := range map[string]string{
		"base.yml":            "pre-push:\n  commands:\n    guard: {run: inherited}\n",
		".lefthook-local.yml": "pre-push:\n  commands:\n    guard: {use_stdin: true}\n  jobs: [{name: lint, skip: true}]\n",
		"lefthook-local.yaml": "pre-push:\n  commands:\n    guard: {run: ignored}\n",
	} {
		writeLayer(t, filepath.Join(root, name), body)
	}
	jobs, found, err := new(Inspection).EffectiveHook(t.Context(), root, main, "pre-push")
	if err != nil || !found || len(jobs) != 4 || jobs[0].Run != "inherited" || !jobs[0].UseStdin || jobs[1].Run != "" || jobs[3].Run != "nested" {
		t.Fatalf("effective jobs = %+v, found = %v, err = %v", jobs, found, err)
	}
}

// TestEffectiveHookNestedOverrides checks sibling retention, replacement and unnamed append at depth.
func TestEffectiveHookNestedOverrides(t *testing.T) {
	root := t.TempDir()
	const group = "pre-push:\n  jobs:\n    - name: outer\n      group:\n        jobs:\n" +
		"          - name: inner\n            group:\n              jobs:\n"
	main := group + "                - {name: keep, run: inherited}\n" +
		"                - {name: replace, run: old}\n                - {run: first}\n"
	local := group + "                - {name: replace, run: new}\n                - {run: last}\n"
	if err := os.WriteFile(filepath.Join(root, "lefthook-local.yml"), []byte(local), 0o600); err != nil {
		t.Fatal(err)
	}
	jobs, found, err := new(Inspection).EffectiveHook(t.Context(), root, []byte(main), "pre-push")
	want := []string{"", "", "inherited", "new", "first", "last"}
	if err != nil || !found || len(jobs) != len(want) {
		t.Fatalf("effective jobs = %+v, found = %v, err = %v", jobs, found, err)
	}
	for i, run := range want {
		if jobs[i].Run != run {
			t.Errorf("job %d run = %q, want %q", i, jobs[i].Run, run)
		}
	}
}

// TestEffectiveHookGroupLimit bounds the combined children even when each layer fits alone.
func TestEffectiveHookGroupLimit(t *testing.T) {
	root := t.TempDir()
	const group = "pre-push:\n  jobs:\n    - name: checks\n      group:\n        jobs:\n"
	main := group + strings.Repeat("          - run: build\n", MaxJobs-2)
	for _, added := range []int{1, 2} {
		local := group + strings.Repeat("          - run: lint\n", added)
		if err := os.WriteFile(filepath.Join(root, "lefthook-local.yml"), []byte(local), 0o600); err != nil {
			t.Fatal(err)
		}
		jobs, found, err := new(Inspection).EffectiveHook(t.Context(), root, []byte(main), "pre-push")
		if added == 1 && (err != nil || !found || len(jobs) != MaxJobs) {
			t.Errorf("at limit: %d jobs, found = %v, err = %v", len(jobs), found, err)
		}
		if added == 2 && (err == nil || found || len(jobs) != 0) {
			t.Errorf("over limit: %d jobs, found = %v, err = %v", len(jobs), found, err)
		}
	}
}

// TestEffectiveHookLimits refuses partial inventories and distinguishes absence from empty hooks.
func TestEffectiveHookLimits(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"absent", "pre-commit: {}\n", 0},
		{"empty", "pre-push: {}\n", 0},
		{"enabled", "pre-push: {only: true, skip: false}\n", 0},
		{"skip true", "pre-push: {skip: true}\n", -1},
		{"only false", "pre-push: {only: false}\n", -1},
		{"exact", "pre-push:\n  jobs:\n" + strings.Repeat("    - run: build\n", MaxJobs), MaxJobs},
		{"overflow", "pre-push:\n  jobs:\n" + strings.Repeat("    - run: build\n", MaxJobs+1), -1},
		{"duplicate", "pre-push: {}\npre-push: {}\n", -1},
		{"extra document", "pre-push: {}\n---\npre-push: {}\n", -1},
		{"remote", "remotes: [{git_url: remote}]\n", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jobs, found, err := new(Inspection).EffectiveHook(t.Context(), root, []byte(tc.body), "pre-push")
			if tc.want < 0 {
				if err == nil || found || len(jobs) != 0 {
					t.Fatalf("expected refusal, got %+v, found = %v, err = %v", jobs, found, err)
				}
				return
			}
			if err != nil || found != (tc.name != "absent") || len(jobs) != tc.want {
				t.Fatalf("jobs = %d, found = %v, err = %v", len(jobs), found, err)
			}
		})
	}
}

// TestEffectiveHookLoaderParity follows the selection and extension order of Lefthook 2.2.2.
func TestEffectiveHookLoaderParity(t *testing.T) {
	const base = "pre-push:\n  commands:\n    guard: {run: base}\n"
	const local = "pre-push:\n  commands:\n    guard: {run: local}\n"
	for _, tc := range []struct {
		name, main, want string
		files            map[string]string
	}{
		{"scalar", "extends: base.yml\n" + local, "local", map[string]string{"base.yml": base}},
		{"equal extends", "extends: [base.yml]\n", "local", map[string]string{"base.yml": base, "lefthook-local.yml": "extends: [base.yml]\n" + local}},
		{"null first", base, "base", map[string]string{"lefthook-local.yml": "null\n", ".lefthook-local.yml": local}},
		{"comment first", base, "base", map[string]string{"lefthook-local.yml": "# private\n", "lefthook-local.yaml": local}},
		{"missing extension", "extends: [missing.yml]\n" + base, "base", nil},
		{"duplicate missing", "extends: [missing.yml, missing.yml]\n" + base, "base", nil},
		{"empty first", base, "base", map[string]string{"lefthook-local.yml": "", ".lefthook-local.yml": local}},
		{"toml", base, "toml", map[string]string{"lefthook-local.toml": "[pre-push.commands.guard]\nrun = 'toml'\n"}},
		{"json", base, "json", map[string]string{"lefthook-local.json": `{"pre-push":{"commands":{"guard":{"run":"json"}}}}`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for path, body := range tc.files {
				writeLayer(t, filepath.Join(root, path), body)
			}
			jobs, found, err := new(Inspection).EffectiveHook(t.Context(), root, []byte(tc.main), "pre-push")
			if err != nil || !found || len(jobs) != 1 || jobs[0].Run != tc.want {
				t.Fatalf("want %q, got %+v, found %v, err %v", tc.want, jobs, found, err)
			}
		})
	}
}

// TestEffectiveHookRefusals binds each refusal to its own guard, with readable target files.
func TestEffectiveHookRefusals(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "repo")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(parent, "outside.yml")
	for path, body := range map[string]string{
		outside:                          "{}\n",
		filepath.Join(root, "base.yml"):  "pre-push: {commands: {refs: {run: cat, use_stdin: true}}}\n",
		filepath.Join(root, "cycle.yml"): "extends: [./cycle.yml]\n",
	} {
		writeLayer(t, path, body)
	}
	for _, tc := range []struct{ name, body, want string }{
		{"cycle", "extends: [cycle.yml]\n", "repeated Lefthook extension"},
		{"clean alias", "extends: [base.yml, sub/../base.yml]\n", "repeated Lefthook extension"},
		{"glob", "extends: ['*.yml']\n", "unsupported Lefthook configuration path"},
		{"escape", "extends: [../outside.yml]\n", "unsupported Lefthook configuration path"},
		{"absolute", fmt.Sprintf("extends: [%q]\n", outside), "unsupported Lefthook configuration path"},
		{"symlink", "extends: [link.yml]\n", "source must be regular"},
		{"skip", "pre-push: {skip: true}\n", "disabled hook"},
		{"invalid scripts", "pre-push: {scripts: [refs.sh]}\n", "invalid scripts"},
		{"bound", fmt.Sprintf("extends: [%s]\n", strings.Repeat("base.yml, ", maxConfigs)), "too many Lefthook extensions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "symlink" {
				if err := os.Symlink(outside, filepath.Join(root, "link.yml")); err != nil {
					t.Skipf("symlink unavailable: %v", err)
				}
			}
			jobs, found, err := new(Inspection).EffectiveHook(t.Context(), root, []byte(tc.body), "pre-push")
			if err == nil || !strings.Contains(err.Error(), tc.want) || found || len(jobs) != 0 {
				t.Fatalf("want %q, got %+v, found %v, err %v", tc.want, jobs, found, err)
			}
		})
	}
}

// TestEffectiveHookScriptInput guards against crediting a script's ignored run field.
func TestEffectiveHookScriptInput(t *testing.T) {
	main := []byte("pre-push:\n  scripts:\n    refs.sh: {run: praetorctl docstrings check --pre-push, use_stdin: true}\n")
	jobs, found, err := new(Inspection).EffectiveHook(t.Context(), t.TempDir(), main, "pre-push")
	if err != nil || !found || len(jobs) != 1 || jobs[0].Run != "" || !jobs[0].UseStdin {
		t.Fatalf("expected a script reader without a command, got %+v, found %v, err %v", jobs, found, err)
	}
}

// TestEffectiveGroup distinguishes a container from a runnable job even when both request stdin.
func TestEffectiveGroup(t *testing.T) {
	main := []byte("pre-push: {jobs: [{use_stdin: true, group: {jobs: [{run: cat, use_stdin: true}]}}]}")
	jobs, found, err := new(Inspection).EffectiveHook(t.Context(), t.TempDir(), main, "pre-push")
	if err != nil || !found || len(jobs) != 2 || jobs[0].UseStdin || !jobs[1].UseStdin {
		t.Fatalf("expected only the child to read, got %+v, %v, %v", jobs, found, err)
	}
}

// TestEffectiveMixedGroup refuses unreachable children in either runnable job shape.
func TestEffectiveMixedGroup(t *testing.T) {
	for _, fields := range []string{"run: lint", "script: lint.sh"} {
		t.Run(fields, func(t *testing.T) {
			main := []byte("pre-push: {jobs: [{" + fields + ", group: {jobs: [{run: cat, use_stdin: true}]}}]}")
			jobs, found, err := new(Inspection).EffectiveHook(t.Context(), t.TempDir(), main, "pre-push")
			if err == nil || !strings.Contains(err.Error(), "group") || found || len(jobs) != 0 {
				t.Fatalf("expected mixed group refusal, got %+v, %v, %v", jobs, found, err)
			}
		})
	}
}
