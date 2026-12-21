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
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	jobs, found, err := EffectiveHook(t.Context(), root, main, "pre-push")
	if err != nil || !found || len(jobs) != 4 || jobs[0].Run != "inherited" || jobs[1].Run != "" || jobs[3].Run != "nested" {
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
	jobs, found, err := EffectiveHook(t.Context(), root, []byte(main), "pre-push")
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
		jobs, found, err := EffectiveHook(t.Context(), root, []byte(main), "pre-push")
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
		{"too many files", fmt.Sprintf("extends: [%s]\n", strings.Repeat("base.yml, ", maxConfigs)), -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jobs, found, err := EffectiveHook(t.Context(), root, []byte(tc.body), "pre-push")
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
