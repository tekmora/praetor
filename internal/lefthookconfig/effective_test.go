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

// TestEffectiveHookLimits refuses partial inventories and distinguishes absence from empty hooks.
func TestEffectiveHookLimits(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"absent", "pre-commit: {}\n", 0},
		{"empty", "pre-push: {}\n", 0},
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
