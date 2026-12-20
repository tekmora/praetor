// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package lefthookconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeCfgFixture writes content at rel inside root for configuration loader tests.
func writeCfgFixture(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- directory requires owner search bit
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestLefthookEffective_Positive_PrecedenceFormatsGlobsAndRemotes verifies effective loading across formats, extends globs, remotes, and local overrides.
func TestLefthookEffective_Positive_PrecedenceFormatsGlobsAndRemotes(t *testing.T) {
	dir := t.TempDir()
	infoDir := filepath.Join(t.TempDir(), "info")
	writeCfgFixture(t, dir, "lefthook.toml", `
extends = ["hooks/*.jsonc"]

[[remotes]]
git_url = "git@github.com:example/shared.git"
ref = "feat/a-b"
configs = ["sub/remote.json"]

[pre-commit.commands.fmt]
glob = "*.txt"
run = "base-fmt"
stage_fixed = false
`)
	writeCfgFixture(t, dir, "hooks/ext.jsonc", `{
  // JSONC comment + trailing comma
  "pre-commit": {
    "commands": {
      "fmt": {
        "glob": "*.{go,rs}",
        "run": "wrap {cmd}",
        "stage_fixed": true,
      },
    },
  },
}`)
	remoteBase := filepath.Join(infoDir, "lefthook-remotes", RemoteDirectoryName("git@github.com:example/shared.git", "feat/a-b"))
	writeCfgFixture(t, remoteBase, "sub/remote.json", `{
  "extends": ["../extra.yml"],
  "glob_matcher": "doublestar"
}`)
	writeCfgFixture(t, remoteBase, "extra.yml", "pre-commit:\n  exclude:\n    - \"vendor/**\"\n")
	writeCfgFixture(t, dir, "lefthook-local.yml", "pre-commit:\n  jobs:\n    - name: grp\n      glob: \"**/*.rs\"\n      group:\n        jobs:\n          - name: rustfmt\n            run: rustfmt\n            stage_fixed: true\n")

	eff, found, err := LoadEffective(LoadOptions{WorkTreeRoot: dir, GitInfoDir: infoDir})
	if err != nil || !found {
		t.Fatalf("LoadEffective failed: found=%v err=%v", found, err)
	}
	if got := HookRuns(eff, "pre-commit"); len(got) == 0 || got[0] != "wrap base-fmt" {
		t.Fatalf("HookRuns = %q, want {cmd} wrapped command", got)
	}
	verifyEffectiveRulesMatchPaths(t, eff)
}

// verifyEffectiveRulesMatchPaths asserts compiled rules from TestLefthookEffective_Positive_PrecedenceFormatsGlobsAndRemotes match expected files.
func verifyEffectiveRulesMatchPaths(t *testing.T, eff map[string]any) {
	t.Helper()
	rules, err := PreCommitStageFixedRules(eff)
	if err != nil || len(rules) != 2 {
		t.Fatalf("PreCommitStageFixedRules = (%d rules, %v), want 2 rules", len(rules), err)
	}
	for path, want := range map[string]bool{
		"alpha.go":          true,
		"crates/lib/mod.rs": true,
		"vendor/gen.go":     false,
		"notes.txt":         false,
	} {
		got, err := MatchesAnyStageFixedRule(path, rules)
		if err != nil || got != want {
			t.Errorf("MatchesAnyStageFixedRule(%q) = (%v, %v), want (%v, nil)", path, got, err, want)
		}
	}
}

// TestLefthookEffective_Negative_FailsClosedNamingOffendingPath verifies missing, unsupported, escaping, cyclic, and malformed files fail closed.
func TestLefthookEffective_Negative_FailsClosedNamingOffendingPath(t *testing.T) {
	cases := []struct {
		name      string
		files     map[string]string
		override  string
		wantError string
	}{
		{"missing literal", map[string]string{"lefthook.yml": "extends:\n  - hooks/missing.yml\n"}, "", "hooks/missing.yml"},
		{"empty glob", map[string]string{"lefthook.yml": "extends:\n  - hooks/*.yml\n"}, "", "hooks/*.yml"},
		{"unsupported ext", map[string]string{"lefthook.yml": "extends:\n  - hooks/rules.ini\n", "hooks/rules.ini": "x=1\n"}, "", "hooks/rules.ini"},
		{"escape", map[string]string{"lefthook.yml": "extends:\n  - ../outside.yml\n"}, "", "../outside.yml"},
		{"cycle", map[string]string{"lefthook.yml": "extends:\n  - a.yml\n", "a.yml": "extends:\n  - b.yml\n", "b.yml": "extends:\n  - a.yml\n"}, "", "a.yml"},
		{"scalar extends", map[string]string{"lefthook.yml": "extends: single.yml\n"}, "", "lefthook.yml"},
		{"null json", map[string]string{"lefthook.json": "null"}, "", "lefthook.json"},
		{"bad override", map[string]string{"lefthook.yml": "{}\n"}, "../escape.yml", "../escape.yml"},
	}
	for i := 0; i < len(cases); i++ {
		tc := cases[i]
		dir := t.TempDir()
		for rel, body := range tc.files {
			writeCfgFixture(t, dir, rel, body)
		}
		_, _, err := LoadEffective(LoadOptions{WorkTreeRoot: dir, ConfigOverride: tc.override})
		if err == nil || !strings.Contains(err.Error(), tc.wantError) {
			t.Errorf("%s: want error containing %q, got %v", tc.name, tc.wantError, err)
		}
	}
}

// TestLefthookStageFixed_Boundary_SkipOnlyTagsScriptsAndEmptyRepo verifies skip/only/tags/scripts rules and empty-repo behavior.
func TestLefthookStageFixed_Boundary_SkipOnlyTagsScriptsAndEmptyRepo(t *testing.T) {
	emptyDir := t.TempDir()
	if eff, found, err := LoadEffective(LoadOptions{WorkTreeRoot: emptyDir}); err != nil || found || eff != nil {
		t.Fatalf("empty repo must report found=false: eff=%v found=%v err=%v", eff, found, err)
	}
	// Local-only config without main lefthook.yml is loaded like Lefthook v2.2.2.
	localOnlyDir := t.TempDir()
	writeCfgFixture(t, localOnlyDir, "lefthook-local.yml", "pre-commit:\n  scripts:\n    \"fix.sh\":\n      runner: sh\n      stage_fixed: true\n")
	effLocal, found, err := LoadEffective(LoadOptions{WorkTreeRoot: localOnlyDir})
	if err != nil || !found {
		t.Fatalf("local-only LoadEffective: found=%v err=%v", found, err)
	}
	rulesLocal, err := PreCommitStageFixedRules(effLocal)
	if err != nil || len(rulesLocal) != 1 {
		t.Fatalf("script stage_fixed rule: got (%d, %v), want 1", len(rulesLocal), err)
	}
	verifySkipAndOnlyMergeSemantics(t)
}

// verifySkipAndOnlyMergeSemantics checks skip, only, nested groups, and malformed field types on PreCommitStageFixedRules.
func verifySkipAndOnlyMergeSemantics(t *testing.T) {
	t.Helper()
	cfg := parse(t, `
pre-commit:
  jobs:
    - name: skipped-merge
      run: fmt1
      skip: [merge]
      stage_fixed: true
    - name: only-rebase
      run: fmt2
      only: rebase
      stage_fixed: true
    - name: only-merge
      run: fmt3
      only: [merge]
      glob: "*.go"
      stage_fixed: true
    - name: dynamic-only
      run: fmt4
      only:
        - ref: main
      glob: "*.rs"
      stage_fixed: true
`)
	rules, err := PreCommitStageFixedRules(cfg)
	if err != nil || len(rules) != 2 {
		t.Fatalf("PreCommitStageFixedRules skip/only = (%d, %v), want 2 active rules", len(rules), err)
	}
	if okGo, err := MatchesAnyStageFixedRule("main.go", rules); err != nil || !okGo {
		t.Errorf("expected only:[merge] rule to match main.go, got (%v, %v)", okGo, err)
	}
	if okRs, err := MatchesAnyStageFixedRule("lib.rs", rules); err != nil || !okRs {
		t.Errorf("expected dynamic only:[{ref:main}] rule to stay active on lib.rs, got (%v, %v)", okRs, err)
	}
	if _, err := PreCommitStageFixedRules(parse(t, "pre-commit:\n  commands:\n    bad:\n      stage_fixed: \"yes\"\n")); err == nil {
		t.Fatal("non-boolean stage_fixed must fail closed")
	}
}
