// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/agentcontext"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// Order: engine-fr-rule-checks-20261027. Offline planted cases exercise real files and Git.
func TestRepositoryChecksEditorSelection(t *testing.T) {
	cases := []struct {
		name          string
		clients       []string
		tracked, fail bool
	}{
		{"tracked excluded", []string{"claude"}, true, true},
		{"untracked excluded", []string{"claude"}, false, false},
		{"selection absent", nil, true, false},
		{"explicit empty", []string{}, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			initTestGit(t, root)
			mustWrite(t, filepath.Join(root, ".windsurfrules"), agentcontext.ProjectionFrame(".windsurfrules")+"stale\n")
			if tc.tracked {
				checkGit(t, root, "add", ".windsurfrules")
			}
			line, err := AuditEditorSelection(t.Context(), &config.Manifest{AgentClients: tc.clients}, root)
			checkRepositoryVerdict(t, line, err, tc.fail, "editor-selection")
			if tc.fail && !strings.Contains(fmt.Sprint(err), ".windsurfrules") {
				t.Fatal(err)
			}
		})
	}
}

// checkGit executes a git command in root for repository check testing.
func checkGit(t *testing.T, root string, args ...string) {
	t.Helper()
	testsupport.RunFixtureGit(t, root, args)
}

func checkRepositoryVerdict(t *testing.T, line string, err error, fail bool, gate string) {
	t.Helper()
	if (err != nil) != fail {
		t.Fatalf("%s: line=%q err=%v; want failure=%t", gate, line, err, fail)
	}
	output := line
	if err != nil {
		output = err.Error()
	}
	if !strings.Contains(output, gate) {
		t.Fatalf("missing gate name: %s", output)
	}
	t.Log(output)
}

func TestRepositoryChecksRenovate(t *testing.T) {
	cases := []struct {
		name, config, module, want string
		fail                       bool
	}{
		{"missing entry", `{}`, "", "renovate.json", true},
		{"no config", "", "", "No Renovate configuration", false},
		{"engine identity", `{}`, "module github.com/cordanaLLM/praetor\n", "[SKIP]", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if tc.config != "" {
				mustWrite(t, filepath.Join(root, "renovate.json"), tc.config)
			}
			if tc.module != "" {
				mustWrite(t, filepath.Join(root, "go.mod"), tc.module)
			}
			line, err := AuditRenovateEngineBumps(t.Context(), root)
			checkRepositoryVerdict(t, line, err, tc.fail, "renovate-engine-bumps")
			if !strings.Contains(line+fmt.Sprint(err), tc.want) {
				t.Fatalf("missing %q: %s %v", tc.want, line, err)
			}
		})
	}
}

const msrvCrate = "[package]\nname = 'fixture'\nversion = '0.1.0'\nrust-version = '1.80'\n"
const msrvJob = "jobs:\n  msrv:\n    runs-on: ubuntu-latest\n    steps:\n"

// TestRepositoryChecksRustMSRV judges Rust minimum-version proofs: a pinned minimum or a workflow job that builds on
// it passes, an unproven stable toolchain fails naming Cargo.toml.
func TestRepositoryChecksRustMSRV(t *testing.T) {
	cases := []struct {
		name, cargo, pin, workflow, want string
		fail                             bool
	}{
		{"pinned minimum", msrvCrate, "1.80", "", "[PASS]", false},
		{"stable unproven", msrvCrate, "stable", "", "Cargo.toml", true},
		{"action and check", msrvCrate, "stable", msrvJob + "      - uses: dtolnay/rust-toolchain@1.80\n      - run: cargo check\n", "[PASS]", false},
		{"install without cargo", msrvCrate, "stable", msrvJob + "      - uses: dtolnay/rust-toolchain@1.80\n", "Cargo.toml", true},
		{"action input", msrvCrate, "stable", msrvJob + "      - uses: dtolnay/rust-toolchain@stable\n        with:\n          toolchain: '1.80'\n      - run: cargo test\n", "[PASS]", false},
		{"rustup install", msrvCrate, "stable", msrvJob + "      - run: rustup toolchain install 1.80\n      - run: cargo +1.80 build\n", "[PASS]", false},
		{"no declaration", "[package]\nname = 'fixture'\n", "stable", "", "No rust-version", false},
		{"no cargo", "", "", "", "[SKIP]", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if tc.cargo != "" {
				mustWrite(t, filepath.Join(root, "Cargo.toml"), tc.cargo)
			}
			if tc.pin != "" {
				mustWrite(t, filepath.Join(root, "rust-toolchain.toml"), "[toolchain]\nchannel = '"+tc.pin+"'\n")
			}
			if tc.workflow != "" {
				mustWrite(t, filepath.Join(root, ".github/workflows/msrv.yml"), tc.workflow)
			}
			line, err := AuditRustMSRV(t.Context(), nil, root)
			checkRepositoryVerdict(t, line, err, tc.fail, "rust-msrv")
			if !strings.Contains(line+fmt.Sprint(err), tc.want) {
				t.Fatalf("missing %q: %s %v", tc.want, line, err)
			}
		})
	}
}

// TestEditorSelectionUsesIndexedOwnership checks ownership against the staged snapshot even when working bytes differ.
func TestEditorSelectionUsesIndexedOwnership(t *testing.T) {
	root := t.TempDir()
	initTestGit(t, root)
	name := "CLAUDE.md"
	file := filepath.Join(root, name)
	generated := agentcontext.ProjectionFrame(name)
	for _, tc := range []struct {
		staged, working string
		fail            bool
	}{
		{"authored\n", generated, false},
		{generated, "authored\n", true},
	} {
		mustWrite(t, file, tc.staged)
		checkGit(t, root, "add", name)
		mustWrite(t, file, tc.working)
		line, err := AuditEditorSelection(t.Context(), &config.Manifest{AgentClients: []string{}}, root)
		checkRepositoryVerdict(t, line, err, tc.fail, "editor-selection")
	}
}

// TestEditorSelectionNestedRootAndUnreadableIndex checks repository-relative index lookups and bounded error reporting.
func TestEditorSelectionNestedRootAndUnreadableIndex(t *testing.T) {
	root := t.TempDir()
	initTestGit(t, root)
	nested := filepath.Join(root, "nested")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	const name = "CLAUDE.md"
	manifest := &config.Manifest{AgentClients: []string{}}
	mustWrite(t, filepath.Join(root, name), agentcontext.ProjectionFrame(name))
	checkGit(t, root, "add", name)
	mustWrite(t, filepath.Join(nested, name), "nested authored text")
	checkGit(t, nested, "add", name)
	line, err := AuditEditorSelection(t.Context(), manifest, nested)
	checkRepositoryVerdict(t, line, err, false, "editor-selection")
	mustWrite(t, filepath.Join(nested, name), strings.Repeat("x", contextopt.MaxSourceBytes+1))
	checkGit(t, nested, "add", name)
	_, err = AuditEditorSelection(t.Context(), manifest, nested)
	if err == nil || !strings.Contains(err.Error(), "read indexed agent context CLAUDE.md") {
		t.Fatalf("expected named error on oversized index blob, got %v", err)
	}
}
