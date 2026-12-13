// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package gating

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// luaReaderKey is how nodeTestRunner keys the .busted task read under the PATH lua.
var luaReaderKey = strings.TrimSpace("lua -e " + bustedTaskReader)

// seedLuaRepo writes the Lua marker files named and returns the repository.
func seedLuaRepo(t *testing.T, files ...string) string {
	t.Helper()
	repo := newHermeticGitRepo(t)
	writeLockfiles(t, repo)
	for _, name := range files {
		writeFile(t, filepath.Join(repo, name), "return {}\n")
	}
	return repo
}

// Positive (planted, order engine-gate-lua-stage-20261213): .luacheckrc runs luacheck and each .busted task that
// names an interpreter runs as busted -r <task>, in name order; the run is Lua-verified and earns a receipt.
func TestToolchainStages_Positive_LuaRepositoryRunsDeclaredChecks(t *testing.T) {
	repo := seedLuaRepo(t, BustedConfigFile, LuacheckConfigFile)
	cfg, recorded := newTestConfig(t, repo, false)
	cfg.run = nodeTestRunner(recorded, map[string]commandResponse{
		luaReaderKey: {out: "luajit\tluajit\nlua51\tlua5.1\n"},
	})
	got, err := runToolchainStages(t, cfg)
	if err != nil {
		t.Fatalf("Lua toolchain failed a stage: %v", err)
	}
	want := "lua: luacheck ., busted -r lua51 (lua5.1), busted -r luajit (luajit) passed"
	for _, stage := range got {
		if stage.Name == stageTests && (stage.Status != StagePassed || stage.Message != want) {
			t.Fatalf("test stage = %s %q, want passed %q", stage.Status, stage.Message, want)
		}
	}
	lines := slices.DeleteFunc(commandLines(*recorded), func(line string) bool { return strings.HasPrefix(line, "git ") })
	wantLines := []string{"luacheck .", luaReaderKey, "busted -r lua51", "busted -r luajit"}
	if !slices.Equal(lines, wantLines) {
		t.Fatalf("commands = %q, want %q", lines, wantLines)
	}
	if !slices.Equal(cfg.verified, []string{languageLua}) {
		t.Fatalf("verified languages = %q, want [lua]", cfg.verified)
	}
	if err := requireVerification(t.Context(), cfg); err != nil {
		t.Fatalf("a Lua-verified run was refused its receipt: %v", err)
	}
}

// Boundary: a .busted whose tasks name no interpreter runs plain busted once; no .luacheckrc runs no luacheck.
func TestToolchainStages_Boundary_LuaBustedWithoutInterpreterRunsOnce(t *testing.T) {
	repo := seedLuaRepo(t, BustedConfigFile)
	cfg, recorded := newTestConfig(t, repo, false)
	cfg.run = nodeTestRunner(recorded, map[string]commandResponse{luaReaderKey: {out: "default\t\n"}})
	msg, err := runTestStage(t.Context(), cfg)
	if err != nil || msg != "lua: busted passed" {
		t.Fatalf("test stage = %q, %v; want lua: busted passed", msg, err)
	}
	lines := slices.DeleteFunc(commandLines(*recorded), func(line string) bool { return strings.HasPrefix(line, "git ") })
	if !slices.Equal(lines, []string{luaReaderKey, "busted"}) {
		t.Fatalf("commands = %q", lines)
	}
}

// Negative (planted): a failing spec, luacheck findings, a declared tool or interpreter missing from PATH, and no Lua
// interpreter to read .busted each fail the test stage by name.
func TestToolchainStages_Negative_LuaChecksFailClosed(t *testing.T) {
	cases := []struct {
		name      string
		responses map[string]commandResponse
		missing   []string
		want      string
	}{
		{"failing spec", map[string]commandResponse{"busted -r luajit": {out: "1 failure", err: errors.New("exit status 1")}},
			nil, "busted -r luajit failed in"},
		{"luacheck findings", map[string]commandResponse{"luacheck .": {out: "1 warning", err: errors.New("exit status 1")}},
			nil, "luacheck . failed in"},
		{"interpreter absent", nil, []string{"luajit"}, ".busted task luajit names interpreter luajit, which is not on PATH"},
		{"busted absent", nil, []string{"busted"}, ".busted declares busted, which is not on PATH"},
		{"luacheck absent", nil, []string{"luacheck"}, ".luacheckrc declares luacheck, which is not on PATH"},
		{"no reader", nil, luaReaders, ".busted needs a Lua interpreter to read its tasks"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := seedLuaRepo(t, BustedConfigFile, LuacheckConfigFile)
			cfg, recorded := newTestConfig(t, repo, false)
			responses := map[string]commandResponse{luaReaderKey: {out: "luajit\tluajit\n"}}
			for key, value := range tc.responses {
				responses[key] = value
			}
			cfg.run = nodeTestRunner(recorded, responses)
			if tc.missing != nil {
				cfg.lookPath = lookPathWithout(tc.missing...)
			}
			_, err := runTestStage(t.Context(), cfg)
			if err == nil || partStatus(err) != StageFailed || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("test stage error = %v (status %s), want a failure naming %q", err, partStatus(err), tc.want)
			}
			if slices.Contains(cfg.verified, languageLua) {
				t.Fatalf("a failed Lua stage marked Lua verified")
			}
		})
	}
}

// Boundary: a Lua marker is a toolchain marker, so a run where no Lua check ran is refused its receipt by name, even
// with --admit-unsupported.
func TestRunReceiptStage_Boundary_LuaMarkerRefusesUnverifiedRun(t *testing.T) {
	repo := seedLuaRepo(t, BustedConfigFile)
	cfg, _ := newTestConfig(t, repo, false)
	cfg.admitUnsupported = true
	refused(t, cfg, ".busted or .luacheckrc is present, but no Lua stage ran here")
	if cfg.rep.AdmittedUnverified {
		t.Fatalf("--admit-unsupported admitted a repository holding a Lua marker")
	}
}

// Boundary: a dry run runs no Lua check and records the part skipped.
func TestToolchainStages_Boundary_LuaDryRunSkips(t *testing.T) {
	repo := seedLuaRepo(t, BustedConfigFile)
	cfg, recorded := newTestConfig(t, repo, true)
	if _, err := runLuaTests(t.Context(), cfg); partStatus(err) != StageSkipped {
		t.Fatalf("dry run Lua part = %v, want skipped", err)
	}
	if len(*recorded) != 0 {
		t.Fatalf("a dry run ran commands: %q", commandLines(*recorded))
	}
}

// Positive and negative: the task reader parses names and interpreters, sorts by name, and refuses a task name busted
// -r cannot take or more than maxBustedTasks tasks.
func TestParseBustedTasks(t *testing.T) {
	tasks, err := parseBustedTasks("b\tluajit\na\t\n\n")
	if err != nil || !slices.Equal(tasks, []bustedTask{{"a", ""}, {"b", "luajit"}}) {
		t.Fatalf("parsed %v, %v", tasks, err)
	}
	if _, err := parseBustedTasks("-x\tlua\n"); err == nil {
		t.Fatal("an option-shaped task name was accepted")
	}
	if _, err := parseBustedTasks(strings.Repeat("t\t\n", maxBustedTasks+1)); err == nil {
		t.Fatal("more than maxBustedTasks tasks were accepted")
	}
}

// Integration: the reader script itself, under every Lua interpreter this host has, lists a real .busted's tasks with
// the interpreter each runs under (_all's lua for tasks naming none) and exits non-zero on a broken file.
func TestBustedTaskReader_RealInterpreters(t *testing.T) {
	var found []string
	for _, name := range luaReaders {
		if _, err := exec.LookPath(name); err == nil {
			found = append(found, name)
		}
	}
	if len(found) == 0 {
		t.Skip("no Lua interpreter on PATH")
	}
	dir := t.TempDir()
	busted := "return {\n  _all = { lua = 'luajit' },\n  default = { ROOT = { 'spec' } },\n" +
		"  lua51 = { lua = 'lua5.1' },\n  ci = { ['exclude-tags'] = 'slow' },\n}\n"
	if err := os.WriteFile(filepath.Join(dir, BustedConfigFile), []byte(busted), 0o600); err != nil {
		t.Fatal(err)
	}
	want := []bustedTask{{"ci", "luajit"}, {"default", "luajit"}, {"lua51", "lua5.1"}}
	for _, name := range found {
		out, err := util.RunCommand(t.Context(), dir, name, "-e", bustedTaskReader)
		if err != nil {
			t.Fatalf("%s reading .busted: %v", name, err)
		}
		tasks, err := parseBustedTasks(out)
		if err != nil || !slices.Equal(tasks, want) {
			t.Fatalf("%s read %v, %v; want %v", name, tasks, err, want)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, BustedConfigFile), []byte("return 1 +\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := util.RunCommand(t.Context(), dir, found[0], "-e", bustedTaskReader); err == nil {
		t.Fatalf("%s accepted a broken .busted", found[0])
	}
}
