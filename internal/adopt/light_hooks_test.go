// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/lefthookconfig"
	"github.com/cordanaLLM/praetor/internal/util"
)

// TestLightHookCommands_CoverEveryCommitJob proves that every job of the commit hooks that adoption writes is listed as light or is one of
// the three that can compile, so a new job is judged by a person before it takes the lane of light commits.
func TestLightHookCommands_CoverEveryCommitJob(t *testing.T) {
	var parsed map[string]any
	file := filepath.Join("testdata", "emitted", "lefthook.yml")
	if err := config.ReadYAMLDocument(t.Context(), file, &parsed, util.YAMLDocumentOptions{}); err != nil {
		t.Fatal(err)
	}
	compiling, seen := []string{"commands/govet", "commands/clippy", "commands/rustfmt"}, 0
	for _, job := range lefthookconfig.Jobs(parsed) {
		if job.Hook == "pre-push" {
			continue
		}
		seen++
		light, _ := LightHookCommand(job.Run)
		if script, ok := strings.CutPrefix(job.Name, "scripts/"); ok {
			light = LightHookScript(job.Hook, script, "sh") && MessageScriptWritten([]byte(commitMessageScript))
		} else if strings.HasPrefix(job.Hook, "agent-") {
			light = LightCheckpointCommand(t.Context(), "../..", job.Hook, job.Run)
		}
		if light == slices.Contains(compiling, job.Name) {
			t.Errorf("%s: light %v: %s", job.Path(), light, job.Run)
		}
	}
	if want := len(lightHookCommands()) + len(compiling) + 3; seen != want {
		t.Errorf("%d commit jobs, want %d", seen, want)
	}
}

// TestLightHookCommand names the engine calls and refuses what is not on the list, a longer command among them.
func TestLightHookCommand(t *testing.T) {
	for run, want := range map[string][2]bool{
		"sh .config/lefthook/engine.sh audit --offline":              {true, true},
		"sh .config/lefthook/engine.sh\n  compile-context --verify":  {false, true},
		"gofmt -w {staged_files}":                                    {true, false},
		"sh .config/lefthook/engine.sh go vet":                       {false, true},
		"sh .config/lefthook/engine.sh audit --offline && make test": {false, true},
		cargoCommand("cargo fmt", "cargo fmt --all --check"):         {false, false},
		"make test": {false, false},
		"":          {false, false},
	} {
		if light, launched := LightHookCommand(run); [2]bool{light, launched} != want {
			t.Errorf("%q: %v %v, want %v", run, light, launched, want)
		}
	}
	if !EngineLauncherWritten([]byte(engineLauncherScript)) || EngineLauncherWritten([]byte(engineLauncherScript+"make test\n")) ||
		EngineLauncherWritten(nil) {
		t.Error("the launcher is known by its text alone")
	}
}

// TestLightCheckpointCommand takes the two planners in their own sections over the bundle a release wrote. An edited file of the bundle,
// another section and another command are none. Without the bundle the command starts nothing but an error, so that is light.
func TestLightCheckpointCommand(t *testing.T) {
	command := func(event string) string {
		return lefthookPythonCommand("-B " + checkpointScript + " --event " + event + " --json --marker")
	}
	root := t.TempDir()
	for rel := range currentCheckpointDigests {
		mustWrite(t, filepath.Join(root, filepath.FromSlash(rel)), mustRead(t, filepath.Join("..", "..", filepath.FromSlash(rel))))
	}
	for _, event := range []string{"tool", "stop"} {
		if !LightCheckpointCommand(t.Context(), root, "agent-checkpoint-"+event, command(event)) {
			t.Errorf("the planner of %s is refused", event)
		}
	}
	for name, call := range map[string][2]string{
		"no command":           {"agent-checkpoint-tool", ""},
		"a longer command":     {"agent-checkpoint-tool", command("tool") + " && make test"},
		"the other event":      {"agent-checkpoint-tool", command("stop")},
		"an unknown event":     {"agent-checkpoint-start", command("start")},
		"no section":           {"", command("tool")},
		"a section of commits": {"pre-commit", command("tool")},
	} {
		if LightCheckpointCommand(t.Context(), root, call[0], call[1]) {
			t.Errorf("%s is taken as light", name)
		}
	}
	policy := filepath.Join(root, filepath.FromSlash(checkpointPolicyModule))
	mustWrite(t, policy, mustRead(t, policy)+"import subprocess\n")
	if LightCheckpointCommand(t.Context(), root, "agent-checkpoint-tool", command("tool")) {
		t.Error("an edited bundle is taken as light")
	}
	if !LightCheckpointCommand(t.Context(), t.TempDir(), "agent-checkpoint-tool", command("tool")) {
		t.Error("a checkout without the bundle is refused")
	}
}

// TestLightHookScript checks the script identity, runner and canonical line endings.
func TestLightHookScript(t *testing.T) {
	for _, runner := range []string{"sh", "bash", "", "sh -c", "python"} {
		want := runner == "sh" || runner == "bash"
		if LightHookScript("commit-msg", commitMessageScriptName, runner) != want {
			t.Errorf("runner %q, want %v", runner, want)
		}
	}
	if !MessageScriptWritten([]byte(crlfText(commitMessageScript))) {
		t.Error("refused a CRLF checkout")
	}
	for _, data := range []string{"", commitMessageScript + "make test\n"} {
		if MessageScriptWritten([]byte(data)) {
			t.Error("accepted a different text")
		}
	}
	if LightHookScript("pre-commit", commitMessageScriptName, "sh") {
		t.Error("accepted another hook")
	}
}
