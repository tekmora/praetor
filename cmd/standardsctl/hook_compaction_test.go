// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
)

// TestHookPolicyForCompactionEvents: a hooks section whose deny pattern does not compile
// stops a command event and leaves a compaction event the built-in policy.
func TestHookPolicyForCompactionEvents(t *testing.T) {
	broken := config.HookSettings{CommandPolicy: config.CommandPolicySettings{Deny: []string{"("}}}
	for _, event := range []string{"pre-compact", "post-compact", "compact-restore"} {
		if policy, err := hookPolicy(broken, event); err != nil || policy == nil {
			t.Errorf("%s: %v %v", event, policy, err)
		}
	}
	if _, err := hookPolicy(broken, "pre-tool"); err == nil {
		t.Error("a command event took a policy that does not compile")
	}
	if policy, err := hookPolicy(config.HookSettings{}, "pre-tool"); err != nil || policy == nil {
		t.Errorf("the built-in policy: %v %v", policy, err)
	}
}

// TestLoadHookSettingsResolvesTheInstructionsFile: a relative instructions_file is read below
// the settings file that sets it, an absolute one stays, and none stays empty.
func TestLoadHookSettingsResolvesTheInstructionsFile(t *testing.T) {
	dir := t.TempDir()
	absolute := filepath.Join(dir, "elsewhere", "rules.txt")
	for name, tc := range map[string]struct{ body, want string }{
		"relative": {"hooks:\n  compaction:\n    instructions_file: rules.txt\n", filepath.Join(dir, "rules.txt")},
		"absolute": {"hooks:\n  compaction:\n    instructions_file: '" + absolute + "'\n", absolute},
		"unset":    {"hooks:\n  scope: all\n", ""},
	} {
		writeFixtureFile(t, dir, name+".yaml", tc.body)
		t.Setenv(config.WorkstationConfigEnv, filepath.Join(dir, name+".yaml"))
		settings, err := loadHookSettings(t.Context())
		if err != nil || settings.Hooks.Compaction.InstructionsFile != tc.want {
			t.Errorf("%s: %q, %v, want %q", name, settings.Hooks.Compaction.InstructionsFile, err, tc.want)
		}
	}
}

// TestHookCompactionEventNeverFailsOnUnusableSettings: the process exits 0 and states it.
func TestHookCompactionEventNeverFailsOnUnusableSettings(t *testing.T) {
	root := hookRepository(t, true)
	env, _ := hookSettingsManifest(t, "invalid")
	for _, event := range []string{"pre-compact", "post-compact", "compact-restore"} {
		result, exit := hookProcess(t, root, "claude "+event, []byte(`{"session_id":"s","source":"compact"}`), env)
		line := string(result.Stdout) + string(result.Stderr)
		if exit != 0 || !strings.Contains(line, "operator settings unavailable") && !strings.Contains(line, "compaction state unavailable") {
			t.Errorf("%s: exit %d: %s", event, exit, line)
		}
	}
}
