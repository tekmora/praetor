// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

type keyringCase struct {
	name, command string
	deny          bool
}

// keyringCases supplies inert shell command strings for hook replay.
func keyringCases() []keyringCase {
	return []keyringCase{
		{"locked property", "busctl --user --timeout=5 get-property org.freedesktop.secrets /org/freedesktop/secrets/collection/login org.freedesktop.Secret.Collection Locked", true},
		{"introspection", "busctl --user introspect org.freedesktop.secrets /org/freedesktop/secrets", true},
		{"gdbus", "gdbus call --session --dest org.freedesktop.secrets --object-path /org/freedesktop/secrets --method org.freedesktop.DBus.Properties.Get org.freedesktop.Secret.Collection Locked", true},
		{"dbus-send", "dbus-send --session --print-reply --dest=org.freedesktop.secrets /org/freedesktop/secrets org.freedesktop.DBus.Properties.Get string:org.freedesktop.Secret.Collection string:Locked", true},
		{"unlock", "secret-tool search --all --unlock service x", true},
		{"launcher", "timeout 15 secret-tool search --unlock a b", true},
		{"and list", "cd /tmp && timeout 15 secret-tool search --unlock a b", true},
		{"semicolon list", "cd /tmp; secret-tool search --all --unlock service x", true},
		{"and list direct", "cd /tmp && secret-tool search --all --unlock service x", true},
		{"semicolon list launcher", "cd /tmp; timeout 15 secret-tool search --unlock a b", true},
		{"quoted target and executable path", `cd /tmp; command /usr/bin/gdbus introspect --session --dest="org.freedesktop.secrets"`, true},
		{"separate busctl option value", `busctl --user --timeout 5 get-property 'org.freedesktop.secrets' /foo bar Locked`, true},
		{"signal destination", `busctl --user --destination=org.freedesktop.secrets emit /foo bar Baz`, true},
		{"option after an attribute", `secret-tool search service x '--unlock'`, true},
		{"continuation", "secret-tool search \\\n --unlock service x", true},
		{"redirect boundary", `secret-tool search service x --unlock>/tmp/out`, true},
		{"Python subprocess caller", "python3 -B tools/planning/gh_call.py selftest", false},
		{"planning memo", `cat "$PLANNING_DATA/wf/keyring-state.json"`, false},
		{"service name as data", `grep -rn "org.freedesktop.secrets" internal/`, false},
		{"quoted message", `echo "refuse busctl reads of org.freedesktop.secrets"`, false},
		{"quoted command chain", `echo 'sample; busctl --user introspect org.freedesktop.secrets /foo'`, false},
		{"unquoted words outside command position", `echo busctl --user introspect org.freedesktop.secrets /foo`, false},
		{"lookup", "secret-tool lookup service x", true},
		{"search", "secret-tool search service x", true},
		{"whole flag", "secret-tool search service x --unlocked", true},
		{"option terminator", "secret-tool search -- service --unlock", true},
		{"store", "secret-tool store --label=x service y", true},
		{"bare tool", "secret-tool", true},
		{"20-watts probe verbatim", "timeout 8 busctl --user get-property org.freedesktop.secrets /org/freedesktop/secrets/aliases/default org.freedesktop.Secret.Collection Locked", true},
		{"20-watts loop", "while true; do timeout 8 busctl --user get-property org.freedesktop.secrets /org/freedesktop/secrets/aliases/default org.freedesktop.Secret.Collection Locked; sleep 20; done", true},
		{"tool name as data", "grep -n secret-tool docs/guides/agent-hooks.md", false},
		{"command lookup", "command -v secret-tool", false},
		{"command description", "command -V secret-tool >/dev/null && echo found", false},
		{"command runs it", "command secret-tool search service x", true},
		{"command with default path runs it", "command -p secret-tool lookup service x", true},
		{"keyword inside a comment", ": # if true; then secret-tool lookup service x; fi", false},
		{"keyword branch runs it", "if true; then secret-tool lookup service x; fi", true},
		{"comment line before a run", "# poll the keyring\nsecret-tool lookup service x", true},
		{"command after a comment line", ": # note; ok\ntimeout 8 secret-tool lookup service x", true},
		{"here-document substitution runs it", "cat <<EOF\n$(secret-tool lookup service x)\nEOF", true},
		{"tool name in a message", `echo "never run secret-tool lookup"`, false},
		{"bus listing", "busctl --user list", false},
		{"other bus name", "busctl --user status org.freedesktop.systemd1", false},
		{"whole destination", "busctl --user status org.freedesktop.secrets.other", false},
		{"service name as D-Bus argument", "busctl --user call org.freedesktop.systemd1 /foo bar Baz s org.freedesktop.secrets", false},
		{"assignment launcher ambiguity", strings.Repeat("VAR=/env ", 48) + "echo org.freedesktop.secrets", false},
	}
}

// TestKeyringPolicyPreTool replays the policy for every dialect with a pre-tool row.
func TestKeyringPolicyPreTool(t *testing.T) {
	requireGit(t)
	root, builtin := t.TempDir(), policy(t)
	for _, row := range registrationTable {
		if row.Event != EventPreTool {
			continue
		}
		t.Run(row.Client, func(t *testing.T) {
			for _, tc := range keyringCases() {
				assertKeyringInvocation(t, row.Client, root, builtin, tc)
			}
		})
	}
}

// assertKeyringInvocation checks the decision and the guidance in its wire response.
func assertKeyringInvocation(t *testing.T, client, root string, builtin *Policy, tc keyringCase) {
	t.Helper()
	fields := map[string]any{"tool_input": map[string]string{"command": tc.command}}
	if client == "agy" {
		fields = map[string]any{"toolCall": map[string]any{"name": "run_command", "args": map[string]string{"CommandLine": tc.command}}}
	}
	response := Run(t.Context(), Invocation{
		Client: client, Event: "pre-tool", Stdin: bytes.NewReader(commandPayload(t, fields)),
		Getenv: noEnvironment, WorkDir: root, Policy: builtin, Settings: config.HookSettings{Scope: config.HookScopeAll},
	})
	blocked, reason := response.ExitCode != 0, string(response.Stderr)
	if client == "agy" {
		blocked, reason = agyDecision(t, tc, response)
	}
	if blocked != tc.deny || (tc.deny && !strings.Contains(reason, "[BLOCKED BY fleet-keyring-probe-crash-20261025] Secret Service read or unlock prohibited. Read keyring memo wf/keyring-state.json in planning data folder; pattern: ")) {
		t.Errorf("%s: exit %d: %s", tc.name, response.ExitCode, reason)
	}
}

// agyDecision reads an agy pre-tool body: its decision must say deny for a deny case and allow
// for an allow case, a missing decision fails; the reason is read from its own field.
func agyDecision(t *testing.T, tc keyringCase, response Response) (bool, string) {
	t.Helper()
	var body struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(response.Stdout, &body); err != nil {
		t.Fatalf("%s: agy stdout is not JSON: %q (%v)", tc.name, response.Stdout, err)
	}
	want := map[bool]string{true: "deny", false: "allow"}[tc.deny]
	if body.Decision != want {
		t.Errorf("%s: agy decision %q, want %q", tc.name, body.Decision, want)
	}
	return body.Decision == "deny", body.Reason
}

// TestKeyringPolicyPythonParity compares verdicts and refusal text for the same corpus.
// Planted (answer engine-keyring-defences-r3-20261210-scope): Claude Code runs the Bash-matching
// pre-tool hook on the shell command a Monitor call starts (dialect optionalCommandTools), so the
// 20-watts poll loop is refused there too.
func TestKeyringPolicyMonitorShape(t *testing.T) {
	requireGit(t)
	root, builtin := t.TempDir(), policy(t)
	loop := "while true; do timeout 8 busctl --user get-property org.freedesktop.secrets /org/freedesktop/secrets/aliases/default org.freedesktop.Secret.Collection Locked; sleep 20; done"
	for _, tc := range []struct {
		command string
		deny    bool
	}{{loop, true}, {"while true; do cat wf/keyring-state.json; sleep 20; done", false}} {
		fields := map[string]any{"tool_name": "Monitor", "tool_input": map[string]string{"command": tc.command}}
		response := Run(t.Context(), Invocation{
			Client: "claude", Event: "pre-tool", Stdin: bytes.NewReader(commandPayload(t, fields)),
			Getenv: noEnvironment, WorkDir: root, Policy: builtin, Settings: config.HookSettings{Scope: config.HookScopeAll},
		})
		if (response.ExitCode != 0) != tc.deny {
			t.Errorf("Monitor %q: exit %d: %s", tc.command, response.ExitCode, response.Stderr)
		}
	}
}

func TestKeyringPolicyPythonParity(t *testing.T) {
	interpreter, builtin := testsupport.PythonInterpreter(t), policy(t)
	for _, tc := range keyringCases() {
		payload := commandPayload(t, map[string]any{"tool_input": map[string]string{"command": tc.command}})
		result := runGuardScript(t, interpreter, pythonGuard, payload, nil, guardEnvironment())
		if (result.exit != 0) != tc.deny || result.marker == tc.deny {
			t.Errorf("%s: Python exit %d marker %t", tc.name, result.exit, result.marker)
		}
		var want []byte
		if verdict := builtin.Command(tc.command); verdict.Outcome == Deny {
			want = []byte(verdict.Reason + "\n")
		}
		if drift := refusalDrift(tc.name, result.stderr, want); drift != "" {
			t.Error(drift)
		}
	}
}

// Positive and negative (planted, answer engine-keyring-defences-r3-20261210-scope): the shared
// launcher prefix now reads a command after a shell keyword, so the privilege rule refuses sudo
// inside a loop or branch too, while the keyword as data stays allowed.
func TestPrivilegeRuleAfterShellKeyword(t *testing.T) {
	builtin := policy(t)
	for command, deny := range map[string]bool{
		"if true; then sudo id; fi":            true,
		": # if true; then sudo id; fi":        false,
		"a#b; sudo id":                         true,
		"# note\nsudo id":                      true,
		"command sudo id":                      true,
		"while true; do sudo -n true; done":    true,
		"for x in a; do doas true; done":       true,
		"echo then sudo id":                    false,
		"grep -n 'do sudo' notes.md":           false,
		"until false; do cat log; break; done": false,
		// A "#" inside a word is no comment: the quote after it still opens (PR 2107 review).
		"printf x#'note\nsudo id\n'": false,
		"x #c\nsudo id":              true,
		"x;# c\nsudo id":             true,
		"x;# c; sudo id":             false,
		"#a\n#b\nsudo id":            true,
		"echo a #b\n  # c\nsudo id":  true,
	} {
		if got := builtin.Command(command).Outcome == Deny; got != deny {
			t.Errorf("%q: deny %v, want %v", command, got, deny)
		}
	}
}
