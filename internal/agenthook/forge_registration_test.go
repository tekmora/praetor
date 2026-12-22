// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// Native names are independent fixtures so a registration prefix change cannot move the test.
var forgeClients = [...]struct{ client, event, prefix, separator string }{
	{"claude", "PreToolUse", "mcp__", "__"},
	{"codex", "PreToolUse", "mcp__", "__"},
	{"gemini", "BeforeTool", "mcp_", "_"},
	{"agy", "PreToolUse", "mcp_", "_"},
	{"opencode", "tool.execute.before", "", "_"},
}

// selectedForgeRows simulates only pre-tool groups. Edit and dispatch have separate evaluators.
func selectedForgeRows(t *testing.T, client, event, tool string) []Registration {
	t.Helper()
	var rows []Registration
	for _, row := range Registrations(client) {
		if row.Event == EventPreTool && row.NativeEvent == event &&
			(row.Matcher == "*" || regexp.MustCompile(row.Matcher).MatchString(tool)) {
			rows = append(rows, row)
		}
	}
	return rows
}

// TestForgeWriteRegistration reaches the engine with a selected fleet document and no manifest.
func TestForgeWriteRegistration(t *testing.T) {
	root := repository(t, false)
	path := filepath.Join(t.TempDir(), "fleet.yaml")
	writeTestFixtureFile(t, path, labelPolicy+"forge: {pr_title_limits: [{repo: example/widget, max: 20}]}\n")
	selected, err := config.SelectOperatorPolicy(t.Context(), config.SettingsRequest{FleetFlag: path})
	if err != nil {
		t.Fatal(err)
	}
	settings := selected.OperatorSettings().Forge
	for _, c := range forgeClients {
		for _, tc := range [...]struct{ server, tool, field string }{
			{"github", "issue_write", "labels"},
			{"github", "update_pull_request", "labels"},
			{"gitea", "add_labels_to_issue", "labels"},
			{"forgejo", "label_write", "name"},
			{"custom", "label", "labels"},
			{"gitlab", "create_label", "name"},
			{"team-forge", "create_pull_request", "labels"},
		} {
			tool := c.prefix + tc.server + c.separator + tc.tool
			t.Run(c.client+"/"+tool, func(t *testing.T) {
				rows := selectedForgeRows(t, c.client, c.event, tool)
				if len(rows) != 1 {
					t.Fatalf("want one pre-tool row, got %v", rows)
				}
				args := map[string]any{tc.field: "hold"}
				if tc.field == "labels" {
					args[tc.field] = []string{"hold"}
				}
				got := runForgeTool(t, rows[0], root, tool, args, &settings)
				checkLabelResponse(t, c.client, got, true)
				if strings.HasSuffix(tool, "pull_request") {
					checkForgeTitle(t, rows[0], root, tool, &settings)
				}
			})
		}
	}
}

// runForgeTool delivers the matched row's native payload without contacting a forge.
func runForgeTool(t *testing.T, row Registration, root, tool string, args map[string]any, settings *config.ForgeSettings) Response {
	t.Helper()
	fields := map[string]any{"hook_event_name": row.NativeEvent, "tool_name": tool, "tool_input": args}
	if row.Client == "agy" {
		fields = map[string]any{"toolCall": map[string]any{"name": tool, "args": args}}
	}
	return Run(t.Context(), Invocation{Client: row.Client, Event: string(row.Event), WorkDir: root,
		Stdin: bytes.NewReader(commandPayload(t, fields)), Getenv: noEnvironment, Policy: policy(t), Forge: settings})
}

// checkForgeTitle checks the Unicode boundary on the same row as label additions.
func checkForgeTitle(t *testing.T, row Registration, root, tool string, settings *config.ForgeSettings) {
	t.Helper()
	for _, title := range [...]string{strings.Repeat("x", 20), strings.Repeat("x", 20) + "é"} {
		args := map[string]any{"owner": "example", "repo": "widget", "title": title}
		got := runForgeTool(t, row, root, tool, args, settings)
		denied := got.ExitCode == 2 || bytes.Contains(got.Stdout, []byte(`"decision":"deny"`))
		if denied != strings.HasSuffix(title, "é") || strings.Contains(deniedText(got), "pr-title-limit") != denied {
			t.Errorf("title %q: %s", title, got)
		}
	}
}

// TestForgeWriteBoundary excludes reads, unrelated namespaces and built-in edits before launch.
func TestForgeWriteBoundary(t *testing.T) {
	for _, c := range forgeClients {
		if c.client == "agy" {
			continue // the installed plugin already sends every tool
		}
		for _, tool := range [...]string{"get_label", "list_issues", "issue_read", "search", "search_labels",
			"search_issues", "remove_label", "delete_label", "edit_file", "issue_write_preview"} {
			name := c.prefix + "labels-service" + c.separator + tool
			if rows := selectedForgeRows(t, c.client, c.event, name); len(rows) != 0 {
				t.Errorf("%s matched %q: %v", c.client, name, rows)
			}
		}
		for _, name := range [...]string{"Edit", "Write", "apply_patch", "replace", "write_file", "edit"} {
			if rows := selectedForgeRows(t, c.client, c.event, name); len(rows) != 0 {
				t.Errorf("%s matched edit %q", c.client, name)
			}
		}
	}
}

// TestAgyLazyForgeWrite covers Antigravity's default MCP wrapper.
func TestAgyLazyForgeWrite(t *testing.T) {
	root := repositoryWithManifest(t, "version: 1\n"+labelPolicy)
	row, err := ParseArguments("agy", "pre-tool")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range [...]struct {
		tool  string
		input any
		deny  bool
	}{
		{"issue_write", map[string]any{"labels": []string{"hold"}}, true},
		{"create_label", `{"name":"hold"}`, true},
		{"issue_read", map[string]any{"labels": []string{"hold"}}, false},
		{"get_label", `{"name":"hold"}`, false},
	} {
		args := map[string]any{"ServerName": "github", "ToolName": tc.tool, "Arguments": tc.input}
		got := runForgeTool(t, row, root, "call_mcp_tool", args, nil)
		checkLabelResponse(t, "agy", got, tc.deny)
	}
}

// TestForgeWriteSharedRule catches drift even when a narrower matcher accepts all examples.
func TestForgeWriteSharedRule(t *testing.T) {
	if !strings.Contains(forgeWriteName.String(), ForgeWriteToolPattern) {
		t.Fatal("structured payload reader lost the shared forge grammar")
	}
	for _, c := range forgeClients {
		if c.client == "agy" {
			continue
		}
		t.Run(c.client, func(t *testing.T) {
			rows := selectedForgeRows(t, c.client, c.event, c.prefix+"custom"+c.separator+"issue_write")
			if len(rows) != 1 || !strings.HasSuffix(rows[0].Matcher, ForgeWriteToolPattern+")$") {
				t.Fatalf("matcher lost the shared forge grammar: %+v", rows)
			}
		})
	}
}

// TestForgeMatcherDialects replays the native expressions in JavaScript and
// ripgrep's default Rust regex engine. The client name fixtures stay independent.
func TestForgeMatcherDialects(t *testing.T) {
	for _, tc := range [...]struct{ client, engine, pattern, prefix string }{
		{"claude", "node", doubleForgeMatcher, "mcp__plugin_team_git__"},
		{"codex", "rg", doubleForgeMatcher, "mcp__git-host__"},
		{"gemini", "node", geminiForgeMatcher, "mcp_git-host_"},
	} {
		t.Run(tc.client, func(t *testing.T) {
			if _, err := exec.LookPath(tc.engine); err != nil {
				t.Skipf("%s unavailable for native regex replay", tc.engine)
			}
			write, read := tc.prefix+"issue_write", tc.prefix+"get_label"
			ctx, err := util.WithCommandStdin(testsupport.DeadlineContext(t), []byte(write+"\n"+read+"\n"))
			if err != nil {
				t.Fatal(err)
			}
			args := []string{"--no-config", "--engine=default", tc.pattern, "-"}
			if tc.engine == "node" {
				args = []string{"--eval", `const re = new RegExp(process.argv[1]);
for (const name of require("node:fs").readFileSync(0, "utf8").split("\n")) if (re.test(name)) console.log(name);`, tc.pattern}
			}
			if got, err := util.RunCommand(ctx, "", tc.engine, args...); err != nil || got != write {
				t.Fatalf("want only %s, got %q, err %v", write, got, err)
			}
		})
	}
}

// TestForgeWriteLegacyAdapter prevents a wildcard shell guard from hiding a missing forge handler.
func TestForgeWriteLegacyAdapter(t *testing.T) {
	rows := selectedForgeRows(t, "claude", "PreToolUse", "mcp__github__issue_write")
	if len(rows) != 1 {
		t.Fatalf("want one forge row, got %v", rows)
	}
	for _, adapter := range preToolAdapters {
		if rows[0].ServedBy("python3 " + adapter) {
			t.Errorf("shell adapter %s cannot inspect structured forge writes", adapter)
		}
	}
}
