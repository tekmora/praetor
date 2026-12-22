// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
)

const labelPolicy = "hooks:\n  refused_labels: [{name: hold, reason: use the freeze ledger}]\n"

// TestRefusedLabelWrites plants each write against the pre-tool entrypoint and an empty policy.
func TestRefusedLabelWrites(t *testing.T) {
	root := repositoryWithManifest(t, "version: 1\n"+labelPolicy)
	empty := repositoryWithManifest(t, "version: 1\nhooks: {refused_labels: []}\n")
	for _, tc := range [...]struct{ name, command string }{
		{"PR edit", "gh pr edit 8 --add-label hold"},
		{"issue edit", "gh issue edit 8 --add-label=hold"},
		{"comma list", "gh pr edit 8 --add-label bug,hold"},
		{"case", "gh issue edit 8 --add-label HoLD"},
		{"PR create", "gh pr create --label hold"},
		{"issue create", "gh issue create --label bug --label=hold"},
		{"shorthand", "gh pr new -dlhold"},
		{"definition", "gh label create -c ffffff hold"},
		{"POST", "gh api repos/o/r/issues/3/labels -X POST -f 'labels[]=hold'"},
		{"PUT", "gh api -XPUT /repos/o/r/issues/3/labels -F labels[]=bug -F labels[]=hold"},
		{"implicit POST", "gh api repos/o/r/labels -f name=hold"},
		{"raw array", `gh api -X POST repos/o/r/issues/3/labels --raw-field='labels=["bug","hold"]'`},
		{"GraphQL", `gh api graphql -f 'query=mutation { addLabelsToLabelable(input:{labelableId:"X",labelIds:["Y"]}) { clientMutationId } }'`},
		{"chain", "true && gh issue edit 3 --add-label hold"},
		{"issue payload", "gh api -X PATCH repos/o/r/issues/3 -f 'labels[]=hold'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runPreToolCommand(t, root, tc.command, nil)
			if got.ExitCode != 2 || !strings.Contains(string(got.Stderr), "use the freeze ledger") {
				t.Errorf("want configured refusal, got %s", got)
			}
			if got := runPreToolCommand(t, empty, tc.command, nil); got.ExitCode != 0 {
				t.Errorf("empty list: %s", got)
			}
		})
	}
}

// TestRefusedLabelLiteral distinguishes dynamic writes from reads, unrelated flags and removals.
func TestRefusedLabelLiteral(t *testing.T) {
	root := repositoryWithManifest(t, "version: 1\n"+labelPolicy)
	empty := repository(t, false)
	for _, cmd := range [...]string{
		"gh issue edit 3 --add-label \"$tag\"", "gh pr create --label=$(choose)", "gh label create $name",
		"gh api repos/o/r/issues/3/labels -X POST --input -", "gh api repos/o/r/labels -f name=$tag",
	} {
		t.Run(cmd, func(t *testing.T) {
			got := runPreToolCommand(t, root, cmd, nil)
			if got.ExitCode != 2 || !strings.Contains(string(got.Stderr), "--add-label") {
				t.Errorf("want literal form, got %s", got)
			}
			if got := runPreToolCommand(t, empty, cmd, nil); got.ExitCode != 0 {
				t.Errorf("unconfigured hook: %s", got)
			}
		})
	}
	for _, cmd := range [...]string{
		"gh pr list --label hold", "gh issue list --label $tag", "gh pr edit 8 --remove-label hold",
		"gh issue edit 8 --remove-label $tag", "gh label delete hold", "gh label create holding",
		"gh issue create -l on-hold,holding", "gh pr create --title '$tag' -l bug", "gh issue edit 1 --body \"$text\"",
		"gh api repos/o/r/issues/3/labels", "gh api -X GET repos/o/r/labels -f name=hold",
		"gh api -X DELETE repos/o/r/issues/3/labels/hold", "gh api -X PUT repos/o/r/issues/3/labels -f 'labels[]=bug'",
		"gh api graphql -f 'query=mutation { removeLabelsFromLabelable(input:$input) { clientMutationId } }'",
		"printf '%s' 'gh issue edit 3 --add-label hold'", "gh issue create --body '--label hold'",
	} {
		t.Run(cmd, func(t *testing.T) {
			if got := runPreToolCommand(t, root, cmd, nil); got.ExitCode != 0 {
				t.Errorf("want allow, got %s", got)
			}
		})
	}
}

// TestRefusedLabelTools exercises native and plugin payloads with arbitrary MCP server names.
func TestRefusedLabelTools(t *testing.T) {
	root := repositoryWithManifest(t, "version: 1\n"+labelPolicy)
	for _, tc := range [...]struct {
		tool string
		args map[string]any
		deny bool
	}{
		{"mcp__github__issue_write", map[string]any{"method": "update", "labels": []string{"bug", "HOLD"}}, true},
		{"mcp__custom__add_labels_to_issue", map[string]any{"labels": []string{"hold"}}, true},
		{"mcp__custom__add_issue_labels", map[string]any{"labels": []string{"hold"}}, true},
		{"mcp__custom__label_pr", map[string]any{"label": "hold"}, true},
		{"custom__set_issue_labels", map[string]any{"labels": "hold"}, true},
		{"custom__update_issue", map[string]any{"labels": []string{"hold"}}, true},
		{"mcp__other__add_label", map[string]any{"name": "hold"}, true},
		{"mcp__other__label", map[string]any{"method": "add", "labels": []string{"hold"}}, true},
		{"mcp__other__labels_write", map[string]any{"labels": []string{"hold"}}, true},
		{"mcp__other__label", map[string]any{"method": "remove", "labels": []string{"hold"}}, false},
		{"mcp__github__get_label", map[string]any{"name": "hold"}, false},
		{"mcp__github__remove_issue_label", map[string]any{"label": "hold"}, false},
		{"other__create_label", map[string]any{"name": "hold"}, true},
		{"mcp__github__label_write", map[string]any{"method": "create", "name": "hold"}, true},
		{"mcp__github__remove_label", map[string]any{"name": "hold"}, false},
		{"mcp__github__label_write", map[string]any{"method": "delete", "name": "hold"}, false},
		{"mcp__github__list_issues", map[string]any{"labels": []string{"hold"}}, false},
		{"mcp__github__issue_write", map[string]any{"title": "hold"}, false},
		{"mcp__github__issue_write", map[string]any{"labels": []string{"holding"}}, false},
		{"other__search", map[string]any{"labels": []string{"hold"}}, false},
	} {
		for _, client := range [...]string{"claude", "codex", "gemini", "agy"} {
			t.Run(client+"/"+tc.tool, func(t *testing.T) {
				payload := map[string]any{"tool_name": tc.tool, "tool_input": tc.args}
				if client == "agy" {
					payload = map[string]any{"toolCall": map[string]any{"name": tc.tool, "args": tc.args}}
				}
				got := serve(t, client, "pre-tool", root, commandPayload(t, payload))
				checkLabelResponse(t, client, got, tc.deny)
			})
		}
	}
}

// checkLabelResponse checks the native decision channel and the configured reason.
func checkLabelResponse(t *testing.T, client string, got Response, deny bool) {
	t.Helper()
	denied := got.ExitCode == denyExit(client)
	if client == "agy" {
		denied = bytes.Contains(got.Stdout, []byte(`"decision":"deny"`))
	}
	if denied != deny || strings.Contains(deniedText(got), "use the freeze ledger") != deny {
		t.Errorf("want deny=%v, got %s", deny, got)
	}
}

// TestRefusedLabelCommandClients covers every registered pre-tool command dialect.
func TestRefusedLabelCommandClients(t *testing.T) {
	root := repositoryWithManifest(t, "version: 1\n"+labelPolicy)
	for _, client := range [...]string{"agy", "claude", "codex", "gemini", "lefthook"} {
		t.Run(client, func(t *testing.T) {
			for _, action := range [...]string{"add", "remove"} {
				cmd := "gh pr edit 42 --" + action + "-label hold"
				got := serve(t, client, "pre-tool", root, privilegePayload(t, client, root, cmd))
				checkLabelResponse(t, client, got, action == "add")
			}
		})
	}
}

// TestRefusedLabelFleet checks operator settings before workspace governance and repository selection.
func TestRefusedLabelFleet(t *testing.T) {
	root := repository(t, false)
	path := filepath.Join(t.TempDir(), "fleet.yaml")
	writeTestFixtureFile(t, path, "hooks: {refused_labels: [{name: pause, reason: freeze record, repo: Example/Widget}]}\n")
	env := roleEnv(map[string]string{config.FleetConfigEnv: path})
	for _, tc := range [...]struct {
		repo string
		deny bool
	}{{"example/WIDGET", true}, {"example/other", false}, {"", true}} {
		cmd := "gh pr edit 7 --add-label PAUSE"
		if tc.repo != "" {
			cmd += " -R " + tc.repo
		}
		got := runPreToolCommand(t, root, cmd, env)
		if (got.ExitCode == 2) != tc.deny || tc.deny && !strings.Contains(string(got.Stderr), "freeze record") {
			t.Errorf("%s: %s", cmd, got)
		}
	}
}

// TestRefusedLabelSelectedSettings exercises the CLI handoff without a local manifest.
func TestRefusedLabelSelectedSettings(t *testing.T) {
	root := repository(t, false)
	settings := config.ForgeSettings{RefusedLabels: []config.RefusedLabel{{Name: "blocked", Reason: "release policy", Repo: "o/r"}}}
	for _, tc := range [...]struct {
		tool string
		args map[string]any
		deny bool
	}{
		{"Bash", map[string]any{"command": "gh api -XPOST repos/o/r/labels -f name=blocked"}, true},
		{"Bash", map[string]any{"command": "gh api -XPOST repos/o/else/labels -f name=blocked"}, false},
		{"custom__issue_write", map[string]any{"owner": "O", "repo": "R", "labels": []string{"blocked"}}, true},
		{"github_add_issue_labels", map[string]any{"repository_full_name": "o/else", "labels": []string{"blocked"}}, false},
		{"custom__issue_write", map[string]any{"owner": "o", "repo": "else", "labels": []string{"blocked"}}, false},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			payload := commandPayload(t, map[string]any{"tool_name": tc.tool, "tool_input": tc.args})
			response := Run(t.Context(), Invocation{Client: "codex", Event: "pre-tool", Stdin: bytes.NewReader(payload), WorkDir: root, Getenv: noEnvironment, Policy: policy(t), Forge: &settings})
			if (response.ExitCode == 2) != tc.deny || tc.deny && !strings.Contains(string(response.Stderr), "release policy") {
				t.Fatalf("want deny=%v, got %s", tc.deny, response)
			}
		})
	}
}
