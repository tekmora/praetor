// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
)

// TestForgeQuotedFilename ensures the shell removes only syntax, preserving literal quote bytes.
func TestForgeQuotedFilename(t *testing.T) {
	root := repository(t, true)
	writeTestFixtureFile(t, filepath.Join(root, "body.md"), "safe")
	writeTestFixtureFile(t, filepath.Join(root, "'body.md'"), "outside-org/project#123")
	for _, cmd := range []string{
		`gh pr create --body-file="'body.md'"`,
		`gh api repos/o/r/issues --field="body=@'body.md'"`,
		`gh api repos/o/r/issues -F "body=@'body.md'"`,
	} {
		t.Run(cmd, func(t *testing.T) {
			assertForgeTextDenied(t, runPreToolCommand(t, root, cmd, nil), "outside-org/project#123")
		})
	}
}

const longForgeTitle = "123456789012345678901"

// forgeCommand exercises the full pre-tool evaluator with independently selectable rules.
func forgeCommand(t *testing.T, root, cmd string, settings config.ForgeSettings) Response {
	t.Helper()
	row := Registration{Client: "codex", Event: EventPreTool}
	return runForgeTool(t, row, root, "Bash", map[string]any{"command": cmd}, &settings)
}

// TestForgeTitleForms checks title selection and insists on measuring resolved payloads.
func TestForgeTitleForms(t *testing.T) {
	root := repository(t, false)
	settings := config.ForgeSettings{PRTitleLimits: []config.PRTitleLimit{{Repo: "o/r", Max: 20}}}
	const mutation = `mutation { updatePullRequest(input:{title:"` + longForgeTitle + `"}) { clientMutationId } }`
	writeTestFixtureFile(t, filepath.Join(root, "mutation.json"), fmt.Sprintf(`{"query":%q}`, mutation))
	for _, tc := range []struct{ name, cmd, reason string }{
		{"slash", "gh api /graphql -f 'query=" + mutation + "'", "title length 21"},
		{"host", "gh api https://API.GitHub.com/graphql -f 'query=" + mutation + "'", "title length 21"},
		{"create", "gh api -X POST repos/o/r/pulls -f title=ok", ""},
		{"create long", "gh api -X POST repos/o/r/pulls -f title=" + longForgeTitle, "title length 21"},
		{"input", "gh api graphql --input mutation.json", "title length 21"},
		{"issue", `gh api graphql -f 'query=mutation { createIssue(input:{title:"` + longForgeTitle + `"}) {clientMutationId} }'`, ""},
		{"nested", `gh api graphql -f 'query=mutation($input:UpdatePullRequestInput!){updatePullRequest(input:$input){clientMutationId}}' -f input[title]=` + longForgeTitle, "title length 21"},
		{"URL", "gh pr edit https://github.com/o/r/pull/42 -R o/other -t " + longForgeTitle, "title length 21"},
		{"inert", "echo gh pr create | cat", ""},
		{"nested command", "echo $(gh pr create) | cat", "plain"},
		{"wrapper", "timeout 5 gh pr create", "plain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := forgeCommand(t, root, tc.cmd, settings)
			if (got.ExitCode == 2) != (tc.reason != "") || !strings.Contains(deniedText(got), tc.reason) {
				t.Errorf("want %q, got %s", tc.reason, got)
			}
		})
	}
}

// TestForgeLabelForms runs the whole evaluator without a title limit.
func TestForgeLabelForms(t *testing.T) {
	root := repository(t, false)
	settings := config.ForgeSettings{RefusedLabels: []config.RefusedLabel{{Name: "hold", Reason: "release freeze", Repo: "o/r"}}}
	writeTestFixtureFile(t, filepath.Join(root, "payload.json"), `{"labels":["hold"]}`)
	for _, tc := range []struct{ name, cmd string }{
		{"issue URL", "gh issue edit https://github.com/o/r/issues/3 -R o/other --add-label hold"},
		{"PR URL", "gh pr edit https://github.com/o/r/pull/3 -R o/other --add-label hold"},
		{"labelIds", `gh api graphql -f 'query=mutation { updateIssue(input:{labelIds:["X"]}) {clientMutationId} }'`},
		{"labels", `gh api graphql -f 'query=mutation { createIssue(input:{labels:["hold"]}) {clientMutationId} }'`},
		{"PR labelIds", `gh api graphql -f 'query=mutation { updatePullRequest(input:{labelIds:$ids}) {clientMutationId} }'`},
		{"clear plus add", `gh api graphql -f 'query=mutation { clearLabelsFromLabelable(input:$a){clientMutationId} updateIssue(input:{labelIds:["X"]}){clientMutationId} }'`},
		{"API field variable", `gh api repos/o/r/issues -f "$field"`},
		{"opaque issue", "gh api -X POST repos/o/r/issues --input -"},
		{"opaque graphql", "gh api graphql --input -"},
		{"document", "cat <<EOF\n$(gh issue edit 3 --add-label hold)\nEOF"},
		{"env", "env gh issue edit 3 --add-label hold"},
		{"path env", "/usr/bin/env gh issue edit 3 --add-label hold"},
		{"payload", "gh api -X POST repos/o/r/issues --input payload.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := forgeCommand(t, root, tc.cmd, settings)
			if got.ExitCode != 2 || !strings.Contains(deniedText(got), "release freeze") {
				t.Errorf("want label refusal, got %s", got)
			}
			if empty := forgeCommand(t, root, tc.cmd, config.ForgeSettings{}); empty.ExitCode != 0 {
				t.Errorf("no rules: %s", empty)
			}
		})
	}
}

// forgeRules selects independent guards for the same repository.
func forgeRules() config.ForgeSettings {
	return config.ForgeSettings{PRTitleLimits: []config.PRTitleLimit{{Repo: "o/r", Max: 20}}, RefusedLabels: []config.RefusedLabel{{Repo: "o/r", Name: "hold", Reason: "release freeze"}}}
}

// TestForgeOrdinaryCommands keeps reads, removals and data inert under both guards.
func TestForgeOrdinaryCommands(t *testing.T) {
	root := repository(t, false)
	for _, cmd := range [30]string{
		"gh pr view 3 --json title",
		"gh issue list --label hold",
		"gh pr edit 3 --remove-label hold",
		"gh issue edit 3 --remove-label hold",
		"gh label list",
		"gh label delete hold",
		"gh pr list --label hold",
		"gh issue view 3",
		"gh pr diff 3 | grep title",
		"gh pr checks 3",
		"echo gh pr create | cat",
		"echo gh issue edit 3 --add-label hold",
		"printf '%s' 'gh pr create -t example' | cat",
		"git log --grep='gh issue edit 3 --add-label hold'",
		"git log --grep='gh pr create' | cat",
		"rg 'gh pr edit' docs",
		"cat <<'EOF'\n$(gh issue edit 3 --add-label hold)\nEOF",
		"cat <<EOF\ngh pr create --label hold\nEOF",
		"gh issue create --body '--label hold'",
		"gh pr edit 3 --body 'gh pr create --title example'",
		"gh label create holding",
		"gh api repos/o/r/pulls",
		"gh api /repos/o/r/issues/3/labels -X GET",
		"gh api -XGET repos/o/r/labels -f name=hold",
		"gh api -X HEAD https://API.GITHUB.com/repos/o/r/issues/3",
		"gh api -X DELETE repos/o/r/issues/3/labels/hold",
		"gh api repos/o/r/issues/3/comments -f body=hold",
		"gh api graphql -f 'query=query { viewer { login } }'",
		"gh api graphql -f 'query=mutation {removeLabelsFromLabelable(input:$input){clientMutationId}}'",
		"gh api graphql -f 'query=mutation {updateIssue(input:{body:\"title: hold labelIds: test\"}){issue{title}}}'",
	} {
		t.Run(cmd, func(t *testing.T) {
			if got := forgeCommand(t, root, cmd, forgeRules()); got.ExitCode != 0 {
				t.Errorf("want allow: %s", got)
			}
		})
	}
}

// TestForgeLabelProperty rotates through every form with reproducible names and issue numbers.
func TestForgeLabelProperty(t *testing.T) {
	root := repository(t, false)
	rng := rand.New(rand.NewPCG(2211, 3))
	settings := config.ForgeSettings{RefusedLabels: []config.RefusedLabel{{Name: "hold", Reason: "release freeze"}}}
	forms := []string{
		"gh issue edit %[1]d --add-label %[2]s", "gh pr edit %[1]d --add-label=bug,%[2]s",
		"gh issue create -l%[2]s", "gh pr new -dl%[2]s", "gh label create %[2]s",
		"gh label edit old -n %[2]s", "env gh issue edit %[1]d --add-label %[2]s",
		"/usr/bin/env gh issue create --label=%[2]s", "command gh pr edit %[1]d --add-label %[2]s",
		"timeout 5 gh issue create -l %[2]s", "nice -n 2 gh issue edit %[1]d --add-label %[2]s",
		"sudo -u nobody gh issue edit %[1]d --add-label %[2]s",
		"cat <<EOF\n$(gh issue edit %[1]d --add-label %[2]s)\nEOF",
		"gh api /repos/o/r/issues/%[1]d/labels -F 'labels[]=%[2]s'",
		"gh api https://API.GITHUB.COM/repos/o/r/labels -f name=%[2]s",
		"gh api -X PATCH repos/o/r/issues/%[1]d -f 'labels[][name]=%[2]s'",
		"gh api graphql -f 'query=mutation {createLabel(input:{name:$n}){clientMutationId}}' -f n=%[2]s",
		"gh api /graphql -f 'query=mutation {updateIssue(input:$in){clientMutationId}}' -F 'in[labels][]=%[2]s'",
		"gh api graphql -f 'query=mutation {updatePullRequest(input:{labelIds:[\"%[2]s\"]}){clientMutationId}}'",
		"gh api repos/o/r/issues/%[1]d --input labels.json",
	}
	reads := []string{"gh pr view %[1]d", "gh issue list --label %[2]s", "gh api -X GET repos/o/r/issues/%[1]d -f 'labels[]=%[2]s'", "gh label list --search %[2]s", "gh api repos/o/r/issues/%[1]d/labels"}
	writeTestFixtureFile(t, filepath.Join(root, "labels.json"), `{"labels":["hold"]}`)
	for i := 0; i < 200; i++ {
		number := 1 + rng.IntN(100000)
		label := []string{"hold", "HOLD", "Hold", "hOlD"}[rng.IntN(4)]
		cmd := fmt.Sprintf(forms[i%len(forms)], number, label)
		got := forgeCommand(t, root, cmd, settings)
		if got.ExitCode != 2 || !strings.Contains(deniedText(got), "release freeze") {
			t.Fatalf("write %d %q: %s", i, cmd, got)
		}
		read := fmt.Sprintf(reads[i%len(reads)], number, label)
		if got := forgeCommand(t, root, read, settings); got.ExitCode != 0 {
			t.Fatalf("read %d %q: %s", i, read, got)
		}
	}
}

// TestForgeInputBounds verifies that only literal, bounded JSON can clear an otherwise opaque write.
func TestForgeInputBounds(t *testing.T) {
	root := repository(t, false)
	good := `{"labels":["bug"],"title":"ok"}`
	writeTestFixtureFile(t, filepath.Join(root, "safe.json"), good)
	writeTestFixtureFile(t, filepath.Join(root, "limit.json"), good+strings.Repeat(" ", maxForgeTextFileBytes-len(good)))
	writeTestFixtureFile(t, filepath.Join(root, "huge.json"), strings.Repeat(" ", maxForgeTextFileBytes)+good)
	writeTestFixtureFile(t, filepath.Join(root, "invalid.json"), "not JSON")
	writeTestFixtureFile(t, filepath.Join(root, "duplicate.json"), `{"labels":["hold"],"labels":[]}`)
	writeTestFixtureFile(t, filepath.Join(root, "graphql.json"), `{"query":"mutation {updatePullRequest(input:$input){clientMutationId}}","variables":{"input":{"title":"123456789012345678901"}}}`)
	writeTestFixtureFile(t, filepath.Join(root, "variable.json"), `{"query":"mutation {createLabel(input:{name:$query}){clientMutationId}}","variables":{"query":"hold"}}`)
	writeTestFixtureFile(t, filepath.Join(root, "names.json"), `[{"name":"hold"}]`)
	for _, tc := range []struct{ args, reason string }{
		{"repos/o/r/pulls --input safe.json -f title=" + longForgeTitle, ""},
		{"repos/o/r/pulls --input=limit.json", ""},
		{"repos/o/r/pulls --input huge.json", "--input"},
		{"repos/o/r/issues --input invalid.json", "--input"},
		{"repos/o/r/issues --input duplicate.json", "--input"},
		{"repos/o/r/issues --input missing.json", "--input"},
		{"repos/o/r/issues --input .", "--input"},
		{"repos/o/r/issues --input $file", "--input"},
		{"repos/o/r/issues/3/labels --input names.json", "release freeze"},
		{"repos/o/other/issues --input -", ""},
		{"repos/o/other/pulls --input -", ""},
		{"graphql --input graphql.json", "title length 21"},
		{"graphql --input variable.json", "release freeze"},
		{"repos/o/r/new-route -X POST", "unknown"},
		{"repos/o/other/new-route -X POST", ""},
	} {
		t.Run(tc.args, func(t *testing.T) {
			got := forgeCommand(t, root, "gh api "+tc.args, forgeRules())
			if (got.ExitCode == 2) != (tc.reason != "") || !strings.Contains(deniedText(got), tc.reason) {
				t.Errorf("want %q: %s", tc.reason, got)
			}
		})
	}
}

// TestForgeGraphQLInputs separates operation names, arguments, comments and returned fields.
func TestForgeGraphQLInputs(t *testing.T) {
	root := repository(t, false)
	for _, tc := range []struct{ name, query, flags, reason string }{
		{"named", `query Read {viewer{login}} mutation Write {updateIssue(input:{labelIds:["X"]}){clientMutationId}}`, " -f operationName=Read", ""},
		{"alias", `mutation Save {one:updateIssue(input:{title:"123456789012345678901"}){issue{title}} two:updatePullRequest(input:{title:$value}){clientMutationId}}`, " -F value=" + longForgeTitle, "title length 21"},
		{"block", `mutation {updatePullRequest(input:{title:"""123456789012345678901"""}){clientMutationId}}`, "", "title length 21"},
		{"data", `mutation {updatePullRequest(input:{body:"""title:"long" labelIds:["X"]"""}){pullRequest{title}}}`, "", ""},
		{"comment", "mutation { # title: $t labelIds: [1]\n updateIssue(input:{body:\"ok\"}){clientMutationId}}", "", ""},
		{"missing", `mutation {updateIssue(input:$input){clientMutationId}}`, "", "unresolved input"},
		{"empty", `mutation {updateIssue(input:{labelIds:[]}){clientMutationId}}`, "", ""},
		{"nested safe", `mutation {updatePullRequest(input:$in){clientMutationId}}`, " -F 'in[title]=ok'", ""},
		{"literal label", `mutation {createLabel(input:{name:"bug"}){clientMutationId}}`, "", ""},
		{"variable label", `mutation {createLabel(input:{name:$name}){clientMutationId}}`, " -f name=hold", "release freeze"},
		{"unknown", `mutation {futureWrite(input:{name:"x"}){clientMutationId}}`, "", "unknown GraphQL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := forgeCommand(t, root, "gh api '/graphql?x=1' -f 'query="+tc.query+"'"+tc.flags, forgeRules())
			if (got.ExitCode == 2) != (tc.reason != "") || !strings.Contains(deniedText(got), tc.reason) {
				t.Errorf("want %q: %s", tc.reason, got)
			}
		})
	}
}

// TestForgeWriteScope checks indirect writes against their own known target and keeps data operands inert.
func TestForgeWriteScope(t *testing.T) {
	root := repository(t, false)
	for _, tc := range []struct{ name, cmd, reason string }{
		{"other wrapper", "env gh pr edit 1 -R o/other --add-label hold", ""},
		{"other URL", "gh pr edit https://github.com/o/other/pull/42 -R o/r --add-label hold", ""},
		{"URL data", "gh pr edit 2 -R o/r --body https://github.com/o/other/pull/42 -t " + longForgeTitle, "title length 21"},
		{"API cluster", "gh api -ifname=hold repos/o/r/labels", "release freeze"},
		{"API typed cluster", "gh api -iFtitle=" + longForgeTitle + " repos/o/r/pulls", "title length 21"},
		{"unknown label field", "gh api repos/o/r/issues -f 'labels[other]=hold'", "release freeze"},
		{"unknown write", "gh extension-write -X POST -R o/r", "unknown"},
		{"unknown unscoped", "gh extension-write -X POST -R o/other", ""},
		{"unknown read", "gh extension-write -X GET -R o/r", ""},
		{"escaped document", "cat <<EOF\n\\$(gh issue edit 3 --add-label hold)\nEOF", ""},
		{"remove wrapped", "env gh pr edit 3 -R o/r --remove-label hold", ""},
		{"rename data", "gh label edit old -d --name -c hold", ""},
		{"quoted data", "gh issue create -R o/r --body '--label hold'", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := forgeCommand(t, root, tc.cmd, forgeRules())
			if (got.ExitCode == 2) != (tc.reason != "") || !strings.Contains(deniedText(got), tc.reason) {
				t.Errorf("want %q: %s", tc.reason, got)
			}
		})
	}
}

// TestForgeFoldMatch exercises merge-equivalent names on both sides of the comparison.
func TestForgeFoldMatch(t *testing.T) {
	for _, pair := range [][2]string{{"hold", "Hold"}, {"ς", "Σ"}, {"σ", "ς"}, {"Σ", "σ"}} {
		t.Run(pair[0]+pair[1], func(t *testing.T) {
			w := forgeWrite{names: []string{pair[1]}}
			if !w.contains(pair[0]) || w.contains(pair[0]+"x") {
				t.Errorf("whole label match %q", pair)
			}
		})
	}
}
