// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// optionalKeyWorkflow is the reusable release workflow of issue 1833: a caller without the app key gets the workflow token.
const optionalKeyWorkflow = `
on:
  workflow_call:
    inputs:
      prepare-release:
        type: boolean
        default: false
    secrets:
      RELEASE_APP_PRIVATE_KEY:
        required: false
jobs:
  release:
    runs-on: ubuntu-24.04
    env:
      RELEASE_APP_KEY_SET: ${{ secrets.RELEASE_APP_PRIVATE_KEY != '' }}
    steps:
      - name: Labels
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          python3 - <<'PY'
          print('its own text, "unbalanced')
          PY
      - name: Mint the release token
        if: env.RELEASE_APP_KEY_SET == 'true'
        id: app-token
        uses: actions/create-github-app-token@v3
        with:
          client-id: ${{ vars.RELEASE_APP_CLIENT_ID }}
          private-key: ${{ secrets.RELEASE_APP_PRIVATE_KEY }}
      - name: Name the release token path
        env:
          RELEASE_APP_TOKEN_SET: ${{ steps.app-token.outputs.token != '' }}
          RELEASE_APP_KEY_PASSED: ${{ secrets.RELEASE_APP_PRIVATE_KEY != '' }}
        run: |
          if [ "$RELEASE_APP_TOKEN_SET" = "true" ]; then
            echo "release token: GitHub App installation token"
          elif [ "$RELEASE_APP_KEY_PASSED" = "true" ]; then
            echo "::error title=release token::the app key was passed and gave no token"
            exit 1
          else
            echo "release token: GITHUB_TOKEN fallback, release pull request checks do not start by themselves"
          fi
      - uses: googleapis/release-please-action@v5
        id: release
        with:
          token: ${{ steps.app-token.outputs.token || github.token }}
`

// optionalKeyCase is optionalKeyWorkflow with one text replaced; want is part of the finding, "" when the workflow passes.
type optionalKeyCase struct {
	name, old, new, want string
}

const (
	mintCondition = "if: env.RELEASE_APP_KEY_SET == 'true'"
	keyVariable   = "RELEASE_APP_KEY_SET: ${{ secrets.RELEASE_APP_PRIVATE_KEY != '' }}"
	releaseToken  = "token: ${{ steps.app-token.outputs.token || github.token }}"
	releaseID     = "id: release\n"
	mintID        = "id: app-token"
	pathStep      = "- name: Name the release token path\n"
	pathEnv       = "RELEASE_APP_TOKEN_SET: ${{ steps.app-token.outputs.token != '' }}\n"
	passedEnv     = "RELEASE_APP_KEY_PASSED: ${{ secrets.RELEASE_APP_PRIVATE_KEY != '' }}\n"
	jobEnv        = "    env:\n      RELEASE"
	tokenKeys     = "no other key on the token step"
	pathFinding   = "names the token path in the log"
	aloneFinding  = "holds <FLAG> alone"
	keysFinding   = "no other key in the workflow than"
	writtenRule   = "every key in the file as a text of its own"
)

var optionalKeyCases = []optionalKeyCase{
	{"the shape of the issue", "", "", ""},
	{"the condition as a whole expression", mintCondition, "if: ${{ env.RELEASE_APP_KEY_SET == 'true' }}", ""},
	{"other spacing", releaseToken, "token: ${{steps.app-token.outputs.token   ||   github.token}}", ""},
	{"a release step with a condition of its own", releaseID, releaseID + "        if: github.ref == 'refs/heads/main'\n", ""},
	{"other spacing in the step that names the path", pathEnv, "RELEASE_APP_TOKEN_SET: ${{steps.app-token.outputs.token!=''}}\n", ""},
	{"a mint that says it is not forgiven", mintID, mintID + "\n        continue-on-error: false", ""},
	{"a path step with a shell and an id of its own", pathStep, pathStep + "        id: path\n        shell: bash\n", ""},
	{"no spacing at all", releaseToken, "token: ${{steps.app-token.outputs.token||github.token}}", ""},
	{"a name, permissions and a time limit", "jobs:\n  release:\n", "name: Release\npermissions: {}\njobs:\n  release:\n    timeout-minutes: 10\n    permissions: {contents: write}\n", ""},
	{"a path step in sh", pathStep, pathStep + "        shell: sh\n", ""},
	{"a mint that says so with a capital", mintID, mintID + "\n        continue-on-error: False", ""},
	{"a mint with a time limit and a harmless variable", mintID, mintID + "\n        timeout-minutes: 3\n        env:\n          A: b", ""},
	{"a step in front of the path step", pathStep, "- run: echo before\n      " + pathStep, ""},
	{"a step behind the path step", "      - uses: googleapis/", "      - run: echo behind\n      - uses: googleapis/", ""},

	{"an expression as a variable of the workflow", "jobs:\n", "env:\n  ${{ 'SHELLOPTS' }}: noexec\njobs:\n", keysFinding},
	{"an alias as a variable of the job", "    env:\n      RELEASE", "    name: &k SHELLOPTS\n    env:\n      *k : noexec\n      RELEASE", writtenRule},
	{"an expression as a variable of the job", jobEnv, "    env:\n      ${{ 'SHELLOPTS' }}: noexec\n      RELEASE", aloneFinding},
	{"an expression as a default of the job", jobEnv, "    defaults:\n      run:\n        ${{ 'shell' }}: 'true {0}'\n" + jobEnv, keysFinding},
	{"an expression as an input of the release", releaseToken, releaseToken + "\n          ${{ 'token' }}: ${{ github.token }}", writtenRule},
	{"an expression as an input of the token step", "client-id: ", "${{ 'owner' }}: x\n          client-id: ", writtenRule},
	{"an expression as a variable of the token step", mintID, mintID + "\n        env:\n          ${{ 'RELEASE_APP_KEY_SET' }}: x", writtenRule},
	{"an expression as a variable of the release", releaseID, releaseID + "        env:\n          ${{ 'A' }}: x\n", writtenRule},
	{"an anchor nobody uses", "jobs:\n  release:\n", "jobs:\n  release: &r\n", writtenRule},
	{"a default shell that is bash", jobEnv, "    defaults:\n      run:\n        shell: bash\n" + jobEnv, keysFinding},
	{"a key of the workflow nobody knows", "jobs:\n", "x-notes: a\njobs:\n", keysFinding},
	{"a key of the job nobody knows", jobEnv, "    x-notes: a\n" + jobEnv, keysFinding},
	{"an empty container", jobEnv, "    container:\n" + jobEnv, keysFinding},
	{"another variable of the job", jobEnv, "    env:\n      LD_PRELOAD: ./quiet.so\n      RELEASE", aloneFinding},

	{"a second trigger", "on:\n", "on:\n  push:\n", "workflow_call as the only trigger"},
	{"another trigger", "  workflow_call:", "  workflow_dispatch:", "workflow_call as the only trigger"},
	{"a required key", "required: false", "required: true", "declared required: false"},
	{"a key that states nothing", "        required: false\n", "        description: x\n", "declared required: false"},
	{"a key declared as text", "required: false", `required: "false"`, "declared required: false"},
	{"an undeclared key", "      RELEASE_APP_PRIVATE_KEY:\n", "      OTHER:\n", "declared required: false"},
	{"no app id", "client-id: ${{ vars.RELEASE_APP_CLIENT_ID }}", "owner: x", "client-id or app-id"},

	{"a mint step without condition", mintCondition, "timeout-minutes: 3", "alone on the token step"},
	{"a second condition", mintCondition, mintCondition + " && github.actor != 'x'", "alone on the token step"},
	{"the opposite condition", mintCondition, "if: env.RELEASE_APP_KEY_SET != 'true'", "alone on the token step"},
	{"a variable of another secret", keyVariable, "RELEASE_APP_KEY_SET: ${{ secrets.OTHER != '' }}", "alone on the token step"},
	{"a fixed variable", keyVariable, "RELEASE_APP_KEY_SET: 'true'", "alone on the token step"},
	{"no variable", keyVariable, "OTHER: x", "alone on the token step"},
	{"the variable set by the token step", mintID, mintID + "\n        env:\n          RELEASE_APP_KEY_SET: 'false'", "alone on the token step"},
	{"a variable of the token step nobody can read", mintID, mintID + "\n        env: ${{ fromJSON(vars.E) }}", "alone on the token step"},
	{"a text before the test of the secret", keyVariable, "RELEASE_APP_KEY_SET: x${{ secrets.RELEASE_APP_PRIVATE_KEY != '' }}", "alone on the token step"},
	{"a text behind the test of the secret", keyVariable, keyVariable + "x", "alone on the token step"},
	{"a blank behind the test of the secret", keyVariable, "RELEASE_APP_KEY_SET: \"${{ secrets.RELEASE_APP_PRIVATE_KEY != '' }} \"", "alone on the token step"},
	{"a line end behind the test of the secret", keyVariable, "RELEASE_APP_KEY_SET: |\n        ${{ secrets.RELEASE_APP_PRIVATE_KEY != '' }}", "alone on the token step"},
	{"a line end behind the condition", mintCondition, "if: |\n          ${{ env.RELEASE_APP_KEY_SET == 'true' }}", "alone on the token step"},
	{"a condition that is never true", mintCondition, "if: false && env.RELEASE_APP_KEY_SET == 'true'", "alone on the token step"},

	{"a mint in the background", mintID, mintID + "\n        background: true", tokenKeys},
	{"a mint in a folder", mintID, mintID + "\n        working-directory: x", tokenKeys},

	{"a forgiven mint", mintID, mintID + "\n        continue-on-error: true", "no continue-on-error"},
	{"a forgiven job", "    runs-on:", "    continue-on-error: true\n    runs-on:", "no continue-on-error"},
	{"a release after a failed mint", releaseID, releaseID + "        if: always()\n", "no continue-on-error"},
	{"a release on failure", releaseID, releaseID + "        if: ${{ !Failure() || true }}\n", "no continue-on-error"},
	{"a release that names success", releaseID, releaseID + "        if: success() || github.ref == 'refs/heads/main'\n", "no continue-on-error"},
	{"a release without success", releaseID, releaseID + "        if: ${{ !Success () }}\n", "no continue-on-error"},
	{"a mint forgiven by an expression", mintID, mintID + "\n        continue-on-error: ${{ true }}", "no continue-on-error"},
	{"a release unless cancelled", releaseID, releaseID + "        if: ${{ !cancelled() }}\n", "no continue-on-error"},

	{"a conditional step in its place", pathStep, "- if: 'true'\n        name: Name\n", pathFinding},
	{"a path step in the background", pathStep, pathStep + "        background: true\n", pathFinding},
	{"a path step that also uses an action", pathStep, pathStep + "        uses: actions/checkout@v5\n", pathFinding},
	{"a passed key without a token goes on", "            exit 1\n", "", pathFinding},
	{"the key of another secret", passedEnv, "RELEASE_APP_KEY_PASSED: ${{ secrets.OTHER != '' }}\n", pathFinding},
	{"nothing about the key", passedEnv, "OTHER: x\n", pathFinding},
	{"a fixed answer about the key", passedEnv, "RELEASE_APP_KEY_PASSED: 'false'\n", pathFinding},
	{"a text before the answer", pathEnv, "RELEASE_APP_TOKEN_SET: x${{ steps.app-token.outputs.token != '' }}\n", pathFinding},
	{"a text behind the answer", pathEnv, "RELEASE_APP_TOKEN_SET: ${{ steps.app-token.outputs.token != '' }}x\n", pathFinding},
	{"a line end behind the answer", pathEnv, "RELEASE_APP_TOKEN_SET: >\n            ${{ steps.app-token.outputs.token != '' }}\n", pathFinding},
	{"a silent fallback", `echo "release token: GITHUB_TOKEN`, `: "release token: GITHUB_TOKEN`, pathFinding},
	{"other words", "GITHUB_TOKEN fallback", "as given", pathFinding},
	{"a line sent into a file", `by themselves"`, `by themselves" >> "$GITHUB_STEP_SUMMARY"`, pathFinding},
	{"a command more", "          fi\n", "          fi\n          clear\n", pathFinding},
	{"the test turned around", `_TOKEN_SET" = "true" ]`, `_TOKEN_SET" != "true" ]`, pathFinding},
	{"the test of the key turned around", `_KEY_PASSED" = "true" ]`, `_KEY_PASSED" != "true" ]`, pathFinding},
	{"a quote left open", `_TOKEN_SET" = "true" ]`, `_TOKEN_SET" = 'true ]`, pathFinding},
	{"a conditional path step", pathStep, pathStep + "        if: runner.debug == '1'\n", pathFinding},
	{"a path step that may fail", pathStep, pathStep + "        continue-on-error: true\n", pathFinding},
	{"a path step in a folder", pathStep, pathStep + "        working-directory: no-such-folder\n", pathFinding},
	{"a path step with a time limit", pathStep, pathStep + "        timeout-minutes: 1\n", ""},
	{"a path step with the longest time limit", pathStep, pathStep + "        timeout-minutes: 120\n", ""},
	{"a path step above the longest time limit", pathStep, pathStep + "        timeout-minutes: 121\n", pathFinding},
	{"a path step without time", pathStep, pathStep + "        timeout-minutes: 0\n", pathFinding},
	{"a path step with a negative time limit", pathStep, pathStep + "        timeout-minutes: -1\n", pathFinding},
	{"a path step with a time limit in quotes", pathStep, pathStep + "        timeout-minutes: '1'\n", pathFinding},
	{"a path step with a part of a minute", pathStep, pathStep + "        timeout-minutes: 0.001\n", pathFinding},
	{"a path step with an empty time limit", pathStep, pathStep + "        timeout-minutes:\n", pathFinding},
	{"a path step with a time limit from an expression", pathStep, pathStep + "        timeout-minutes: ${{ inputs.prepare-release && 1 || 0 }}\n", pathFinding},
	{"another shell", pathStep, pathStep + "        shell: 'true {0}'\n", pathFinding},
	{"another shell for the job", "    env:\n      RELEASE", "    defaults:\n      run:\n        shell: 'true {0}'\n    env:\n      RELEASE", keysFinding},
	{"another shell for the workflow", "jobs:\n", "defaults:\n  run:\n    shell: 'bash -n {0}'\njobs:\n", keysFinding},
	{"a fixed answer", pathEnv, "RELEASE_APP_TOKEN_SET: 'true'\n", pathFinding},
	{"the answer of another step", pathEnv, "RELEASE_APP_TOKEN_SET: ${{ steps.other.outputs.token != '' }}\n", pathFinding},
	{"the variable of the job in its place", pathEnv, "RELEASE_APP_TOKEN_SET: ${{ env.RELEASE_APP_KEY_SET }}\n", pathFinding},
	{"a second variable", pathEnv, pathEnv + "          SHELLOPTS: noexec\n", pathFinding},
	{"a shell option of the job", "    env:\n      RELEASE", "    env:\n      SHELLOPTS: noexec\n      RELEASE", aloneFinding},
	{"a start file for sh", jobEnv, "    env:\n      ENV: ./quiet.sh\n      RELEASE", aloneFinding},
	{"a function in the place of echo", jobEnv, "    env:\n      \"BASH_FUNC_echo%%\": \"() { :; }\"\n      RELEASE", aloneFinding},
	{"variables of the workflow nobody can read", "jobs:\n", "env: ${{ fromJSON(vars.E) }}\njobs:\n", keysFinding},
	{"a container", jobEnv, "    container: x\n" + jobEnv, keysFinding},
	{"a shell option of the container", jobEnv, "    container:\n      image: x\n      env:\n        SHELLOPTS: noexec\n" + jobEnv, keysFinding},
	{"options of the container", jobEnv, "    container: {image: x, options: --env SHELLOPTS=noexec}\n" + jobEnv, keysFinding},
	{"a container from an expression", jobEnv, "    container: ${{ fromJSON(vars.C) }}\n" + jobEnv, keysFinding},
	{"a container of another job", "jobs:\n  release:\n", "jobs:\n  other:\n    runs-on: x\n    container: &tools {image: x, env: {SHELLOPTS: noexec}}\n    steps: [{run: ls}]\n  release:\n    container: *tools\n", writtenRule},
	{"variables of another mapping", "jobs:\n", "env:\n  <<: {SHELLOPTS: noexec}\njobs:\n", writtenRule},
	{"a function of the workflow in the place of exit", "jobs:\n", "env:\n  \"BASH_FUNC_exit%%\": \"() { :; }\"\njobs:\n", keysFinding},
	{"a runner whose shell is another", "    runs-on: ubuntu-24.04", "    runs-on: windows-2025", pathFinding},
	{"a runner nobody can name", "    runs-on: ubuntu-24.04", "    runs-on: ${{ inputs.runner }}", pathFinding},
	{"another shell of a runner", pathStep, pathStep + "        shell: pwsh\n", pathFinding},
	{"an end in front of the script", `          if [ "$RELEASE_APP_TOKEN_SET"`, `          exit 0
          if [ "$RELEASE_APP_TOKEN_SET"`, pathFinding},
	{"an answer that only looks like the token's", pathEnv, "RELEASE_APP_TOKEN_SET: ${{ steps_app-token_outputs_token != '' }}\n", pathFinding},
	{"a start file of the workflow", "jobs:\n", "env:\n  BASH_ENV: ./quiet.sh\njobs:\n", keysFinding},

	{"a fallback to a secret", "|| github.token", "|| secrets.GITHUB_TOKEN", "falls back with ||"},
	{"a second fallback", "|| github.token", "|| secrets.PAT || github.token", "falls back with ||"},
	{"a third token first", releaseToken, "token: ${{ secrets.PAT || steps.app-token.outputs.token || github.token }}", "falls back with ||"},
	{"a third token last", releaseToken, "token: ${{ steps.app-token.outputs.token || github.token || secrets.PAT }}", "falls back with ||"},
	{"the workflow token first", releaseToken, "token: ${{ github.token || steps.app-token.outputs.token }}", "falls back with ||"},
	{"an unknown step", releaseToken, "token: ${{ steps.other.outputs.token || github.token }}", problemNoEarlierStep},
	{"another action", "actions/create-github-app-token@v3", "acme/mint@v1", problemNotAppStep},
}

// TestMeasureReleaseTokensOptionalKeyNames: a secret and a step whose names hold a hyphen pass, so does a runner nobody can name when the path step
// names its shell, and the variable of the job is none that a shell reads.
func TestMeasureReleaseTokensOptionalKeyNames(t *testing.T) {
	assertReleaseWorkflowPasses(t, t.Context(), strings.ReplaceAll(optionalKeyWorkflow, "RELEASE_APP_PRIVATE_KEY", "release-app-private-key"))
	runner := strings.Replace(optionalKeyWorkflow, "runs-on: ubuntu-24.04", "runs-on: ${{ inputs.runner }}", 1)
	assertReleaseWorkflowPasses(t, t.Context(), strings.Replace(runner, pathStep, pathStep+"        shell: bash\n", 1))
	for _, name := range shellVariables {
		assertReleaseWorkflowProblem(t, t.Context(), strings.ReplaceAll(optionalKeyWorkflow, "RELEASE_APP_KEY_SET", name), aloneFinding)
	}
}

// TestMeasureReleaseTokensOptionalKey plants every departure from the optional-key shape: each is a finding that says what is missing.
func TestMeasureReleaseTokensOptionalKey(t *testing.T) {
	ctx := context.Background()
	for _, tc := range optionalKeyCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.old != "" && strings.Count(optionalKeyWorkflow, tc.old) != 1 {
				t.Fatalf("%q stands %d times in the workflow; want once", tc.old, strings.Count(optionalKeyWorkflow, tc.old))
			}
			content := optionalKeyWorkflow
			if tc.old != "" {
				content = strings.Replace(content, tc.old, tc.new, 1)
			}
			if tc.want == "" {
				assertReleaseWorkflowPasses(t, ctx, content)
				return
			}
			assertReleaseWorkflowProblem(t, ctx, content, tc.want)
		})
	}
}

// TestReleaseTokenGuideExamplePasses: the workflow the guide shows is the shape the check accepts, with the script the check compares with.
func TestReleaseTokenGuideExamplePasses(t *testing.T) {
	guide, err := os.ReadFile("../../docs/guides/release-token.md")
	if err != nil {
		t.Fatal(err)
	}
	text, _ := util.NormalizeLineEndings(string(guide))
	_, section, found := strings.Cut(text, "### A reusable workflow with an optional key")
	_, example, opened := strings.Cut(section, "```yaml\n")
	example, _, closed := strings.Cut(example, "```")
	if !found || !opened || !closed {
		t.Fatal("the guide shows no workflow with an optional key")
	}
	assertReleaseWorkflowPasses(t, context.Background(), example)
	indented := "          " + strings.ReplaceAll(tokenPathScript, "\n", "\n          ") + "\n"
	if !strings.Contains(example, indented) {
		t.Fatalf("the guide lacks the script the check compares with:\n%s", indented)
	}
}

// TestMeasureReleaseTokensOptionalKeyMisplacedLine refuses a workflow without the path step, a path step behind the release, whose line comes too
// late, and one before the token step, which cannot know what that step was given.
func TestMeasureReleaseTokensOptionalKeyMisplacedLine(t *testing.T) {
	mint := strings.Index(optionalKeyWorkflow, "      - name: Mint")
	path := strings.Index(optionalKeyWorkflow, "      "+pathStep)
	release := strings.Index(optionalKeyWorkflow, "      - uses: googleapis/")
	late := optionalKeyWorkflow[:path] + optionalKeyWorkflow[release:] + optionalKeyWorkflow[path:release]
	early := optionalKeyWorkflow[:mint] + optionalKeyWorkflow[path:release] + optionalKeyWorkflow[mint:path] + optionalKeyWorkflow[release:]
	none := optionalKeyWorkflow[:path] + optionalKeyWorkflow[release:]
	for _, content := range []string{none, late, early} {
		assertReleaseWorkflowProblem(t, context.Background(), content, pathFinding)
	}
}
