// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

var emittedPythonGuard = filepath.Join("..", "adopt", "testdata", "emitted", ".config", "agent", "hooks", "block_evasion.py")

type lexScenario struct {
	name      string
	command   string
	wantAllow bool
}

// nestedEvalChain wraps inner in depth layers of eval without exceeding line length bounds.
func nestedEvalChain(inner string, depth int) string {
	return strings.Repeat("eval ", depth) + inner
}

// quoteSingleShell wraps s in POSIX single quotes.
func quoteSingleShell(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// roundFiveInputScenarios lists the 31 scenarios from inputs confirmed red before the fix.
func roundFiveInputScenarios() []lexScenario {
	return []lexScenario{
		{"flock_co_prefix_privilege", "flock --co 2 lock sudo true", false},
		{"flock_co_prefix_conflict", "flock --co 2 lock git checkout --theirs README.md", false},
		{"xargs_max_a_prefix_privilege", "xargs --max-a 1 sudo true", false},
		{"xargs_process_slot_var_privilege", "xargs --process-slot-var SLOT sudo true", false},
		{"time_for_prefix_privilege", "time --for %e sudo true", false},
		{"time_out_prefix_conflict", "time --out /dev/null git merge -s ours main", false},
		{"systemd_run_uni_prefix", "systemd-run --uni u sudo true", false},
		{"systemd_run_sl_prefix", "systemd-run --sl s sudo true", false},
		{"systemd_run_mach_prefix", "systemd-run --mach m sudo true", false},
		{"systemd_run_ui_prefix", "systemd-run --ui 0 sudo true", false},
		{"systemd_run_gi_prefix", "systemd-run --gi 0 sudo true", false},
		{"systemd_run_ho_prefix", "systemd-run --ho h sudo true", false},
		{"merge_m_dashdash_s_ours", "git merge -m -- -s ours main", false},
		{"merge_message_dashdash_strategy_ours", "git merge --message -- --strategy=ours main", false},
		{"chained_generated_then_merge_m_dashdash", `git checkout -3 a.pb.go && git merge -m "--" -s ours main`, false},
		{"env_S_escaped_spaces_conflict", `env -Sgit\ checkout\ --theirs\ README.md`, false},
		{"env_sp_escaped_spaces_conflict", `env --sp=git\ checkout\ --theirs\ README.md`, false},
		{"env_S_escaped_spaces_privilege", `env -Ssudo\ id`, false},
		{"merge_s_single_quoted_ours", "git merge -s'ours' main", false},
		{"merge_s_double_quoted_ours", `git merge -s"ours" main`, false},
		{"pull_fs_single_quoted_ours", "git pull -fs'ours'", false},
		{"rebase_ms_double_quoted_ours", `git rebase -ms"ours"`, false},
		{"cherry_pick_s_single_quoted_ours", "git cherry-pick -s'ours'", false},
		{"revert_s_double_quoted_ours", `git revert -s"ours"`, false},
		{"merge_quoted_strategy_eq_ours", `git merge "--strategy"=ours main`, false},
		{"sh_c_nested_conflict", "sh -c 'git merge -s ours main'", false},
		{"bash_c_nested_privilege", "bash -c 'sudo id'", false},
		{"eval_nested_conflict", "eval 'git merge -s ours main'", false},
		{"nest_depth_over_cap", nestedEvalChain("echo ok", MaxShellNestDepth+1), false},
		{"env_S_echo_digit_false_refusal", "env '-S echo digit'", true},
		{"env_sp_echo_tiramisu_false_refusal", `env "--sp=echo tiramisu"`, true},
	}
}

// lexArgvBoundaryScenarios covers positive, negative and boundary cases around options, words and depth.
func lexArgvBoundaryScenarios() []lexScenario {
	return []lexScenario{
		{"benign_merge_m_msg", "git merge -m msg main", true},
		{"benign_env_S_ls", "env -S 'ls -l'", true},
		{"benign_pull_bundle_no_s", "git pull -fn origin main", true},
		{"benign_rebase_bundle_no_s", "git rebase -qi main", true},
		{"benign_revert_signoff_head", "git revert -s HEAD", true},
		{"benign_cherry_pick_signoff_head", "git cherry-pick -s HEAD", true},
		{"benign_whole_word_substrings", "echo digit pseudo tiramisu sudoers", true},
		{"benign_unconsumed_dashdash_branch", "git merge -m msg -- -s", true},
		{"benign_env_dashdash_echo_sudo", "env -- echo sudo", true},
		{"benign_nest_at_cap", nestedEvalChain("echo ok", MaxShellNestDepth), true},
		{"deny_nest_at_cap_privilege", nestedEvalChain("sudo id", MaxShellNestDepth), false},
		{"deny_nest_over_cap_sh_c", "sh -c " + quoteSingleShell(nestedEvalChain("echo ok", MaxShellNestDepth)), false},
		{"deny_checkout_b_dashdash_theirs", "git checkout -b -- --theirs README.md", false},
		{"deny_restore_s_dashdash_theirs", "git restore -s -- --theirs README.md", false},
		{"deny_checkout_index_prefix_dashdash", "git checkout-index --prefix -- --stage=2 x", false},
		{"deny_git_C_dashdash_merge_ours", "git -C -- merge -s ours main", false},
		{"deny_env_u_dashdash_sudo", "env -u -- sudo true", false},
		{"deny_timeout_s_dashdash_sudo", "timeout -s -- 5 sudo true", false},
		{"deny_flock_co_dashdash_sudo", "flock --co -- lock sudo true", false},
		{"deny_flock_post_file_c", "flock lock -c 'sudo true'", false},
		{"deny_flock_post_file_command", "flock lock --command 'git merge -s ours main'", false},
		{"deny_chained_gen_then_sh_c", "git checkout -3 a.pb.go && sh -c 'git checkout -3 README.md'", false},
		{"deny_chained_gen_then_eval", "git checkout -3 a.pb.go && eval 'git merge -s ours main'", false},
		{"deny_ansi_c_quoted_git", "$'\\x67\\x69\\x74' merge -s $'ours' main", false},
		{"deny_concat_quoted_sudo", `'su'"do" -n true`, false},
		{"deny_sudo_preserve_env_flag_conflict", "sudo --preserve-env git merge -s ours main", false},
		{"deny_sudo_preserve_env_eq_conflict", "sudo --preserve-env=PATH git merge -s ours main", false},
		{"deny_sudo_selinux_role_conflict", "sudo -r sysadm_r git merge -s ours main", false},
		{"deny_unclosed_quote_merge", "git merge -s ours 'unfinished", false},
		{"deny_unclosed_quote_sudo", "sudo 'unfinished", false},
	}
}

// TestLexArgvInputScenarios verifies every scenario from inputs across Go, engine Python and emitted Python.
func TestLexArgvInputScenarios(t *testing.T) {
	runLexScenarioSuite(t, roundFiveInputScenarios())
}

// TestLexArgvBenignAndBoundaryCases verifies 3D benign, boundary and depth-cap behavior across all three guards.
func TestLexArgvBenignAndBoundaryCases(t *testing.T) {
	runLexScenarioSuite(t, lexArgvBoundaryScenarios())
}

// runLexScenarioSuite executes scenarios against Go Policy, engine block_evasion.py and emitted block_evasion.py.
func runLexScenarioSuite(t *testing.T, scenarios []lexScenario) {
	t.Helper()
	root := conflictSideFixture(t)
	scriptAbs, err := filepath.Abs(pythonGuard)
	if err != nil {
		t.Fatal(err)
	}
	emittedAbs, err := filepath.Abs(emittedPythonGuard)
	if err != nil {
		t.Fatal(err)
	}
	interpreter := testsupport.PythonInterpreter(t)
	for _, tc := range scenarios {
		t.Run(tc.name, func(t *testing.T) {
			assertConflictParity(t, interpreter, scriptAbs, root, root, tc.command, tc.wantAllow)
			raw := commandPayload(t, map[string]any{"cwd": root, "tool_input": map[string]string{"command": tc.command}})
			emitted := runConflictGuardInDir(t, interpreter, emittedAbs, root, raw, conflictGuardEnv())
			if (emitted.exit == 0) != tc.wantAllow {
				t.Errorf("emitted %q: exit=%d wantAllow=%v stderr=%q", tc.command, emitted.exit, tc.wantAllow, emitted.stderr)
			}
		})
	}
}

// sharedLexParityCases returns shell commands whose lexed word lists must match identically in Go and Python.
func sharedLexParityCases() []string {
	return []string{
		"git status",
		"git merge -s'ours' main",
		`git merge -s"ours" main`,
		"git pull -fs'ours'",
		`git rebase -ms"ours"`,
		"git cherry-pick -s'ours'",
		`git revert -s"ours"`,
		`git merge "--strategy"=ours main`,
		"git merge -m -- -s ours main",
		`git checkout -3 a.pb.go && git merge -m "--" -s ours main`,
		`env -Sgit\ checkout\ --theirs\ README.md`,
		`env --sp=git\ checkout\ --theirs\ README.md`,
		`env -Ssudo\ id`,
		"env '-S echo digit'",
		`env "--sp=echo tiramisu"`,
		"flock --co 2 lock sudo true",
		"time --for %e sudo true",
		"time -p sudo true",
		`'g'"it" merge -m "a\"b\\c\$d" main`,
		"git \\\nmerge -s \\\nours main",
		"$'\\x67\\x69\\x74' merge -s $'ours\\n' main",
		`$"git" status`,
		`git merge -m "&&" && git merge -m ";" || git status`,
		"(sudo true); { git status; }",
		"! sudo id",
		"echo hi 2>&1 >/dev/null | cat",
		"echo 2 >&1",
		`echo "2">&1`,
		"echo $(sudo id) && git status",
		`echo "$(git checkout --theirs README.md)"`,
		"echo `sudo true`",
		"if true; then sudo id; elif false; then echo no; else git status; fi",
		`for f in a b; do git checkout --theirs "$f"; done`,
		"export GIT_DIR=.git && declare -x A=1",
		`echo "a\nb\tc\'d\"e\\f\$g" '' ""`,
		`echo a\ b\;c\#d \'\"\\`,
		"echo foo#bar # trailing comment\necho '#kept' \"#kept\" \\#kept",
		"echo a \\\n#comment after continuation\necho ok",
		"git status 'unfinished",
		`git status "unfinished`,
		"git merge -s ours 'unfinished",
		`git merge -s ours "unfinished`,
		"sudo'unfinished",
		`sudo"unfinished`,
	}
}

type pyLexResponse struct {
	Commands [][]string `json:"commands"`
	Complete bool       `json:"complete"`
}

// TestShellLexWordParity verifies Go mvdan.cc/sh/v3/syntax and the pure-Python POSIX word splitter emit identical word lists.
func TestShellLexWordParity(t *testing.T) {
	interpreter := testsupport.PythonInterpreter(t)
	cases := sharedLexParityCases()
	for _, scriptRel := range []string{pythonGuard, emittedPythonGuard} {
		scriptAbs, err := filepath.Abs(scriptRel)
		if err != nil {
			t.Fatal(err)
		}
		gotPy := runPythonLexBatch(t, interpreter, scriptAbs, cases)
		for i, cmd := range cases {
			wantCmds, wantOK := LexShellCommands(cmd)
			if len(wantCmds) == 0 {
				wantCmds = [][]string{}
			}
			if !reflect.DeepEqual(gotPy[i].Commands, wantCmds) || gotPy[i].Complete != wantOK {
				t.Errorf("%s case %d (%q):\n  py=(%v, %v)\n  go=(%v, %v)",
					filepath.Base(scriptRel), i, cmd, gotPy[i].Commands, gotPy[i].Complete, wantCmds, wantOK)
			}
		}
	}
}

// TestShellLexWordParity_Negative_DriftedPythonLexer proves the parity harness fails when Python lexer punctuation drifts.
func TestShellLexWordParity_Negative_DriftedPythonLexer(t *testing.T) {
	interpreter := testsupport.PythonInterpreter(t)
	raw, err := os.ReadFile(pythonGuard)
	if err != nil {
		t.Fatal(err)
	}
	mutated := strings.Replace(string(raw), `punctuation_chars="();<>|&\n"`, `punctuation_chars="()"`, 1)
	if mutated == string(raw) {
		t.Fatal("expected punctuation_chars setting in Python guard")
	}
	driftedPath := filepath.Join(t.TempDir(), "drifted_guard.py")
	if err := os.WriteFile(driftedPath, []byte(mutated), 0o600); err != nil {
		t.Fatal(err)
	}
	sample := []string{"a;b"}
	gotPy := runPythonLexBatch(t, interpreter, driftedPath, sample)
	wantCmds, _ := LexShellCommands(sample[0])
	if reflect.DeepEqual(gotPy[0].Commands, wantCmds) {
		t.Fatalf("planted lexer drift went undetected: %v", gotPy[0].Commands)
	}
}

// runPythonLexBatch invokes lex_shell_commands in scriptAbs for every command in batch.
func runPythonLexBatch(t *testing.T, interpreter, scriptAbs string, batch []string) []pyLexResponse {
	t.Helper()
	payload, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	const probe = `import json, runpy, sys
mod = runpy.run_path(sys.argv[1])
lex = mod["lex_shell_commands"]
cmds = json.loads(sys.stdin.buffer.read().decode("utf-8"))
out = []
for c in cmds:
    words, ok = lex(c)
    out.append({"commands": words, "complete": ok})
print(json.dumps(out))
`
	ctx, err := util.WithCommandStdin(testsupport.DeadlineContext(t), payload)
	if err != nil {
		t.Fatal(err)
	}
	res, err := util.RunCommandBytes(ctx, "", interpreter, 1<<20, "-B", "-c", probe, scriptAbs)
	if err != nil {
		t.Fatalf("python lex batch failed: %v: %s", err, res.Stderr)
	}
	var parsed []pyLexResponse
	if err := json.Unmarshal(res.Stdout, &parsed); err != nil || len(parsed) != len(batch) {
		t.Fatalf("decode python lex batch: %v (%s)", err, res.Stdout)
	}
	return parsed
}

// TestGetoptOptionTablesParityWithPython verifies Go and Python option tables match identically.
func TestGetoptOptionTablesParityWithPython(t *testing.T) {
	interpreter := testsupport.PythonInterpreter(t)
	scriptAbs, err := filepath.Abs(pythonGuard)
	if err != nil {
		t.Fatal(err)
	}
	const probe = `import json, runpy, sys
mod = runpy.run_path(sys.argv[1])
print(json.dumps({"wrappers": mod["WRAPPER_SPECS"], "git": mod["GIT_SUBCOMMAND_SPECS"]}))
`
	res, err := util.RunCommandBytes(testsupport.DeadlineContext(t), "", interpreter, 1<<20, "-B", "-c", probe, scriptAbs)
	if err != nil {
		t.Fatalf("read python option specs: %v: %s", err, res.Stderr)
	}
	var pyTables struct {
		Wrappers map[string]map[string]any `json:"wrappers"`
		Git      map[string]map[string]any `json:"git"`
	}
	if err := json.Unmarshal(res.Stdout, &pyTables); err != nil {
		t.Fatal(err)
	}
	assertSpecMapMatchesPython(t, "wrappers", wrapperSpecs, pyTables.Wrappers)
	assertSpecMapMatchesPython(t, "git", gitSubcommandSpecs, pyTables.Git)
}

// assertSpecMapMatchesPython checks every optionSpec entry in goSpecs equals pySpecs.
func assertSpecMapMatchesPython(t *testing.T, label string, goSpecs map[string]optionSpec, pySpecs map[string]map[string]any) {
	t.Helper()
	if len(goSpecs) != len(pySpecs) {
		t.Fatalf("%s count mismatch: go=%d py=%d", label, len(goSpecs), len(pySpecs))
	}
	for name, spec := range goSpecs {
		py, ok := pySpecs[name]
		if !ok {
			t.Fatalf("%s missing %q in python", label, name)
		}
		if py["sr"] != spec.shortReq || py["so"] != spec.shortOpt || py["sf"] != spec.shortFlags {
			t.Errorf("%s %s short mismatch: go=(%q,%q,%q) py=%v", label, name, spec.shortReq, spec.shortOpt, spec.shortFlags, py)
		}
		if !equalStringSliceAny(spec.longReq, py["lr"]) || !equalStringSliceAny(spec.longOpt, py["lo"]) || !equalStringSliceAny(spec.longFlags, py["lf"]) {
			t.Errorf("%s %s long mismatch: go=%+v py=%v", label, name, spec, py)
		}
	}
}

// equalStringSliceAny compares a Go string slice against a decoded JSON array.
func equalStringSliceAny(want []string, raw any) bool {
	items, ok := raw.([]any)
	if !ok || len(items) != len(want) {
		return false
	}
	for i, v := range items {
		s, isStr := v.(string)
		if !isStr || s != want[i] {
			return false
		}
	}
	return true
}

// TestGetoptWrapperAndGitOptionTablesAgainstInstalledToolHelp checks option tables against installed CLI help.
func TestGetoptWrapperAndGitOptionTablesAgainstInstalledToolHelp(t *testing.T) {
	flockSpec := wrapperSpecs["flock"]
	if slices.Contains(flockSpec.longReq, "command") || slices.Contains(flockSpec.longFlags, "command") {
		t.Fatal("flock optionSpec must not include --command")
	}
	verifyLiveFlockRejectsLongCommand(t)
	for _, tool := range []string{"env", "timeout", "nice", "stdbuf", "ionice", "flock", "xargs", "time", "systemd-run", "sudo"} {
		t.Run("wrapper/"+tool, func(t *testing.T) {
			helpText := readInstalledWrapperHelp(t, tool)
			if err := validateWrapperSpecAgainstHelp(tool, wrapperSpecs[tool], helpText); err != nil {
				t.Error(err)
			}
		})
	}
	for _, sub := range []string{"merge", "pull", "rebase", "cherry-pick", "revert", "checkout", "restore", "checkout-index"} {
		t.Run("git/"+sub, func(t *testing.T) {
			helpText := readInstalledGitSubcommandHelp(t, sub)
			if err := validateGitSpecAgainstHelp(sub, gitSubcommandSpecs[sub], helpText); err != nil {
				t.Error(err)
			}
		})
	}
}

// TestGetoptWrapperAndGitOptionTables_Negative_DriftedSpec proves planted option-table defects fail validation.
func TestGetoptWrapperAndGitOptionTables_Negative_DriftedSpec(t *testing.T) {
	if flockPath, err := exec.LookPath("flock"); err == nil {
		helpText := readCommandHelpOutput(t, flockPath, "--help")
		plantedFlock := wrapperSpecs["flock"]
		plantedFlock.longReq = append(slices.Clone(plantedFlock.longReq), "command")
		if err := validateWrapperSpecAgainstHelp("flock", plantedFlock, helpText); err == nil {
			t.Fatal("planted --command in flock optionSpec was not rejected")
		}
	}
	if _, err := exec.LookPath("git"); err == nil {
		helpText := readInstalledGitSubcommandHelp(t, "merge")
		plantedMerge := gitSubcommandSpecs["merge"]
		plantedMerge.longReq = slices.DeleteFunc(slices.Clone(plantedMerge.longReq), func(s string) bool { return s == "message" })
		plantedMerge.longFlags = append(slices.Clone(plantedMerge.longFlags), "message")
		if err := validateGitSpecAgainstHelp("merge", plantedMerge, helpText); err == nil {
			t.Fatal("planted arity drift on git merge --message was not rejected")
		}
	}
	verifySudoHelpOptionalArgAndDrift(t)
}

// verifySudoHelpOptionalArgAndDrift checks sudo's split --preserve-env[=list] rows, version-skew flags and planted arity drift.
func verifySudoHelpOptionalArgAndDrift(t *testing.T) {
	t.Helper()
	const sudoHelpSample = "Options:\n" +
		"  -A, --askpass                 use a helper program for password prompting\n" +
		"  -E, --preserve-env            preserve user environment when running command\n" +
		"      --preserve-env=list       preserve specific environment variables\n" +
		"  -u, --user=user               run command (or edit file) as specified user name or ID\n" +
		"      --future-vendor-flag=val  hypothetical distro-specific option\n"
	if err := validateWrapperSpecAgainstHelp("sudo", wrapperSpecs["sudo"], sudoHelpSample); err != nil {
		t.Fatalf("sudo split optional-argument help failed: %v", err)
	}
	plantedSudo := wrapperSpecs["sudo"]
	plantedSudo.longOpt = nil
	plantedSudo.longReq = append(slices.Clone(plantedSudo.longReq), "preserve-env")
	if err := validateWrapperSpecAgainstHelp("sudo", plantedSudo, sudoHelpSample); err == nil {
		t.Fatal("planted optReq drift on sudo --preserve-env was not rejected")
	}
}

// verifyLiveFlockRejectsLongCommand checks installed util-linux flock rejects --command and requires arg on --co.
func verifyLiveFlockRejectsLongCommand(t *testing.T) {
	t.Helper()
	flockPath, err := exec.LookPath("flock")
	if err != nil {
		t.Skip("flock not on PATH; skipping live flock getopt probe (HISS-21)")
	}
	ctx, err := util.WithCommandEnvironment(testsupport.DeadlineContext(t), []string{"LANG=C"})
	if err != nil {
		t.Fatal(err)
	}
	cmdRes, cmdRunErr := util.RunCommandBytes(ctx, "", flockPath, 4096, "--command")
	cmdErr := string(cmdRes.Stderr) + string(cmdRes.Stdout)
	if cmdRunErr == nil || (!strings.Contains(cmdErr, "unrecognized option") && !strings.Contains(cmdErr, "invalid option")) {
		t.Fatalf("expected flock --command to be unrecognized before <file>, got err=%v out=%q", cmdRunErr, cmdErr)
	}
	coRes, coRunErr := util.RunCommandBytes(ctx, "", flockPath, 4096, "--co")
	coErr := string(coRes.Stderr) + string(coRes.Stdout)
	if coRunErr == nil || !strings.Contains(coErr, "requires an argument") {
		t.Fatalf("expected flock --co to resolve to --conflict-exit-code requiring an argument, got err=%v out=%q", coRunErr, coErr)
	}
}

// readInstalledWrapperHelp returns --help output for tool or skips with a HISS-21 reason when unavailable.
func readInstalledWrapperHelp(t *testing.T, tool string) string {
	t.Helper()
	binPath, err := exec.LookPath(tool)
	if err != nil {
		t.Skipf("%s binary not on PATH; skipping live --help check (HISS-21)", tool)
	}
	ctx, err := util.WithCommandEnvironment(testsupport.DeadlineContext(t), []string{"LANG=C"})
	if err != nil {
		t.Fatal(err)
	}
	res, runErr := util.RunCommandBytes(ctx, "", binPath, 1<<16, "--help")
	text := string(res.Stdout) + string(res.Stderr)
	if len(parseHelpLongOptions(text)) == 0 {
		t.Skipf("%s --help exposes no GNU long-option table in current environment (%v: %s) (HISS-21)", tool, runErr, strings.TrimSpace(text))
	}
	return text
}

// readCommandHelpOutput runs binPath with arg under LANG=C and returns combined output.
func readCommandHelpOutput(t *testing.T, binPath, arg string) string {
	t.Helper()
	ctx, err := util.WithCommandEnvironment(testsupport.DeadlineContext(t), []string{"LANG=C"})
	if err != nil {
		t.Fatal(err)
	}
	res, runErr := util.RunCommandBytes(ctx, "", binPath, 1<<16, arg)
	var exit *exec.ExitError
	if runErr != nil && !errors.As(runErr, &exit) {
		t.Fatalf("%s %s: %v", binPath, arg, runErr)
	}
	return string(res.Stdout) + string(res.Stderr)
}

// readInstalledGitSubcommandHelp runs git <sub> -h under isolated Git config and returns help text.
func readInstalledGitSubcommandHelp(t *testing.T, sub string) string {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not on PATH; skipping live git -h check (HISS-21)")
	}
	ctx, err := util.WithCommandEnvironment(testsupport.DeadlineContext(t), conflictGuardEnv("LANG=C"))
	if err != nil {
		t.Fatal(err)
	}
	res, runErr := util.RunCommandBytes(ctx, "", gitPath, 1<<16, sub, "-h")
	var exit *exec.ExitError
	if runErr != nil && (!errors.As(runErr, &exit) || exit.ExitCode() != 129) {
		t.Fatalf("git %s -h: %v", sub, runErr)
	}
	return string(res.Stdout) + string(res.Stderr)
}

var (
	helpOptionLineRE = regexp.MustCompile(`^[ \t]+-`)
	helpColumnSplit  = regexp.MustCompile(`  +|\t`)
	helpLongOptRE    = regexp.MustCompile(`--(?:\[no-\])?([a-z0-9][-a-z0-9]*)(\[?=|\s+[<(A-Z])?`)
	helpSameAsRE     = regexp.MustCompile(`\bsame as --([a-z0-9][-a-z0-9]*)\b`)
)

// parseHelpLongOptions extracts long option names and arities (optReq, optOpt, optFlag) from CLI help output.
func parseHelpLongOptions(helpText string) map[string]optKind {
	found := make(map[string]optKind)
	aliases := make(map[string]string)
	for _, line := range strings.Split(helpText, "\n") {
		recordHelpOptionLine(line, found, aliases)
	}
	for opt, target := range aliases {
		if targetKind, ok := found[target]; ok && found[opt] == optFlag {
			found[opt] = targetKind
		}
	}
	return found
}

// recordHelpOptionLine parses one indented CLI help option row into found and aliases.
func recordHelpOptionLine(line string, found map[string]optKind, aliases map[string]string) {
	if !helpOptionLineRE.MatchString(line) {
		return
	}
	parts := helpColumnSplit.Split(strings.TrimSpace(line), 2)
	var lastOpt string
	for _, m := range helpLongOptRE.FindAllStringSubmatch(parts[0], -1) {
		lastOpt = m[1]
		next := classifyHelpAritySuffix(m[2])
		prev, exists := found[m[1]]
		found[m[1]] = mergeHelpOptionKind(prev, exists, next)
	}
	if len(parts) == 2 && lastOpt != "" {
		if alias := helpSameAsRE.FindStringSubmatch(parts[1]); alias != nil {
			aliases[lastOpt] = alias[1]
		}
	}
}

// mergeHelpOptionKind combines split 0-arg and 1-arg help rows (such as sudo --preserve-env[=list]) into optOpt.
func mergeHelpOptionKind(prev optKind, exists bool, next optKind) optKind {
	if !exists || prev == next {
		return next
	}
	return optOpt
}

// classifyHelpAritySuffix classifies a help option's value suffix into optFlag, optOpt or optReq.
func classifyHelpAritySuffix(suffix string) optKind {
	if strings.HasPrefix(suffix, "[=") {
		return optOpt
	}
	if suffix != "" {
		return optReq
	}
	return optFlag
}

// validateWrapperSpecAgainstHelp compares documented long-option arities in wrapper --help against spec.
func validateWrapperSpecAgainstHelp(tool string, spec optionSpec, helpText string) error {
	if tool == "flock" && (slices.Contains(spec.longReq, "command") || slices.Contains(spec.longFlags, "command")) {
		return fmt.Errorf("flock spec lists --command, which util-linux flock getopt does not accept")
	}
	parsed := parseHelpLongOptions(helpText)
	delete(parsed, "command")
	if tool == "xargs" && parsed["max-lines"] == optReq {
		// GNU xargs --help writes "-L, --max-lines=MAX-LINES", while xargs.c longopts declares optional_argument.
		parsed["max-lines"] = optOpt
	}
	return compareDocumentedLongArities(tool, spec, parsed)
}

// validateGitSpecAgainstHelp compares documented long-option arities in git <sub> -h against spec.
func validateGitSpecAgainstHelp(sub string, spec optionSpec, helpText string) error {
	return compareDocumentedLongArities("git "+sub, spec, parseHelpLongOptions(helpText))
}

// compareDocumentedLongArities verifies every documented option modeled by spec has the matching arity class.
func compareDocumentedLongArities(label string, spec optionSpec, parsed map[string]optKind) error {
	if len(parsed) == 0 {
		return fmt.Errorf("%s help yielded zero long options", label)
	}
	compared := 0
	for name, wantKind := range parsed {
		canonical, gotKind, ok := matchExactLong(spec, name)
		if !ok {
			continue
		}
		compared++
		if canonical != name || gotKind != wantKind {
			return fmt.Errorf("%s --%s: help arity %v, spec got (%q, %v)", label, name, wantKind, canonical, gotKind)
		}
	}
	if compared == 0 {
		return fmt.Errorf("%s help matched zero modeled options in spec", label)
	}
	return nil
}

type lexGrowthSeriesCase struct {
	label         string
	command       string
	wantWorkItems int
}

// lexTimingGrowthSeries returns the hang payload and wrapper growth series with exact linear worklist counts.
func lexTimingGrowthSeries() []lexGrowthSeriesCase {
	hang := strings.Repeat("env --un X timeout --sig TERM 5 flock --co 2 lock ", 16) + `git merge -m "msg" main`
	return []lexGrowthSeriesCase{
		{"hang_payload", hang, 1 + 1 + 16*3},
		{"growth_10", strings.Repeat("nice --adj 1 env -u X ", 10) + "git status", 1 + 1 + 10*2},
		{"growth_20", strings.Repeat("nice --adj 1 env -u X ", 20) + "git status", 1 + 1 + 20*2},
		{"growth_40", strings.Repeat("nice --adj 1 env -u X ", 40) + "git status", 1 + 1 + 40*2},
		{"growth_80", strings.Repeat("nice --adj 1 env -u X ", 80) + "git status", 1 + 1 + 80*2},
	}
}

// TestLexArgvTimingHangAndGrowthSeries verifies linear worklist growth and logs benchmark-style timing evidence.
func TestLexArgvTimingHangAndGrowthSeries(t *testing.T) {
	root := conflictSideFixture(t)
	interpreter := testsupport.PythonInterpreter(t)
	engineAbs, err := filepath.Abs(pythonGuard)
	if err != nil {
		t.Fatal(err)
	}
	emittedAbs, err := filepath.Abs(emittedPythonGuard)
	if err != nil {
		t.Fatal(err)
	}
	pol := policy(t)
	for _, item := range lexTimingGrowthSeries() {
		verifyLinearWorkAndLogTiming(t, root, interpreter, engineAbs, emittedAbs, pol, item)
	}
}

// verifyLinearWorkAndLogTiming checks allow verdicts plus exact O(wrappers) worklist counts and logs elapsed evidence.
func verifyLinearWorkAndLogTiming(
	t *testing.T, root, python, engineAbs, emittedAbs string, pol *Policy, item lexGrowthSeriesCase,
) {
	t.Helper()
	for _, mode := range []shellRuleMode{ruleConflict, rulePrivilege} {
		wl := shellWorklist{mode: mode, items: []shellWorkItem{{raw: item.command, isRaw: true}}}
		if wl.run() {
			t.Fatalf("%s mode %v unexpected match %q", item.label, mode, wl.matched)
		}
		if len(wl.items) != item.wantWorkItems {
			t.Errorf("%s mode %v worklist items=%d, want linear %d", item.label, mode, len(wl.items), item.wantWorkItems)
		}
	}
	startGo := time.Now()
	if verdict := pol.CommandIn(t.Context(), item.command, root); verdict.Outcome != Allow {
		t.Fatalf("%s Go unexpected deny: %+v", item.label, verdict)
	}
	goDur := time.Since(startGo)
	raw := commandPayload(t, map[string]any{"cwd": root, "tool_input": map[string]string{"command": item.command}})
	for tag, script := range map[string]string{"engine_py": engineAbs, "emitted_py": emittedAbs} {
		start := time.Now()
		res := runConflictGuardInDir(t, python, script, root, raw, conflictGuardEnv())
		dur := time.Since(start)
		t.Logf("timing %s [%s]: %v (go=%v, work_items=%d)", item.label, tag, dur, goDur, item.wantWorkItems)
		if res.exit != 0 {
			t.Errorf("%s %s unexpected exit %d: %s", item.label, tag, res.exit, res.stderr)
		}
	}
}

// TestLexArgvTimingHangAndGrowthSeries_Negative_PlantedBranching proves the linear worklist check catches branching blowup.
func TestLexArgvTimingHangAndGrowthSeries_Negative_PlantedBranching(t *testing.T) {
	ambiguousCmd := strings.Repeat("systemd-run --s ", 18) + "git status"
	wl := shellWorklist{mode: rulePrivilege, items: []shellWorkItem{{raw: ambiguousCmd, isRaw: true}}}
	matched := wl.run()
	if !matched || wl.matched != "worklist-bound" || len(wl.items) < maxShellWorkItems {
		t.Fatalf("expected planted ambiguous wrapper chain to hit worklist-bound: matched=%v (%q) items=%d",
			matched, wl.matched, len(wl.items))
	}
}

// BenchmarkLexArgvHangAndGrowthSeries records Go policy benchmark evidence on the hang and growth series.
func BenchmarkLexArgvHangAndGrowthSeries(b *testing.B) {
	pol, err := NewPolicy(nil)
	if err != nil {
		b.Fatal(err)
	}
	root := b.TempDir()
	for _, item := range lexTimingGrowthSeries() {
		b.Run(item.label, func(b *testing.B) {
			for b.Loop() {
				if verdict := pol.CommandIn(b.Context(), item.command, root); verdict.Outcome != Allow {
					b.Fatalf("%s unexpected deny: %+v", item.label, verdict)
				}
			}
		})
	}
}
