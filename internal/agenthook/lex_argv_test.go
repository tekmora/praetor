// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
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

// roundNineCodeRabbitScenarios returns planted negative and twin allow cases for the round-9 review threads.
func roundNineCodeRabbitScenarios() []lexScenario {
	out := append([]lexScenario(nil), roundNineAnsiAndBudgetCases()...)
	out = append(out, roundNineExprAndEnvSplitCases()...)
	out = append(out, roundNineStdinShellCases()...)
	return append(out, roundNineReviewParityCases()...)
}

// roundNineAnsiAndBudgetCases covers ANSI-C NUL truncation, conflict-scan budgets and argv/lexer limits.
func roundNineAnsiAndBudgetCases() []lexScenario {
	return []lexScenario{
		{"r9_ansi_nul_merge_s_ours", `git merge -s $'ours\0ignored' topic`, false},
		{"r9_ansi_nul_strategy_eq_ours", `git merge --strategy=$'ours\0x' topic`, false},
		{"r9_ansi_nul_checkout_theirs", `git checkout $'--theirs\0x' README.md`, false},
		{"r9_ansi_nul_exec_git", `$'git\0ignored' checkout --ours README.md`, false},
		{"r9_ansi_nul_hex_git", `$'git\x00ignored' checkout --ours README.md`, false},
		{"r9_ansi_nul_unicode4_ours", `git merge -s $'ours\u0000x' topic`, false},
		{"r9_ansi_nul_unicode8_ours", `git merge -s $'ours\U00000000x' topic`, false},
		{"r9_ansi_nul_ctrl_at_ours", `git merge -s $'ours\c@x' topic`, false},
		{"r9_ansi_nul_concat_outside_sudo", `$'su\0ignored'do -n true`, false},
		{"r9_ansi_nul_twin_ort_allow", `git merge -s $'ort\0ours' topic`, true},
		{"r9_ansi_nul_twin_echo_allow", `echo $'hello\0sudo' world`, true},
		{"r9_budget_merge_256_q_ours", "git merge " + strings.Repeat("-q ", 256) + "-s ours topic", false},
		{"r9_budget_merge_1_q_ours", "git merge -q -s ours topic", false},
		{"r9_budget_global_256_p_merge_ours", "git " + strings.Repeat("-p ", 256) + "merge -s ours topic", false},
		{"r9_budget_checkout_256_q_theirs", "git checkout " + strings.Repeat("-q ", 256) + "--theirs README.md", false},
		{"r9_budget_twin_merge_255_q_allow", "git merge " + strings.Repeat("-q ", 255) + "topic", true},
		{"r9_budget_twin_global_255_p_allow", "git " + strings.Repeat("-p ", 255) + "merge -X theirs topic", true},
		{"r9_budget_twin_checkout_254_q_allow", "git checkout " + strings.Repeat("-q ", 254) + "main", true},
		{"r9_argv_trunc_env_511_assign_sudo", "env " + strings.Repeat("A= ", 511) + "sudo true", false},
		{"r9_argv_trunc_env_511_assign_merge", "env " + strings.Repeat("A= ", 511) + "git merge -s ours topic", false},
		{"r9_env_S_trunc_512_assign_sudo", "env -S '" + strings.Repeat("A= ", 512) + "sudo true'", false},
		{"r9_word_parts_trunc_513_sudo", strings.Repeat("''", 513) + "sudo true", false},
		{"r9_stmt_redir_trunc_2048_sudo", strings.Repeat(">/dev/null\n", 2048) + "sudo true", false},
		{"r9_stmt_work_trunc_513_sudo", strings.Repeat(":\n", 513) + "sudo true", false},
		{"r9_argv_twin_env_509_assign_echo", "env " + strings.Repeat("A= ", 509) + "echo ok", true},
		{"r9_env_S_twin_509_assign_echo", "env -S '" + strings.Repeat("A= ", 509) + "echo ok'", true},
		{"r9_word_parts_twin_64_echo", strings.Repeat("''", 64) + "echo sudo", true},
		{"r9_stmt_work_twin_200_echo", strings.Repeat(":\n", 200) + "echo sudo", true},
	}
}

// roundNineExprAndEnvSplitCases covers expression command substitutions and env -S dollar expansions.
func roundNineExprAndEnvSplitCases() []lexScenario {
	return []lexScenario{
		{"r9_expr_param_default_sudo", `echo ${x:-$(sudo id)}`, false},
		{"r9_expr_dbl_param_default_sudo", `echo "${x:-$(sudo id)}"`, false},
		{"r9_expr_param_subscript_sudo", `echo ${arr[$(sudo id)]}`, false},
		{"r9_expr_arith_unquoted_sudo", `echo $(( $(sudo true) + 1 ))`, false},
		{"r9_expr_arith_dbl_quoted_sudo", `echo "$(( $(sudo true) + 1 ))"`, false},
		{"r9_expr_arith_conflict_theirs", `echo $(( $(git checkout --theirs README.md) ))`, false},
		{"r9_expr_test_clause_sudo", `[[ $(sudo id) == x ]]`, false},
		{"r9_expr_arith_cmd_sudo", `(( $(sudo true) + 1 ))`, false},
		{"r9_expr_arith_cmd_conflict", `(( $(git merge -s ours main) + 1 ))`, false},
		{"r9_expr_twin_arith_plain", `echo $((1 + 1))`, true},
		{"r9_expr_twin_arith_dbl_plain", `echo "$((1 + 1))"`, true},
		{"r9_expr_twin_param_literal", `echo ${x:-sudo}`, true},
		{"r9_expr_twin_test_clause_plain", `[[ sudo == sudo ]]`, true},
		{"r9_expr_twin_arith_cmd_plain", `(( 1 + 1 == 2 ))`, true},
		{"r9_env_S_var_exec_git_conflict", `CMD=git env -S '${CMD} checkout --ours README.md'`, false},
		{"r9_env_S_var_exec_sudo", `CMD=sudo env -S '${CMD} true'`, false},
		{"r9_env_S_var_wrapped_exec_git", `CMD=git env -S 'nice -n 5 ${CMD} merge -s ours main'`, false},
		{"r9_env_S_var_opt_exec", `OPT=-S env -S '${OPT} "sudo id"'`, false},
		{"r9_env_S_var_git_sub_conflict", `SUB=checkout env -S 'git ${SUB} --ours README.md'`, false},
		{"r9_env_S_twin_echo_arg_var", `env -S 'echo ${USER}'`, true},
		{"r9_env_S_twin_assign_val_var", `env -S 'PYTHONPATH=/opt:${PYTHONPATH} python3 -V'`, true},
		{"r9_env_S_twin_escaped_dollar", `env -S '\${CMD} hi'`, true},
	}
}

// roundNineStdinShellCases covers heredoc, here-string and pipeline stdin scripts into shell interpreters.
func roundNineStdinShellCases() []lexScenario {
	return []lexScenario{
		{"r9_stdin_hdoc_quoted_sh_sudo", "sh <<'EOF'\nsudo id\nEOF", false},
		{"r9_stdin_hdoc_unquoted_bash_merge", "bash <<EOF\ngit merge -s ours main\nEOF", false},
		{"r9_stdin_hdoc_dash_tabs_sudo", "dash <<-'EOF'\n\tsudo true\nEOF", false},
		{"r9_stdin_hstr_zsh_sudo", "zsh <<< 'sudo id'", false},
		{"r9_stdin_hstr_ksh_conflict", "ksh <<< 'git checkout --theirs README.md'", false},
		{"r9_stdin_pipe_echo_sh_sudo", "echo 'sudo id' | sh", false},
		{"r9_stdin_pipe_printf_bash_refused", `printf 'git status\n' | bash`, false},
		{"r9_stdin_pipe_cat_sh_refused", "cat payload.sh | sh", false},
		{"r9_stdin_file_redir_sh_refused", "sh < payload.sh", false},
		{"r9_stdin_hdoc_expanded_var_refused", "sh <<EOF\n$CMD id\nEOF", false},
		{"r9_stdin_hstr_expanded_var_refused", `bash <<< "$CMD"`, false},
		{"r9_stdin_pipe_wrapped_sh_s", "echo 'sudo id' | env -i sh -s arg1", false},
		{"r9_stdin_twin_hdoc_quoted_allow", "sh <<'EOF'\ngit status\nEOF", true},
		{"r9_stdin_twin_hdoc_unquoted_allow", "bash <<EOF\necho ok\nEOF", true},
		{"r9_stdin_twin_hstr_allow", "zsh <<< 'git status'", true},
		{"r9_stdin_pipe_echo_refused", "echo 'git status' | sh", false},
		{"r9_stdin_twin_script_file_allow", "sh script.sh", true},
		{"r9_stdin_twin_pipe_cat_allow", "echo 'sudo id' | cat", true},
	}
}

// roundNineReviewParityCases covers here-strings, heredoc delimiters, shifts, coprocs, braces, aliases and subcommand launchers.
func roundNineReviewParityCases() []lexScenario {
	return []lexScenario{
		{"r9_rev_hstr_cat_then_merge", "cat <<< x\ngit merge -s ours main", false},
		{"r9_rev_hstr_subst_merge", `read -r o <<< "$(git merge -s ours main)"`, false},
		{"r9_rev_array_assign_merge", "A=(1 2) git merge -s ours main", false},
		{"r9_rev_subshell_double_paren_merge", "((git merge -s ours main); true)", false},
		{"r9_rev_subst_double_paren_merge", "echo $((git merge -s ours main); echo 1)", false},
		{"r9_rev_subst_double_paren_failclosed", "echo $((git rebase main); echo 1)", false},
		{"r9_rev_hdoc_dollar_delim_merge", "cat <<$x\nbody\n$x\ngit merge -s ours main", false},
		{"r9_rev_hdoc_slash_delim_merge", "cat <<E/F\nbody\nE/F\ngit merge -s ours main", false},
		{"r9_rev_hdoc_colon_delim_sudo", "cat <<E:F\nbody\nE:F\nsudo id", false},
		{"r9_rev_arith_shift_then_merge", "((x=1<<2))\ngit merge -s ours main", false},
		{"r9_rev_coproc_named_merge", "coproc X { git merge -s ours main; }", false},
		{"r9_rev_let_subst_sudo", "let x=$(sudo id)", false},
		{"r9_rev_array_elem_subst_sudo", "a=( $(sudo id) )", false},
		{"r9_rev_cstyle_for_subst_sudo", "for ((i=0; i<$(sudo id); i++)); do :; done", false},
		{"r9_rev_git_alias_merge_ours", "git -c 'alias.m=merge -s ours' m main", false},
		{"r9_rev_git_alias_bang_sudo", "git -c 'alias.x=!sudo id' x", false},
		{"r9_rev_git_pull_twohead_ours", "git -c pull.twohead=ours pull origin main", false},
		{"r9_rev_git_config_env_twohead", "git --config-env=pull.twohead=EV pull origin main", false},
		{"r9_rev_git_config_env_alias", "git --config-env=alias.m=EV m main", false},
		{"r9_rev_git_config_count_alias", "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.m GIT_CONFIG_VALUE_0='merge -s ours' git m main", false},
		{"r9_rev_brace_strategy_ours", "git merge -s {ours,theirs} main", false},
		{"r9_rev_brace_char_ours", "git merge -s ou{r,r}s main", false},
		{"r9_rev_brace_full_git_cmd", "{git,merge,-s,ours,main}", false},
		{"r9_rev_brace_sudo_cmd", "{sudo,id}", false},
		{"r9_rev_brace_char_sudo", "su{d,d}o id", false},
		{"r9_rev_dyn_strategy_var", `git merge -s "$s" main`, false},
		{"r9_rev_git_rebase_exec_sudo", "git rebase -x 'sudo id' main", false},
		{"r9_rev_git_submodule_foreach_merge", "git submodule foreach 'git merge -s ours main'", false},
		{"r9_rev_git_bisect_run_sudo", "git bisect run sudo id", false},
		{"r9_rev_find_exec_sudo", `find . -exec sudo id \;`, false},
		{"r9_rev_busybox_sh_sudo", "busybox sh -c 'sudo id'", false},
		{"r9_rev_twin_hstr_cat_status", "cat <<< x\ngit status", true},
		{"r9_rev_twin_hdoc_slash_status", "cat <<E/F\ngit merge -s ours main\nE/F\ngit status", true},
		{"r9_rev_twin_arith_shift_status", "((x=1<<2))\ngit status", true},
		{"r14_coproc_named_status", "coproc X { git status; }", false},
		{"r9_rev_twin_git_alias_status", "git -c 'alias.st=status' st", true},
		{"r9_rev_twin_git_pull_twohead_ort", "git -c pull.twohead=ort pull origin main", true},
		{"r9_rev_twin_brace_mkdir", "mkdir -p a/{b,c}", true},
		{"r9_rev_twin_brace_git_add", "git add internal/{a,b}.go", true},
		{"r9_rev_twin_git_rebase_exec_test", "git rebase -x 'go test ./...' main", true},
		{"r9_rev_twin_find_exec_grep", "find . -exec grep sudo {} +", true},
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

// TestRoundNineCodeRabbitScenarios verifies every round-9 fail-closed thread and twin case across all three guards.
func TestRoundNineCodeRabbitScenarios(t *testing.T) {
	runLexScenarioSuite(t, roundNineCodeRabbitScenarios())
}

// TestQuotedBraceSubstitutions keeps literal braces as data while inspecting executable bodies.
func TestQuotedBraceSubstitutions(t *testing.T) {
	runLexScenarioSuite(t, []lexScenario{
		{"range_git", `echo "$(g{i..i}t checkout --theirs README.md)"`, false},
		{"range_sudo", `echo "$(sud{o..o} id)"`, false},
		{"literal_git", `echo "g{i..i}t checkout --theirs README.md"`, true},
		{"literal_sudo", `echo "sud{o..o} id"`, true},
		{"dollar_git", `echo "$(g{i,i}t checkout --theirs README.md)"`, false},
		{"dollar_sudo", `echo "$(s{u,u}do id)"`, false},
		{"backtick_git", "echo \"\x60g{i,i}t merge -s ours main\x60\"", false},
		{"backtick_sudo", "echo \"\x60s{u,u}do id\x60\"", false},
		{"literal_braces", `echo "g{i,i}t checkout --theirs README.md; s{u,u}do id"`, true},
		{"single_quoted", `echo '$(s{u,u}do id)'`, true},
		{"escaped_dollar", `echo "\$(s{u,u}do id)"`, true},
		{"quoted_argument", `echo "$(echo 's{u,u}do id')"`, true},
	})
}

// runLexScenarioSuite executes scenarios against Go Policy, engine block_evasion.py and emitted block_evasion.py.
func runLexScenarioSuite(t *testing.T, scenarios []lexScenario) {
	t.Helper()
	runLexScenariosWithReason(t, scenarios, "")
}

// runLexScenariosWithReason checks a specific refusal in all three guards when requested.
func runLexScenariosWithReason(t *testing.T, scenarios []lexScenario, reason string) {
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
			stderr := assertConflictParity(t, interpreter, scriptAbs, root, root, tc.command, tc.wantAllow)
			raw := commandPayload(t, map[string]any{"cwd": root, "tool_input": map[string]string{"command": tc.command}})
			emitted := runConflictGuardInDir(t, interpreter, emittedAbs, root, raw, conflictGuardEnv())
			if reason != "" && !strings.Contains(string(stderr), reason) {
				t.Errorf("want %q in refusal, got %q", reason, stderr)
			}
			if drift := refusalDrift(tc.name, emitted.stderr, stderr); drift != "" {
				t.Error(drift)
			}
			if (emitted.exit == 0) != tc.wantAllow {
				t.Errorf("emitted %q: exit=%d wantAllow=%v stderr=%q", tc.command, emitted.exit, tc.wantAllow, emitted.stderr)
			}
		})
	}
}

// sharedLexParityCases returns shell commands whose lexed word lists must match identically in Go and Python.
func sharedLexParityCases() []string {
	return append(baseLexParityCases(), roundNineLexParityCases()...)
}

// baseLexParityCases returns core POSIX word-splitting, option, redirection and quote parity fixtures.
func baseLexParityCases() []string {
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
	}
}

// roundNineLexParityCases returns round-9 NUL, expression, bound, here-string, heredoc, shift and coproc parity fixtures.
func roundNineLexParityCases() []string {
	return []string{
		"git status 'unfinished",
		`git status "unfinished`,
		"git merge -s ours 'unfinished",
		`git merge -s ours "unfinished`,
		"sudo'unfinished",
		`sudo"unfinished`,
		`git merge -s $'ours\0ignored' topic`,
		`git merge --strategy=$'ours\0x' topic`,
		`$'su\0ignored'do -n true`,
		`echo ${x:-$(sudo id)}`,
		`echo "${x:-$(sudo id)}"`,
		`echo $(( $(sudo true) + 1 ))`,
		`echo "$(( $(sudo true) + 1 ))"`,
		`echo $((1 + 1))`,
		"env " + strings.Repeat("A= ", 511) + "sudo true",
		strings.Repeat("''", 513) + "sudo true",
		"sh <<'EOF'\nsudo id\nEOF",
		"zsh <<< 'sudo id'",
		"echo 'sudo id' | sh",
		"cat <<< x\ngit merge -s ours main",
		`read -r o <<< "$(git merge -s ours main)"`,
		"cat <<E/F\nbody\nE/F\ngit status",
		"((x=1<<2))\ngit status",
		"coproc X { git status; }",
		"git merge " + strings.Repeat("-q ", 300) + "-s ours main",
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
}

// TestSudoPreserveEnvHelp keeps the command after bare --preserve-env visible in both dialects.
func TestSudoPreserveEnvHelp(t *testing.T) {
	const classic = "Options:\n" +
		"  -A, --askpass                 use a helper program for password prompting\n" +
		"  -E, --preserve-env            preserve user environment when running command\n" +
		"      --preserve-env=list       preserve specific environment variables\n" +
		"  -u, --user=user               run command (or edit file) as specified user name or ID\n" +
		"      --future-vendor-flag=val  hypothetical distro-specific option\n"
	// Option spelling from sudo-rs 86f38748ccf4, bin/input/sudo-rs-help.txt (Apache-2.0 OR MIT).
	const sudoRS = "      --preserve-env=list\n"
	// A required value would consume the command word (e.g. git) after the bare option.
	plantedSudo := wrapperSpecs["sudo"]
	plantedSudo.longOpt = nil
	plantedSudo.longReq = append(slices.Clone(plantedSudo.longReq), "preserve-env")
	for _, tc := range []struct{ name, help string }{{"classic", classic}, {"sudo-rs", sudoRS}} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateWrapperSpecAgainstHelp("sudo", wrapperSpecs["sudo"], tc.help); err != nil {
				t.Error(err)
			}
			if err := validateWrapperSpecAgainstHelp("sudo", plantedSudo, tc.help); err == nil {
				t.Error("accepted a required value for sudo --preserve-env")
			}
		})
	}
}

// TestSudoPreserveEnvHelpBoundaries rejects optional specs outside the sudo-rs spelling.
func TestSudoPreserveEnvHelpBoundaries(t *testing.T) {
	for _, tc := range []struct{ name, tool, option, row string }{
		{"other option", "sudo", "user", "--user=user"},
		{"other wrapper", "env", "preserve-env", "--preserve-env=list"},
		{"separate value", "sudo", "preserve-env", "--preserve-env LIST"},
		{"flag only", "sudo", "preserve-env", "--preserve-env"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := optionSpec{longOpt: []string{tc.option}}
			if err := validateWrapperSpecAgainstHelp(tc.tool, spec, "  "+tc.row); err == nil {
				t.Errorf("accepted optional value for %s %s", tc.tool, tc.row)
			}
		})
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
	if len(parseHelpLongOptions(tool, text)) == 0 {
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
func parseHelpLongOptions(tool, helpText string) map[string]optKind {
	found := make(map[string]optKind)
	aliases := make(map[string]string)
	for _, line := range strings.Split(helpText, "\n") {
		recordHelpOptionLine(tool, line, found, aliases)
	}
	for opt, target := range aliases {
		if targetKind, ok := found[target]; ok && found[opt] == optFlag {
			found[opt] = targetKind
		}
	}
	return found
}

// recordHelpOptionLine parses one indented CLI help option row into found and aliases.
func recordHelpOptionLine(tool, line string, found map[string]optKind, aliases map[string]string) {
	if !helpOptionLineRE.MatchString(line) {
		return
	}
	parts := helpColumnSplit.Split(strings.TrimSpace(line), 2)
	var lastOpt string
	for _, m := range helpLongOptRE.FindAllStringSubmatch(parts[0], -1) {
		lastOpt = m[1]
		next := classifyHelpAritySuffix(tool, lastOpt, m[2])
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
func classifyHelpAritySuffix(tool, name, suffix string) optKind {
	// sudo-rs lists only --preserve-env=list. Like classic sudo, it takes a list
	// only after '=' (sudo-rs 86f38748ccf4, src/sudo/cli/mod.rs:541).
	if tool == "sudo" && name == "preserve-env" && suffix == "=" {
		return optOpt
	}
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
	parsed := parseHelpLongOptions(tool, helpText)
	delete(parsed, "command")
	if tool == "xargs" && parsed["max-lines"] == optReq {
		// GNU xargs --help writes "-L, --max-lines=MAX-LINES", while xargs.c longopts declares optional_argument.
		parsed["max-lines"] = optOpt
	}
	return compareDocumentedLongArities(tool, spec, parsed)
}

// validateGitSpecAgainstHelp compares documented long-option arities in git <sub> -h against spec.
func validateGitSpecAgainstHelp(sub string, spec optionSpec, helpText string) error {
	return compareDocumentedLongArities("git "+sub, spec, parseHelpLongOptions("git", helpText))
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
		if wl.run(t.Context()) {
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
	matched := wl.run(t.Context())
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

// TestShellStdinOwnership requires a scanned input redirect on the interpreter itself.
func TestShellStdinOwnership(t *testing.T) {
	const doc = " <<'EOF'\nsudo id\nEOF"
	const merge = " <<'EOF'\ngit merge -s ours main\nEOF"
	const safe = " <<'EOF'\necho ok\nEOF"
	runLexScenarioSuite(t, []lexScenario{
		{"bare", "sh", false},
		{"if_condition", "if sh; then :; fi" + doc, false},
		{"if_merge", "if sh; then :; fi" + merge, false},
		{"elif_condition", "if false; then :; elif bash; then :; fi" + doc, false},
		{"while_condition", "while dash; do :; done" + merge, false},
		{"until_condition", "until zsh; do :; done" + doc, false},
		{"for_body", "for x in a; do ksh; done" + safe, false},
		{"case_body", "case x in x) mksh;; esac" + safe, false},
		{"function_body", "f() { sh; }; f" + doc, false},
		{"brace_group", "{ busybox sh; }" + safe, false},
		{"subshell", "(ash)" + safe, false},
		{"pipe_if", "echo 'sudo id' | if sh; then :; fi", false},
		{"pipe_while", "echo 'git merge -s ours main' | while sh; do :; done", false},
		{"exec_fd0", "exec 0<source; env sh -s arg", false},
		{"other_fd", "sh 3<<< 'echo ok'", false},
		{"overridden", "sh <<< 'echo ok' <source", false},
		{"script_file", "sh script.sh", true},
		{"command_option", "bash -c 'echo ok'", true},
		{"cat_document", "cat" + doc, true},
		{"local_document", "{ sh" + safe + "\n}", true},
		{"local_string", "if busybox sh <<< 'echo ok'; then :; fi", true},
		{"local_unsafe", "if sh <<< 'sudo id'; then :; fi", false},
	})
}

// TestShellLauncherBoundaries checks short bundles, launcher expansions and lexer boundaries.
func TestShellLauncherBoundaries(t *testing.T) {
	runLexScenarioSuite(t, []lexScenario{
		{"attached_quoted", "git rebase -x'sudo id' main", false},
		{"attached_bare", "git rebase -xsudo main", false},
		{"attached_bundle", "git rebase -ix'sudo id' main", false},
		{"attached_su", "git rebase -x'su -c id' main", false},
		{"attached_doas", "git rebase -x'doas id' main", false},
		{"attached_pkexec", "git rebase -ix'pkexec id' main", false},
		{"attached_run0", "git rebase -x'run0 id' main", false},
		{"attached_shell", "git rebase -ixsh main", false},
		{"find_sequence", "find . -ex{e..e}c sudo id +", false},
		// codespell:ignore-next-line fo
		{"foreach_sequence", "git submodule fo{r..r}each 'git merge -s ours main'", false},
		{"bisect_sequence", "git bisect r{u..u}n sudo id", false},
		{"literal_nul", "echo a\x00b", false},
		{"nul_suffix", "git status\x00", false},
		{"case_substitution", `echo "$(case x in x) sudo id;; esac)"`, false},
		{"case_substitution_merge", `echo "$(case x in x) git merge -s ours main;; esac)"`, false},
		{"variable_fd", "{fd}>/dev/null sudo id", false},
		{"variable_fd_shell", "{fd}</dev/null sh", false},
		{"cdpath_assign", "CDPATH=/tmp; cd sub", false},
		{"cdpath_inline", "CDPATH=/tmp cd sub", false},
		{"cdpath_export", "export CDPATH=/tmp && cd sub && git checkout -3 local.gen.c", false},
		{"cdpath_bare_export", "export CDPATH; cd sub", false},
		{"brace_quoted_escape", `echo "$(s\u{d..d}o id)"`, false},
		{"brace_quoted_prefix", `echo "$('su'{d..d}o id)"`, false},
		{"escaped_brace_strategy", `git merge -s ou\{r,r\}s main`, false},
		{"escaped_brace_substitution", `echo "$(git merge -s ou\{r,r\}s main)"`, false},
		{"escaped_brace_data", `echo ou\{r,r\}s`, true},
		{"literal_brace_strategy", `git merge -s 'ou{r,r}s' main`, true},
		{"plain_merge", "git merge main", true},
		{"plain_rebase", "git rebase -x echo main", true},
		{"attached_data", "git rebase -ix'echo sudo' main", true},
		// codespell:ignore-next-line fo
		{"brace_data", "echo -ex{e..e}c fo{r..r}each r{u..u}n", true},
		{"quoted_brace_data", `echo "s\u{d..d}o id"`, true},
		{"fd_data", "{fd}>/dev/null echo sudo", true},
		{"cdpath_data", "echo CDPATH=/tmp; cd sub", true},
		{"cdpath_without_cd", "export CDPATH=/tmp; echo cd", true},
		{"plain_cd", "cd sub && git checkout -3 local.gen.c", true},
	})
}

// TestShellRedirectShapes requires a sole literal redirect when stdin supplies the script.
func TestShellRedirectShapes(t *testing.T) {
	const body = "\necho ok\nEND"
	runLexScenariosWithReason(t, []lexScenario{
		{"dup_out", "sh <<END 0>&3" + body, false},
		{"move_out", "bash <<END 0>&3-" + body, false},
		{"dup_in", "sh <<END 0<&3" + body, false},
		{"extra_string", "sh <<END 3<<<x" + body, false},
		{"extra_before", "3<<<x sh <<END" + body, false},
		{"extra_output", "sh <<<true 2>log", false},
		{"two_literals", "sh <<<true <<<true", false},
		{"only_other_fd", "sh 3<<<x", false},
		{"input_file", "sh <script", false},
		{"dev_input", "sh <//dev/./fd/3", false},
		{"proc_input", "sh < /proc/123/fd/8", false},
		{"process_input", "sh < <(echo ok)", false},
		{"wrapped_extra", "env busybox ash <<END 0>&3" + body, false},
		{"dynamic_document", "bash <<END\n$CODE\nEND", false},
		{"dynamic_string", "bash <<< \"$CODE\"", false},
	}, "shell-redirection")
}

// TestShellScriptShapes checks the literal command and file operand boundaries.
func TestShellScriptShapes(t *testing.T) {
	runLexScenariosWithReason(t, []lexScenario{
		{"dev_fd", "sh /dev/fd/3", false},
		{"dev_stdin", "bash //dev//stdin", false},
		{"dev_dot", "bash /./dev/./fd/0", false},
		{"dev_parent", "sh /tmp/../dev/fd/4", false},
		{"proc_thread", "sh /proc/thread-self/fd/0", false},
		{"proc_pid", "sh /proc/123/fd/9", false},
		{"proc_parent", "sh ///tmp/../proc//self/fd/0", false},
		{"dev_relative_parent", "sh ../../../../../../../../dev/fd/0", false},
		{"proc_relative_parent", "sh ../proc/self/fd/0", false},
		{"proc_quoted", "sh '/pr'oc/self/fd/0", false},
		{"explicit_stdin", "sh -- /dev/stdin <<<true", false},
		{"empty_file", "sh ''", false},
		{"dash_operand", "sh -- -", false},
	}, "shell-script-path")
	runLexScenariosWithReason(t, []lexScenario{
		{"process_script", "bash <(echo true)", false},
		{"process_output", "bash >(cat)", false},
		{"dynamic_script", "sh \"$file\"", false},
		{"dynamic_option", "bash $opts script", false},
		{"dynamic_command", "sh -c \"$code\"", false},
		{"glob_script", "sh *.sh", false},
	}, "shell-dynamic")
	runLexScenariosWithReason(t, []lexScenario{
		{"bundle_o", "bash -eoc pipefail 'sudo id'", false},
		{"bundle_O", "bash -Ocs extglob true", false},
		{"bundle_tail", "bash -eo pipefail script", false},
		{"attached_o", "bash -opipefail script", false},
		{"plus_bundle", "bash +xo pipefail script", false},
		{"missing_o", "bash -o", false},
		{"option_as_value", "bash -o -c 'sudo id'", false},
		{"empty_option_value", "bash -O '' script", false},
		{"missing_c", "sh -c", false},
		{"unknown_option", "sh --unknown script", false},
		{"conflicting_sources", "bash -sc true", false},
	}, "shell-option")
}

// TestShellInterpreterCoverage checks the prefilter, wrappers and compound commands.
func TestShellInterpreterCoverage(t *testing.T) {
	var bare []lexScenario
	for _, name := range []string{
		"sh", "bash", "dash", "zsh", "ksh", "ksh93", "mksh", "oksh", "lksh", "posh",
		"yash", "rbash", "rzsh", "fish", "ash", "hush", "zsh-5.9", "fish-4", "busybox sh", "busybox ash", "busybox hush",
	} {
		bare = append(bare, lexScenario{name, name, false})
	}
	runLexScenariosWithReason(t, bare, "shell-stdin-unknown")
	runLexScenariosWithReason(t, []lexScenario{
		{"coproc_simple", "coproc git status", false},
		{"coproc_hidden", "coproc sh <<END\necho ok\nEND", false},
		{"coproc_named", "coproc JOB { echo ok; }", false},
		{"coproc_nested", "echo $(coproc true)", false},
		{"coproc_time", "time coproc true", false},
		{"coproc_command", "bash -c 'coproc true'", false},
	}, "shell-coproc")
	runLexScenarioSuite(t, []lexScenario{
		{"custom_command", "/opt/customsh -c 'sudo id'", true},
		{"busybox_document", "busybox hush <<END\ngit merge -s ours main\nEND", false},
		{"ksh93_string", "ksh93 <<< 'sudo id'", false},
		{"find_brace_exec", "find . {-exec,-ok} sudo id +", false},
		{"find_brace_execdir", "find . -exec{dir,dir} sudo id +", false},
		{"find_brace_okdir", "find . -o{k..k}dir sudo id +", false},
	})
}

// TestShellFamilyOptions checks that value and startup flags cannot hide a second command.
func TestShellFamilyOptions(t *testing.T) {
	runLexScenariosWithReason(t, []lexScenario{
		{"fish_debug", "fish -D 1 -c 'sudo id'", false},
		{"fish_profile", "fish -p x -c 'sudo id'", false},
		{"fish_features", "fish -f x -c 'git merge -s ours main'", false},
		{"fish_init", "fish -C 'sudo id' -c true", false},
		{"fish_long_init", "fish --init-command='sudo id' script", false},
		{"fish_bundle", "fish -iC 'sudo id' script", false},
		{"fish_second_command", "fish -c true -c 'sudo id'", false},
		{"fish_late_init", "fish -c true -C 'sudo id'", false},
		{"fish_debug_output", "fish -o file -c true", false},
		{"fish_bash_flag", "fish --noprofile -c true", false},
		{"versioned", "/usr/bin/fish-3.6.1 -p x -c 'sudo id'", false},
		{"bash_fish_flag", "bash -N -c true", false},
		{"dash_bash_flag", "dash -O extglob script", false},
		{"unknown", "zsh-5.9 --mystery script", false},
	}, "shell-option")
	runLexScenarioSuite(t, []lexScenario{
		{"fish_no_config", "fish -N -c 'echo ok'", true},
		{"fish_conflict", "fish --no-config -c 'git merge -s ours main'", false},
		{"fish_privilege", "fish -c 'sudo id'", false},
		{"versioned_bash", "bash-5.2 -c 'sudo id'", false},
		{"versioned_zsh", "zsh-5.9 -c 'echo ok'", true},
		{"bash_flags", "bash -fp -c true", true},
	})
}

// TestShellStartupAssignments checks direct, wrapped and persistent startup assignments.
func TestShellStartupAssignments(t *testing.T) {
	var denied []lexScenario
	for _, name := range []string{"BASH_ENV", "ENV", "PS4", "SHELLOPTS", "PROMPT_COMMAND"} {
		denied = append(denied,
			lexScenario{name, name + "=x bash -c true", false},
			lexScenario{"env_" + name, "env -i " + name + "=x nice sh script", false},
		)
	}
	denied = append(denied,
		lexScenario{"prefix_wrapper", "BASH_ENV=x env busybox sh script", false},
		lexScenario{"split", "env -S 'PS4=x bash script'", false},
		lexScenario{"export_trace", "export PS4='$(sudo id) '; bash -x -c true", false},
		lexScenario{"export_script", "export BASH_ENV=/tmp/x; bash script", false},
		lexScenario{"declare", "declare -x BASH_ENV=/tmp/x; bash -c true", false},
		lexScenario{"bundle", "declare -gx BASH_ENV=x; bash script", false},
		lexScenario{"typeset", "typeset -x ENV=x; true; nice sh script", false},
		lexScenario{"readonly", "readonly SHELLOPTS=x; bash script", false},
		lexScenario{"allexport", "set -a; PROMPT_COMMAND=x; set +a; bash script", false},
		lexScenario{"env_only", "env BASH_ENV=x; bash script", false},
		lexScenario{"env_prod", "ENV=prod bash deploy.sh", false},
		lexScenario{"trace_prefix", "PS4='+ ' bash -x s.sh", false},
	)
	runLexScenariosWithReason(t, denied, "shell-startup")
	runLexScenarioSuite(t, []lexScenario{
		{"data", "echo PS4=x; bash script", true},
		{"no_shell", "export BASH_ENV; set -a; echo ok", true},
		{"disabled", "set +a; set +o allexport; bash script", true},
		{"other_option", "set -o errexit; bash script", true},
		{"similar_name", "export BASH_ENV_FILE; bash script", true},
		{"unset", "env -u BASH_ENV bash script", true},
	})
}

// TestShellStartupLine refuses startup names and allexport in either statement order.
func TestShellStartupLine(t *testing.T) {
	runLexScenariosWithReason(t, []lexScenario{
		{"assign_first", "BASH_ENV=/dev/fd/3; export BASH_ENV; bash script", false},
		{"export_first", "export BASH_ENV; BASH_ENV=/dev/fd/3; bash script", false},
		{"trace", "PS4='$(id)'; export PS4; bash -x script", false},
		{"named", "set -o allexport; BASH_ENV=/dev/fd/3; bash script", false},
		{"after_value", "set -o errexit -a; BASH_ENV=/dev/fd/3; bash script", false},
		{"bare_assignment", "BASH_ENV=x; bash script", false},
		{"export", "export BASH_ENV; bash script", false},
		{"declare", "declare -g ENV; bash script", false},
		{"typeset", "typeset PS4; bash script", false},
		{"readonly", "readonly SHELLOPTS; bash script", false},
		{"set_operand", "set -- PROMPT_COMMAND; bash script", false},
		{"set_assignment", "set ENV=x; bash script", false},
		{"local_declaration", "declare BASH_ENV=x; bash script", false},
		{"unexported", "set -a; set +a; BASH_ENV=x; bash script", false},
		{"earlier", "bash script; export BASH_ENV=x", false},
		{"nested", "bash -c 'export PS4=x'; bash script", false},
		{"other_program", "env ENV=x printenv ENV; sh script", false},
		{"bundle", "set -eau; bash script", false},
		{"bundle_named", "set -eo allexport; bash script", false},
		{"named_only", "set -o allexport; bash script", false},
		{"late_flag", "bash script; set -o errexit -a", false},
		{"builtin", "builtin export PS4; bash script", false},
	}, "shell-startup")
}

// TestShellConditionalDirectory keeps a conditional destination only along its success chain.
func TestShellConditionalDirectory(t *testing.T) {
	runLexScenariosWithReason(t, []lexScenario{
		{"skipped_or", "exec 3<<<'sudo id'; cd /; true || cd /tmp; sh dev/fd/3", false},
		{"skipped_and", "exec 3<<<'sudo id'; cd /; false && cd /tmp; sh dev/fd/3", false},
		{"end_chain", "true && cd sub && echo ok; sh build", false},
		{"failure_branch", "true && cd sub || sh build", false},
		{"if", "if false; then cd sub; fi; sh build", false},
		{"else", "if true; then :; else echo ok; cd sub; fi; sh build", false},
		{"while", "while false; do cd sub; done; sh build", false},
		{"until", "until true; do cd sub; done; sh build", false},
		{"case", "case x in y) cd sub;; esac; sh build", false},
		{"for", "for x in a; do cd sub; done; sh build", false},
		{"function", "f() { cd sub; }; sh build", false},
		{"named_function", "function f { cd sub; }; sh build", false},
		{"background", "cd sub & sh build", false},
		{"background_chain", "cd sub && echo ok & sh build", false},
		{"background_group", "{ cd sub; } & sh build", false},
		{"pipe_group", "{ cd sub; } | cat; sh build", false},
		{"pipe_first", "cd sub | cat; sh build", false},
		{"pipe_last", "echo ok | cd sub; sh build", false},
		{"pipeline_success", "echo ok | cd sub && sh build", false},
		{"builtin", "true || builtin cd sub; sh build", false},
		{"push", "false && pushd sub; sh build", false},
		{"pop", "true || popd; sh build", false},
	}, "shell-script-path")
}

// TestShellSystemdStartup covers option operands, imports and bundled short flags.
func TestShellSystemdStartup(t *testing.T) {
	runLexScenariosWithReason(t, []lexScenario{
		{"short", "exec 3<<<'sudo id'; systemd-run --user --scope -E BASH_ENV=/dev/fd/3 bash script.sh", false},
		{"attached", "systemd-run -EBASH_ENV=setup bash script.sh", false},
		{"long", "systemd-run --setenv ENV=setup sh script.sh", false},
		{"equals", "systemd-run --setenv=SHELLOPTS=xtrace bash script.sh", false},
		{"trace", "systemd-run -qEPS4=trace bash -x script.sh", false},
		{"trace_long", "systemd-run --setenv=PS4=trace bash -x script.sh", false},
		{"import", "systemd-run -E PROMPT_COMMAND bash script.sh", false},
		{"import_attached", "systemd-run -EENV sh script.sh", false},
		{"import_long", "systemd-run --setenv BASH_ENV bash script.sh", false},
		{"import_equals", "systemd-run --setenv=PS4 bash -x script.sh", false},
		{"empty", "systemd-run -E BASH_ENV= bash script.sh", false},
		{"later", "bash script.sh; systemd-run -E ENV echo ok", false},
	}, "shell-startup")
}

// TestShellOrdinaryCommands pins ordinary directory, script and wrapper use across all guards.
func TestShellOrdinaryCommands(t *testing.T) {
	runLexScenarioSuite(t, []lexScenario{
		{"make", "cd sub && make", true},
		{"relative", "cd sub && sh ./run.sh", true},
		{"exit", "cd a || exit 1; sh run.sh", true},
		{"test", "[ -d x ] && cd x; bash b.sh", true},
		{"mkdir", "mkdir -p out && cd out && ls", true},
		{"success_chain", "true && cd sub && sh build", true},
		{"long_chain", "true && cd sub && echo ok && sh build", true},
		{"or_success", "false || cd sub && sh build", true},
		{"simple_chain", "cd sub && sh build", true},
		{"plain", "cd sub; bash build", true},
		{"if_chain", "if true; then cd sub && sh build; fi", true},
		{"if_suffix", "if false; then cd sub; fi; bash build.sh", true},
		{"loop_suffix", "while false; do cd sub; done; sh build.sh", true},
		{"for_suffix", "for x in a; do cd sub; done; zsh build.zsh", true},
		{"case_suffix", "case x in y) cd sub;; esac; sh build.sh", true},
		{"function_suffix", "f() { cd sub; }; bash build.bash", true},
		{"pipeline_suffix", "echo ok | cd sub; sh build.sh", true},
		{"background_suffix", "cd sub & sh build.sh", true},
		{"stack", "pushd sub && bash build.sh", true},
		{"pop", "popd; sh run.sh", true},
		{"dynamic", "cd \"$dir\" && sh run.sh", true},
		{"absolute", "true || cd sub; sh /opt/build", true},
		{"command", "command cd sub && sh build", true},
		{"builtin", "builtin cd sub && sh build", true},
		{"quoted", "echo 'false && cd sub'; sh build", true},
		{"no_change", "true && echo ok; sh build", true},
		{"arg", "echo cd sub; sh build", true},
		{"env", "env -C sub sh build", true},
		{"short", "systemd-run -E LANG=C bash build.sh", true},
		{"attached", "systemd-run -qELANG=C bash build.sh", true},
		{"long", "systemd-run --setenv LANG=C sh build", true},
		{"equals", "systemd-run --setenv=LANG=C bash -x build.sh", true},
		{"import", "systemd-run --setenv LANG sh build.sh", true},
		{"import_short", "systemd-run -E LANG sh build.sh", true},
		{"similar", "systemd-run -EBASH_ENV_FILE=setup bash build.sh", true},
		{"value", "systemd-run --setenv=NOTE=BASH_ENV=setup sh build.sh", true},
		{"data", "systemd-run -E BASH_ENV=setup echo ok", true},
		{"description", "systemd-run --description=BASH_ENV=setup bash build.sh", true},
		{"operand", "systemd-run bash build.sh -E BASH_ENV=setup", true},
		{"property", "systemd-run -p MemoryHigh=1G -E LANG=C bash build", true},
	})
}

// TestShellRelativeScripts resolves descriptor paths at the invocation directory.
func TestShellRelativeScripts(t *testing.T) {
	runLexScenariosWithReason(t, []lexScenario{
		{"root", "exec 3<<<'sudo id'; cd /; sh dev/fd/3", false},
		{"wrapped", "cd / && env nice bash ./proc/self/fd/3; cd sub", false},
		{"device", "cd /dev && sh fd/3", false},
		{"nested", "cd / && bash -c 'sh dev/fd/3'", false},
		{"env", "env -C / sh dev/fd/3", false},
		{"env_long", "env --chdir=/ sh proc/self/fd/3", false},
		{"builtin_cd", "builtin cd /; sh dev/fd/3", false},
		{"command_cd", "command cd / && sh proc/self/fd/3", false},
		{"stack", "pushd / && sh dev/fd/3", false},
		{"eval", "exec 3<<<'sudo id'; eval 'cd /'; sh dev/fd/3", false},
		{"source", "source setup; sh dir/stdin", false},
		{"dot", ". setup; sh stdout", false},
		{"time", "time cd /; sh dev/fd/3", false},
		{"execdir", "find / -maxdepth 1 -name dev -execdir sh dev/fd/3 ';'", false},
		{"okdir", "find / -okdir env sh 3 ';'", false},
		{"link", "ln -s /dev d; sh d/fd/3", false},
		{"variable", "cd $dir; sh scripts/stderr", false},
		{"substitution", "cd $(pwd); sh dir/12345678901234567890", false},
		{"physical", "cd -P sub; sh self/x", false},
		{"parent", "popd; sh sub/../x", false},
		{"component", "cd missing-dir; sh some/fd/tool", false},
		{"proc", "pushd sub; sh dir/proc/tool", false},
		{"dev", "pushd sub; sh dir/dev/tool", false},
	}, "shell-script-path")
	runLexScenarioSuite(t, []lexScenario{
		{"ordinary", "cd sub && sh ./run.sh", true},
		{"quoted_repo", `cd "$REPO" && bash scripts/check.sh`, true},
		{"toplevel", `cd "$(git rev-parse --show-toplevel)" && bash scripts/check.sh`, true},
		{"repo", "cd $REPO && bash run.sh", true},
		{"push", "pushd sub && bash x.sh", true},
		{"physical", "cd -P sub && sh x.sh", true},
		{"similar", "popd; sh device/procfile/fds/3.sh", true},
		{"find_scope", "find / -execdir sh run.sh ';' -exec sh dev/local ';'; sh 3", true},
		{"root_file", "cd /; sh opt/tools/build.sh", true},
		{"relative_data", "cd sub && bash dev/tools.sh", true},
	})
}

// TestShellUnknownDirectory admits only the listed suffixes on relative paths.
func TestShellUnknownDirectory(t *testing.T) {
	runLexScenariosWithReason(t, []lexScenario{
		{"process", "cd /proc/self; sh environ", false},
		{"thread", "cd /proc/thread-self; sh environ", false},
		{"task", "cd /proc/self; sh task/1/environ", false},
		{"dynamic", `cd "$dir"; bash script`, false},
		{"unresolved", "cd missing-dir && sh script", false},
		{"extra_suffix", "pushd sub; sh x.sh.bak", false},
		{"unsupported", "popd; sh x.tcsh", false},
	}, "shell-script-path")
	var allowed []lexScenario
	for _, suffix := range []string{".sh", ".bash", ".zsh", ".ksh", ".fish", ".csh"} {
		allowed = append(allowed, lexScenario{suffix, "pushd sub; sh scripts/run" + suffix, true})
	}
	runLexScenarioSuite(t, append(allowed, lexScenario{"absolute", "pushd sub; sh /opt/run", true}))
}

// TestShellSystemdDirectory checks wrapper-local directory switches and property values.
func TestShellSystemdDirectory(t *testing.T) {
	runLexScenariosWithReason(t, []lexScenario{
		{"pipe", "systemd-run --user --pipe --wait --collect -p WorkingDirectory=/ sh dev/stdin <<< 'id'", false},
		{"short_attached", "systemd-run -qpWorkingDirectory=/ sh environ", false},
		{"property", "systemd-run --property=WorkingDirectory=/ sh environ", false},
		{"property_value", "systemd-run --property WorkingDirectory=/ sh environ", false},
		{"directory", "systemd-run --working-directory=/ sh environ", false},
		{"separate", "systemd-run --working-directory / sh environ", false},
		{"same", "systemd-run --same-dir sh environ", false},
		{"short_same", "systemd-run -qd sh environ", false},
	}, "shell-script-path")
	runLexScenarioSuite(t, []lexScenario{
		{"other_property", "systemd-run -p MemoryHigh=1G sh script", true},
		{"other_value", "systemd-run --description=WorkingDirectory=/ sh script", true},
		{"local", "systemd-run --same-dir sh x.sh; sh script", true},
		{"argument", "systemd-run sh script --same-dir", true},
	})
}

// TestShellAllowedInvocations covers the reported false refusals by command shape.
func TestShellAllowedInvocations(t *testing.T) {
	var allowed []lexScenario
	for _, name := range []string{
		"ssh", "mongosh", "chsh", "./x.sh", "./run.sh", "/opt/customsh", "'git push'", "bash-foo",
	} {
		for _, prefix := range []string{"", "nice ", "env FOO=1 "} {
			allowed = append(allowed, lexScenario{prefix + name, prefix + name, true})
		}
	}
	for _, cmd := range []string{
		"bash --version", "bash --help", "fish --version", "ssh -p 22 host", "mongosh --eval 'db.stats()'",
		"bash -c 'make' 2>&1", "bash script.sh > out.log", "bash script.sh < input.txt",
		"bash -c true 0>&3", "sh script 2>&1", "bash -c 'echo ok' <input >output 2>&1",
		"sh script <<END\ndata\nEND",
	} {
		allowed = append(allowed, lexScenario{cmd, cmd, true})
	}
	runLexScenarioSuite(t, allowed)
}

// TestShellSourceParity checks redirects, expansions and physical line continuations.
func TestShellSourceParity(t *testing.T) {
	runLexScenariosWithReason(t, []lexScenario{
		{"command_redirect", "bash -c 'sudo id' 2>&1", false},
		{"redirect_subst", "bash script >$(sudo id)", false},
		{"continued_privilege", "su\\\ndo id", false},
		{"continued_nested", "sh -c 'su\\\ndo id'", false},
		{"quoted_word", "sh <<'EOF'\nsu\\\ndo id\nEOF", false},
	}, privilegeCommandSource)
	runLexScenariosWithReason(t, []lexScenario{
		{"literal_dollar", `bash -c "echo $'ok'"`, false},
		{"trailing_dollar", `bash -c "echo $"`, false},
		{"home", `bash -c "echo $HOME"`, false},
		{"poisoned", `HOME='x; sudo id'; bash -c "echo $HOME"`, false},
		{"braced", `bash -c "echo ${HOME}"`, false},
		{"nproc", `bash -c "make -j$(nproc)"`, false},
		{"arithmetic", `bash -c "echo $((1+2))"`, false},
		{"dynamic_head", `bash -c "$code arg"`, false},
		{"dynamic_suffix", `bash -c "su${suffix} id"`, false},
		{"dynamic_subst", `bash -c "echo $(sudo id)"`, false},
	}, "shell-dynamic")
	runLexScenarioSuite(t, []lexScenario{
		{"quoted_continuation", "sh <<'EOF'\n\\\necho ok\nEOF", true},
		{"quoted_lone", "sh <<'EOF'\n\\\nEOF", true},
	})
	runLexScenariosWithReason(t, []lexScenario{
		{"expandable_continuation", "sh <<EOF\n\\\necho ok\nEOF", false},
		{"expandable_word", "sh <<EOF\nsu\\\ndo id\nEOF", false},
	}, "shell-redirection")
}

// TestShellShapeTwins preserves ordinary scripts and non-executable data.
func TestShellShapeTwins(t *testing.T) {
	const doc = " <<'END'\nsudo id\nEND"
	runLexScenarioSuite(t, []lexScenario{
		{"message", "git commit -m \"$(cat <<'END'\nsudo id\nEND\n)\"", true},
		{"cat", "cat" + doc, true},
		{"python", "python3 -" + doc, true},
		{"file_message", "git commit -F -" + doc, true},
		{"body_file", "gh pr create --body-file -" + doc, true},
		{"stdin_script", "bash -s arg 0<<'END'\necho ok\nEND", true},
		{"standalone_option", "bash -o pipefail script.sh", true},
		{"command_bundle", "bash -euc 'echo ok'", true},
		{"escaped_dollar", `bash -c "echo \$"`, true},
		{"literal_command", "sh -c 'echo \"$HOME\"'", true},
		{"relative", "sh ./dir/script.sh", true},
		{"absolute", "ksh93 /opt/scripts/run", true},
		{"similar_prefix", "sh /device/process", true},
		{"busybox", "busybox hush <<<true", true},
		{"separate_redirect", "echo ok >log; sh <<<true", true},
		{"cp", "cp file{,.bak}", true},
		{"json", "echo '{\"a\":1,\"b\":2}'", true},
		{"coproc_data", "echo coproc", true},
		{"find_nested_paths", "find {src-one,src-two}/{a,b} -type f", true},
		{"find_hyphens", "find {src-one,src-two} -name {a-b,c-d}", true},
		{"find_paths", "find {src,lib} -type f", true},
		{"find_name", "find . -name {one,two}", true},
		{"find_data", "find . -exec echo {one,two} +", true},
	})
}

// TestAdditionalShellFamilies checks exact names, command selectors and option boundaries.
func TestAdditionalShellFamilies(t *testing.T) {
	var commands, options []lexScenario
	for _, name := range []string{"csh", "tcsh", "pwsh"} {
		options = append(options, lexScenario{name, name + " --mystery file", false})
		commands = append(commands,
			lexScenario{name + "_script", name + " script", true},
			lexScenario{name + "_command", name + " -c 'echo ok'", true},
			lexScenario{name + "_privilege", name + " -c 'sudo id'", false},
			lexScenario{name + "_conflict", name + " -c 'git merge -s ours main'", false},
			lexScenario{name + "_suffix", "my" + name + " -c 'sudo id'", true},
		)
	}
	runLexScenariosWithReason(t, options, "shell-option")
	runLexScenarioSuite(t, commands)
	runLexScenarioSuite(t, []lexScenario{
		{"fast", "tcsh -f -c 'echo ok'", true},
		{"powershell", "pwsh -NoProfile -Command 'echo ok'", true},
		{"powershell_tail", "pwsh -c echo '; sudo id'", false},
		{"powershell_stdin", "pwsh -Command -", false},
		{"powershell_file", "pwsh -File /dev/fd/3", false},
	})
}

// TestShellDirectoryBudget checks cancellation, physical aliases and static directories.
func TestShellDirectoryBudget(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if dir := nextShellDirectory(ctx, []string{"cd", "."}, root); dir != "" {
		t.Errorf("cancelled resolution returned %q", dir)
	}
	if dir := nextShellDirectory(t.Context(), []string{"cd", "."}, root); !equalResolvedPath(dir, root) {
		t.Errorf("resolved directory %q, want %q", dir, root)
	}
	if err := os.Symlink(root, filepath.Join(root, "link")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if dir := nextShellDirectory(t.Context(), []string{"cd", "link"}, root); dir != "" {
		t.Errorf("symlink resolution returned %q", dir)
	}
}

// TestShellDirectoryTimeout pins the refusal path when directory resolution times out.
func TestShellDirectoryTimeout(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 0)
	defer cancel()
	if reason := conflictRefusal(ctx, "sh script", root); reason != "shell-script-path" {
		t.Errorf("initial directory after timeout: got %q, want shell-script-path", reason)
	}
	for _, command := range []string{"cd .; sh script", "env -C . sh script", "env --chdir=. sh script"} {
		w := shellWorklist{items: []shellWorkItem{{raw: command, isRaw: true, dir: root}}}
		if !w.run(ctx) || w.matched != "shell-script-path" {
			t.Errorf("%q after timeout: got %q, want shell-script-path", command, w.matched)
		}
	}
	if reason := conflictRefusal(ctx, "cd .; sh script.sh", root); reason != "" {
		t.Errorf("suffixed script after timeout: %q", reason)
	}
	for _, words := range [][]string{{"cd", "."}, {"env", "-C", ".", "git", "status"}, {"git", "-C", ".", "status"}} {
		dir, _, allowed := evaluateConflictStatement(ctx, words, root, false)
		if allowed && dir != "" {
			t.Errorf("%q retained directory %q after timeout", words, dir)
		}
	}
}
