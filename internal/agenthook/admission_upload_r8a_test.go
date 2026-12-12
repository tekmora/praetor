// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/cordanaLLM/praetor/internal/forge"
)

// TestRefUploadR8AConfigAliasAndStdin covers round-8 group-A bypasses for chained git config writes,
// expanded gh api methods, opaque shell stdin heredocs, and git-config(1) environment overrides.
func TestRefUploadR8AConfigAliasAndStdin(t *testing.T) {
	f := newUploadFixture(t)
	t.Setenv("method", "PATCH")
	leaseGit(t, f.repo, "config", "alias.showshort", "status --short")
	leaseGit(t, f.repo, "config", "alias.publish", "push origin x")
	assertUploadCases(t, f, r8aConfigAndAPICases())
	assertUploadCases(t, f, r8aStdinAndEnvCases())
}

// r8aConfigAndAPICases returns planted bypasses and benign neighbours for items 1 and 2.
func r8aConfigAndAPICases() []uploadCase {
	const (
		aliasWrite = "alias depends on an earlier git config write"
		methodRef  = "HTTP method is not literal"
	)
	return []uploadCase{
		{"item1_planted_alias_write", "git config alias.ship '!git push origin x' && git ship", aliasWrite},
		{"item1_add_alias_write", "git config --add alias.ship '!git push origin x' && git ship", aliasWrite},
		{"item1_replace_all_alias", "git config --replace-all alias.ship '!git push origin x' && git ship", aliasWrite},
		{"item1_file_alias_write", "git config --file .git/config alias.ship '!git push origin x' && git ship", aliasWrite},
		{"item1_set_subcommand", "git config --local set alias.ship '!git push origin x' && git ship", aliasWrite},
		{"item1_exact_subsection", "git config alias.ShipExact.command '!git push origin x' && git ShipExact", aliasWrite},
		{"item1_include_write", "git config include.path extra.cfg && git ship", aliasWrite},
		{"item1_includeif_write", "git config includeIf.gitdir:~/repo/.path extra.cfg && git ship", aliasWrite},
		{"item1_edit_flag", "git config --edit && git ship", aliasWrite},
		{"item1_benign_user_name", "git config user.name x && git status", ""},
		{"item1_builtin_after_alias", "git config alias.ship '!git push origin x' && git status", ""},
		{"item1_existing_clean_alias", "git config alias.ship '!git push origin x' && git showshort", ""},
		{"item1_existing_push_alias", "git config user.name x && git publish", "#55 is ready for review"},
		{"item2_planted_expanded_method", `gh api repos/acme/widgets/git/refs/heads/x -X "$method" -f sha=abc`, methodRef},
		{"item2_inline_expanded_method", `gh api repos/acme/widgets/git/refs/heads/x --method="$method"`, methodRef},
		{"item2_benign_default_get", "gh api repos/acme/widgets/git/refs/heads/x", ""},
		{"item2_benign_literal_get", "gh api repos/acme/widgets/git/refs/heads/x -X GET -f sha=abc", ""},
	}
}

// r8aStdinAndEnvCases returns planted bypasses and benign neighbours for items 7 and 9.
func r8aStdinAndEnvCases() []uploadCase {
	const (
		opaqueStdin = "shell stdin containing an upload is not literal"
		configEnv   = "Git configuration from environment is ambiguous"
	)
	return []uploadCase{
		{"item7_planted_fd3_heredoc", "bash 3<<'EOF' 0<&3\ngit push origin x\nEOF", opaqueStdin},
		{"item7_unrelated_data_heredoc", "cat <<'DATA'; bash 0<&3\ngit push origin x\nDATA", opaqueStdin},
		{"item7_benign_literal_heredoc", "bash <<'EOF'\ngit status\nEOF", ""},
		{"item7_benign_opaque_no_upload", "bash 3<<'EOF' 0<&3\ngit status\nEOF", ""},
		{"item9_planted_prefix_count", "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.ship GIT_CONFIG_VALUE_0='!git push origin x' git ship", configEnv},
		{"item9_parameters", `GIT_CONFIG_PARAMETERS="'alias.ship=!git push origin x'" git ship`, configEnv},
		{"item9_global_selector", "GIT_CONFIG_GLOBAL=/tmp/custom.cfg git ship", configEnv},
		{"item9_system_selector", "GIT_CONFIG_SYSTEM=/tmp/system.cfg git ship", configEnv},
		{"item9_nosystem_switch", "GIT_CONFIG_NOSYSTEM=1 git ship", configEnv},
		{"item9_bare_config", "GIT_CONFIG=/tmp/bare.cfg git ship", configEnv},
		{"item9_chain_assignment", "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.ship GIT_CONFIG_VALUE_0='!git push origin x' && git ship", configEnv},
		{"item9_chain_export", `export GIT_CONFIG_PARAMETERS="'alias.ship=!git push origin x'" && git ship`, configEnv},
		{"item9_nested_shell", "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.ship GIT_CONFIG_VALUE_0='!git push origin x' bash -c 'git ship'", configEnv},
		{"item9_benign_terminal_prompt", "GIT_TERMINAL_PROMPT=0 git push origin topic", ""},
		{"item9_ready_terminal_prompt", "GIT_TERMINAL_PROMPT=0 git push origin x", "#55 is ready for review"},
	}
}

// TestRefUploadR8ASubstitutionContext verifies that command and process substitutions inherit
// directory changes from an earlier cd in the chain and refuse uploads when context is ambiguous.
func TestRefUploadR8ASubstitutionContext(t *testing.T) {
	f := newUploadFixture(t)
	repoB := filepath.Join(f.scratch, "repoB")
	initAdmissionRepo(t, repoB, "main", "https://github.com/acme/repo-b.git")
	f.policy.WithAdmissionPullRequests(f.repo, func(ctx context.Context, target PushTarget) ([]forge.PullRequestHead, error) {
		if target.Remote.Repo == "repo-b" {
			return fixtureUploadHeads(ctx, target)
		}
		return nil, nil
	})
	assertUploadCases(t, f, []uploadCase{
		{"item8_planted_assignment_sub", "cd " + repoB + " && out=$(git push origin x)", "#55 is ready for review"},
		{"item8_process_sub", "cd " + repoB + " && cat <(git push origin x)", "#55 is ready for review"},
		{"item8_ambiguous_cd_sub", `cd "$unknown" && out=$(git push origin draft)`, "working directory of the upload is ambiguous"},
		{"item8_benign_rev_parse", "cd " + repoB + " && out=$(git rev-parse HEAD)", ""},
		{"item8_subshell_cd_isolated", "out=$(cd " + repoB + ") && git push origin x", ""},
	})
}
