// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/util"
)

const readyUploadNumber = 55

type uploadFixture struct {
	policy  *Policy
	repo    string
	guard   string
	scratch string
}

// newUploadFixture returns a test repository with a declared guard, shell scripts, and a stub pull request lookup.
func newUploadFixture(t *testing.T) uploadFixture {
	t.Helper()
	t.Setenv("GH_HOST", "github.com")
	policy, err := BuildPolicy(config.HookSettings{})
	if err != nil {
		t.Fatal(err)
	}
	f := uploadFixture{policy: policy, repo: defaultAdmissionRepo(t), scratch: t.TempDir()}
	f.guard = filepath.Join(f.repo, "push_guard")
	body := "#!/bin/sh\nif [ \"$1\" = --check ]; then printf guard-check; exit 0; fi\ngit push origin x\n"
	writeUploadExecutable(t, f.guard, body)
	writeUploadFile(t, filepath.Join(f.scratch, "pusher.sh"), "git push origin x\n")
	writeUploadFile(t, filepath.Join(f.scratch, "clean.sh"), "git status --short\n")
	commitUploadDeclaration(t, f.repo, guardDeclaration("push_guard", body), "main")
	leaseGit(t, f.repo, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
	f.policy.WithAdmissionPullRequests(f.repo, fixtureUploadHeads)
	return f
}

// guardDeclaration creates a fixture digest for an explicitly named script.
func guardDeclaration(path, body string) string {
	return fmt.Sprintf("version: 1\nadoption:\n  push_guard:\n    path: %s\n    sha256: %x\n", path, sha256.Sum256([]byte(body)))
}

// commitUploadDeclaration writes the test manifest into a commit referenced by the fixture's origin branch.
func commitUploadDeclaration(t *testing.T, dir, declaration, branch string) {
	t.Helper()
	writeUploadFile(t, filepath.Join(dir, config.ManifestFileName), declaration)
	leaseGit(t, dir, "add", "--", config.ManifestFileName)
	tree := leaseGit(t, dir, "write-tree")
	commit := leaseGit(t, dir, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
		"commit-tree", tree, "-p", "HEAD", "-m", "guard fixture")
	leaseGit(t, dir, "update-ref", "HEAD", commit)
	leaseGit(t, dir, "update-ref", "refs/remotes/origin/"+branch, commit)
}

// writeUploadFile writes a fixture file with owner-only permissions and fails the test on a write error.
func writeUploadFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// writeUploadExecutable plants a shell script that can be resolved as an executable.
func writeUploadExecutable(t *testing.T, path, body string) {
	t.Helper()
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission, go_file-permissions_rule-fileperm -- the fixture is an executable script resolved through PATH; owner-only execute is the narrowest working mode.
	if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
}

// fixtureUploadHeads returns the ready, draft, or merged fixture pull request for a known branch, or no matches.
func fixtureUploadHeads(_ context.Context, target PushTarget) ([]forge.PullRequestHead, error) {
	pr := forge.PullRequestHead{Number: readyUploadNumber, State: forge.PullRequestStateOpen, HeadBranch: target.Branch}
	switch target.Branch {
	case "main", "x", "y", "ci/trivy-scan", "topic/x":
	case "draft":
		pr.Draft = true
	case "merged":
		pr.State = forge.PullRequestStateMerged
	default:
		return nil, nil
	}
	return []forge.PullRequestHead{pr}, nil
}

// fixtureUploadWithoutPullRequests adds a remote and stubs the forge for tests of other policies.
func fixtureUploadWithoutPullRequests(t *testing.T, dir string, policy *Policy) *Policy {
	t.Helper()
	leaseGit(t, dir, "remote", "add", "origin", "https://github.com/acme/widgets.git")
	policy.admission = &admissionCheck{readPullRequests: func(context.Context, PushTarget) ([]forge.PullRequestHead, error) {
		return nil, nil
	}}
	return policy
}

// TestRefUploadReference mirrors the lane's executable, read-only and malformed-text cases.
func TestRefUploadReference(t *testing.T) {
	f := newUploadFixture(t)
	assertUploadCases(t, f, uploadReferenceCases(f))
}

// assertUploadCases checks a command's disposition and, for refusals, the specific diagnostic.
func assertUploadCases(t *testing.T, f uploadFixture, cases []uploadCase) {
	t.Helper()
	assertUploadDecisions(t, f.policy.Command, cases)
}

// assertUploadDecisions compares fixture commands against one layer of upload policy.
func assertUploadDecisions(t *testing.T, judge func(string) Verdict, cases []uploadCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := judge(tc.command)
			if tc.want == "" {
				if got.Outcome != Allow {
					t.Fatalf("%q: %v", tc.command, got)
				}
				return
			}
			requireDeniedContaining(t, tc.command, got, tc.want)
		})
	}
}

type uploadCase struct{ name, command, want string }

// uploadReferenceCases returns representative upload commands, read-only commands, and their expected refusal text.
func uploadReferenceCases(f uploadFixture) []uploadCase {
	const ready = "#55 is ready for review"
	return []uploadCase{
		{"plain", "git push origin ci/trivy-scan", ready},
		{"cd_and_admit", "cd " + f.repo + " && praetorctl admit --local --label git-push -- git push origin x", ready},
		{"absolute_admit", "/usr/bin/praetorctl admit --local --label git-push -- git push origin x", ready},
		{"git_dash_C", "git -C " + f.repo + " push", ready},
		{"absolute_git", "/usr/bin/git push --force-with-lease", ready},
		{"scope", "systemd-run --user --scope git push", ready},
		{"bash_c", "bash -c 'git push origin x'", ready},
		{"dollar_substitution", "echo $(git push)", ready},
		{"backtick_substitution", "echo `git push`", ready},
		{"dashed_push", "git-push origin x", ready},
		{"send_pack", "git send-pack origin x", ready},
		{"alias", "git -c alias.p=push p", ready},
		{"assignment_line", "x=1\ngit push", ready},
		{"script_sh", "bash " + filepath.Join(f.scratch, "pusher.sh"), ready},
		{"timeout_script", "timeout 60 bash " + filepath.Join(f.scratch, "pusher.sh"), ready},
		{"api_method", "gh api repos/lusoris/fae/git/refs/heads/x -X PATCH -f sha=abc", ready},
		{"api_attached_method", "gh api -XPATCH repos/lusoris/fae/git/refs/heads/x", ready},
		{"api_create", "gh api repos/lusoris/fae/git/refs -f ref=refs/heads/y -f sha=abc", ready},
		{"heredoc_data", "cat > /t/f <<'EOF'\ngit push\nEOF", ""},
		{"heredoc_shell", "bash <<'EOF'\ngit push\nEOF", ready},
		{"unbalanced", "echo 'unbalanced\ngit push", "upload in unreadable shell text"},
		{"guard", "bash " + f.guard + " " + f.repo, ""},
		{"cd_and_timeout_guard", "cd " + f.repo + " && timeout 900 bash " + f.guard, ""},
		{"status", "git status --short", ""},
		{"log", "git log --format=%s | head", ""},
		{"quoted_report", `post "REPORT raw git push onto a ready PR"`, ""},
		{"undo_ready", "gh pr ready 55 -R lusoris/fae --undo", ""},
		{"api_get", "gh api repos/lusoris/fae/git/refs/heads/main --jq .object.sha", ""},
		{"clean_script", "bash " + filepath.Join(f.scratch, "clean.sh"), ""},
		{"grep", "grep -c push_guard /t/notes.txt", ""},
	}
}

// TestRefUploadGuardCheck verifies the fixture's check branch and upload branch using a dummy Git command.
func TestRefUploadGuardCheck(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture uses the POSIX shell and executable script discovery")
	}
	f := newUploadFixture(t)
	assertUploadCases(t, f, []uploadCase{{"check", "bash " + f.guard + " --check", ""}})
	writeUploadExecutable(t, filepath.Join(f.scratch, "git"), "#!/bin/sh\nprintf stub-push\n")
	ctx, err := util.WithCommandEnvironmentEntry(t.Context(), "PATH", f.scratch)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ arg, want string }{{"--check", "guard-check"}, {"upload", "stub-push"}} {
		out, err := util.RunCommand(ctx, f.repo, "sh", f.guard, tc.arg)
		if err != nil || out != tc.want {
			t.Fatalf("guard %s = %q, %v; want %q", tc.arg, out, err, tc.want)
		}
	}
}

// TestRefUploadConfiguredAliases covers local aliases, lookup after -C, shell aliases and a broken configuration.
func TestRefUploadConfiguredAliases(t *testing.T) {
	f := newUploadFixture(t)
	nested := filepath.Join(f.repo, "dir")
	leaseGit(t, f.repo, "config", "alias.publish", "push origin x")
	leaseGit(t, nested, "config", "alias.publish", "push origin draft")
	leaseGit(t, f.repo, "config", "alias.shellpush", "!git push")
	leaseGit(t, f.repo, "config", "alias.showshort", "status --short")
	leaseGit(t, f.repo, "config", "alias.status", "push origin x")
	leaseGit(t, f.repo, "config", "alias.chain", "publish")
	leaseGit(t, f.repo, "config", "alias.PublishExact.command", "push origin x")
	leaseGit(t, f.repo, "config", "alias.with-option", "-c core.abbrev=12 push origin x")
	assertUploadCases(t, f, []uploadCase{
		{"configured", "git publish", "#55 is ready"},
		{"different_checkout", "git -C dir publish", ""},
		{"chained", "git chain", "#55 is ready"},
		{"subsection", "git PublishExact", "#55 is ready"},
		{"subsection_case", "git publishexact", ""},
		{"alias_option", "git with-option", "#55 is ready"},
		{"shell", "git shellpush origin x", "#55 is ready"},
		{"inline_shell", "git -c 'alias.p=!git push origin x' p", "#55 is ready"},
		{"read_only", "git showshort", ""},
		{"builtin_precedes_alias", "git status", ""},
	})
	writeUploadFile(t, filepath.Join(f.repo, ".git", "config"), "[alias\npublish = push origin x\n")
	assertUploadCases(t, f, []uploadCase{{"bad_config", "git publish", "cannot read Git alias publish"}})
}

// TestRefUploadRuntimeAndCwd covers runtime command positions and ambiguous directory changes.
func TestRefUploadRuntimeAndCwd(t *testing.T) {
	f := newUploadFixture(t)
	assertUploadCases(t, f, []uploadCase{
		{"variable_command", `"$client" push origin x`, "runtime command position"},
		{"computed_command", `$(printf git) send-pack origin x`, "runtime command position"},
		{"nonupload_expansion", `"$client" status`, ""},
		{"cd_expansion", `cd "$target" && git push origin x`, "working directory of the upload is ambiguous"},
		{"cd_previous", "cd -; git push origin x", "working directory of the upload is ambiguous"},
		{"pushd", "pushd dir; git push origin x", "working directory of the upload is ambiguous"},
		{"popd", "popd; git push origin x", "working directory of the upload is ambiguous"},
		{"wrapped_cd", `command cd "$target"; git push origin draft`, "working directory of the upload is ambiguous"},
		{"git_dir_override", "GIT_DIR=elsewhere git push origin x", "working directory of the upload is ambiguous"},
		{"subshell_cd", "(cd dir); git push origin x", "working directory of the upload is ambiguous"},
		{"literal_cd", "cd dir && git push origin x", "#55 is ready"},
		{"conditional_cd", "cd dir && git push origin draft; git push origin x", "working directory of the upload is ambiguous"},
		{"unreadable_splice", "git \\\npush '", "upload in unreadable shell text"},
		{"unreadable_literal", "printf 'git push", "upload in unreadable shell text"},
		{"parseable_literal", "printf 'git push' # git push", ""},
	})
}

// TestRefUploadExecutableScripts distinguishes invoked scripts from arguments naming those scripts.
func TestRefUploadExecutableScripts(t *testing.T) {
	f := newUploadFixture(t)
	script := filepath.Join(f.scratch, "upload-fixture")
	writeUploadExecutable(t, script, "#!/usr/bin/env bash\ngit push origin x\n")
	t.Setenv("PATH", f.scratch+string(os.PathListSeparator)+os.Getenv("PATH"))
	assertUploadCases(t, f, []uploadCase{
		{"cat_argument", "cat " + filepath.Join(f.scratch, "pusher.sh"), ""},
		{"grep_argument", "grep git " + filepath.Join(f.scratch, "pusher.sh"), ""},
		{"editor_argument", "editor-fixture " + filepath.Join(f.scratch, "pusher.sh"), ""},
		{"source_script", ". " + filepath.Join(f.scratch, "pusher.sh"), "#55 is ready"},
		{"shell_operand", "bash " + script, "#55 is ready"},
		{"extensionless_path", script, "#55 is ready"},
		{"extensionless_guard", f.guard, ""},
		{"unresolved", "unknown-upload-fixture", ""},
	})
	if runtime.GOOS != "windows" {
		assertUploadCases(t, f, []uploadCase{{"path_lookup", "upload-fixture", "#55 is ready"}})
	}
}

// TestRefUploadCommittedGuard refuses a planted worktree or index declaration and accepts an origin guard.
func TestRefUploadCommittedGuard(t *testing.T) {
	f := newUploadFixture(t)
	const body = "git push origin x\n"
	path := filepath.Join(f.repo, "planted.sh")
	writeUploadFile(t, path, body)
	writeUploadFile(t, filepath.Join(f.repo, config.ManifestFileName), guardDeclaration("planted.sh", body))
	assertUploadCases(t, f, []uploadCase{{"worktree_only", "bash " + path, "#55 is ready"}})
	leaseGit(t, f.repo, "add", "--", config.ManifestFileName)
	assertUploadCases(t, f, []uploadCase{{"index_only", "bash " + path, "#55 is ready"}})
	assertUploadCases(t, f, []uploadCase{{"committed_guard", "bash " + f.guard, ""}})
	leaseGit(t, f.repo, "symbolic-ref", "--delete", "refs/remotes/origin/HEAD")
	base := "repository:\n  default_branch: trunk\n"
	commitUploadDeclaration(t, f.repo, guardDeclaration("planted.sh", body)+base, "trunk")
	assertUploadCases(t, f, []uploadCase{{"declared_committed_base", "bash " + path, ""}})
}

// TestRefUploadEvalAndStdin covers each literal source and refusal for visible uploads in opaque sources.
func TestRefUploadEvalAndStdin(t *testing.T) {
	f := newUploadFixture(t)
	assertUploadCases(t, f, []uploadCase{
		{"eval_quoted", "eval 'git push origin x'", "#55 is ready"},
		{"eval_words", "eval git push origin x", "#55 is ready"},
		{"eval_expansion", `eval "git push origin $branch"`, "eval input depends on shell expansion"},
		{"eval_runtime_command", `eval "$program push origin x"`, "eval input depends on shell expansion"},
		{"eval_status", "eval 'git status'", ""},
		{"echo_pipe", "echo 'git push origin x' | bash -s -- arg", "#55 is ready"},
		{"echo_option_draft", "echo -n 'git push origin draft' | sh", ""},
		{"printf_pipe", "printf '%s\\n' 'git push origin x' | sh", "#55 is ready"},
		{"here_string", "bash <<<'git push origin x'", "#55 is ready"},
		{"here_string_spaced", "bash <<< 'git push origin x'", "#55 is ready"},
		{"other_descriptor", "bash 3<<'EOF'\ngit push origin x\nEOF", "shell stdin containing an upload is not literal"},
		{"different_heredoc", "cat <<'DATA'; bash <<'CODE'\ngit push origin x\nDATA\ngit status\nCODE", ""},
		{"multiple_heredocs", "cat <<'DATA'; bash 0<<-'CODE'\ngit status\nDATA\n\tgit push origin x\n\tCODE", "#55 is ready"},
		{"dynamic_pipe", "generate 'git push origin x' | sh", "shell stdin containing an upload is not literal"},
		{"plain_stdin", "bash -s", ""},
	})
}

// TestRefUploadNestedHostAdmission refuses a nested draft push that lacks an admission form.
func TestRefUploadNestedHostAdmission(t *testing.T) {
	f := newUploadFixture(t)
	f.policy.admission.enforceHost = true
	f.policy.WithAdmissionHost(stubHost(30, 80), 32)
	assertUploadCases(t, f, []uploadCase{
		{"nested_unadmitted", "bash -c 'git push origin draft'", "heavy step needs host admission"},
		{"nested_admitted", "bash -c 'PRAETOR_ADMIT=git-push git push origin draft'", ""},
	})
}

// TestRefUploadLaunchers checks wrapper options and refuses a visible upload behind an unknown launcher.
func TestRefUploadLaunchers(t *testing.T) {
	f := newUploadFixture(t)
	judge := func(command string) Verdict {
		return f.policy.admission.judgeRefUploads(t.Context(), f.repo, command, false)
	}
	assertUploadDecisions(t, judge, []uploadCase{
		{"sudo", "sudo -u nobody git push origin x", "#55 is ready"},
		{"doas", "doas -u nobody git push origin x", "#55 is ready"},
		{"run0", "run0 --chdir dir git push origin x", "#55 is ready"},
		{"pkexec", "pkexec --user nobody git push origin x", "#55 is ready"},
		{"nohup", "nohup git push origin x", "#55 is ready"},
		{"setsid", "setsid --wait git push origin x", "#55 is ready"},
		{"stdbuf", "stdbuf -o L git push origin x", "#55 is ready"},
		{"ionice", "ionice -c 2 git push origin x", "#55 is ready"},
		{"env_split", "env -S 'git push' origin x", "#55 is ready"},
		{"unknown", "unknown-launcher -- git push origin x", "unrecognized launcher"},
		{"data_only", "echo git push origin x", ""},
	})
}

// TestRefUploadGraphQL checks the ref mutation names, query files and a read-only query.
func TestRefUploadGraphQL(t *testing.T) {
	f := newUploadFixture(t)
	queryFile := filepath.Join(f.scratch, "refs.graphql")
	writeUploadFile(t, queryFile, "mutation($id: ID!) { alias: updateRefs(input:{repositoryId:$id,refUpdates:[]}) { clientMutationId } }")
	assertUploadCases(t, f, []uploadCase{
		{"create", "gh api graphql -f 'query=mutation { createRef(input:{repositoryId:\"R_1\",name:\"refs/heads/x\",oid:\"abc\"}) { clientMutationId } }'", "node IDs cannot be resolved"},
		{"update", "gh api graphql -f 'query=mutation { updateRef(input:{refId:\"REF_1\",oid:\"abc\"}) { clientMutationId } }'", "node IDs cannot be resolved"},
		{"delete", "gh api graphql -f 'query=mutation { deleteRef(input:{refId:\"REF_1\"}) { clientMutationId } }'", "node IDs cannot be resolved"},
		{"query_file", "gh api graphql -F query=@" + queryFile, "node IDs cannot be resolved"},
		{"opaque", `gh api graphql -f "query=$query"`, "GraphQL request body is not literal"},
		{"query", "gh api graphql -f 'query=query { viewer { login } }'", ""},
	})
}

// TestRefUploadAPIHosts checks environment, command-local and explicit API hosts without using gh authentication.
func TestRefUploadAPIHosts(t *testing.T) {
	f := newUploadFixture(t)
	command := "gh api repos/lusoris/fae/git/refs/heads/draft -X PATCH"
	t.Setenv("GH_HOST", "enterprise.example")
	assertUploadCases(t, f, []uploadCase{
		{"environment", command, `unsupported GitHub host "enterprise.example"`},
		{"option_overrides_environment", command + " --hostname github.com", ""},
		{"absolute_endpoint", "gh api https://api.github.com/repos/lusoris/fae/git/refs/heads/draft -X PATCH", ""},
		{"command_assignment", "GH_HOST=other.example " + command, `unsupported GitHub host "other.example"`},
		{"nested_assignment", "env GH_HOST=other.example bash -c '" + command + "'", `unsupported GitHub host "other.example"`},
	})
	t.Setenv("GH_HOST", "")
	assertUploadCases(t, f, []uploadCase{{"configured_default_unknown", command, "configured default host is unknown"}})
}

// TestRefUploadPullRequestStatePerCall checks that successive commands observe fresh pull request state.
func TestRefUploadPullRequestStatePerCall(t *testing.T) {
	f := newUploadFixture(t)
	draft := true
	f.policy.WithAdmissionPullRequests(f.repo, func(_ context.Context, target PushTarget) ([]forge.PullRequestHead, error) {
		return []forge.PullRequestHead{{
			Number: readyUploadNumber, State: forge.PullRequestStateOpen, HeadBranch: target.Branch, Draft: draft,
		}}, nil
	})
	const command = "git push origin x"
	assertUploadCases(t, f, []uploadCase{{"draft", command, ""}})
	draft = false
	assertUploadCases(t, f, []uploadCase{{"now_ready", command, "#55 is ready"}})
}

// TestRefUploadDryRun allows literal dry runs and checks real uploads against ready heads.
func TestRefUploadDryRun(t *testing.T) {
	f := newUploadFixture(t)
	for _, command := range []string{
		"git push -n origin x",
		"git push -vn origin x",
		"git push --dry origin x",
		"git push --no-dry-run --dry-run origin x",
		"git push --dry-run --no-verbose origin x",
		"git push --mirror --dry-run origin",
		"git send-pack --dry-run origin x",
		"git -C does-not-exist push --dry-run",
	} {
		if got := f.policy.Command(command); got.Outcome != Allow {
			t.Errorf("%s: %+v", command, got)
		}
	}
	for _, command := range []string{
		"git push --no-verbose origin x",
		"! git push origin x",
		"git push -n --no-dry-run origin x",
		"git push --dry-run --no-dry origin x",
		"git push -von origin x",
		"git push -vo --dry-run origin x",
		"git push --rece --dry-run origin x",
		"git push origin x -- -n",
	} {
		requireDeniedContaining(t, command, f.policy.Command(command), "#55 is ready for review")
	}
	command := `git push --dry-run "$opts" origin x`
	requireDeniedContaining(t, command, f.policy.Command(command), "target resolution failed")
	command = "git push --mirror --dry-run --no-dry-run origin"
	requireDeniedContaining(t, command, f.policy.Command(command), "rewrites every branch")
}

// TestRefUploadWrapperWordBudget checks option-heavy and deeply nested literal wrappers.
func TestRefUploadWrapperWordBudget(t *testing.T) {
	f := newUploadFixture(t)
	for _, prefix := range []string{
		"nice " + strings.Repeat("-n 1 ", admissionMaxWrappers+1),
		strings.Repeat("nice -n 1 ", admissionMaxWrappers+1),
	} {
		command := prefix + "git push origin x"
		requireDeniedContaining(t, command, f.policy.Command(command), "#55 is ready for review")
		if got := f.policy.Command(prefix + "echo sudo"); got.Outcome != Allow {
			t.Errorf("%s: %+v", prefix, got)
		}
	}
	command := strings.Repeat("env ", admissionMaxWords) + "git push origin x"
	requireDeniedContaining(t, command, f.policy.Command(command), "too many shell words")
}

// TestRefUploadDraftAndGuardBoundaries checks that draft heads allow uploads and that guard and script limits are enforced.
func TestRefUploadDraftAndGuardBoundaries(t *testing.T) {
	f := newUploadFixture(t)
	writeUploadFile(t, f.guard, "# changed guard\n")
	writeUploadFile(t, filepath.Join(f.scratch, "push_guard.sh"), "git push origin x\n")
	writeUploadFile(t, filepath.Join(f.scratch, "pusher.bash"), "sh -c 'git push origin x'\n")
	writeUploadFile(t, filepath.Join(f.scratch, "large.sh"), strings.Repeat("x", MaxInputBytes+1))
	for _, tc := range []uploadCase{
		{"draft", "git push origin draft", ""},
		{"no_pull_request", "git push origin new", ""},
		{"merged", "git push origin merged", "#55 is MERGED"},
		{"ready", "git push origin x", "gh pr ready 55 --undo"},
		{"guard_hash_mismatch", "bash " + f.guard, "SHA-256 mismatch"},
		{"guard_lookalike", "bash " + filepath.Join(f.scratch, "push_guard.sh"), "#55 is ready"},
		{"script_bash", "sh " + filepath.Join(f.scratch, "pusher.bash"), "#55 is ready"},
		{"dashed_send_pack", "/usr/lib/git-core/git-send-pack origin x", "#55 is ready"},
		{"inline_git_config", "git -c core.abbrev=12 send-pack origin x", "#55 is ready"},
		{"api_delete", "gh api --method=DELETE repos/lusoris/fae/git/refs/heads/topic%2Fx", "branch topic/x"},
		{"api_put", "gh api --method PUT repos/lusoris/fae/git/refs/heads/x", "#55 is ready"},
		{"api_equals_method", "gh api -X=PATCH repos/lusoris/fae/git/refs/heads/x", "#55 is ready"},
		{"api_override_get", "gh api --method GET -f ref=refs/heads/x repos/lusoris/fae/git/refs", ""},
		{"script_bound", "bash " + filepath.Join(f.scratch, "large.sh"), "read shell script"},
		{"subshell_cd", "(cd " + f.scratch + "); git push origin x", "working directory of the upload is ambiguous"},
		{"streamed_refs", "git send-pack --stdin origin", "has no literal ref list"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := f.policy.Command(tc.command)
			if tc.want == "" {
				if v.Outcome != Allow {
					t.Fatalf("%q: %v", tc.command, v)
				}
				return
			}
			requireDeniedContaining(t, tc.command, v, tc.want)
		})
	}
}

// TestRefUploadPreToolDialects checks how each client reports a refused upload and how Claude reports malformed input.
func TestRefUploadPreToolDialects(t *testing.T) {
	f := newUploadFixture(t)
	for _, tc := range []struct {
		client, payload string
		exit            int
	}{
		{"claude", `{"tool_name":"Bash","tool_input":{"command":"git push origin x"}}`, 2},
		{"codex", `{"tool_name":"Bash","tool_input":{"command":"git push origin x"}}`, 2},
		{"gemini", `{"tool_name":"run_shell_command","tool_input":{"command":"git push origin x"}}`, 2},
		{"agy", `{"toolCall":{"name":"run_command","args":{"CommandLine":"git push origin x"}}}`, 0},
		{"lefthook", `{"tool_name":"Bash","tool_input":{"command":"git push origin x"}}`, 1},
		{"claude", "not JSON", 2},
	} {
		t.Run(tc.client, func(t *testing.T) {
			response := Run(t.Context(), Invocation{
				Client: tc.client, Event: "pre-tool", Stdin: strings.NewReader(tc.payload), WorkDir: f.repo,
				Policy: f.policy, Getenv: func(string) string { return "" },
			})
			want := "pull request #55 is ready for review"
			if !json.Valid([]byte(tc.payload)) {
				want = InvalidInputRefusal
			}
			output := string(response.Stderr) + string(response.Stdout)
			if response.ExitCode != tc.exit || !strings.Contains(output, want) {
				t.Fatalf("exit %d, output %q, want exit %d and %q", response.ExitCode, output, tc.exit, want)
			}
			if tc.client == "agy" && !strings.Contains(output, `"decision":"deny"`) {
				t.Fatalf("Antigravity response %q has no deny decision", output)
			}
			t.Log(strings.TrimSpace(output))
		})
	}
}

// TestRefUploadUngovernedRepository verifies that pre-tool checks refuse uploads to a ready head from an ungoverned directory.
func TestRefUploadUngovernedRepository(t *testing.T) {
	f := newUploadFixture(t)
	response := Run(t.Context(), Invocation{
		Client: "claude", Event: "pre-tool", WorkDir: filepath.Join(f.repo, "dir"), Policy: f.policy,
		Getenv: func(string) string { return "" },
		Stdin:  strings.NewReader(`{"tool_name":"Bash","tool_input":{"command":"git push origin x"}}`),
	})
	if response.ExitCode != 2 || !strings.Contains(string(response.Stderr), "#55 is ready for review") {
		t.Fatalf("ungoverned pre-tool upload: %+v", response)
	}
}
