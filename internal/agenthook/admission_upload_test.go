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
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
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
	policy, err := BuildPolicy(config.HookSettings{})
	if err != nil {
		t.Fatal(err)
	}
	f := uploadFixture{policy: policy, repo: defaultAdmissionRepo(t), scratch: t.TempDir()}
	f.guard = filepath.Join(f.repo, "push_guard.sh")
	body := "git push origin x\n"
	writeUploadFile(t, f.guard, body)
	writeUploadFile(t, filepath.Join(f.scratch, "pusher.sh"), body)
	writeUploadFile(t, filepath.Join(f.scratch, "clean.sh"), "git status --short\n")
	declaration := fmt.Sprintf("version: 1\nadoption:\n  push_guard:\n    path: push_guard.sh\n    sha256: %x\n", sha256.Sum256([]byte(body)))
	writeUploadFile(t, filepath.Join(f.repo, config.ManifestFileName), declaration)
	f.policy.WithAdmissionPullRequests(f.repo, fixtureUploadHeads)
	return f
}

// writeUploadFile writes a fixture file with owner-only permissions and fails the test on a write error.
func writeUploadFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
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
	for _, tc := range uploadReferenceCases(f) {
		t.Run(tc.name, func(t *testing.T) {
			got := f.policy.Command(tc.command)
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
		{"heredoc", "cat > /t/f <<'EOF'\ngit push\nEOF", ready},
		{"unbalanced", "echo 'unbalanced\ngit push", "upload in unreadable shell text"},
		{"guard", "bash " + f.guard + " " + f.repo, ""},
		{"cd_and_timeout_guard", "cd " + f.repo + " && timeout 900 bash " + f.guard, ""},
		{"guard_check", "bash " + f.guard + " --check", ""},
		{"status", "git status --short", ""},
		{"log", "git log --format=%s | head", ""},
		{"quoted_report", `post "REPORT raw git push onto a ready PR"`, ""},
		{"undo_ready", "gh pr ready 55 -R lusoris/fae --undo", ""},
		{"api_get", "gh api repos/lusoris/fae/git/refs/heads/main --jq .object.sha", ""},
		{"clean_script", "bash " + filepath.Join(f.scratch, "clean.sh"), ""},
		{"grep", "grep -c push_guard /t/notes.txt", ""},
	}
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
