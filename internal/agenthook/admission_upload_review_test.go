// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"strings"
	"testing"
)

// TestRefUploadCDChain checks literal cd resolution across a top-level && chain and ambiguity outside it.
func TestRefUploadCDChain(t *testing.T) {
	f := newUploadFixture(t)
	const ambiguous = "working directory of the upload is ambiguous"
	assertUploadCases(t, f, []uploadCase{
		{"chain_new_branch", "cd " + f.repo + " && git add . && git push origin new", ""},
		{"chain_ready_branch", "cd dir && git add . && git commit -m x && git push origin x", "#55 is ready"},
		{"chain_env_prefix", "cd dir && GIT_TERMINAL_PROMPT=0 git push origin x", "#55 is ready"},
		{"chain_outside_repository", "cd " + f.scratch + " && git add . && git push origin feature", "target resolution failed"},
		{"chain_expansion", `cd "$(pwd)" && git add . && git push origin new`, ambiguous},
		{"chain_second_cd", "cd dir && cd .. && git push origin x", "#55 is ready"},
		{"chain_later_cd", "cd dir && git add . && cd .. && git push origin x", "#55 is ready"},
		{"chain_second_cd_expansion", `cd dir && cd "$(pwd)" && git push origin new`, ambiguous},
		{"chain_semicolon", "cd dir && git status; git push origin x", ambiguous},
		{"chain_or", "cd dir && git status || git push origin x", ambiguous},
		{"chain_pipe", "cd dir && git status | git push origin x", ambiguous},
		{"chain_background", "cd dir && git status & git push origin x", ambiguous},
		{"chain_substitution", "cd dir && echo $(git push origin x)", "#55 is ready"},
		{"chain_after_other_command", "echo hi; cd dir; git push origin new", ambiguous},
		{"chain_after_assignment", "x=1 && cd dir && git push origin new", ""},
		{"chain_after_assignment_ready", "x=1 && cd dir && git push origin x", "#55 is ready"},
	})
}

// TestRefUploadUnreadableSource checks that unreadable text with an upload is refused with and without host admission.
func TestRefUploadUnreadableSource(t *testing.T) {
	f := newUploadFixture(t)
	for _, tc := range []struct {
		command string
		host    bool
		want    string
	}{
		{"echo 'x\ngit push origin x", true, "command unreadable"},
		{"echo 'x\ngit push origin x", false, "upload in unreadable shell text"},
		{"echo 'x\ngit -c core.abbrev=12 push origin x", false, "upload in unreadable shell text"},
		{"echo 'x\n/usr/lib/git-core/git-push origin x", false, "upload in unreadable shell text"},
		{"echo 'x\ngit update-ref refs/heads/x HEAD", false, ""},
		{"echo 'x\ngit fetch --refmap= origin x", false, ""},
	} {
		got := f.policy.admission.judgeRefUploads(t.Context(), "", tc.command, tc.host)
		if tc.want == "" {
			if got.Outcome != Allow {
				t.Errorf("%q host=%v: %+v", tc.command, tc.host, got)
			}
			continue
		}
		requireDeniedContaining(t, tc.command, got, tc.want)
	}
}

// TestRefUploadSourceAndWordBounds checks the nested source cap and the word budget at their edges.
func TestRefUploadSourceAndWordBounds(t *testing.T) {
	f := newUploadFixture(t)
	nested := func(n int) string { return strings.Repeat("bash -c 'echo 1'; ", n) }
	assertUploadCases(t, f, []uploadCase{
		{"sources_at_cap", nested(maxUploadSources - 1), ""},
		{"sources_over_cap", nested(maxUploadSources), "too many nested shell sources"},
		{"upload_beyond_cap", nested(maxUploadSources+4) + "bash -c 'git push origin x'", "too many nested shell sources"},
		{"words_at_budget_with_upload", strings.Repeat("env ", admissionMaxWords-4) + "git push origin x", "#55 is ready"},
		{"words_at_budget_without_command", strings.TrimSpace(strings.Repeat("env ", admissionMaxWords)), ""},
		{"words_over_budget", strings.Repeat("env ", admissionMaxWords-3) + "git push origin x", "too many shell words"},
	})
}

// TestRefUploadAPIHostSpelling pins the gh api host and method classification the hook relies on.
// gh api --help (2.106.0): the default method is GET, and POST once any parameter is added;
// gh help environment: any host other than github.com, a ghe.com subdomain or github.localhost is a GitHub
// Enterprise Server host, so --hostname api.github.com does not address the github.com REST API.
func TestRefUploadAPIHostSpelling(t *testing.T) {
	f := newUploadFixture(t)
	const unsupported = `unsupported GitHub host "api.github.com"`
	assertUploadCases(t, f, []uploadCase{
		{"hostname_flag", "gh api repos/lusoris/fae/git/refs/heads/x -X PUT --hostname api.github.com", unsupported},
		{"hostname_environment", "GH_HOST=api.github.com gh api repos/lusoris/fae/git/refs/heads/x -X PUT", unsupported},
		{"absolute_endpoint", "gh api https://api.github.com/repos/lusoris/fae/git/refs/heads/x -X PUT", "#55 is ready"},
		{"field_without_method_is_post", "gh api repos/lusoris/fae/git/refs/heads/x -f sha=abc", "#55 is ready"},
		{"field_with_get_is_query", "gh api -X GET repos/lusoris/fae/git/refs/heads/x -f per_page=100", ""},
		{"read_without_field", "gh api repos/lusoris/fae/git/refs/heads/x", ""},
	})
}
