// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
)

// titleShapeVerdict makes an accidental fallback to the smallest cap observable.
func titleShapeVerdict(t *testing.T, command string) Verdict {
	t.Helper()
	settings := config.ForgeSettings{PRTitleLimits: []config.PRTitleLimit{{Repo: "example/wide", Max: 80}, {Repo: "example/strict", Max: 20}}}
	return evaluatePRTitleLimits(t.Context(), Canonical{Command: command}, Invocation{Forge: &settings})
}

// TestPRTitleLimitsRedirects checks that neither redirects nor their data become flags.
func TestPRTitleLimitsRedirects(t *testing.T) {
	for _, tc := range []struct{ name, before, after string }{
		{"body document", "", " <<'EOF'\nIt's ready\n--title wrong -R example/strict\nEOF"},
		{"body file stdin", "", " --body-file - <<EOF\n--title wrong\nEOF\n"},
		{"here string", "", ` --body-file - <<< 'gh pr create -R example/strict -t wrong'`},
		{"duplication", "", " 2>&1"},
		{"leading redirect", ">out ", ""},
		{"inline redirect", "", ">out 2>>err"},
		{"argument redirect", "", " > --title < -R"},
		{"middle redirect", "2>&1 ", " --body 'gh pr edit -t wrong'"},
		{"combined output", "", " &>>out"},
		{"quoted operators", "", ` --body '<<< --title wrong | gh pr edit 2' # comment`},
		{"two documents", "", " <<-A 3<<'B'\n\tmore\n\tA\ngh pr create -t wrong\nB"},
		{"spliced flags", "", " \\\n --body ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, count := range []int{21, 80, 81} {
				command := tc.before + "gh pr create -R example/wide -t " + strings.Repeat("é", count) + tc.after
				assertWideTitleLength(t, command, count)
			}
		})
	}
}

// assertWideTitleLength verifies both target selection and the measured boundary.
func assertWideTitleLength(t *testing.T, command string, count int) {
	t.Helper()
	got := titleShapeVerdict(t, command)
	if count <= 80 && (got.Outcome != Allow || got.Notice != "") {
		t.Errorf("length %d: %+v", count, got)
	}
	if count == 81 && (got.Outcome != Deny || !strings.Contains(got.Reason, "example/wide: title length 81 exceeds limit 80")) {
		t.Errorf("wrong target or measurement: %+v", got)
	}
}

// assertPRTitleShapeDenied requires a useful remedy even for a short literal title.
func assertPRTitleShapeDenied(t *testing.T, command string) {
	t.Helper()
	got := titleShapeVerdict(t, command)
	if got.Outcome != Deny || !strings.Contains(got.Reason, "pr-title-limit") ||
		!strings.Contains(got.Reason, "plain") || !strings.Contains(got.Reason, "gh pr create --repo") {
		t.Errorf("%.120s: expected plain-call refusal, got %+v", command, got)
	}
}

// TestPRTitleLimitsLaunchers plants literal writes in launchers outside the direct grammar.
func TestPRTitleLimitsLaunchers(t *testing.T) {
	const call = "gh pr create -R example/wide -t ok"
	for _, command := range []string{
		"env GH_REPO=example/widget gh pr create -t ok", "env GH_REPO=http://github.com/example/widget gh pr create -t ok",
		"env -S '" + call + "'", "fish -c '" + call + "'", "csh -c '" + call + "'",
		"tcsh -c '" + call + "'", "rbash -c '" + call + "'", "busybox sh -c '" + call + "'",
		"printf '%s' '" + call + "' | sh", "source <(echo '" + call + "')",
		"source /dev/stdin <<'EOF'\n" + call + "\nEOF", "eval '" + call + "'",
		"su -c '" + call + "'", "ssh host '" + call + "'", "find . -exec " + call + " {} +",
		"parallel '" + call + "' ::: 1", "docker run image " + call,
		"alias publish='" + call + "'; publish", "gh alias set publish 'pr create -t ok'",
		"alias g=gh; g pr new -t ok", "cmd=gh; \"$cmd\" pr edit 1 -t ok",
		"\"$cmd\" pr create -t ok", "gh api repos/example/wide/pulls -f title=ok",
		"gh api -X PATCH /repos/example/wide/pulls/42 --input -",
		"(cd x && " + call + ")", "echo $(" + call + ")", "/usr/bin/" + call,
		"gh pr edit 2 -t ok; echo complete", "gh pr new -t ok | cat",
		"git config --get remote.origin.url; gh pr edit 2 -R example/other -t ok",
		"gh pr create -R example/other -t ok; export GH_HOST=other.example",
		"echo $(git remote set-url origin other); " + call,
		"gh pr create -t ok <<EOF\n$(" + call + ")\nEOF",
		"gh pr create -t ok >$(" + call + ")",
	} {
		t.Run(command, func(t *testing.T) { assertPRTitleShapeDenied(t, command) })
	}
}

// TestPRTitleLimitsDynamicWords refuses unresolved words before looking for a title flag.
func TestPRTitleLimitsDynamicWords(t *testing.T) {
	for _, command := range []string{
		`f() { gh pr create "$@"; }; f -t ok`, `function f { gh pr edit 1 "$@"; }; f --title ok`,
		`gh pr create $flags`, `gh pr new "${args[@]}"`, `gh pr edit 1 "$flag" ok`,
		`flags=(-t ok); gh pr create "${flags[@]}"`, `gh pr create "$@"`,
		`gh pr edit 1 --body "$body" -t ok`, `gh pr create -R "$repo" -t ok`,
		`gh pr create --title "$title" -t ok`, `gh $opts pr create -t ok`,
		`gh pr $opts edit 1 -t ok`, `gh pr create -R example/other "$@"`,
		`gh pr create -t ok <<< "$(gh pr new -t ok)"`,
	} {
		t.Run(command, func(t *testing.T) { assertPRTitleShapeDenied(t, command) })
	}
}

// TestPRTitleLimitsUnreadableNames pins split quotes, escapes and reader limits.
func TestPRTitleLimitsUnreadableNames(t *testing.T) {
	for _, command := range []string{
		`g'h' p"r" cre'ate' --ti'tle' "open`, `g\h p\r e\dit 1 -t "open`,
		"g\\\nh pr n\\\new -t 'open", `gh pr create --body "a;b|c" -t "open`,
		`gh pr create --body "a;b|c" "${args[@]}"`, `gh pr create <<'EOF'`,
		`gh pr create ` + strings.Repeat("x ", maxForgeTextWords) + `-t ok`,
	} {
		t.Run(command[:min(40, len(command))], func(t *testing.T) { assertPRTitleShapeDenied(t, command) })
	}
}

// TestPRTitleLimitsGovernedUnrelated keeps non-writes out of both title and forge readers.
func TestPRTitleLimitsGovernedUnrelated(t *testing.T) {
	root := repository(t, true)
	getenv := titleLimitEnvironment(t, "")
	for _, command := range []string{
		"git status", "echo " + strings.Repeat("x ", maxForgeTextWords+1),
		"git commit -F - <<'EOF'\nIt's ready\nEOF", "gh pr view 12 --json title",
		"git commit -F - <<'EOF'\nIt's an example of gh pr create --title ok\nEOF",
		"gh issue create -t 'gh pr create -t example'", "echo 'gh pr edit 1 -t example'",
		"gh api repos/example/widget/issues/42", "echo ok # gh pr new -t example",
		"gh pr list --search is:open | grep new", `rg -n 'gh pr create' docs`,
		"gh api repos/example/widget/pulls/12/reviews --paginate",
	} {
		response := runPreToolCommand(t, root, command, getenv)
		if response.ExitCode != 0 {
			t.Errorf("%.60s: exit %d: %s", command, response.ExitCode, response.Stderr)
		}
	}
}

// TestPRTitleLimitsGovernedInput also exercises the subsequent forge-text reader.
func TestPRTitleLimitsGovernedInput(t *testing.T) {
	root := repository(t, true)
	getenv := titleLimitEnvironment(t, "")
	const prefix = "gh pr create -R example/widget -t ok --body-file - "
	for _, body := range []string{"<<'END'\nIt's ready\n--title wrong\nEND", "<<< 'plain text'", "2>&1 <<END\nbody\nEND"} {
		if got := runPreToolCommand(t, root, prefix+body, getenv); got.ExitCode != 0 {
			t.Errorf("%s refused: %s", body, got.Stderr)
		}
	}
	const assigned = "GH_REPO=example/widget gh pr create -t ok --body-file - "
	if got := runPreToolCommand(t, root, assigned+"<<'END'\nIt's ready\nEND", getenv); got.ExitCode != 0 {
		t.Errorf("literal assignment refused: %s", got.Stderr)
	}
	for _, call := range []string{prefix, assigned} {
		assertForgeTextDenied(t, runPreToolCommand(t, root, call+"<<'END'\nIt's outside-org/project#52\nEND", getenv), "outside-org/project#52")
	}
}

// TestPRTitleLimitsUnrelatedSkipsSettings proves the early return precedes all policy I/O.
func TestPRTitleLimitsUnrelatedSkipsSettings(t *testing.T) {
	in := Invocation{Getenv: func(key string) string {
		t.Errorf("unexpected settings lookup for %q", key)
		return ""
	}}
	for _, command := range []string{"git status", "gh pr view 12", "gh issue edit 1 -t ok", "gh api repos/example/widget/issues"} {
		if got := evaluatePRTitleLimits(t.Context(), Canonical{Command: command}, in); got.Outcome != Allow {
			t.Errorf("%s refused: %+v", command, got)
		}
	}
}

// TestPRTitleLimitsLineBoundaries pins command separators, continuations and comment boundaries.
func TestPRTitleLimitsLineBoundaries(t *testing.T) {
	const prefix = "gh pr create -R example/wide "
	long := strings.Repeat("x", 81)
	for _, tc := range []struct{ name, command, reason string }{
		{"second call", prefix + "-t ok\n" + prefix + "-t " + long, "additional shell command"},
		{"split flag", prefix + "--ti\\\ntle " + long, "line continuation inside word"},
		{"comment then call", prefix + "-t ok # done\r\n" + prefix + "-t " + long, "additional shell command"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := titleShapeVerdict(t, tc.command)
			if got.Outcome != Deny || !strings.Contains(got.Reason, tc.reason) || !strings.Contains(got.Reason, "separately") {
				t.Errorf("expected %q and separate-command remedy, got %+v", tc.reason, got)
			}
		})
	}
	for _, suffix := range []string{"\r\n", " # -t " + long, " # unmatched '\""} {
		if got := titleShapeVerdict(t, prefix+"-t "+long[:80]+suffix); got.Outcome != Allow {
			t.Errorf("suffix %q: %+v", suffix, got)
		}
	}
	if got := titleShapeVerdict(t, prefix+"-t "+long[:80]+"#"); got.Outcome != Deny {
		t.Errorf("embedded # must count: %+v", got)
	}
}

// TestPRTitleLimitsDynamicAction refuses expansions even without a visible write verb.
func TestPRTitleLimitsDynamicAction(t *testing.T) {
	args := " -R example/wide -t " + strings.Repeat("x", 81)
	for _, command := range []string{
		"x=create; gh pr $x" + args, "x=(create" + args + `); gh pr "${x[@]}"`,
		"set -- create" + args + `; gh pr "$@"`, "p=pr; gh $p create" + args,
		"$(echo g)$(echo h) pr create" + args, `gh pr "$@"`, `gh "$subcommand" create`,
		`gh -R "$repo" pr view`, `gh pr --hostname "$host" view`, `"$cmd" pr view`,
	} {
		t.Run(command, func(t *testing.T) { assertPRTitleShapeDenied(t, command) })
	}
}

// TestPRTitleLimitsReadCommands keeps subjects, search strings and examples out of action selection.
func TestPRTitleLimitsReadCommands(t *testing.T) {
	in := Invocation{Getenv: func(key string) string {
		t.Errorf("unexpected settings lookup for %q", key)
		return ""
	}}
	for _, command := range []string{
		"gh pr view 5 --json state && echo new-feature", "gh pr list --search is:open | grep new",
		`gh pr diff 12 | grep -n "func create"`, `printf %s "docs: explain gh pr create flow"`,
		`grep -rn "gh pr create" docs/`, `rg -n 'gh pr create' docs`, `gh pr view "$number" | grep edit`,
		"gh api repos/example/wide/pulls/12/comments", "gh api repos/example/wide/pulls/12/reviews --paginate",
		"gh api -X GET repos/example/wide/pulls/12 -f title=query", "gh api graphql -f 'query=query { viewer { login } }'",
		"gh api -X PATCH repos/example/wide/pulls/12 -f body=title=example",
		"gh api -X POST repos/example/wide/issues -f title=example",
	} {
		t.Run(command, func(t *testing.T) {
			if got := titleShapeVerdict(t, command); got.Outcome != Allow || got.Notice != "" {
				t.Errorf("unexpected verdict: %+v", got)
			}
			if got := evaluatePRTitleLimits(t.Context(), Canonical{Command: command}, in); got.Outcome != Allow {
				t.Errorf("unexpected settings-dependent verdict: %+v", got)
			}
		})
	}
}

// TestPRTitleLimitsAPIFields checks the endpoint's cap even with a stricter policy elsewhere.
func TestPRTitleLimitsAPIFields(t *testing.T) {
	for _, prefix := range []string{
		"gh api -X PATCH repos/example/wide/issues/12 -f title=",
		"gh api -X POST /repos/example/wide/pulls/12 -F title=",
		"gh api repos/example/wide/issues/12 --method=PATCH --field title=",
		"gh api -XPOST repos/example/wide/pulls/12 --raw-field=title=",
		"gh api repos/example/wide/pulls/12 -ftitle=",
	} {
		t.Run(prefix, func(t *testing.T) {
			for _, count := range []int{80, 81} {
				assertWideTitleLength(t, prefix+strings.Repeat("x", count), count)
			}
		})
	}
	for _, command := range []string{
		"gh api -X PATCH repos/example/wide/issues/12 -F title=@file",
		"gh api repos/example/wide/pulls/12 -f title=one -f title=two",
		`gh api graphql -f 'query=mutation { updatePullRequest(input:{title:$value}) {clientMutationId} }'`,
	} {
		assertPRTitleShapeDenied(t, command)
	}
}

// TestPRTitleLimitsGraphQL uses the smallest cap because a node ID does not identify a repository locally.
func TestPRTitleLimitsGraphQL(t *testing.T) {
	settings := config.ForgeSettings{PRTitleLimits: []config.PRTitleLimit{{Repo: "example/wide", Max: 80}}}
	for _, count := range []int{80, 81} {
		title := strings.Repeat("x", count)
		for _, command := range []string{
			`gh api graphql -f 'query=mutation { updatePullRequest(input: {pullRequestId: "ID", title: "` + title + `"}) { clientMutationId } }'`,
			`gh api graphql -f 'query=mutation($title:String!) { updatePullRequest(input:{pullRequestId:"ID",title:$title}) { clientMutationId } }' -f title=` + title,
			`gh api graphql -F 'query=mutation { updatePullRequest(input:{pullRequestId:"ID",title:"` + strings.Repeat(`\u00e9`, count) + `"}) { title } }'`,
		} {
			got := evaluatePRTitleLimits(t.Context(), Canonical{Command: command}, Invocation{Forge: &settings})
			if (got.Outcome == Deny) != (count > 80) || !strings.Contains(got.Reason+got.Notice, "uncertain") {
				t.Errorf("length %d: %+v", count, got)
			}
			if strict := titleShapeVerdict(t, command); strict.Outcome != Deny {
				t.Errorf("expected smaller cap: %+v", strict)
			}
		}
	}
}
