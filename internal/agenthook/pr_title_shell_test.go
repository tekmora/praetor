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
				got := titleShapeVerdict(t, command)
				if count <= 80 && (got.Outcome != Allow || got.Notice != "") {
					t.Errorf("length %d: %+v", count, got)
				}
				if count == 81 && (got.Outcome != Deny || !strings.Contains(got.Reason, "example/wide: title length 81 exceeds limit 80")) {
					t.Errorf("wrong target or measurement: %+v", got)
				}
			}
		})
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
