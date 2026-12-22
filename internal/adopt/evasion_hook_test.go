package adopt

import (
	"bytes"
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

	"github.com/cordanaLLM/praetor/internal/agenthook"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// evasionCorpus is agenthook's replay corpus: the payloads praetor's own guard and the Go
// policy are held to, both directions (HISS-20).
var evasionCorpus = filepath.Join("..", "agenthook", "testdata", "pre-tool", "cases.json")

type evasionCase struct {
	Name     string          `json:"name"`
	Allow    bool            `json:"allow"`
	Operator bool            `json:"operator"`
	Payload  json.RawMessage `json:"payload"`
}

// emittedInterceptor writes the interceptor adoption renders and returns the interpreter
// and script path, or skips with the reason on a host without python3 (HISS-21).
func emittedInterceptor(t *testing.T) (string, string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not on PATH; the emitted interceptor cannot run on this leg")
	}
	script := filepath.Join(t.TempDir(), "block_evasion.py")
	mustWrite(t, script, buildBlockEvasionPY())
	return python, script
}

// evasionCommitSegmentCases preserves round-one rows and plants bounded shell spans.
func evasionCommitSegmentCases() []struct {
	name, command string
	want          int
} {
	return []struct {
		name, command string
		want          int
	}{
		{"chained tail", `git commit -m 'fix: message' && git log -1 | tail -n 1`, 0},
		{"chained tail with ref", `git commit -m 'fix: message' && git log -1 "$ref" | tail -n 1`, 0},
		{"quoted separator then flag", `git commit -m 'message && text' -n`, 2},
		{"bare short flag", `git commit -n`, 2},
		{"long flag", `git commit --no-` + `verify`, 2},
		{"am short flag", `git am -n patch`, 2},
		{"am long flag", `git am --no-` + `verify patch`, 2},
		{"unbalanced quote", `git commit -m 'unfinished`, 2},
		{"exempt span", `git commit -m 'message $name' && tail -n 1`, 0},
		{"quoted operator token", `git commit -m '&&' -n`, 2},
		{"escaped separator", `git commit -m message\&\&text -n`, 2},
		{"nested backtick quotes", "git commit -m \"`echo \"a;b\"`\" -n", 2},
		{"semicolon", `git commit -m 'fix' ; tail -n 1`, 0},
		{"or", `git commit -m 'fix' || tail -n 1`, 0},
		{"pipe", `git commit -m 'fix' | tail -n 1`, 0},
		{"background", `git commit -m 'fix' & tail -n 1`, 0},
		{"next commit", `git commit -m 'fix' && git commit -n`, 2},
		{"redirect pipe", `git commit -m x 2>&1 | tail -n 1`, 0},
		{"substitution message", `git commit -m "$(cat msg.txt)" && git log -1 | tail -n 1`, 0},
		{"redirect grep then log", `git commit -F msg.txt 2>&1 | grep -c ok; git log -1 | tail -n 1`, 0},
		{"heredoc message", "git commit -m \"$(cat <<'EOF'\nmessage ; && |\nEOF\n)\" && git log -1 | tail -n 1", 0},
		{"redirect then flag", `git commit -m x 2>&1 -n`, 2},
		{"substitution flag", `git commit "$(printf %s -n)"`, 2},
		// Message backticks remain data; positional backticks retain fallback.
		{"backtick message", "git commit -m \"`cat msg.txt`\" && tail -n 1", 0},
		{"backtick flag", "git commit \"`printf %s -n`\"", 2},
		{"nested substitution", `git commit -m "$(echo "$(cat msg.txt)")" && tail -n 1`, 0},
		{"nested substitution flag", `git commit "$(echo "$(printf %s -n)")"`, 2},
		// Outer newlines separate commands.
		{"newline", "git commit -m x\ngit log -1 | tail -n 1", 0},
		{"file redirections", `git commit -F msg.txt >>out 2>/dev/null <in && tail -n 1`, 0},
		{"descriptor input", `git commit -m x 3<&0 2>&- & tail -n 1`, 0},
		{"heredoc outer", "git commit -F - <<EOF\nmessage ' ; && |\nEOF\ntail -n 1", 0},
		{"heredoc tabs", "git commit -F - <<-EOF\n\tmessage\n\tEOF\ntail -n 1", 0},
		{"multiple heredocs", "git commit -F - <<A <<\"B\"\nfirst\nA\nsecond\nB\ntail -n 1", 0},
		{"substitution separator flag", `git commit "$(cat msg.txt; printf %s -n)"`, 2},
		{"unterminated substitution", `git commit -m "$(cat msg.txt" && tail -n 1`, 2},
		{"unterminated heredoc", "git commit -F - <<EOF\nmessage && tail -n 1", 2},
		{"state alias", `alias git=other; git commit -m x && tail -n 1`, 2},
		{"state export", `export X=1; git commit -m x && tail -n 1`, 2},
		{"state function", `function git() { other; }; git commit -m x && tail -n 1`, 2},
		// The nesting bound admits parsing; unquoted execution retains splitting.
		{"nesting at bound", "git commit -m " + strings.Repeat("$(", 16) + "cat msg.txt" + strings.Repeat(")", 16) + " && tail -1", 2},
		{"nesting past bound", "git commit -m " + strings.Repeat("$(", 17) + "cat msg.txt" + strings.Repeat(")", 17) + " && tail -n 1", 2},
		{"heredoc lines at bound", "git commit -F - <<EOF\n" + strings.Repeat("x\n", 255) + "EOF\ntail -n 1", 0},
		{"heredoc lines past bound", "git commit -F - <<EOF\n" + strings.Repeat("x\n", 256) + "EOF\ntail -n 1", 2},
	}
}

// evasionFallbackCases covers order engine-block-evasion-commit-span-20261114 round 3.
func evasionFallbackCases() []struct {
	name, command string
	want          int
} {
	return []struct {
		name, command string
		want          int
	}{
		// Order engine-block-evasion-commit-span-20261114 round 3: own syntax vetoes segmentation.
		{"own parameter", `git commit $flags -m x && tail -n 1`, 2},
		{"am parameter", `git am $flags patch && tail -n 1`, 2},
		{"own substitution", `git commit $(cat flags) -m x && tail -n 1`, 2},
		{"own escape", `git commit -m a\b && tail -n 1`, 2},
		{"own continuation", "git commit -m x\\\n && tail -n 1", 2},
		{"single quoted newline", "git commit -m 'a\nb' && tail -n 1", 2},
		{"double quoted newline", "git commit -m \"a\nb\" && tail -n 1", 2},
		{"later newline", "git commit -m x && printf \"a\nb\" | tail -n 1", 0},
		{"later escape", `git commit -m x && printf a\b | tail -n 1`, 0},
		{"later parameter", `git commit -m x && git log $flags | tail -n 1`, 0},
		{"quoted parameter", `git commit -m 'a$b' && tail -n 1`, 0},
		{"quoted escape", `git commit -m 'a\b' && tail -n 1`, 0},
		{"own input", `git commit -m a<b && tail -n 1`, 0},
		{"own output", `git commit -m a>b && tail -n 1`, 0},
		{"background log", `git commit -m x & git log -n 1`, 0},
		{"combined pipe", `git commit -m x |& head -n 3`, 0},
		{"unrelated quote", `printf 'unfinished`, 0},
		{"unrelated git quote", `git status 'unfinished`, 0},
		{"commit option quote", `git -C repo --no-pager commit -m 'unfinished`, 2},
		{"am option quote", `git -c x=y am 'unfinished`, 2},
		{"unicode commit quote", "git\u00a0commit -m 'unfinished", 2},
	}
}

// evasionRoundFourCases covers message operands, executable expansions and malformed shell input.
func evasionRoundFourCases() []struct {
	name, command string
	want          int
} {
	return []struct {
		name, command string
		want          int
	}{
		{"am bundled flag", `git am -cn patch`, 2},
		{"positional parameter", `git commit "$x" && git log -n 1`, 2},
		{"positional prefixed parameter", `git commit "-$suffix" && git log -n 1`, 2},
		{"positional substitution", `git commit "$(printf %s -n)" && git log -n 1`, 2},
		{"positional glob", `git commit * && git log -n 1`, 2},
		{"positional question glob", `git commit file? && git log -n 1`, 2},
		{"positional bracket glob", `git commit [ab] && git log -n 1`, 2},
		{"positional heredoc substitution", "git commit $(cat <<EOF\n-n\nEOF\n) && git log -n 1", 2},
		{"message heredoc flag text", "git commit -m \"$(cat <<EOF\n-n\nEOF\n)\" && git log -n 1", 0},
		{"stdin message flag text", "git commit -F - <<EOF\n-n\nEOF\ngit log -n 1", 0},
		{"stdin message parameter text", "git commit -F - <<EOF\ngit commit -n $name\nEOF\ngit log -n 1", 0},
		{"stdin message executable", "git commit -F - <<EOF\n$(git commit -n)\nEOF", 2},
		{"stdin message invalid execution", "git commit -F - <<EOF\n$(cat <<MISSING)\nEOF", 2},
		{"quoted stdin message expansion", "git commit -F - <<'EOF'\n$(printf %s -n)\nEOF\ngit log -n 1", 0},
		{"message short flag text", `git commit -m 'mention -n here'`, 0},
		{"message option operand", `git commit -m -n`, 0},
		{"message substitution flag text", `git commit -m "$(printf %s -n)" && git log -n 1`, 0},
		{"message positional flag", `git commit -m "$x" "$flags" && git log -n 1`, 2},
		{"message joined parameter", `git commit --message="$x" && git log -n 1`, 0},
		{"file parameter", `git commit -F "$x" && git log -n 1`, 0},
		{"file joined parameter", `git commit --file="$x" && git log -n 1`, 0},
		{"reuse parameter", `git commit -C "$x" && git log -n 1`, 0},
		{"reedit parameter", `git commit -c "$x" && git log -n 1`, 0},
		{"author parameter", `git commit --author "$x" && git log -n 1`, 0},
		{"date parameter", `git commit --date="$x" && git log -n 1`, 0},
		{"message inline flag text", `git commit -m'mention -n here'`, 0},
		{"message read only span", `git commit -m 'git log -n 1; done'`, 0},
		{"comment apostrophe", `git commit -m x # author's note`, 0},
		{"comment flag text", "git commit -m x # -n author's note\ngit log -n 1", 0},
		{"hash within word", `git commit path#name && git log -n 1`, 0},
		{"substitution comment", "git commit -m \"$(printf x # )\"; \"\\\n)\" -n", 2},
		{"substitution comment fallback", "git commit -m \"$(printf x # )\"; \"\\\n)\" && git log -n 1", 2},
		{"bare unmatched backtick", "git commit `unfinished", 2},
		{"quote inside substitution", `git commit -m "$(printf 'unfinished)"`, 2},
		{"heredoc without delimiter", "git commit -F - <<EOF\nmessage", 2},
		{"literal message nested commit", `git commit -m 'git commit -n'`, 0},
		{"executable nested commit", `git commit -m "$(git commit -n)"`, 2},
		{"executable nested message", `git commit -m "$(git commit -m 'mention -n here')"`, 0},
	}
}

// evasionRoundFiveCases covers process bodies, splitting operands and escaped comment boundaries.
func evasionRoundFiveCases() []struct {
	name, command string
	want          int
} {
	return []struct {
		name, command string
		want          int
	}{
		{"process input flag", `git commit <(printf %s -n)`, 2},
		{"process output flag", `git commit >(printf %s -n)`, 2},
		{"process am flag", `git am <(printf %s -n)`, 2},
		{"process file flag", `git commit -F <(printf %s -n)`, 2},
		{"process nested executable", `git commit -F <(git commit -n)`, 2},
		{"process quoted literal", `git commit -m '<(printf %s -n)'`, 0},
		{"process double quoted literal", `git commit -m ">(printf %s -n)"`, 0},
		{"splitting message execution", `git commit -m $(printf '%s %s' msg -n)`, 2},
		{"single word message execution", `git commit -m "$(printf '%s %s' msg -n)"`, 0},
		{"splitting nested execution", "git commit -m " + strings.Repeat("$(", 16) + "cat msg.txt" + strings.Repeat(")", 16) + " && tail -n 1", 2},
		{"splitting message parameter", `git commit -m $msg && git log -n 1`, 2},
		{"splitting file parameter", `git commit -F $file && git log -n 1`, 2},
		{"splitting reuse parameter", `git commit -C $msg && git log -n 1`, 2},
		{"splitting reedit parameter", `git commit -c $msg && git log -n 1`, 2},
		{"splitting author parameter", `git commit --author=$author && git log -n 1`, 2},
		{"splitting date parameter", `git commit --date $date && git log -n 1`, 2},
		{"splitting message glob", `git commit -m * && git log -n 1`, 2},
		{"splitting joined message", `git commit --message=$(printf '%s %s' msg -n)`, 2},
		{"splitting message backticks", "git commit -m `printf '%s %s' msg -n`", 2},
		{"single word reuse long", `git commit --reuse-message="$msg" && git log -n 1`, 0},
		{"single word reedit long", `git commit --reedit-message "$msg" && git log -n 1`, 0},
		{"substitution suffix hash flag", `git commit -m $(printf %s fix)#note -n`, 2},
		{"escaped space hash flag", `git commit -m fix\ #note -n`, 2},
		{"escaped tab hash flag", "git commit -m fix\\\t#note -n", 2},
		{"escaped operator hash flag", `git commit -m fix\;#note -n`, 2},
		{"unescaped space comment", `git commit -m fix #note -n`, 0},
		{"unescaped operator comment", `git commit -m fix;#note -n`, 0},
		{"even escapes comment", `git commit -m fix\\ #note -n`, 0},
		{"odd escapes hash flag", `git commit -m fix\\\ #note -n`, 2},
		{"nested escaped space hash", `git commit -m "$(printf fix\ #note -n)" -n`, 2},
	}
}

// evasionRoundSevenCases covers argument shifts after splitting expansions and quoted boundaries.
func evasionRoundSevenCases() []struct {
	name, command string
	want          int
} {
	return []struct {
		name, command string
		want          int
	}{
		{"empty substitution shifts message", `git commit -m $(printf '') -m -n`, 2},
		{"empty variable shifts message", `git commit -m $msg -m -n`, 2},
		{"empty backtick shifts message", "git commit -m `printf ''` -m -n", 2},
		{"glob shifts message", `git commit -m * -m -n`, 2},
		{"positional substitution shifts message", `git commit $(printf '') -m -n`, 2},
		{"positional variable shifts message", `git commit $msg -m -n`, 2},
		{"positional backtick shifts message", "git commit `printf ''` -m -n", 2},
		{"positional glob shifts message", `git commit * -m -n`, 2},
		{"attached substitution shifts message", `git commit --message=$(printf '') -m -n`, 2},
		{"file substitution shifts message", `git commit -F $(printf '') -m -n`, 2},
		{"am substitution retains operands", `git am $(printf '') > -n`, 2},
		{"am variable retains operands", `git am $patch > -n`, 2},
		{"am backtick retains operands", "git am `printf ''` > -n", 2},
		{"am glob retains operands", `git am * > -n`, 2},
		{"quoted empty substitution message", `git commit -m "$(printf '')" -m 'mention -n here'`, 0},
		{"quoted empty variable message", `git commit -m "$msg" -m 'mention -n here'`, 0},
		{"quoted empty backtick message", "git commit -m \"`printf ''`\" -m 'mention -n here'", 0},
		{"quoted glob message", `git commit -m "*" -m 'mention -n here'`, 0},
		{"uncertainty resets at separator", `git commit -m $msg; git commit -m 'mention -n here'`, 2},
	}
}

// evasionRoundEightCases covers runtime splitting, quoted arrays and scalar masking boundaries.
func evasionRoundEightCases() []struct {
	name, command string
	want          int
} {
	return []struct {
		name, command string
		want          int
	}{
		{"runtime splitting message parameter", `git commit -m $msg && git log -n 1`, 2},
		{"quoted positional array message", `git commit -m "$@" && git log -n 1`, 2},
		{"quoted braced positional array message", `git commit -m "${@}" && git log -n 1`, 2},
		{"quoted array message", `git commit -m "${arr[@]}" && git log -n 1`, 2},
		{"quoted prefix names message", `git commit -m "${!prefix@}" && git log -n 1`, 2},
		{"quoted array keys message", `git commit -m "${!arr[@]}" && git log -n 1`, 2},
		{"quoted array slice message", `git commit -m "${arr[@]:1}" && git log -n 1`, 2},
		{"quoted array shifts message", `git commit -m "${arr[@]}" -m -n`, 2},
		{"quoted runtime message parameter", `git commit -m "$msg" && git log -n 1`, 0},
		{"quoted positional star message", `git commit -m "$*" && git log -n 1`, 0},
		{"quoted braced positional star message", `git commit -m "${*}" && git log -n 1`, 0},
		{"quoted array star message", `git commit -m "${arr[*]}" && git log -n 1`, 0},
		{"quoted array length message", `git commit -m "${#arr[@]}" && git log -n 1`, 0},
		{"quoted prefix star message", `git commit -m "${!prefix*}" && git log -n 1`, 0},
		{"quoted substitution positional array", `git commit -m "$(printf '%s' "$@")" && git log -n 1`, 0},
		{"quoted substitution array message", `git commit -m "$(printf '%s' "${arr[@]}")" && git log -n 1`, 0},
	}
}

// evasionRoundNineCases covers splitting before a subcommand and command-word masking.
func evasionRoundNineCases() []struct {
	name, command string
	want          int
} {
	return []struct {
		name, command string
		want          int
	}{
		{"pre-subcommand positional array", `set -- . commit -n -m; git -C "$@" commit -m -n`, 2},
		{"pre-subcommand quoted array", `arr=(. commit -n -m); git -C "${arr[@]}" commit -m -n`, 2},
		{"pre-subcommand splitting scalar", `var='. commit -n -m'; git -C $var commit -m -n`, 2},
		{"command word scalar", `$HOME/bin/git commit -m 'mention -n here'`, 0},
		{"indented command word scalar", `  $HOME/bin/git commit -m 'mention -n here'`, 0},
		{"pre-subcommand quoted scalar", `git -C "$dir" commit -m 'mention -n here'`, 0},
		{"pre-subcommand uncertainty resets", `git -C $dir commit -m x; git commit -m 'mention -n here'`, 2},
	}
}

// evasionRoundTenCases removes later flags from the reviewer's runtime-only examples.
func evasionRoundTenCases() []struct {
	name, command string
	want          int
} {
	previous := evasionRoundEightCases()
	tail := " && git log -n 1"
	values := strings.Join([]string{"msg", "-n"}, " ")
	variable := "msg='" + values + "'; "
	positional := "set -- " + values + "; "
	cases := []struct {
		name, command string
		want          int
	}{
		{"runtime-only message parameter", variable + strings.TrimSuffix(previous[0].command, tail), 2},
		{"runtime-only positional array", positional + strings.TrimSuffix(previous[1].command, tail), 2},
		{"runtime-only quoted message parameter", variable + strings.TrimSuffix(previous[8].command, tail), 0},
		{"runtime-only quoted positional scalar", positional + strings.TrimSuffix(previous[9].command, tail), 0},
		{"runtime-only quoted positional message", positional + `msg="$*"; ` + strings.TrimSuffix(previous[8].command, tail), 0},
	}
	for _, tc := range previous {
		tc.name = "standalone " + tc.name
		tc.command = strings.TrimSuffix(tc.command, tail)
		cases = append(cases, tc)
	}
	for _, tc := range evasionRoundNineCases()[:3] {
		tc.name = "standalone " + tc.name
		tc.command = strings.TrimSuffix(tc.command, " -m -n")
		cases = append(cases, tc)
	}
	return append(cases, evasionRoundTenCasesControls()...)
}

// evasionRoundTenCasesControls plants literal arguments and separator-local uncertainty controls.
func evasionRoundTenCasesControls() []struct {
	name, command string
	want          int
} {
	previous := evasionRoundSevenCases()
	reset := strings.Replace(evasionRoundNineCases()[6].command, "commit -m x;", "status;", 1)
	return []struct {
		name, command string
		want          int
	}{
		{"standalone substitution", strings.TrimSuffix(previous[0].command, " -m -n"), 2},
		{"standalone glob", strings.TrimSuffix(previous[3].command, " -m -n"), 2},
		{"standalone am substitution", strings.TrimSuffix(previous[10].command, " > -n"), 2},
		{"literal commit arguments", strings.Join([]string{"git", "commit", "-m", "msg"}, " "), 0},
		{"read-only uncertainty resets", reset, 0},
	}
}

// TestEmittedEvasionCommitSegments keeps skip flags within their shell command.
func TestEmittedEvasionCommitSegments(t *testing.T) {
	python, script := emittedInterceptor(t)
	cases := append(evasionCommitSegmentCases(), evasionRedirectCases()...)
	cases = append(append(cases, evasionFallbackCases()...), evasionRoundFourCases()...)
	cases = append(cases, evasionRoundFiveCases()...)
	cases = append(cases, evasionRoundSevenCases()...)
	cases = append(cases, evasionRoundEightCases()...)
	cases = append(cases, evasionRoundNineCases()...)
	for _, tc := range append(cases, evasionRoundTenCases()...) {
		t.Run(tc.name, func(t *testing.T) {
			got, stderr := runInterceptorOutput(t, python, script, nil, nil, tc.command)
			t.Logf("emitted rc=%d want=%d", got, tc.want)
			if got != tc.want {
				t.Errorf("exit %d, want %d", got, tc.want)
			}
			if tc.want != 0 && strings.TrimSpace(stderr) != evasionSegmentRefusal(tc.name) {
				t.Errorf("refusal %q, want %q", stderr, evasionSegmentRefusal(tc.name))
			}
		})
	}
}

// splittingSegmentCase enumerates rows whose argument lists can split at runtime.
func splittingSegmentCase(name string) bool {
	name = strings.TrimPrefix(name, "standalone ")
	return slices.Contains([]string{
		"nesting at bound", "own parameter",
		"am parameter", "own substitution",
		"positional glob", "positional question glob",
		"positional bracket glob", "positional heredoc substitution",
		"process input flag", "process output flag",
		"process am flag", "process file flag",
		"process nested executable", "splitting message execution",
		"splitting nested execution", "splitting message parameter",
		"splitting file parameter", "splitting reuse parameter",
		"splitting reedit parameter", "splitting author parameter",
		"splitting date parameter", "splitting message glob",
		"splitting joined message", "splitting message backticks",
		"substitution suffix hash flag", "empty substitution shifts message",
		"empty variable shifts message", "empty backtick shifts message",
		"glob shifts message", "positional substitution shifts message",
		"positional variable shifts message", "positional backtick shifts message",
		"positional glob shifts message", "attached substitution shifts message",
		"file substitution shifts message", "am substitution retains operands",
		"am variable retains operands", "am backtick retains operands",
		"am glob retains operands", "uncertainty resets at separator",
		"runtime splitting message parameter", "quoted positional array message",
		"quoted braced positional array message", "quoted array message",
		"quoted prefix names message", "quoted array keys message",
		"quoted array slice message", "quoted array shifts message",
		"pre-subcommand positional array", "pre-subcommand quoted array",
		"pre-subcommand splitting scalar", "pre-subcommand uncertainty resets",
		"runtime-only message parameter", "runtime-only positional array",
		"substitution", "glob",
		"am substitution",
	}, name)
}

// evasionSegmentRefusal names the exact refusal required by malformed or flagged rows.
func evasionSegmentRefusal(name string) string {
	if splittingSegmentCase(name) {
		return agenthook.InvalidInputRefusal + "argument list unknown at scan time: write arguments literally or quote expansion"
	}
	errors := map[string]string{
		"unbalanced quote": "unbalanced quote", "commit option quote": "unbalanced quote",
		"am option quote": "unbalanced quote", "unicode commit quote": "unbalanced quote",
		"quote inside substitution": "unbalanced quote",
		"unbalanced double quote":   "unbalanced shell stack", "unterminated backtick": "unbalanced shell stack",
		"unterminated substitution": "unbalanced shell stack", "bare unmatched backtick": "unbalanced shell stack",
		"unterminated heredoc": "unterminated here-document", "heredoc without delimiter": "unterminated here-document",
		"stdin message invalid execution": "unterminated here-document",
		"nesting past bound":              "nesting bound exceeded: 16",
		"heredoc pending past bound":      "pending here-document bound exceeded: 16",
		"heredoc lines past bound":        "here-document body-line bound exceeded: 256",
	}
	if suffix, ok := errors[name]; ok {
		return agenthook.InvalidInputRefusal + "invalid shell command: " + suffix
	}
	rule := agenthook.BuiltinRules()[1]
	if name == "long flag" || name == "am long flag" {
		rule = agenthook.BuiltinRules()[0]
	}
	return rule.RefusalPrefix() + rule.Source
}

// evasionRedirectCases holds redirection variants that must never split their own flags.
func evasionRedirectCases() []struct {
	name, command string
	want          int
} {
	return []struct {
		name, command string
		want          int
	}{
		{"combined output", `git commit -m x &>out && tail -n 1`, 0},
		{"combined output flag", `git commit -m x &>out -n`, 2},
		{"clobber output", `git commit -m x >|out && tail -n 1`, 0},
		{"clobber output flag", `git commit -m x >|out -n`, 2},
		{"descriptor expansion", `git commit -m x >&"$fd" && tail -n 1`, 0},
		{"descriptor expansion flag", `git commit -m x >&"$fd" -n`, 2},
		{"multiline message flag", "git commit -m 'one\ntwo && three' -n", 2},
		{"unbalanced double quote", `git commit -m "unfinished`, 2},
		{"unterminated backtick", "git commit -m `cat msg.txt && tail -n 1", 2},
		{"heredoc own flag", "git commit -F - -n <<EOF\nmessage\nEOF\ntail -1", 2},
		{"single quoted substitution", `git commit -m '$(cat msg.txt)' && tail -n 1`, 0},
		{"state set", `set -a; git commit -m x && tail -n 1`, 2},
		{"heredoc queued chain", "git commit -F - <<EOF && tail -n 1\nmessage\nEOF", 0},
		{"heredoc queued flag", "git commit -F - <<EOF -n && tail -1\nmessage\nEOF", 2},
		{"heredoc queued pipeline", "git commit -F - <<EOF | tail -n 1\nmessage\nEOF", 0},
		{"heredoc nested context", "git commit -F - <<OUT -m \"$(cat <<IN\ninside\nIN\n)\" && tail -n 1\noutside\nOUT", 0},
		{"heredoc pending at bound", "git commit -F -" + strings.Repeat(" <<EOF", 16) + "\n" + strings.Repeat("EOF\n", 16) + "tail -n 1", 0},
		{"heredoc pending past bound", "git commit -F -" + strings.Repeat(" <<EOF", 17) + "\n" + strings.Repeat("EOF\n", 17) + "tail -n 1", 2},
		// Parameter expansions within message data preserve segmentation.
		{"substitution braces", `git commit -m "$(echo ${msg})" && tail -n 1`, 0},
	}
}

type evasionMutant struct {
	name, before, after, command string
	want                         int
}

// evasionSegmentMutants builds independent regressions of the retained parsing defences.
func evasionSegmentMutants() []evasionMutant {
	return []evasionMutant{
		{
			"old span", "for segment in segments:", "for segment in [(text, bool(re.search(READ_ONLY_VETO, text)))]:",
			`git commit -m 'fix' && git log -1 "$ref" | tail -n 1`, 2,
		},
		{
			"exempt unsplit", "segments, READ_ONLY_EXEMPT_1,", "segments, None,",
			`git commit -m 'message $name' && tail -n 1`, 2,
		},
		{
			"redirection veto", "    if not commit_command(command, short_pattern):",
			"    if re.search(r\"[<>]\", command):\n        return [(command, True)], []\n    if not commit_command(command, short_pattern):",
			`git commit -m x 2>&1 | tail -n 1`, 2,
		},
		{
			"positional expansion", "self.uncertain |= self.word_expansion", "self.uncertain |= False",
			`git commit "$x" && git log -n 1`, 0,
		},
		{
			"process execution", "if self.command.startswith((\"<(\", \">(\"), self.position):", "if False:",
			`git commit <(printf %s -n)`, 0,
		},
		{
			"runtime-only message parameter", "if self.git_command and self.arguments_uncertain and not self.stack:",
			"if False:", evasionRoundTenCases()[0].command, 0,
		},
		{
			"runtime-only positional array", "if self.git_command and self.arguments_uncertain and not self.stack:",
			"if False:", evasionRoundTenCases()[1].command, 0,
		},
		{
			"argument uncertainty", "self.arguments_uncertain |= self.command_word_seen and self.word_splitting",
			"self.arguments_uncertain |= False", `git commit -m $(printf '') -m -n`, 0,
		},
		{
			"pre-subcommand uncertainty", "self.arguments_uncertain |= self.command_word_seen and self.word_splitting",
			"self.arguments_uncertain |= bool(self.git_command) and self.word_splitting",
			evasionRoundNineCases()[0].command, 0,
		},
		{
			"escaped boundary", "if not self.word_boundary():",
			"if self.position > 0 and self.command[self.position - 1] not in \" \\t\\n;|&(\":",
			`git commit -m fix\ #note -n`, 0,
		},
	}
}

// TestEmittedEvasionSegmentMutants proves both whole-command matching paths regress.
func TestEmittedEvasionSegmentMutants(t *testing.T) {
	runEvasionMutants(t, evasionSegmentMutants())
}

// TestEmittedShellMutants proves each shell regression independently changes the verdict.
func TestEmittedShellMutants(t *testing.T) {
	runEvasionMutants(t, []evasionMutant{
		{"drop_fish_table", `"fish": FISH_SPEC`, `"fish": BASH_SPEC`, "fish -p x -c 'sudo id'", 0},
		{"widen_suffix", "if shell:", "if prog.endswith(\"sh\"):\n            shell = BASH_SPEC", "./x.sh", 2},
		{"redirect_on_command", `if mode == "s" or idx == len(args):`,
			`if mode == "s" or idx == len(args) or kind != STDIN_NONE:`, "bash -c 'make' 2>&1", 2},
	})
}

// runEvasionMutants compares each altered rendering to the unmodified interceptor.
func runEvasionMutants(t *testing.T, cases []evasionMutant) {
	t.Helper()
	python, fixed := emittedInterceptor(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rendered := buildBlockEvasionPY()
			mutant := strings.Replace(rendered, tc.before, tc.after, 1)
			if mutant == rendered {
				t.Fatal("mutation did not change the rendering")
			}
			script := filepath.Join(t.TempDir(), "mutant_block_evasion.py")
			mustWrite(t, script, mutant)
			code := runInterceptor(t, python, script, nil, nil, tc.command)
			fixedCode := runInterceptor(t, python, fixed, nil, nil, tc.command)
			t.Logf("mutant hook rc=%d; fixed hook rc=%d", code, fixedCode)
			if code != tc.want {
				t.Errorf("mutant exit %d, want %d", code, tc.want)
			}
			if fixedCode != 2-tc.want {
				t.Errorf("fixed exit %d, want %d", fixedCode, 2-tc.want)
			}
		})
	}
}

// TestEmittedEvasionRefusalMutant rejects an unrelated refusal with the correct exit status.
func TestEmittedEvasionRefusalMutant(t *testing.T) {
	python, fixed := emittedInterceptor(t)
	rendered := buildBlockEvasionPY()
	mutant := strings.Replace(rendered, `raise Blocked(reason.decode(errors="ignore"))`,
		`raise Blocked(INVALID_INPUT_REFUSAL + "unrelated refusal")`, 1)
	if mutant == rendered {
		t.Fatal("refusal mutation did not change the rendering")
	}
	script := filepath.Join(t.TempDir(), "mutant_block_evasion.py")
	mustWrite(t, script, mutant)
	const command = "git commit -n"
	code, stderr := runInterceptorOutput(t, python, script, nil, nil, command)
	fixedCode, fixedStderr := runInterceptorOutput(t, python, fixed, nil, nil, command)
	want := evasionSegmentRefusal("bare short flag")
	if code != 2 || fixedCode != 2 || strings.TrimSpace(fixedStderr) != want {
		t.Fatalf("mutant rc=%d fixed rc=%d fixed refusal=%q", code, fixedCode, fixedStderr)
	}
	if strings.TrimSpace(stderr) == want {
		t.Fatalf("unrelated refusal passed exact comparison: %q", stderr)
	}
}

// TestEmittedEvasionQueueBoundMutant proves over-budget executable work fails closed.
func TestEmittedEvasionQueueBoundMutant(t *testing.T) {
	python, _ := emittedInterceptor(t)
	const bound = "        if len(queue) > len(command) + 1:\n" +
		"            raise ValueError(\n" +
		"                f\"invalid shell command: executable span bound exceeded: {len(command) + 1}\"\n" +
		"            )\n"
	rendered := strings.Replace(buildBlockEvasionPY(), "queue.extend(nested)",
		"queue.extend([queue[0]] * (len(command) + 1))", 1)
	mutant := strings.Replace(rendered, bound, "", 1)
	if mutant == rendered {
		t.Fatal("queue-bound mutation did not change the rendering")
	}
	const command = "git commit -m x"
	for _, tc := range []struct {
		name, source string
		want         int
	}{
		{"bounded", rendered, 2}, {"unbounded", mutant, 0},
	} {
		script := filepath.Join(t.TempDir(), tc.name+".py")
		mustWrite(t, script, tc.source)
		code, stderr := runInterceptorOutput(t, python, script, nil, nil, command)
		if code != tc.want {
			t.Errorf("%s rc=%d, want %d: %s", tc.name, code, tc.want, stderr)
		}
		if tc.want == 2 && !strings.Contains(stderr, "executable span bound exceeded") {
			t.Errorf("unrelated bound refusal: %s", stderr)
		}
	}
}

// TestEmittedEvasionGuardSegments regenerates shared segmentation without replacing admission.
func TestEmittedEvasionGuardSegments(t *testing.T) {
	path := filepath.Join("..", "..", filepath.FromSlash(evasionHookFile))
	guard := mustRead(t, path)
	guard = strings.ReplaceAll(guard, "\r\n", "\n")
	conflict := `CONFLICT_SIDE_PATTERN = r"` + agenthook.ConflictSideSource + `"`
	if os.Getenv(updateEmittedFixturesEnv) == "1" {
		declaration := regexp.MustCompile(`(?m)^CONFLICT_SIDE_PATTERN = r".*"$`)
		guard = declaration.ReplaceAllLiteralString(guard, conflict)
		rules := agenthook.BuiltinRules()
		privilege := rules[len(rules)-2].Source
		last := regexp.MustCompile(`(?m)^    CONFLICT_SIDE_PATTERN,\n    r".*",$`)
		guard = last.ReplaceAllLiteralString(guard, "    CONFLICT_SIDE_PATTERN,\n    r\""+privilege+"\",")
		guard = strings.Replace(guard, "import shlex\n", "", 1)
		marker := "# Every match of these command rules"
		guard = removeGuardSegments(t, guard, marker)
		guard = strings.Replace(guard, marker, evasionCommandSegments+marker, 1)
		if !strings.Contains(guard, "    raw_command = command_str\n") {
			guard = strings.Replace(guard, "    command_str = join_line_continuations(command_str)",
				"    raw_command = command_str\n    command_str = join_line_continuations(command_str)", 1)
		}
		guard = strings.Replace(guard, "segments = command_segments(command_str)",
			"segments = command_segments(raw_command, READ_ONLY_EXEMPT_PATTERNS[0])", 1)
		if !strings.Contains(guard, "segments = command_segments(raw_command, READ_ONLY_EXEMPT_PATTERNS[0])") {
			guard = strings.Replace(guard, "    judged = without_read_only_words(command_str)",
				"    try:\n        segments = command_segments(raw_command, READ_ONLY_EXEMPT_PATTERNS[0])\n"+
					"    except ValueError as error:\n        sys.stderr.write(str(error) + \"\\n\")\n        return False\n"+
					"    judged = without_read_only_words(command_str)", 1)
		}
		guard = strings.Replace(guard, "        if search(pattern, text):\n            reason = (",
			"        if search_command(pattern, text, segments, READ_ONLY_EXEMPT_PATTERNS[0]):\n            reason = (", 1)
		guard = strings.Replace(guard, "sys.stderr.write(str(error) + \"\\n\")",
			"sys.stderr.write(\""+agenthook.InvalidInputRefusal+"\" + str(error) + \"\\n\")", 1)
		mustWrite(t, path, guard)
		current := mustRead(t, filepath.Join(priorEvasionFixtures, currentEvasionFixture))
		if !strings.Contains(current, "def command_segments(") {
			mustWrite(t, filepath.Join(priorEvasionFixtures, "before-command-segments.block_evasion.py"), current)
		}
	}
	if !strings.Contains(guard, conflict) || !strings.Contains(guard, evasionCommandSegments) ||
		!strings.Contains(guard, "pattern, text, segments, READ_ONLY_EXEMPT_PATTERNS[0], cwd=cwd") {
		t.Fatal("engine guard segmentation differs; regenerate with PRAETOR_UPDATE_EMITTED_FIXTURES=1")
	}
}

// removeGuardSegments removes the previous shared parser before regeneration.
func removeGuardSegments(t *testing.T, guard, marker string) string {
	t.Helper()
	start := strings.Index(guard, "def commit_command(")
	if start < 0 {
		start = strings.Index(guard, "def command_segments(")
	}
	if start < 0 {
		return guard
	}
	end := strings.Index(guard[start:], marker)
	if end < 0 {
		t.Fatal("engine guard segment boundary missing")
	}
	return guard[:start] + guard[start+end:]
}

// interceptorModule is what the emitted script declares at module level, as Python reads it
// back from the adjacent literals the layout splits long values into: RULES as (pattern,
// refusal) pairs and the read-only exemption.
type interceptorModule struct {
	Rules      [][2]string         `json:"RULES"`
	Prefilters map[string][]string `json:"RULE_PREFILTERS"`
	Exempt     []string            `json:"READ_ONLY_EXEMPT"`
	Words      string              `json:"READ_ONLY_WORDS"`
	Veto       string              `json:"READ_ONLY_VETO"`
}

// loadInterceptorModule loads the emitted script as a module, without running main.
func loadInterceptorModule(t *testing.T, python, script string) interceptorModule {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), interceptorWallClock)
	defer cancel()
	const program = "import json, runpy, sys; module = runpy.run_path(sys.argv[1]); " +
		`module.setdefault("RULE_PREFILTERS", {}); ` +
		"print(json.dumps({name: module[name] for name in sys.argv[2:]}))"
	names := []string{"RULES", "READ_ONLY_EXEMPT", "READ_ONLY_WORDS", "READ_ONLY_VETO", "RULE_PREFILTERS"}
	args := append([]string{"-B", "-c", program, script}, names...)
	res, err := util.RunCommandBytes(ctx, "", python, util.MaxCommandOutputBytes, args...)
	if err != nil {
		t.Fatalf("load the emitted script as a module: %v", err)
	}
	var module interceptorModule
	if err := json.Unmarshal(res.Stdout, &module); err != nil {
		t.Fatalf("decode the emitted script's module values: %v", err)
	}
	return module
}

// interceptorRules returns the RULES of the emitted script (loadInterceptorModule).
func interceptorRules(t *testing.T, python, script string) [][2]string {
	t.Helper()
	return loadInterceptorModule(t, python, script).Rules
}

// Pin the current prefilters and compare the two historical renderings
// immediately before and after the first privilege prefilter.
func TestEmittedInterceptorPrefiltersMatchTheGoPolicy(t *testing.T) {
	python, script := emittedInterceptor(t)
	want := map[string][]string{}
	for _, rule := range agenthook.BuiltinRules() {
		if len(rule.RequiredAny) > 0 {
			want[rule.Source] = rule.RequiredAny
		}
	}
	current := loadInterceptorModule(t, python, script)
	fixtures := readFixtureDir(t, priorEvasionFixtures)
	prefiltered := renderedModule(t, python, string(fixtures["privilege-prefilter.block_evasion.py"]))
	unfiltered := renderedModule(t, python, string(fixtures["unfiltered-privilege.block_evasion.py"]))
	if !reflect.DeepEqual(prefiltered.Rules, unfiltered.Rules) {
		t.Fatal("prefilter changed the rule text or refusals")
	}
	// Both launcher patterns changed. Keep historical refusals and all other
	// rules pinned, checking the two new sources against the Go policy.
	rules := agenthook.BuiltinRules()
	expected := slices.Insert(slices.Clone(unfiltered.Rules), 14, [2]string{agenthook.ConflictSideSource, unfiltered.Rules[14][1]})
	expected[15][0] = rules[15].Source
	if !reflect.DeepEqual(current.Rules, expected) {
		t.Fatal("rendered command rules or refusals differ from the policy")
	}
	if !reflect.DeepEqual(current.Prefilters, want) || len(current.Prefilters) == 0 {
		t.Errorf("prefilters %v, want %v", current.Prefilters, want)
	}
}

// wrappedListItems returns the lines of the named list in a rendered interceptor that are not
// one bare name and a comma. A pattern too long for one line is laid out as adjacent literals,
// and inside a list that reads as two items with the comma between them forgotten: CodeQL
// reports it in every adopter (py/implicit-string-concatenation-in-list, #1219).
func wrappedListItems(t *testing.T, rendering, list string) []string {
	t.Helper()
	_, rest, found := strings.Cut(rendering, "\n"+list+" = [\n")
	body, _, closed := strings.Cut(rest, "]\n")
	if !found || !closed || body == "" {
		t.Fatalf("the rendering has no %s list", list)
	}
	var wrapped []string
	for _, line := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
		if !bareNameItem.MatchString(line) {
			wrapped = append(wrapped, line)
		}
	}
	return wrapped
}

// bareNameItem matches one list item that is a module-level name alone.
var bareNameItem = regexp.MustCompile(`^    [A-Z][A-Z0-9_]*,$`)

// TestEmittedInterceptorCarriesTheReadOnlyExemption holds the read-only exemption the
// interceptor declares to the engine's, as Python reads it: the exempt rule sources in order,
// the read-only command pattern and the veto. Positive: every pattern text is the engine's, so
// naming the exempt patterns outside the list changed no pattern. Boundary: the list itself
// holds names alone. Negative: the same check finds the wrapped pattern in the rendering
// before #1219, so it can fail.
func TestEmittedInterceptorCarriesTheReadOnlyExemption(t *testing.T) {
	python, script := emittedInterceptor(t)
	module := loadInterceptorModule(t, python, script)
	var exempt []string
	for _, rule := range agenthook.BuiltinRules() {
		if rule.ReadOnlyExempt {
			exempt = append(exempt, rule.Source)
		}
	}
	if len(exempt) == 0 || !slices.Equal(module.Exempt, exempt) {
		t.Errorf("READ_ONLY_EXEMPT is %q, the engine's exempt rules are %q", module.Exempt, exempt)
	}
	if module.Words != agenthook.ReadOnlyWords || module.Veto != agenthook.ReadOnlyVeto {
		t.Errorf("READ_ONLY_WORDS %q and READ_ONLY_VETO %q are not the engine's", module.Words, module.Veto)
	}
	if wrapped := wrappedListItems(t, buildBlockEvasionPY(), "READ_ONLY_EXEMPT"); len(wrapped) != 0 {
		t.Errorf("READ_ONLY_EXEMPT holds items that are not one name: %q", wrapped)
	}
	previous := string(readFixtureDir(t, priorEvasionFixtures)[wrappedExemptFixture])
	if wrapped := wrappedListItems(t, previous, "READ_ONLY_EXEMPT"); len(wrapped) == 0 {
		t.Errorf("the check found no wrapped pattern in %s, which holds one", wrappedExemptFixture)
	}
}

// wrappedExemptFixture and namedExemptFixture are the renderings on either side of #1219: the
// last one that wrapped an exempt pattern inside the list and anchored the veto with a caret,
// and the first one that names each exempt pattern and anchors with \A.
const (
	wrappedExemptFixture = "first-word-anchor.block_evasion.py"
	namedExemptFixture   = "scanner-clean.block_evasion.py"
)

// renderedModule loads the text of one interceptor rendering as a module.
func renderedModule(t *testing.T, python, text string) interceptorModule {
	t.Helper()
	script := filepath.Join(t.TempDir(), "block_evasion.py")
	mustWrite(t, script, text)
	return loadInterceptorModule(t, python, script)
}

// TestScannerCleanRenderingKeptThePolicy compares the renderings on either side of #1219, both
// kept as earlier texts, as Python reads them. Positive: the rules, the exempt patterns and
// the read-only command pattern are the same texts. Boundary: the veto differs in its start
// anchor and in nothing else. Negative: one character less in an exempt pattern is a
// difference, so the comparison can fail.
func TestScannerCleanRenderingKeptThePolicy(t *testing.T) {
	python, _ := emittedInterceptor(t)
	fixtures := readFixtureDir(t, priorEvasionFixtures)
	before := renderedModule(t, python, string(fixtures[wrappedExemptFixture]))
	after := renderedModule(t, python, string(fixtures[namedExemptFixture]))
	if len(before.Exempt) == 0 || !slices.Equal(before.Exempt, after.Exempt) {
		t.Errorf("an exempt pattern changed:\nbefore %q\nafter  %q", before.Exempt, after.Exempt)
	}
	if !reflect.DeepEqual(before.Rules, after.Rules) || before.Words != after.Words {
		t.Errorf("the rules or the read-only command pattern changed between %s and %s", wrappedExemptFixture, namedExemptFixture)
	}
	if anchored := strings.Replace(before.Veto, "(?:^|", `(?:\A|`, 1); anchored == before.Veto || anchored != after.Veto {
		t.Errorf("the veto changed beyond its start anchor:\nbefore %q\nafter  %q", before.Veto, after.Veto)
	}
	const exempt = `READ_ONLY_EXEMPT_2 = r"SKIP=.*git"`
	shortened := strings.Replace(string(fixtures[namedExemptFixture]), exempt, strings.TrimSuffix(exempt, `t"`)+`"`, 1)
	if planted := renderedModule(t, python, shortened); slices.Equal(before.Exempt, planted.Exempt) {
		t.Errorf("a shortened exempt pattern passed the comparison: %q", planted.Exempt)
	}
}

// runInterceptor feeds stdin (and optional argv) to the emitted script under a clean
// environment plus extra, and returns its exit code.
func runInterceptor(t *testing.T, python, script string, stdin []byte, extra []string, args ...string) int {
	t.Helper()
	code, _ := runInterceptorOutput(t, python, script, stdin, extra, args...)
	return code
}

// interceptorWallClock is the ceiling on one interceptor run, a hook timeout's worth of
// wall-clock time. The scan-bound test bounds the matcher's work instead (scanPassBudget).
const interceptorWallClock = 30 * time.Second

// runInterceptorOutput runs the emitted interceptor and returns its exit code and its stderr
// as LF text.
func runInterceptorOutput(t *testing.T, python, script string, stdin []byte, extra []string, args ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), interceptorWallClock)
	defer cancel()
	envCtx, err := util.WithCommandEnvironment(ctx, append([]string{"PATH=" + os.Getenv("PATH"), "SYSTEMROOT=" + os.Getenv("SYSTEMROOT")}, extra...))
	if err != nil {
		t.Fatalf("environment: %v", err)
	}
	stdinCtx, err := util.WithCommandStdin(envCtx, stdin)
	if err != nil {
		t.Fatalf("stdin: %v", err)
	}
	cmdArgs := append([]string{"-B", script}, args...)
	res, err := util.RunCommandBytes(stdinCtx, "", python, util.MaxCommandOutputBytes, cmdArgs...)
	stderr := res.Stderr
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if strings.Contains(string(stderr), "Traceback") {
			t.Errorf("interceptor crashed instead of refusing: %s", string(stderr))
		}
		return exitErr.ExitCode(), interceptorStderr(t, stderr)
	}
	if err != nil {
		t.Fatalf("run interceptor: %v", err)
	}
	return 0, interceptorStderr(t, stderr)
}

// interceptorStderr reads the interceptor's stderr as text (testsupport.PythonText): CPython
// writes it with CRLF line endings on Windows, and the engine's refusals end in LF.
func interceptorStderr(t *testing.T, stderr []byte) string {
	t.Helper()
	text, err := testsupport.PythonText(stderr)
	if err != nil {
		t.Errorf("interceptor stderr %q: %v", stderr, err)
		return string(stderr)
	}
	return string(text)
}

// TestEmittedInterceptorReplaysTheEngineCorpus pins BUG-807 and BUG-808: the emitted script
// carries the engine's rules, so it allows and denies what the engine does, and it refuses
// every malformed shape with the blocking exit 2. Operator rules are repository data and
// are not shipped, so an operator-only case is allowed here.
func TestEmittedInterceptorReplaysTheEngineCorpus(t *testing.T) {
	python, script := emittedInterceptor(t)
	data, err := os.ReadFile(evasionCorpus)
	if err != nil {
		t.Fatal(err)
	}
	var cases []evasionCase
	if err := json.Unmarshal(data, &cases); err != nil || len(cases) < 60 {
		t.Fatalf("corpus unreadable or shrunk: %d cases, %v", len(cases), err)
	}
	for _, tc := range cases {
		want := 2
		if tc.Allow || tc.Operator {
			want = 0
		}
		if got := runInterceptor(t, python, script, tc.Payload, nil); got != want {
			t.Errorf("%s: exit %d, want %d", tc.Name, got, want)
		}
	}
}

// TestEmittedInterceptorRefusesUnreadableInput covers the byte-level shapes JSON cannot
// express: each used to be allowed or to crash with the non-blocking exit 1.
func TestEmittedInterceptorRefusesUnreadableInput(t *testing.T) {
	python, script := emittedInterceptor(t)
	valid := []byte(`{"tool_input":{"command":"git status"}}`)
	boundary := append(bytes.Clone(valid), bytes.Repeat([]byte(" "), agenthook.MaxInputBytes-len(valid))...)
	for name, tc := range map[string]struct {
		stdin []byte
		want  int
	}{
		"empty stdin":                {nil, 2},
		"raw text":                   {[]byte("git status"), 2},
		"JSON array":                 {[]byte(`[{"tool_input":{"command":"git status"}}]`), 2},
		"cursor shape":               {[]byte(`{"command":"git status","cwd":"/w"}`), 2},
		"invalid UTF-8":              {[]byte{0xff}, 2},
		"deeply nested":              {append(bytes.Repeat([]byte("["), 5000), bytes.Repeat([]byte("]"), 5000)...), 2},
		"exactly one mebibyte":       {boundary, 0},
		"one mebibyte plus one":      {append(bytes.Clone(boundary), ' '), 2},
		"denial with trailing space": {append([]byte(`{"tool_input":{"command":"lefthook uninstall"}}`), bytes.Repeat([]byte(" "), 16)...), 2},
	} {
		if got := runInterceptor(t, python, script, tc.stdin, nil); got != tc.want {
			t.Errorf("%s: exit %d, want %d", name, got, tc.want)
		}
	}
}

// TestEmittedInterceptorEnvironmentAndArguments covers the environment check, rendered from
// agenthook's lists, and the argv entry point.
func TestEmittedInterceptorEnvironmentAndArguments(t *testing.T) {
	python, script := emittedInterceptor(t)
	benign := []byte(`{"tool_input":{"command":"go test ./..."}}`)
	for variable, want := range map[string]int{
		"LEFTHOOK=0": 2, "LEFTHOOK=false": 2, "LEFTHOOK=1": 0, "LEFTHOOK=False": 0,
		"LEFTHOOK_EXCLUDE=lint": 2, "LEFTHOOK_SKIP=pre-push": 2, "LEFTHOOK_VERBOSE=1": 0,
	} {
		if got := runInterceptor(t, python, script, benign, []string{variable}); got != want {
			t.Errorf("%s: exit %d, want %d", variable, got, want)
		}
	}
	if got := runInterceptor(t, python, script, nil, nil, "rm", "-rf", ".git/hooks"); got != 2 {
		t.Errorf("argv denial: exit %d", got)
	}
	if got := runInterceptor(t, python, script, nil, nil, "git", "status"); got != 0 {
		t.Errorf("argv allow: exit %d", got)
	}
}

// TestBuildBlockEvasionPY_NoOperatorData asserts the rendered script carries every built-in
// rule and no organisation-folder alternation (ADR-0011: operator data is configured, never
// shipped as engine rules). praetor's own guard names none either
// (TestPythonGuardCarriesTheBuiltinDevRootRule in internal/agenthook).
func TestBuildBlockEvasionPY_NoOperatorData(t *testing.T) {
	python, path := emittedInterceptor(t)
	rules := interceptorRules(t, python, path)
	builtins := agenthook.BuiltinRules()
	if len(rules) != len(builtins) {
		t.Fatalf("rendered script carries %d rules, the engine %d", len(rules), len(builtins))
	}
	for i, rule := range builtins {
		if rules[i][0] != rule.Source || !strings.HasPrefix(rules[i][1], "[BLOCKED BY "+rule.Invariant+"] ") {
			t.Errorf("rule %d: rendered %q, engine %q (%s)", i, rules[i], rule.Source, rule.Invariant)
		}
	}
	script := buildBlockEvasionPY()
	for _, operator := range []string{"TOPOLOGY_PATTERNS", "/dev/("} {
		if strings.Contains(script, operator) {
			t.Errorf("rendered script ships operator data %q", operator)
		}
	}
	if strings.Contains(script, "{{") {
		t.Error("rendered script has an unfilled placeholder")
	}
}

// scanPassBudget bounds the work the emitted interceptor's matcher may spend on one command
// inside the scan bounds, in passes. One pass is what the matcher spends on a benign command
// at the bound (benignBoundCommand), every rule reading it once. Both are measured in the same
// run on the same interpreter (scanCostProbe), so the budget means the same work on every
// runner; a fixed CPU-time budget of 3 s failed on a hosted runner about 3.3 times slower than
// a workstation (#829). The costliest shapes here, the find lines and `$` runs before a brace
// after `git am`, cost about 10 passes; a rule that backtracks superlinearly through the bound
// costs hundreds (TestScanPassBudgetRefusesPlantedSuperlinearMatchers).
const scanPassBudget = 50

// scanCostProbe measures the emitted interceptor's matcher in its own process. It loads the
// script as a module, so main does not run, and times check_command with CPU time: the pass
// on the reference command in at least three batches of at least 0.2 s each (or runs where
// the probe allows), keeping the cheapest; then each command `runs` times, keeping the least
// time with the verdict (2 for a refusal). The least reading is the one Python's timeit
// documentation recommends: higher readings come from interference, not from the code.
const scanCostProbe = `import json, runpy, sys, time

module = runpy.run_path(sys.argv[1])
check, blocked = module["check_command"], module["Blocked"]
request = json.loads(sys.stdin.buffer.read().decode("utf-8"))


def timed(command):
    start = time.process_time()
    try:
        check(command)
    except blocked:
        return time.process_time() - start, 2
    return time.process_time() - start, 0


def one_pass(command, runs=3):
    best = None
    for _ in range(runs):
        start, count = time.process_time(), 0
        while count < 100000:
            timed(command)
            count += 1
            spent = time.process_time() - start
            if spent >= 0.2:
                break
        best = spent / count if best is None else min(best, spent / count)
    return best


def least(command, runs):
    readings = [timed(command) for _ in range(runs)]
    return [min(reading[0] for reading in readings), readings[0][1]]


costs = [least(command, request["runs"]) for command in request["commands"]]
print(json.dumps({"pass": one_pass(request["reference"], max(3, request["runs"])), "costs": costs}))
`

// scanCosts is what scanCostProbe reports: the CPU seconds of one pass and, per command, the
// least CPU seconds over its runs and its verdict.
type scanCosts struct {
	Pass  float64      `json:"pass"`
	Costs [][2]float64 `json:"costs"`
}

// passes is the cost of command index in passes.
func (c scanCosts) passes(index int) float64 { return c.Costs[index][0] / c.Pass }

// measureScanCosts runs scanCostProbe against script for the commands, each timed runs times.
func measureScanCosts(t *testing.T, python, script string, commands []string, runs int) scanCosts {
	t.Helper()
	input, err := json.Marshal(map[string]any{"reference": benignBoundCommand(), "commands": commands, "runs": runs})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*interceptorWallClock)
	defer cancel()
	stdinCtx, err := util.WithCommandStdin(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	res, err := util.RunCommandBytes(stdinCtx, "", python, util.MaxCommandOutputBytes, "-B", "-c", scanCostProbe, script)
	if err != nil {
		t.Fatalf("measure the interceptor's scan costs: %v", err)
	}
	var costs scanCosts
	if err := json.Unmarshal(res.Stdout, &costs); err != nil || costs.Pass <= 0 || len(costs.Costs) != len(commands) {
		t.Fatalf("scan cost probe output %q: %v", string(res.Stdout), err)
	}
	return costs
}

// scanShape is one command the scan-bound tests send and the verdict the interceptor owes it.
type scanShape struct {
	name    string
	command string
	want    int
}

// scanBudgetFindings returns one line per shape whose verdict differs from its want or whose
// cost exceeds scanPassBudget passes.
func scanBudgetFindings(shapes []scanShape, costs scanCosts) []string {
	var findings []string
	for index, shape := range shapes {
		if verdict := int(costs.Costs[index][1]); verdict != shape.want {
			findings = append(findings, fmt.Sprintf("%s: verdict %d, want %d", shape.name, verdict, shape.want))
		}
		if passes := costs.passes(index); passes > scanPassBudget {
			findings = append(findings, fmt.Sprintf("%s: %.1f passes (%.3f s of CPU time, one pass %.4f s), over the budget of %d",
				shape.name, passes, costs.Costs[index][0], costs.Pass, scanPassBudget))
		}
	}
	return findings
}

// boundLine is prefix followed by unit repeated, cut to width characters.
func boundLine(prefix, unit string, width int) string {
	return (prefix + strings.Repeat(unit, width/len(unit)+1))[:width]
}

// boundLines fills the scan bound with lines of unit repeated, each one character short of
// agenthook.MaxScanLineChars so the line break fits.
func boundLines(unit string) string {
	return boundLinesWithFrame("", unit, "")
}

// boundLinesWithFrame fills the scan bound with framed lines, including their closing suffix.
func boundLinesWithFrame(prefix, unit, suffix string) string {
	line := boundLine(prefix, unit, agenthook.MaxScanLineChars-1-len(suffix)) + suffix + "\n"
	return strings.Repeat(line, agenthook.MaxScanChars/agenthook.MaxScanLineChars)
}

// benignBoundCommand fills the scan bound with lines of x: every rule reads it once and none
// matches. Its cost is the pass scanPassBudget counts in.
func benignBoundCommand() string { return boundLines("x") }

// scanBoundShapes are the commands TestEmittedInterceptorScanBounds sends: the line and command
// bounds, exactly at and one over, and the costliest shapes measured against the rules, each
// filling the bound. Those are the find line and lines of `sed -i `, which cost cubic time
// before the two rules started at the first command word of a line, and `$` runs before a
// brace inside an open double quote after `git am` and after SKIP= (the costliest shapes the
// reviews of an earlier quote-aware scan measured). Git am dollar runs remain literal printf
// data, so argument uncertainty cannot short-circuit the matcher workload. A line break turns
// the read-only exemption off for the skip-variable rule (agenthook.ReadOnlyVeto). The short-flag rule now scans each
// outer command independently, including across newlines. Single-line shapes at the line
// bound include read-only command words, separators back to back, a
// separator before blanks, a Git name before blanks.
//
// Git global options repeated to the line bound (` -git`, ` --a=git`, ` -C /git`) put a git
// word inside every option of a chain. The commit rule restarted at each one and read the rest
// of the chain again, quadratic in the line, about 300 passes; no anchor keeps that rule's
// language, so the interceptor's search walks each option run once instead (#1283).
func scanBoundShapes() []scanShape {
	width := agenthook.MaxScanLineChars
	blanks := strings.Repeat(" \t", width)
	full := benignBoundCommand()
	return []scanShape{
		{"pathological find line", strings.Repeat("find .git/hooks ", 1024), 2},
		{"line at the bound", strings.Repeat("x", width), 0},
		{"line over the bound", strings.Repeat("x", width+1), 2},
		{"command at the bound", full, 0},
		{"command over the bound", full + "x", 2},
		{"find lines", boundLines("find .git/hooks "), 0},
		{"in-place edit lines", boundLines("sed -i "), 0},
		{"git option chains", boundLines(" -git"), 0},
		{"git option values naming git", boundLines(" --a=git"), 0},
		{"git directory options naming git", boundLines(" -C /git"), 0},
		{"am before odd dollar runs", boundLinesWithFrame(`printf '%s' '`, `git am "$$$$$$$$$${`, `'`), 0},
		{"am before even dollar run", boundLinesWithFrame(`printf '%s' '`, `git am "$$$${`, `'`), 0},
		{"skip variable dollar runs", boundLines(`SKIP="$$$$$${`), 0},
		{"read-only words to the end", boundLine("git commit -m x; git log", " -n", width), 0},
		{"read-only words on lines", boundLines("git commit -m x; git log -n 5 "), 0},
		{"separators back to back", boundLine("", "git commit -m x || ", width), 0},
		{"separator before blanks", boundLine("git commit -m x;", blanks, width-1) + "x", 0},
		{"read-only name after blanks", boundLine("git commit -m x;git", blanks, width-1) + "x", 0},
	}
}

// TestEmittedInterceptorScanBounds pins the scan bounds of the emitted script. Python's re
// backtracks: one 16 KiB find..hooks line held the find rule for 16 s, past a harness's hook
// timeout, and a harness that lets a timed-out hook through turns the stall into an evasion.
// A command over agenthook's bounds is refused at once, and each scanBoundShapes command gets
// its verdict, end to end through stdin and in the matcher's own process, within
// scanPassBudget passes. The bound counts work, not seconds, so a slower or loaded runner does
// not fail it; the wall-clock ceilings are the runs' contexts.
func TestEmittedInterceptorScanBounds(t *testing.T) {
	python, script := emittedInterceptor(t)
	shapes := scanBoundShapes()
	commands := make([]string, 0, len(shapes))
	for _, shape := range shapes {
		payload, err := json.Marshal(map[string]any{"tool_input": map[string]string{"command": shape.command}})
		if err != nil {
			t.Fatal(err)
		}
		if got := runInterceptor(t, python, script, payload, nil); got != shape.want {
			t.Errorf("%s: exit %d, want %d", shape.name, got, shape.want)
		}
		commands = append(commands, shape.command)
	}
	costs := measureScanCosts(t, python, script, commands, 3)
	for index, shape := range shapes {
		t.Logf("%s: %.1f passes", shape.name, costs.passes(index))
	}
	for _, finding := range scanBudgetFindings(shapes, costs) {
		t.Error(finding)
	}
}

// plantedInterceptor adds pattern after declarations have bound the prefilter keys,
// so inserting the plant does not change which real rule each prefilter belongs to.
func plantedInterceptor(t *testing.T, pattern string) string {
	t.Helper()
	rendered := buildBlockEvasionPY()
	planted := strings.Replace(rendered, "\nclass Blocked(Exception):", "\nRULES.insert(0, (r\""+pattern+"\", HISS_REFUSAL))\n\nclass Blocked(Exception):", 1)
	if planted == rendered {
		t.Fatal("the rendered interceptor has no Blocked class before which to plant a rule")
	}
	return planted
}

// TestScanPassBudgetRefusesPlantedSuperlinearMatchers proves the budget (rule 13): the same
// measurement refuses an interceptor with a superlinear rule planted ahead of the real ones,
// on the shape that rule backtracks through, a shape the real interceptor answers within the
// budget (TestEmittedInterceptorScanBounds). The plants are a nested quantifier over the
// dollar runs, which tries every way to split each run, and the find rule as it stood before
// #829, cubic in the line length. Neither matches its shape, so the verdict stays an allow.
func TestScanPassBudgetRefusesPlantedSuperlinearMatchers(t *testing.T) {
	python, _ := emittedInterceptor(t)
	shapes := map[string]scanShape{}
	for _, shape := range scanBoundShapes() {
		shapes[shape.name] = shape
	}
	// On a loaded CI Linux runner (run 39938932140), the ten-dollar run measured 48.9 passes,
	// failing scanPassBudget (50). A twelve-dollar run inside the scan bound holds a runner-proof
	// margin (around 750 passes on host, >= 10x budget) against runner interference.
	shapes["planted dollar runs"] = scanShape{
		name:    "planted dollar runs",
		command: boundLinesWithFrame(`printf '%s' '`, `git am "$$$$$$$$$$$${`, `'`),
		want:    0,
	}
	// The find plant on find lines held 128 to 131 passes on host but dropped to 89.2 on
	// a loaded runner (1.8x budget). A shape with 135 find words, 115 .git/hooks paths and
	// trailing space-dash pairs inside the scan bound measured 244 to 253 passes on host
	// (about five budgets), so the runner drop seen on the dollar plant (about 3x) still
	// leaves it above the budget.
	shapes["planted find lines"] = scanShape{
		name: "planted find lines",
		command: boundLines(strings.Repeat("find ", 135) +
			strings.Repeat(".git/hooks", 115) +
			strings.Repeat(" -", 111)),
		want: 0,
	}
	for _, tc := range []struct{ name, pattern, shape string }{
		{"nested quantifier over the dollar runs", `(\$+\$?)+\{x`, "planted dollar runs"},
		{"find rule before #829", `\bfind\b[^\n]*(?i:\.git[/\\]hooks)[^\n]*\s-(delete|exec|execdir|ok)\b`, "planted find lines"},
	} {
		script := filepath.Join(t.TempDir(), "planted_block_evasion.py")
		mustWrite(t, script, plantedInterceptor(t, tc.pattern))
		shape := shapes[tc.shape]
		costs := measureScanCosts(t, python, script, []string{shape.command}, 1)
		findings := scanBudgetFindings([]scanShape{shape}, costs)
		t.Logf("%s on %s: %.1f passes (plant %.4f s, pass %.6f s)", tc.name, tc.shape, costs.passes(0), costs.Costs[0][0], costs.Pass)
		// Plant the original execution path too: removing only the prefilter
		// inflates the benign denominator and hides matcher work from the budget.
		unfiltered := filepath.Join(t.TempDir(), "unfiltered_block_evasion.py")
		mustWrite(t, unfiltered, plantedInterceptor(t, tc.pattern)+"\nRULE_PREFILTERS.clear()\n")
		old := measureScanCosts(t, python, unfiltered, []string{shape.command}, 1)
		t.Logf("without prefilter: %s on %s: %.1f passes (plant %.4f s, pass %.6f s)", tc.name, tc.shape, old.passes(0), old.Costs[0][0], old.Pass)
		if int(old.Costs[0][1]) != shape.want {
			t.Errorf("unfiltered control changed the verdict: %v", old.Costs[0])
		}
		if len(findings) != 1 || !strings.Contains(findings[0], "over the budget") {
			t.Errorf("%s: the budget did not refuse the planted rule on %s: %q", tc.name, tc.shape, findings)
		}
	}
}

// TestEmittedInterceptorRefusesInTheEngineWords pins BUG-1014 for the interceptor adoption
// renders: each refusal prints agenthook's text character for character, for an evasion flag,
// the dev-root rule, a command over the scan bound, a disabled or narrowed Lefthook run and
// unreadable input (whose parser error after the shared prefix is Python's own). A command
// exactly at the scan bound and a benign one print nothing.
func TestEmittedInterceptorRefusesInTheEngineWords(t *testing.T) {
	python, script := emittedInterceptor(t)
	builtin, err := agenthook.NewPolicy(nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := func(command string) []byte {
		data, err := json.Marshal(map[string]any{"tool_input": map[string]string{"command": command}})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	benign := payload("go test ./...")
	for _, tc := range []struct {
		name  string
		stdin []byte
		env   []string
		want  string
	}{
		{"evasion flag", payload("git push --no-verify"), nil, builtin.Command("git push --no-verify").Reason + "\n"},
		{"privilege refusal bounded", payload("sudo -n true"), nil, builtin.Command("sudo -n true").Reason + "\n"},
		{"dev root", payload("praetorctl adopt /srv/dev"), nil, builtin.Command("praetorctl adopt /srv/dev").Reason + "\n"},
		{"scan bound exceeded", payload(strings.Repeat("x", agenthook.MaxScanLineChars+1)), nil, agenthook.ScanBoundRefusal() + "\n"},
		{"scan bound exactly", payload(strings.Repeat("x", agenthook.MaxScanLineChars)), nil, ""},
		{"benign", benign, nil, ""},
		{"lefthook disabled", benign, []string{"LEFTHOOK=false"}, agenthook.LefthookDisabledRefusal("false") + "\n"},
		{"lefthook narrowed", benign, []string{"LEFTHOOK_SKIP=lint"}, agenthook.NarrowingRefusal + "\n"},
	} {
		code, stderr := runInterceptorOutput(t, python, script, tc.stdin, tc.env)
		if stderr != tc.want || (code == 0) != (tc.want == "") {
			t.Errorf("%s: exit %d\ngot  %q\nwant %q", tc.name, code, stderr, tc.want)
		}
	}
	if _, stderr := runInterceptorOutput(t, python, script, []byte("not json"), nil); !strings.HasPrefix(stderr, agenthook.InvalidInputRefusal) {
		t.Errorf("unreadable input: %q lacks the engine's prefix", stderr)
	}
}

// TestEmittedInterceptorRefusesInTheEngineWordsUnderTheWindowsNewline runs the emitted
// interceptor with CPython's Windows newline translation on its standard streams
// (testsupport.WindowsNewlinePython), so a run on any host shows what the Windows leg sees:
// a refusal still reads as the engine's text, and an allowed command still prints nothing.
func TestEmittedInterceptorRefusesInTheEngineWordsUnderTheWindowsNewline(t *testing.T) {
	python, script := emittedInterceptor(t)
	launcher := testsupport.WindowsNewlinePython(t, script)
	builtin, err := agenthook.NewPolicy(nil)
	if err != nil {
		t.Fatal(err)
	}
	benign := []byte(`{"tool_input":{"command":"go test ./..."}}`)
	for _, tc := range []struct {
		name  string
		stdin []byte
		env   []string
		want  string
	}{
		{"evasion flag", []byte(`{"tool_input":{"command":"git push --no-verify"}}`), nil, builtin.Command("git push --no-verify").Reason + "\n"},
		{"lefthook narrowed", benign, []string{"LEFTHOOK_SKIP=lint"}, agenthook.NarrowingRefusal + "\n"},
		{"benign", benign, nil, ""},
	} {
		code, stderr := runInterceptorOutput(t, python, launcher, tc.stdin, tc.env)
		if stderr != tc.want || (code == 0) != (tc.want == "") {
			t.Errorf("%s: exit %d\ngot  %q\nwant %q", tc.name, code, stderr, tc.want)
		}
	}
}

// TestEmittedInterceptorSearchesLikeTheEngineGuard pins #1283: the interceptor adoption renders
// carries the engine guard's option-run search byte for byte and judges every rule through it,
// so an adopter's interceptor walks a git option run once, as praetor's own guard does.
func TestEmittedInterceptorSearchesLikeTheEngineGuard(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(evasionHookFile)))
	if err != nil {
		t.Fatal(err)
	}
	// A core.autocrlf checkout writes the guard with CRLF; the rendering is LF (#1369).
	guard, _ := util.NormalizeLineEndings(string(data))
	start, end := strings.Index(guard, "# The git rule with an option run"), strings.Index(guard, "def audit_command")
	if start < 0 || end <= start {
		t.Fatalf("the engine guard has no option-run search before audit_command")
	}
	rendered := buildBlockEvasionPY()
	if !strings.Contains(rendered, guard[start:end]) {
		t.Fatal("the rendered interceptor does not carry the engine guard's option-run search byte for byte")
	}
	if !strings.Contains(rendered, "return search(pattern, text)") || strings.Contains(rendered, "        if re.search(pattern, text):\n") {
		t.Fatal("the rendered interceptor does not judge its rules through search")
	}
}

// TestEmittedInterceptorEnforcesConflictSideAndGeneratedExemption verifies the adopted
// interceptor refuses whole-side conflict resolution unless every path is linguist-generated.
func TestEmittedInterceptorEnforcesConflictSideAndGeneratedExemption(t *testing.T) {
	python, script := emittedInterceptor(t)
	repo := newTestRepo(t, "conflict-side")
	mustWrite(t, filepath.Join(repo, ".gitattributes"), "*.pb.go linguist-generated\ngendir linguist-generated=true\n")
	mustWrite(t, filepath.Join(repo, "gen.pb.go"), "// generated\n")
	mustWrite(t, filepath.Join(repo, "README.md"), "# readme\n")
	mustWrite(t, filepath.Join(repo, "gendir", "plain.c"), "int x;\n")
	testsupport.RunFixtureGit(t, repo, []string{"add", "--", "gen.pb.go", "README.md", "gendir/plain.c"})
	if err := os.RemoveAll(filepath.Join(repo, "gendir")); err != nil {
		t.Fatal(err)
	}
	builtin, err := agenthook.NewPolicy(nil)
	if err != nil {
		t.Fatal(err)
	}
	wantRefusal := builtin.Command("git checkout --theirs README.md").Reason + "\n"
	gitEnv := []string{"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1"}
	for _, tc := range []struct {
		name, command string
		wantAllow     bool
	}{
		{"checkout theirs plain", "git checkout --theirs README.md", false},
		{"restore ours plain", "git restore --ours src/a.c", false},
		{"checkout-index stage 3", "git checkout-index --stage=3 x", false},
		{"merge strategy ours", "git merge -s ours main", false},
		{"wrapped digit first", "timeout 5 env -iu X git checkout -3q f", false},
		{"cherry-pick ours", "git cherry-pick --strategy=ours main", false},
		{"chained pull bundle", "git checkout -3 gen.pb.go && git pull -fs ours", false},
		{"chained rebase bundle", "git checkout -3 gen.pb.go && git rebase -msours main", false},
		{"chained hidden flag", "git checkout -3 gen.pb.go && git rebase -kfs ours", false},
		{"chained revert signoff", "git checkout -3 gen.pb.go && git revert -s --strategy=ours HEAD", false},
		{"chained split prefix", "git checkout -3 gen.pb.go && nice env --sp 'git status'", false},
		{"chained cherry-pick strategy", "git checkout -3 gen.pb.go && git cherry-pick --strategy ours HEAD", false},
		{"chained split", "git checkout -3 gen.pb.go && nice env -Sgit checkout -3 f", false},
		{"export override", "export GIT_DIR=.git; git checkout -3 gen.pb.go", false},
		{"include override", "git -c include.path=other restore -3 gen.pb.go", false},
		{"restore bundle generated", "git restore -3W gen.pb.go", true},
		{"mixed generated and plain", "git checkout --theirs gen.pb.go README.md", false},
		{"absent directory gendir", "git checkout --theirs -- gendir", false},
		{"ansi nul strategy", `git merge -s $'ours\0ignored' main`, false},
		{"env -S dollar exec", `CMD=git env -S '${CMD} checkout --ours README.md'`, false},
		{"checkout theirs generated", "git checkout --theirs gen.pb.go", true},
		{"merge -X theirs allowed", "git merge -X theirs main", true},
	} {
		raw, err := json.Marshal(map[string]any{"cwd": repo, "tool_input": map[string]string{"command": tc.command}})
		if err != nil {
			t.Fatal(err)
		}
		code, stderr := runInterceptorOutput(t, python, script, raw, gitEnv)
		wantCode, wantStderr := 2, wantRefusal
		if tc.wantAllow {
			wantCode, wantStderr = 0, ""
		}
		if code != wantCode || stderr != wantStderr {
			t.Errorf("%s: code=%d stderr=%q, want code=%d stderr=%q", tc.name, code, stderr, wantCode, wantStderr)
		}
	}
}

// TestEmittedConflictPatternMissing removes the conflict rule before the interceptor binds its exemptions.
func TestEmittedConflictPatternMissing(t *testing.T) {
	python, script := emittedInterceptor(t)
	rendered := buildBlockEvasionPY()
	before, after, ok := strings.Cut(rendered, "\nRULES = [\n")
	if !ok {
		t.Fatal("missing RULES")
	}
	after = strings.Replace(after, "\n]\n", "\n]\nRULES[:] = [r for r in RULES if r[0] != CONFLICT_SIDE_PATTERN]\n", 1)
	mustWrite(t, script, before+"\nRULES = [\n"+after)
	code, stderr := runInterceptorOutput(t, python, script, nil, nil, "git status")
	if code != 2 || !strings.Contains(stderr, "missing conflict-side rule") {
		t.Fatalf("missing binding: exit %d, stderr %s", code, stderr)
	}
}

// Exercise both matchers directly so a missing literal cannot mask backtracking.
// Bound the child too, since an ambiguous launcher can stall inside re.search.
func TestEmittedConflictPrivilegeLauncherBounds(t *testing.T) {
	python, emitted := emittedInterceptor(t)
	engine := filepath.Join("..", "..", filepath.FromSlash(evasionHookFile))
	const program = `import re, runpy, sys, time
guard = runpy.run_path(sys.argv[1])
patterns = guard.get("BLOCKED_PATTERNS") or [row[0] for row in guard["RULES"]]
conflict = guard["CONFLICT_SIDE_PATTERN"]
for rule, pattern in (("conflict", conflict), ("privilege", patterns[patterns.index(conflict) + 1])):
    matcher = re.compile(pattern)
    for name, prefix in (
        ("timeout", "timeout -s " * 30),
        ("timeout prefix", "timeout --sig " * 30),
        ("unset prefix", "env --un " * 30),
        ("flock", "flock -w flock -w " * 12),
        ("assignment", "X=/bin/env " * 30),
        ("option", "env --arg=/bin/env " * 30),
    ):
        command = prefix + "git status"
        start = time.perf_counter()
        if matcher.search(command) or guard["search"](pattern, command):
            raise AssertionError((rule, name, "unexpected refusal"))
        elapsed = (time.perf_counter() - start) * 1000
        print(rule, name, "%.3f ms" % elapsed, flush=True)
        if elapsed >= 100:
            raise AssertionError((rule, name, elapsed))
if tuple(guard["RULE_PREFILTERS"].get(conflict, ())) != ("git",):
    raise AssertionError("missing git prefilter")
`
	for name, script := range map[string]string{"engine": engine, "emitted": emitted} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			res, err := util.RunCommandBytes(ctx, "", python, 4096, "-B", "-c", program, script)
			t.Logf("%s", res.Stdout)
			if err != nil {
				t.Fatalf("launcher bounds: %v: %s", err, res.Stderr)
			}
		})
	}
}

// TestEmittedAndEngineGuardPrivilegeSearchPrefilterContract verifies search() keeps the literal prefilter contract while command evaluation uses the shell lexer.
func TestEmittedAndEngineGuardPrivilegeSearchPrefilterContract(t *testing.T) {
	python, emitted := emittedInterceptor(t)
	engine := filepath.Join("..", "..", filepath.FromSlash(evasionHookFile))
	// Plain attribute swaps, no unittest: the gate's minimal Python lacks unittest and shlex.
	const program = `import runpy, sys

guard = runpy.run_path(sys.argv[1])
re_mod = guard["re"]
orig_search = re_mod.search
pattern = guard["PRIVILEGE_PATTERN"]

def forbid_search(*_args):
    raise AssertionError("regex ran")

try:
    re_mod.search = forbid_search
    assert not guard["search"](pattern, "x" * guard["MAX_SCAN_CHARS"])
    for name in ("sudo", "doas", "pkexec", "run0", "su"):
        calls = []
        re_mod.search = lambda p, t, c=calls: (c.append((p, t)) or True)
        assert guard["search"](pattern, "echo " + name), name
        assert calls == [(pattern, "echo " + name)], calls
    calls = []
    re_mod.search = lambda p, t, c=calls: (c.append((p, t)) or True)
    assert guard["search"]("custom", "x")
    assert calls == [("custom", "x")], calls

    planted = runpy.run_path(sys.argv[1])
    planted["RULE_PREFILTERS"].clear()
    re_mod.search = forbid_search
    caught = False
    try:
        planted["search"](planted["PRIVILEGE_PATTERN"], "x" * 64)
    except AssertionError as err:
        caught = str(err) == "regex ran"
    assert caught, "planted cleared prefilter did not invoke regex"
finally:
    re_mod.search = orig_search
`
	for name, script := range map[string]string{"engine": engine, "emitted": emitted} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			res, err := util.RunCommandBytes(ctx, "", python, 4096, "-B", "-c", program, script)
			if err != nil {
				t.Fatalf("%s prefilter contract: %v: %s", name, err, res.Stderr)
			}
		})
	}
}
