// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEmittedEvasionHeredocForms: the interceptor an adopter gets reads text as data only in the shell forms it knows. The full table is
// TestParityHeredocForms in internal/agenthook; here one form of each kind runs, among them some that the interceptor refused before as well.
// Nothing is executed.
func TestEmittedEvasionHeredocForms(t *testing.T) {
	python, script := emittedInterceptor(t)
	const flagged = "\ngit commit -n -m x\n"
	for _, tc := range []struct {
		name, command string
		want          int
	}{
		{"process substitution behind the word", "cat <<EOF<(x)\nEOF<(x)" + flagged + "EOF", 2},
		{"delimiter of two parts", "cat <<E'OF'\nEOF" + flagged + "E", 2},
		{"the same behind a blank", "cat <<- E'OF'\nEOF" + flagged + "-", 2},
		{"further characters", "cat <<EOF.txt\nEOF.txt" + flagged + "EOF", 2},
		{"joined closing line", "cat <<EOF\nEO\\\nF" + flagged + "EOF", 2},
		{"parenthesis behind the delimiter", "x=$(cat <<EOF\nEOF)" + flagged + "EOF\n)", 2},
		{"parenthesis opened behind the document", "cat <<EOF; (\nEOF\n)" + flagged + "EOF", 2},
		{"shift in arithmetic", "((1<<EOF\n))" + flagged + "EOF\n))", 2},
		{"shift in an index", "a[1<<EOF]=1" + flagged + "EOF]=1", 2},
		{"function substitution", "cat <<EOF\n${ git commit -n -m x; }\nEOF", 2},
		{"case pattern in a message", "git commit -m \"$(case x in x) git commit -n -m x;; esac)\"", 2},
		{"bare word", "cat <<EOF" + flagged + "EOF", 0},
		{"escaped file name behind the word", "cat <<EOF>\\out" + flagged + "EOF", 0},
		{"joined line behind the sign", "cat <<EOF>\\\n(x)\ntext\nEOF\ngit commit -m x", 2},
		{"parameter named case", "case=word; echo $case && git commit -m 'mention -n here'", 0},
		{"case behind a separator", "git commit -m \"$(true;case x in x) git commit -n -m x;; esac)\"", 2},
		{"quoted word before a pipe", "cat <<'EOF'|sort" + flagged + "EOF", 0},
		{"message of a commit", "git commit -m \"$(cat <<'EOF'\nfix(x): a (b)\n\n1) `-n`\nEOF\n)\"", 0},
		{"flag in an ANSI string", "git commit -m x $'-n'", 2},
		{"unknown argument behind a default value", "F=-n; git commit -m \"${1:-a b}\" $F", 2},
		{"unread form without the flag", "cat <<EOF; echo ${x:-a b}\ntext\nEOF\ngit commit -m x", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, stderr := runInterceptorOutput(t, python, script, nil, nil, tc.command)
			if got != tc.want {
				t.Errorf("exit %d, want %d: %s", got, tc.want, strings.TrimSpace(stderr))
			}
		})
	}
}

// evasionShellCases is agenthook's table of shell forms, which both guards and the interceptor answer.
var evasionShellCases = filepath.Join("..", "agenthook", "testdata", "shell-input", "cases.json")

// TestEmittedEvasionShellInputForms: the interceptor an adopter gets reads a text as data only where the program that receives it
// reads data. Nothing is executed.
func TestEmittedEvasionShellInputForms(t *testing.T) {
	python, script := emittedInterceptor(t)
	data, err := os.ReadFile(evasionShellCases)
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name    string `json:"name"`
		Refused bool   `json:"refused"`
		Command string `json:"command"`
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			want := 0
			if tc.Refused {
				want = 2
			}
			if got, stderr := runInterceptorOutput(t, python, script, nil, nil, tc.Command); got != want {
				t.Errorf("exit %d, want %d: %s", got, want, strings.TrimSpace(stderr))
			}
		})
	}
}

// evasionNestedDocuments is a commit inside depth here-documents, each run by a shell of its own.
func evasionNestedDocuments(depth int) string {
	var head, tail strings.Builder
	for i := range depth {
		fmt.Fprintf(&head, "bash <<'E%d'\n", i)
		fmt.Fprintf(&tail, "E%d\n", depth-1-i)
	}
	return head.String() + "git commit -m x\n" + tail.String()
}

// evasionShellInputMutants plants one defect each in the shell input rule; want is the exit of the planted interceptor.
func evasionShellInputMutants() []struct {
	name, before, after, command string
	want                         int
} {
	const flagged = "\ngit commit -n -m x\nEOF"
	return []struct {
		name, before, after, command string
		want                         int
	}{
		{"documents always data", "if commands.is_data(opener):", "if True:", "bash <<'EOF'" + flagged, 0},
		{"every program reads data", "return name in DATA_PROGRAMS or INTERPRETER.fullmatch(name) is not None", "return True",
			"mytool <<'EOF'" + flagged, 0},
		{"words are data behind any program", "or not self.direct:", "or False:",
			`eval : git commit -m "'message'; git commit -n -m x"`, 0},
		{"xargs hands nothing on", "if commands.appends(lambda text: commit_command(text, self.short_pattern)):", "if False:",
			"echo -n | (xargs git commit -m x)", 0},
		{"first subcommand skipped", `adjacent(["", *args])`, "adjacent(args)",
			"git commit -F - <<'EOF'" + flagged, 2},
		{"last replacement option skipped", `adjacent([*options, ""])`, "adjacent(options)",
			"cat list | xargs -I{} git commit -m {}", 2},
		{"last option separator skipped", "in adjacent(words):", "in adjacent(words[:-1]):",
			"true | xargs git commit -a --", 2},
		{"last replacement operand skipped", "in adjacent(operands):", "in adjacent(operands[:-1]):",
			"true | xargs -I{} git commit -m y --trailer -- {}", 0},
		{"no separator in front of a command", `without_read_only_words(";" + text)`, "without_read_only_words(text)",
			"grep -e git -e commit -n README.md", 2},
		{"grep judged as a commit", "if program(self.span_words) not in READERS:", "if True:",
			"grep -rn -e git -e commit -n docs/*.md", 2},
		{"a captured document stays data", "return False  # the text of this substitution travels on", "pass",
			"s=$(cat <<'EOF'" + flagged + "\n)\nbash -c \"$s\"", 0},
		{"constructs not followed", "wide = wide or self.everywhere or simple.pipe in self.nesting", "wide = False",
			"{ cat <<'EOF'" + flagged + "\n} | bash", 0},
		{"wrappers hide the program", "    words = unwrapped(words)\n    word, at = command_word(words)\n    after",
			"    word, at = command_word(words)\n    after", "nice -n 19 python3 - <<'EOF'\nprint('git commit -n')\nEOF", 2},
		{"git can be redefined", `spans.raw |= REDEFINES_GIT.search("".join(spans.skeleton)) is not None`, "pass",
			`git() { eval "$*"; }; git commit -m "'a; git commit -n'"`, 0},
		{"no document nesting bound", "if depth + (kind == BODY) > CommandSpans.nesting_limit:", "if False:",
			evasionNestedDocuments(17), 0},
		{"an unread body is not judged", "        return [(text, True)], []\n", "        return [], []\n",
			"mytool <<'EOF'\ndon't run git commit -n -m x\nEOF", 0},
		{"unknown arguments pass in a body",
			"        if str(error) == UNKNOWN_ARGUMENTS:\n            raise ValueError(UNKNOWN_ARGUMENTS + WAY_OUT) from None\n", "",
			"bash <<'EOF'\ngit commit $flags -m x\nEOF", 0},
	}
}

// evasionShellReviewMutants plants one defect each for the forms a review of the shell input rule found.
func evasionShellReviewMutants() []struct {
	name, before, after, command string
	want                         int
} {
	const flagged = "\ngit commit -n -m x\nEOF"
	const fed = "printf %s -n | "
	return []struct {
		name, before, after, command string
		want                         int
	}{
		{"a joined line starts the word", "self.word_start += 2", "break", "cd r && \\\ngit commit -m 'why -n is refused'", 2},
		{"a joined line is a blank in the list", `"\x00" if joined else "_"`, `" " if joined else "_"`,
			fed + "xar\\\ngs git commit -m x", 0},
		{"a function body joins the command before it", "if simple.words:\n            # Behind name ()", "if False:\n            # Behind name ()",
			"cat () { bash; }\ncat <<'EOF'" + flagged, 0},
		{"a test word anywhere", "if self.word or simple.words or not simple.keyword:", "if self.word:",
			"cat <<'EOF' - [[ | bash -s ]]" + flagged, 0},
		{"git options read as xargs options", "options, operands = behind[:start], behind[start:]",
			"options, operands = behind, behind[start:]", fed + "xargs git commit -i -m x", 0},
		{"the replacement is never given up", `if XARGS_APPEND.match(word) or spread and following != "1":`, "if False:",
			fed + "xargs -I{} -n2 git commit -m {}", 0},
		{"only a lone -c is a script", "if SCRIPT_OPTION.fullmatch(word) and bare(program_word) not in DATA_PROGRAMS:",
			`if word == "-c" and bare(program_word) not in DATA_PROGRAMS:`, fed + `xargs sh -ec 'git commit -m x "$@"' _`, 0},
		{"the end of options is always one", `value = before.startswith("-") and not any(`, "value = False and not any(",
			fed + "xargs git commit -m x --trailer --", 0},
		{"a document ends on a physical line", "return joined == delimiter", "return line == delimiter",
			"cat <<true\ntr\\\nue\n" + fed + "xargs git commit -m x\ntrue", 0},
		{"a split string is a value", `if name == "env" and letter == "S":`, "if False:",
			"env -iS'bash -s' cat <<'EOF'" + flagged, 0},
		{"no option runs a program", "if options and any(options.match(arg) for arg in args):", "if False:",
			"rg --pre=sh . /dev/stdin <<'EOF'" + flagged, 0},
		{"exec hides behind a wrapper", "name = bare(program(unwrapped(simple.words)))", "name = program(simple.words)",
			"command exec > >(bash)\ncat <<'EOF'" + flagged, 0},
		{"a message defines git", `REDEFINES_GIT.search("".join(spans.skeleton))`, "REDEFINES_GIT.search(command)",
			"git commit -m 'document alias git handling, -n too'", 2},
		{"any option takes a message", "if not whole or option.fullmatch(before) is None:", "if False:",
			`git commit --trailer "$(cat <<'EOF'` + flagged + "\n)\"", 0},
		{"any program takes a message", `simple.sends = name in ("git", "gh") and reads_data(words)`, "simple.sends = True",
			`echo --body "$(cat <<'EOF'` + flagged + "\n)\"", 0},
		{"the last argument is never read", `if self.recalls or self.command.startswith(">", first):`, `if self.command.startswith(">", first):`,
			`git commit -m "$(cat <<'EOF'` + flagged + "\n)\"\nbash -c \"$_\"", 0},
		{"a substitution reads nothing", "if simple.parent is not None and not self.reading[simple.pipe]:", "if False:",
			`cat <<'EOF' | echo "$(bash)"` + flagged, 0},
		{"eval words are no commands", "self.redefines |= REDEFINES_GIT.search(text) is not None", "pass",
			`eval 'git() { eval "$*"; }'` + "\n" + `git : git commit -m "'m'; git commit -n -m x"`, 0},
		{"a document is read as written", `found.append((unescaped.replace("\\-", "-"), BODY))`, "pass",
			"bash <<EOF\ngit commit \\\\-n -m x\nEOF", 0},
		{"env names no program", `"-C", "--chdir", "-a", "--argv0"),`, `"-C", "--chdir"),`,
			"env -a cat bash <<'EOF'" + flagged, 0},
		{"the mark does not decide", "return not replaced_in_data(mark, operands)", "pass",
			fed + "xargs -I{} git commit {} -m y --", 0},
		{"a value of xargs is a program", "skip = not skip and XARGS_TAKES.fullmatch(word) is not None", "skip = False",
			"xargs -a echo git commit -m y", 0},
		{"every option before -- takes a value", "if not value or NO_VALUE.fullmatch(before):", "if not value:",
			"true | xargs git commit -a --", 2},
		{"time takes no option", `"! -p {`, `"! {`, "time -p cat <<'EOF'" + flagged, 2},
	}
}
