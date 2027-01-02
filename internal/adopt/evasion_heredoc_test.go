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
			payload, err := json.Marshal(map[string]any{"tool_input": map[string]string{"command": tc.Command}})
			if err != nil {
				t.Fatal(err)
			}
			if got, stderr := runInterceptorOutput(t, python, script, payload, nil); got != want {
				t.Errorf("exit %d, want %d: %s", got, want, strings.TrimSpace(stderr))
			}
		})
	}
}

// evasionSignedLine is where the interceptor notes that options and a bare - follow a word.
const evasionSignedLine = `signed = words[n] == "-" or (signed and bool(STDIN_OPTION.fullmatch(words[n])))`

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
		{"every program reads data", "return name in DATA_PROGRAMS", "return True",
			"mytool <<'EOF'" + flagged, 0},
		{"an interpreter reads data", "return name in DATA_PROGRAMS", "return name in DATA_PROGRAMS or name == 'python3'",
			"python3 - <<'EOF'\nos.system('git commit -n -m x')\nEOF", 0},
		{"an interpreter reads a shell text", "if commands.is_foreign(opener) else", "if False else",
			"node <<'EOF'\nconst f = () => exec('git commit -n -m x')\nEOF", 0},
		{"a shell reads no redirection", "if commands.is_foreign(opener) else", "if True else",
			"bash <<'EOF'\ngit commit -q -m x > \"$log\" 2>&1\ntail -n 20 \"$log\"\nEOF", 2},
		{"an interpreter's name counts as an operand", `n == 0 or words[n - 1] == "run" or signed`, "True",
			"ssh node bash -s <<'EOF'\ngit commit -q -m x > \"$log\" 2>&1\ntail -n 20 commit.log\nEOF", 2},
		{"any option behind an interpreter's name is enough", evasionSignedLine, `signed = words[n].startswith("-")`,
			"ssh node -- bash -s <<'EOF'\ngit commit -q -m x > \"$log\" 2>&1\ntail -n 20 commit.log\nEOF", 2},
		{"an interpreter gets the document of a shell in front of it", "if self.reading.setdefault(simple.pipe, True) and interprets(simple.words):",
			"if self.reading.setdefault(simple.pipe, True) | True and interprets(simple.words):",
			"ssh build bash -s <<'EOF' | python3 -c 'import sys'\ngit commit -q -m x > \"$log\" 2>&1\ntail -n 20 commit.log\nEOF", 2},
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
		{"a captured document stays data", "travels = simple.place and not simple.place[2]", "travels = False",
			"s=$(cat <<'EOF'" + flagged + "\n)\nbash -c \"$s\"", 0},
		{"constructs not followed", "wide = wide or self.everywhere or simple.pipe in self.nesting", "wide = False",
			"{ cat <<'EOF'" + flagged + "\n} | bash", 0},
		{"wrappers hide the program", "    words = unwrapped(words)\n    word, at = command_word(words)\n    name, args",
			"    word, at = command_word(words)\n    name, args", "nice -n 19 cat - <<'EOF'\ngit commit -n is refused\nEOF", 2},
		{"git can be redefined", `spans.raw |= REDEFINES_GIT.search("".join(spans.skeleton)) is not None`, "pass",
			`git() { eval "$*"; }; git commit -m "'a; git commit -n'"`, 0},
		{"no document nesting bound", "if depth + (kind >= BODY) > limit:", "if False:",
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
			"git commit -m 'document alias git handling, -n too'; true", 2},
		{"any option takes a message", "if not whole or option.fullmatch(before) is None:", "if False:",
			`git commit --trailer "$(cat <<'EOF'` + flagged + "\n)\"", 0},
		{"any program takes a message", `simple.sends = name in ("git", "gh") and reads_data(words)`, "simple.sends = True",
			`echo --body "$(cat <<'EOF'` + flagged + "\n)\"", 0},
		{"the last argument is never read", "for text in recalled(*queue[index][:2], short_pattern) - seen:", "for text in ():",
			`git commit -m 'git commit -n -m x'; eval "$_"`, 0},
		{"a message stays one where the last argument is read, with a line break only the first reading keeps", "if self.recalls or self.command.startswith", "if self.command.startswith",
			"git commit -m \"$(cat <<'EOF'\na\\\ngit commit -n\nEOF\n)\" && bash -c \"$_\"", 0},
		{"a substitution reads nothing", "if simple.parent is not None and not self.reading[simple.pipe]:", "if False:",
			`cat <<'EOF' | echo "$(bash)"` + flagged, 0},
		{"eval words are no commands", "self.redefines |= REDEFINES_GIT.search(text) is not None", "pass",
			`eval 'git() { eval "$*"; }'` + "\n" + `git : git commit -m "'m'; git commit -n -m x"`, 0},
		{"a document is read as written", `found.extend((text.replace("\\-", "-"), kind) for kind in kinds)`, "pass",
			"bash <<EOF\ngit commit \\\\-n -m x\nEOF", 0},
		{"env names no program", `"-u --unset -C --chdir -a --argv0"`, `"-u --unset -C --chdir"`,
			"env -a cat bash <<'EOF'" + flagged, 0},
		{"the mark does not decide", "return not replaced_in_data(mark, operands)", "pass",
			fed + "xargs -I% git commit % -m y --", 0},
		{"a value of xargs is a program", "skip = not skip and XARGS_TAKES.fullmatch(word) is not None", "skip = False",
			"xargs -a echo git commit -m y", 0},
		{"every option before -- takes a value", "if not value or NO_VALUE.fullmatch(before):", "if not value:",
			"true | xargs git commit -a --", 2},
		{"time takes no option", `"! -p {`, `"! {`, "time -p cat <<'EOF'" + flagged, 2},
	}
}

// evasionTravelMutants loosen or tighten one part of the rule for the text of a written file: what a substitution hands on, and what
// a copy is made from.
func evasionTravelMutants() []struct {
	name, before, after, command string
	want                         int
} {
	const script = "cat > r.sh <<'EOF'\ngit commit -n -m x\nEOF\n"
	const message = "cat > m <<'EOF'\nfix: a text about git commit -n\nEOF\n"
	return []struct {
		name, before, after, command string
		want                         int
	}{
		{"every program shows its text", `in ("echo", "test", "[")`, "is not None", script + "x=$(cat r.sh); $x", 0},
		{"what is shown travels", "return not shown or bool(", "return True or bool(", message + "echo \"$(head -1 m)\"; git commit -F m", 2},
		{"a count travels", `== "wc":`, `== "":`, message + "n=$(wc -c < m); git commit -F m", 2},
		{"a shown text written on is shown", "            or self.made[simple.parent]\n", "", script + "echo \"$(cat r.sh)\" > s; . ./s", 0},
		{"the last word is no command", "            or self.recalls\n", "", script + "echo \"$(cat r.sh)\"; $_", 0},
		{"no copy is followed", "        self.follow_copies(ran)\n", "",
			strings.ReplaceAll(script, "r.sh", "a") + "cp a r.sh; bash r.sh", 0},
		{"a copy into a folder has no name", "return operands[1:] + [", "return operands[1:] or [",
			strings.ReplaceAll(script, "r.sh", "a") + "cp a d/; bash d/a", 0},
	}
}

// evasionBotPointMutants plants one defect each in the rules for the forms a bot review of an adopter found: an editor that runs
// its input, a written file that runs, a plain commit, the end of the options and the reading of an interpreter's options.
func evasionBotPointMutants() []struct {
	name, before, after, command string
	want                         int
} {
	const flagged = " <<'EOF'\ngit commit -n -m x\nEOF"
	const program = " <<'EOF'\nimport os\nok = 0 > os.system('git commit -n -m x')\nEOF"
	const loop = "for h in a b; do ssh \"$h\" bash -s <<'EOF'\ngit commit -q -m x > \"$log\" 2>&1\ntail -n 20 commit.log\nEOF\ndone; "
	return []struct {
		name, before, after, command string
		want                         int
	}{
		{"an editor reads data", "if editors and starts_editor(s.words)}", "if False}",
			"git -c core.editor='sh -s' config --edit" + flagged, 0},
		{"an interpreter as editor reads a shell text", "self.interpreting |= edited if foreign", "self.interpreting |= set() if foreign",
			"VISUAL=python3 git notes add" + program, 0},
		{"a message keeps no editor closed", "quiet = message and any(", "quiet = False and any(",
			"GIT_EDITOR=sh git commit -F - <<'EOF'\ngit commit -n is refused\nEOF", 2},
		{"a written file is never run", "self.reading[simple.pipe] &= not found", "self.reading[simple.pipe] &= True",
			"cat > r.sh" + flagged + "\nbash r.sh", 0},
		{"a path is no program", `files = {first_name} if "/" in first else set()`, "files = set()",
			"cat > ./test" + flagged + "\n./test", 0},
		{"a plain commit is scanned", "if PLAIN_COMMIT.fullmatch(command):", "if False:", `git commit -m "u" -- docs/*.md`, 2},
		{"a plain commit has something behind it", "if PLAIN_COMMIT.fullmatch(command):", "if PLAIN_COMMIT.match(command):",
			"git commit -m x; git commit -n -m y", 0},
		{"a copy is read once", "if index in seen and (seen[index] or not foreign):", "if index in seen:",
			"cat > src <<'E'\nx => git commit -n -m x\nE\ncp src x; python3 y; sh x; cp x y", 0},
		{"a program that reads data interprets", "if reads_data(words) or words[:2] in", "if words[:2] in",
			loop + "grep run node docs", 2},
		{"only the word in front of the input sign counts", evasionSignedLine, `signed = words[n] == "-"`,
			"docker exec -i c python3 -u -" + program, 0},
		{"a unicode blank ends an option", `r"--?[^ \t\n-][^ \t\n]*"`, `r"--?[^\s-]\S*"`,
			"docker exec -i c python3 -Wx\u00a0y -" + program, 0},
	}
}
