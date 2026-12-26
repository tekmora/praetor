// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package hiss

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// shellScriptCase holds a substitution with a redirection, a pipe across lines and a
// here-document.
const shellScriptCase = "x=\"$(printf 'a %s' \"${y}z\")\" 2>/dev/null |\n  grep -q a\ncat <<-'EOF' >&2\n\tbody\n\tEOF\n"

// readShellScriptCase reads shellScriptCase and checks the order and spelling of its commands.
func readShellScriptCase(t *testing.T) ShellScript {
	t.Helper()
	got, err := ReadShellScript(shellScriptCase, 16, 16)
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for _, command := range got.Commands {
		words := make([]string, len(command.Words))
		for i, word := range command.Words {
			words[i] = word.Raw
		}
		seen = append(seen, strings.Join(words, " "))
	}
	want := []string{`printf 'a %s' "${y}z"`, `x="$(printf 'a %s' "${y}z")"`, "grep -q a", "cat"}
	if !slices.Equal(seen, want) {
		t.Fatalf("commands = %q, want %q", seen, want)
	}
	return got
}

// TestReadShellScript_Positive reads words and the substitution each command stands in.
func TestReadShellScript_Positive(t *testing.T) {
	got := readShellScriptCase(t)
	inner, outer := got.Commands[0], got.Commands[1]
	wantScopes := []ShellScope{{}, {Parent: 0, Opener: "$("}}
	if !slices.Equal(got.Scopes, wantScopes) || inner.Scope != 1 || outer.Scope != 0 {
		t.Fatalf("scopes = %+v, commands in %d and %d", got.Scopes, inner.Scope, outer.Scope)
	}
	argument := inner.Words[2]
	want := []ShellWordPart{{Text: "${y}", Expansion: true}, {Text: "z"}}
	if argument.Quote != '"' || !argument.Expanded() || argument.Literal() != "z" || !slices.Equal(argument.Parts, want) {
		t.Fatalf("argument = %+v", argument)
	}
}

// TestReadShellScript_Streams reads the pipe across lines and the redirection.
func TestReadShellScript_Streams(t *testing.T) {
	got := readShellScriptCase(t)
	outer, redirect := got.Commands[1], got.Commands[1].Redirects[0]
	if outer.Next != 2 || !got.Commands[2].Piped || got.Commands[2].Line != 1 || got.Commands[3].Line != 2 {
		t.Fatalf("pipe and lines: %+v", got.Commands)
	}
	if redirect.Descriptor != "2" || redirect.Operator != ">" || redirect.Target.Raw != "/dev/null" {
		t.Fatalf("redirection: %+v", redirect)
	}
}

// TestReadShellScript_HereDoc reads a quoted here-document and keeps its tabs.
func TestReadShellScript_HereDoc(t *testing.T) {
	got := readShellScriptCase(t)
	if len(got.HereDocs) != 1 || !got.HereDocs[0].Quoted || got.HereDocs[0].BodyLine != 3 ||
		!slices.Equal(got.HereDocs[0].Body, []string{"\tbody"}) {
		t.Fatalf("heredoc = %+v", got.HereDocs)
	}
}

// TestShellLexerTestBrackets: ReadShellScript groups two parentheses inside [[ ]], so the expression is
// read and the command behind it is found.
func TestShellLexerTestBrackets(t *testing.T) {
	for _, script := range []string{
		"[[ \"$tag\" =~ ^((v)?[0-9]+)$ ]] && echo ok",
		"[[ -n $a && ((b)) ]]\necho ok",
		"if ! [[ $a =~ ^((v)?[0-9]+)$ ]]; then echo ok",
		"true &&\n  [[ $a =~ ^((v)?[0-9]+)$ ]]\necho ok",
		"true \\\n  && [[ $a =~ ^((v)?[0-9]+)$ ]]\necho ok",
		"x=$([[ $a =~ ^((v)?1)$ ]] && true)\necho ok",
		"[[ -n $(true; true) && ( -n $b ) && $a =~ ^((v)?1)$ ]]\necho ok",
		"[[ \"$a\nb\" =~ ^((v)?[0-9]+)$ ]]\necho ok",
		"echo a\n[[ -n $a &&\n  $a =~ ^((v)?[0-9]+)$ ]]\necho ok",
	} {
		got, err := ReadShellScript(script, 8, 64)
		if err != nil || len(got.HereDocs) != 0 || !endsInEcho(got) {
			t.Errorf("ReadShellScript(%q) = %+v, %v", script, got.Commands, err)
		}
	}
}

// endsInEcho reports whether the last command is "echo ok", behind a reserved word such as then or not: the reader keeps that word.
func endsInEcho(script ShellScript) bool {
	words := script.Commands[len(script.Commands)-1].Words
	return len(words) >= 2 && words[len(words)-2].Raw == "echo" && words[len(words)-1].Raw == "ok"
}

// lexPhysicalLines reads script as the scanner does, one physical line at a time.
func lexPhysicalLines(script string) shellLexer {
	lexer := shellLexer{}
	for _, line := range strings.Split(script, "\n") {
		lexer.line(line)
	}
	return lexer
}

// hiddenBehindOpenWords took a shift for a here-document when the scanner grouped parentheses behind [[, and lost the commands below it:
// the word in front goes on from an expansion or quote of an earlier line.
var hiddenBehindOpenWords = []string{
	"${x:-\n} [[ a && ((1<<EOF))",
	"x=${y:-a\nb} [[ z || ((1<<EOF))",
	"$((\n1)) [[ z || ((1<<EOF))",
	"${x:-\n}[[ z || ((1<<EOF))",
	"  \"\nb\"then [[ z || ((1<<EOF))",
	"  $(\n:)then [[ z || ((1<<EOF))",
	"shopt -s expand_aliases\nalias '[['=:\n[[ x && ((1<<EOF))",
}

// TestShellLexer_ScannerKeepsItsReading: the scanner and the script reader see a command below such a line, and the scanner never groups.
func TestShellLexer_ScannerKeepsItsReading(t *testing.T) {
	for _, script := range append(slices.Clone(shiftBehindTestWords), hiddenBehindOpenWords...) {
		body := script + "\necho hidden\nEOF\n"
		code, ok := ShellCode(body, 16)
		physical, scanned := shellLexer{}, false
		for _, line := range strings.Split(body, "\n") {
			text, _ := physical.line(line)
			scanned = scanned || strings.Contains(text, "echo hidden")
		}
		if !ok || !scanned || !strings.Contains(strings.Join(code, "\n"), "echo hidden") {
			t.Errorf("the command below %q is lost: guard %t %q, scanner %t", script, ok, code, scanned)
		}
		got, err := ReadShellScript(body, 16, 64)
		if err != nil || len(got.HereDocs) != 0 {
			t.Errorf("ReadShellScript(%q): %d here-documents, %v", script, len(got.HereDocs), err)
		}
	}
	if lexer := lexPhysicalLines("[[ $a =~ ^((v)?1)$ ]]"); lexer.testGroups || !lexer.open() {
		t.Errorf("the scanner groups parentheses: %+v", lexer)
	}
}

// shiftBehindTestWords hold (( ... )) where the shell reads arithmetic, each behind a [[ that
// is no test there or whose test has ended. The << is a shift: no line below is a document.
var shiftBehindTestWords = []string{
	"echo [[ x && ((1<<EOF))",
	"echo [[ x; ((1<<EOF))",
	"echo [[ x\n((1<<EOF))",
	"echo if [[ x && ((1<<EOF))",
	"echo \\\n[[ x && ((1<<EOF))",
	"   \"a\nb\" [[ x || ((1<<EOF))",
	"\"if\" [[ x || ((1<<EOF))",
	"echo 2>& [[ && ((1<<EOF))",
	"echo >\\\n& [[ && ((1<<EOF))",
	"echo >| [[ && ((1<<EOF))",
	"> if [[ x && ((1<<EOF))",
	"a=( [[ x ) && ((1<<EOF))",
	"case x in\n[[ ) ((1<<EOF)) ;; esac",
	"[[ -n x ]] && ((1<<EOF))",
	"[[ -n x ]]>f && ((1<<EOF))",
	"[[ ( -n x ) ]] && ((1<<EOF))",
	"[[ -n $( ((1<<EOF)) ) ]]",
	"x=`[[ x` y=$( ((1<<EOF)) )",
	"x=${a[[0]]}; ((1<<EOF))",
	"for ((i = 0; i < 2; i <<= 1)); do :; done",
}

// TestShellLexerShiftBehindTestWords: a [[ that is no test hides no command below it.
func TestShellLexerShiftBehindTestWords(t *testing.T) {
	for _, script := range shiftBehindTestWords {
		got, err := ReadShellScript(script+"\necho hidden\nEOF\n", 8, 64)
		if err != nil || len(got.HereDocs) != 0 || got.Commands[len(got.Commands)-2].Words[1].Raw != "hidden" {
			t.Errorf("ReadShellScript(%q) = %+v, heredocs %+v, %v", script, got.Commands, got.HereDocs, err)
		}
		if lexer := lexPhysicalLines(script); lexer.open() || lexer.misread {
			t.Errorf("%q read by physical lines: %+v", script, lexer)
		}
	}
}

// TestReadShellScript_Negative refuses open constructs and names their line.
func TestReadShellScript_Negative(t *testing.T) {
	for script, want := range map[string]ShellReadError{
		"echo ok\necho 'open":   {Line: 2, Reason: "unterminated quote, expansion or substitution"},
		"cat <<EOF\nbody":       {Line: 1, HereDoc: true, Reason: "unterminated heredoc"},
		"x=$(\necho ok":         {Line: 1, Reason: "unterminated quote, expansion or substitution"},
		"echo ok\ncat << $x\nx": {Line: 2, Reason: "shell construct cannot be read"},
	} {
		_, err := ReadShellScript(script, 16, 16)
		var read *ShellReadError
		if !errors.As(err, &read) || *read != want {
			t.Errorf("ReadShellScript(%q) error = %v, want %+v", script, err, want)
		}
	}
	for _, expansion := range []string{`$@`, `${A[@]}`, `${!prefix@}`} {
		if !ShellListExpansion(expansion) {
			t.Errorf("ShellListExpansion(%q) = false", expansion)
		}
	}
	for _, expansion := range []string{`$*`, `${A[*]}`, `${@:-x}`, `$x`} {
		if ShellListExpansion(expansion) {
			t.Errorf("ShellListExpansion(%q) = true", expansion)
		}
	}
}

// TestReadShellScript_Boundary pins the line and command bounds and empty scripts.
func TestReadShellScript_Boundary(t *testing.T) {
	if got, err := ReadShellScript("a\nb\nc", 3, 3); err != nil || len(got.Commands) != 3 {
		t.Fatalf("at the bounds: %d commands, %v", len(got.Commands), err)
	}
	for _, bounds := range [][2]int{{2, 3}, {3, 2}, {3, 0}} {
		if _, err := ReadShellScript("a\nb\nc", bounds[0], bounds[1]); err == nil {
			t.Errorf("bounds %v accepted", bounds)
		}
	}
	for words, want := range map[string]int{"if x=1 echo": 2, "a=1": 1, "> f printf": 2} {
		if got := ShellCommandStart(strings.Fields(words)); got != want {
			t.Errorf("ShellCommandStart(%q) = %d, want %d", words, got, want)
		}
	}
	for _, script := range []string{"", "\n", "# only"} {
		if got, err := ReadShellScript(script, 4, 4); err != nil || len(got.Commands) != 0 {
			t.Errorf("ReadShellScript(%q) = %+v, %v", script, got, err)
		}
	}
}
