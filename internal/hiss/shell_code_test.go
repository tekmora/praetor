// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package hiss

import (
	"reflect"
	"strings"
	"testing"
)

// Positive: code stays, quoted text and comments are blanked, a here-document body comes back
// as empty lines, and a backquoted substitution is written as $(...).
func TestShellCode_Positive_BlanksQuotesCommentsAndBodies(t *testing.T) {
	lines, ok := ShellCode("echo \"make test\" && go vet ./... # make\ncat <<'EOF'\nmake all\nEOF\nx=`go env GOPATH`", 10)
	want := []string{`echo "" && go vet ./... `, "cat <<", "", "", "x=$(go env GOPATH)"}
	if !ok || !reflect.DeepEqual(lines, want) {
		t.Fatalf("ShellCode = %q, %v; want %q", lines, ok, want)
	}
}

// Negative: an open quote, a here-document without its closing line and a script over the
// line bound are not readable.
func TestShellCode_Negative_UnreadableScripts(t *testing.T) {
	for name, script := range map[string]string{
		"open quote":        `echo "unclosed`,
		"open here-doc":     "cat <<EOF\nmake all",
		"over bound":        strings.Repeat("true\n", 10),
		"unreadable delim":  "cat <<E$X\nbody\nE$X",
		"open substitution": "x=$(go env",
	} {
		if lines, ok := ShellCode(script, 5); ok {
			t.Errorf("%s read as %q", name, lines)
		}
	}
}

// Boundary: the empty script is one empty line, a script at exactly the bound is read, and a
// CRLF script reads like its LF form.
func TestShellCode_Boundary_EmptyBoundAndCRLF(t *testing.T) {
	if lines, ok := ShellCode("", 1); !ok || !reflect.DeepEqual(lines, []string{""}) {
		t.Fatalf("empty script = %q, %v", lines, ok)
	}
	if _, ok := ShellCode("a\nb\nc", 3); !ok {
		t.Fatal("a script at the line bound was refused")
	}
	crlf, ok1 := ShellCode("make a\r\nmake b", 5)
	lf, ok2 := ShellCode("make a\nmake b", 5)
	if !ok1 || !ok2 || !reflect.DeepEqual(crlf, lf) {
		t.Fatalf("CRLF %q vs LF %q", crlf, lf)
	}
}

// These cases exercise comment boundaries, including the former forge scanner's
// quote, escape and word-splice fixtures.
var shellCodeContinuationCases = []struct {
	name   string
	script string
	want   []string
}{
	{"comment at word start", "#x", []string{""}},
	{"hash at word start with nothing after it", "#", []string{""}},
	{"hash after splice is part of a word", "a\\\n#x", []string{"a#x", ""}},
	{"hash after blank", "echo a #c", []string{"echo a "}},
	{"hash inside word", "a#b", []string{"a#b"}},
	{"hash after escaped blank", "a\\ #", []string{"a_#"}},
	{"continued hash payload", "a\\\n#x\\\ntrue", []string{"a#xtrue", "", ""}},
	{"comment line ends before next command", "#x\\\ntrue", []string{"", "true"}},
	{"inline comment ends before next command", "echo a #c\\\ntrue", []string{"echo a ", "true"}},
	{"end without a comment", "echo a\\\n b", []string{"echo a b", ""}},
	{"empty line", "", []string{""}},
	{"command without continuation", "echo a", []string{"echo a"}},
	{"hash in double quote", "NOTE=\"a \\\n# b\" go test \\\n-timeout 45m", []string{"NOTE=\"\" go test -timeout 45m", "", ""}},
	{"hash after double quote", "NOTE=\"a \\\n# b\" go test #c\\\ntrue", []string{"NOTE=\"\" go test ", "", "true"}},
	{"hash after single quote", "echo 'x \\\n#y' #c\\\ntrue", []string{"echo '' ", "", "true"}},
	{"hash after substitution", "NOTE=$(printf x)#tag go test \\\n-timeout 45m", []string{"NOTE=$(printf x)#tag go test -timeout 45m", ""}},
	{"hash after subshell", "(echo x)#tag\\\ntrue", []string{"(echo x)", "true"}},
	{"empty splice before a hash", "echo a\\\n\\\n#b", []string{"echo a#b", "", ""}},
	{"even backslash pair", "echo a\\\\\n#b", []string{"echo a_", ""}},
	{"splice inside operator", "a &\\\n& b", []string{"a && b", ""}},
	{"comment ends before empty splice", "echo x #c\\\n\\\nnext", []string{"echo x ", "next", ""}},
}

// TestShellCode_ContinuationBoundaries pins ShellCode behavior across line continuations, splices, and comment boundaries.
func TestShellCode_ContinuationBoundaries(t *testing.T) {
	for _, tc := range shellCodeContinuationCases {
		t.Run(tc.name, func(t *testing.T) {
			lines, ok := ShellCode(tc.script, 3)
			if !ok || !reflect.DeepEqual(lines, tc.want) {
				t.Fatalf("ShellCode = %q, %v; want %q", lines, ok, tc.want)
			}
		})
	}
}

// TestShellCode_HeredocNewlineAndDelimiterBoundaries checks heredoc newline, quoting, backslash, and delimiter edge cases, requiring valid cases to hide the body and invalid cases to be rejected.
func TestShellCode_HeredocNewlineAndDelimiterBoundaries(t *testing.T) {
	const after = "go test -timeout 45m"
	for _, tc := range []struct {
		name   string
		before string
		ok     bool
	}{
		{"newline on opening line", "cat <<EOF\ngo test -timeout 99m\nEOF\n", true},
		{"newline inside single quote", "cat <<EOF; echo 'one\nEOF\ntwo'\ngo test -timeout 99m\nEOF\n", true},
		{"newline inside double quote after code splice", "cat <<EOF; \\\necho \"one\ntwo\"\ngo test -timeout 99m\nEOF\n", true},
		{"comment ends despite trailing backslash", "cat <<EOF # comment\\\ngo test -timeout 99m\nEOF\n", true},
		{"substitution activates only its own body", "cat <<OUT; echo \"$(cat <<IN\ngo test -timeout 99m\nI\\\nN\nprintf x\n)\"\ngo test -timeout 99m\nOUT\n", true},
		{"unquoted delimiter across three physical lines", "cat <<EOF\ngo test -timeout 99m\nE\\\nO\\\nF\n", true},
		{"even trailing backslashes do not join", "cat <<EOF\ngo test -timeout 99m\\\\\nEOF\n", true},
		{"queued tab-stripped and quoted delimiters", "cat <<-ONE <<'TWO'\n\tO\\\nNE\nT\\\nWO\ngo test -timeout 99m\nTWO\n", true},
		{"quote never reaches a shell newline", "cat <<EOF; echo 'one\nEOF\n", false},
		{"quoted delimiter cannot close across a splice", "cat <<'EOF'\nE\\\nOF\n", false},
		{"delimiter-looking suffix of joined body line", "cat <<EOF\nnot-\\\nEOF\n", false},
		{"tabs inside joined delimiter are not stripped", "cat <<-EOF\nE\\\n\tOF\n", false},
		{"matching prefix still continues", "cat <<EOF\nEOF\\\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkHeredocBoundary(t, tc.before, after, tc.ok)
		})
	}
}

// checkHeredocBoundary checks that both parsers agree on validity and hide the body when valid.
func checkHeredocBoundary(t *testing.T, before, after string, ok bool) {
	t.Helper()
	script := before + after
	limit := strings.Count(script, "\n") + 1
	lines, codeOK := ShellCode(script, limit)
	commands, commandsOK := ShellCodeCommands(script, limit, nil)
	if codeOK != ok || commandsOK != ok {
		t.Fatalf("ShellCode ok = %v, ShellCodeCommands ok = %v; want %v", codeOK, commandsOK, ok)
	}
	if !ok {
		return
	}
	if len(lines) != limit || lines[limit-1] != after || strings.Contains(strings.Join(lines, "\n"), "99m") {
		t.Fatalf("ShellCode = %q; want body commands blanked and %q in the last slot", lines, after)
	}
	checkHeredocTrailingGoCommand(t, commands, limit-1, len(before), after)
}

// checkHeredocTrailingGoCommand checks that only the source-aligned go command after the body remains.
func checkHeredocTrailingGoCommand(t *testing.T, commands []ShellCodeCommand, line, offset int, after string) {
	t.Helper()
	var goCommands []ShellCodeCommand
	for _, command := range commands {
		if command.Words[0].Value == "go" {
			goCommands = append(goCommands, command)
		}
	}
	if len(goCommands) != 1 || goCommands[0].Line != line {
		t.Fatalf("go commands = %+v; want only the command after the body on line %d", goCommands, line)
	}
	words := goCommands[0].Words
	if len(words) != 4 || words[0].Span != [2]int{offset, offset + len("go")} ||
		words[1].Value != "test" || words[2].Value != "-timeout" || words[3].Value != "45m" {
		t.Fatalf("words = %+v; want source-aligned %q", words, after)
	}
}

// TestShellArguments proves argument words come from the original text, with redirections marked and substitutions kept as their own commands.
func TestShellArguments(t *testing.T) {
	const script = "X=1; env python3 2> log -X \"$(printf dev)\" -m py\\\nt\\est"
	commands, ok := ShellArguments(script, 2, 3)
	if !ok || len(commands) != 3 || len(commands[2]) != 7 {
		t.Fatalf("unexpected commands %+v, ok %v", commands, ok)
	}
	outer := commands[2]
	want := []ShellArgument{
		{Code: "env", Text: "env"},
		{Code: "python3", Text: "python3"},
		{Code: "2> log", Redirection: true},
		{Code: "-X", Text: "-X"},
		{Code: `"$____________"`, Text: ShellExpansion, Substituted: true},
		{Code: "-m", Text: "-m"},
		{Code: "pyt__st", Text: "pytest"},
	}
	if commands[0][0].Code != "printf" || commands[1][0].Code != "X=1" || !reflect.DeepEqual(outer, want) {
		t.Errorf("lost nested command or argument evidence: %+v", commands)
	}
}

// TestShellArgumentsBounds proves the command and word limits report truncation.
func TestShellArgumentsBounds(t *testing.T) {
	const script = "x\ny"
	if commands, ok := ShellArguments(script+"\n", 3, 2); !ok || len(commands) != 2 {
		t.Errorf("trailing newline at command limit: %+v, ok %v", commands, ok)
	}
	if _, ok := ShellArguments(script, 2, 0); ok {
		t.Error("accepted a zero command limit")
	}
	for _, invalid := range []string{script + "\n", "echo '", "x;y;z;w", "x;y\nz;w", "x $(y) $(z) $(w)"} {
		if _, ok := ShellArguments(invalid, 2, 3); ok {
			t.Errorf("accepted unreadable or over-bound command %q", invalid)
		}
	}
}

// TestShellArgumentsLiteral proves a literal dollar sign is kept apart from an expansion start.
func TestShellArgumentsLiteral(t *testing.T) {
	for _, tc := range []struct {
		word, literal string
		expanded      bool
	}{
		{`'cost$HOME'`, "cost$HOME", false},
		{`"cost\$HOME"`, "cost$HOME", false},
		{`"cost$"`, "cost$", false},
		{`"cost$HOME"`, "cost", true},
		{`cost${HOME}`, "cost", true},
		{`cost$((1+2))`, "cost0", false},
		{`cost$(printf x)`, "cost", true},
	} {
		commands, ok := ShellArguments("echo "+tc.word, 1, 2)
		if !ok || len(commands) == 0 || len(commands[len(commands)-1]) != 2 {
			t.Fatalf("unexpected commands for %q: %+v", tc.word, commands)
		}
		arg := commands[len(commands)-1][1]
		if arg.Literal() != tc.literal || arg.Expanded() != tc.expanded || arg.Substituted != (tc.expanded || strings.Contains(tc.word, "((")) || arg.Vanishes {
			t.Errorf("%q: got %+v, want %q without expansions, expanded %v", tc.word, arg, tc.literal, tc.expanded)
		}
	}
}

// TestShellArgumentsText proves that the literal text around an expansion stays readable, and that only a word made of expansions can vanish:
// unquoted ones, or a list between double quotes. The table writes an expansion as %.
func TestShellArgumentsText(t *testing.T) {
	for _, tc := range []struct {
		word, text string
		vanishes   bool
	}{
		{`plain`, "plain", false},
		{`$EXTRA`, "%", true},
		{`$@`, "%", true},
		{`$1`, "%", true},
		{`${EXTRA}`, "%", true},
		{`${EXTRA:-${OTHER:-a b}}`, "%", true},
		{`$(printf '%s' ")" x)`, "%", true},
		{"`printf x`", "%", true},
		{`$((1 + (2)))`, "0", false},
		{`$?`, "0", false},
		{`$#`, "0", false},
		{`${#EXTRA}`, "0", false},
		{`$$-x`, "0-x", false},
		{`${?}`, "0", false},
		{`$?abc`, "0abc", false},
		{`$#abc`, "0abc", false},
		{`${#}`, "0", false},
		{`${A}${B}`, "%%", true},
		{`"$EXTRA"`, "%", false},
		{`$A""`, "%", false},
		{`""$A`, "%", false},
		{`$1abc`, "%abc", false},
		{`${EXTRA}echo`, "%echo", false},
		{`${EXTRA}_`, "%_", false},
		{`$EXTRA/echo`, "%/echo", false},
		{`$(printf x)echo`, "%echo", false},
		{`-${EMPTY}m`, "-%m", false},
		{`-"${EMPTY}"'m'`, "-%m", false},
		{`-${A:-$B}m${C}pytest`, "-%m%pytest", false},
		{`'${NO}'m`, "${NO}m", false},
		{`$'echo'`, "echo", false},
		{`-$'m'`, "-m", false},
		{`$'a\tb'`, "a\tb", false},
		{`$'\x6d\141\u006b\U00000065'`, "make", false},
		{`$'\x6dake'\'`, "make'", false},
		{`$'a\'\"\?\\b'`, `a'"?\b`, false},
		{`$'\q\cA\e\400'`, "\\q\x01\x1b", false},
		{`$'ma\0ke'`, "ma", false},
		{`$'\xzz'`, `\xzz`, false},
		{`$'\x{6d}ake'`, "make", false},
		{`<(printf x)`, "%", false},
	} {
		requireArgumentText(t, tc.word, tc.text, tc.vanishes)
	}
}

// requireArgumentText reads word as the argument of a command and compares its text, with % for an expansion, and whether it can vanish.
func requireArgumentText(t *testing.T, word, text string, vanishes bool) {
	t.Helper()
	commands, ok := ShellArguments("echo "+word, 1, 4)
	if !ok || len(commands) == 0 {
		t.Fatalf("%q unreadable: %+v", word, commands)
	}
	words := commands[len(commands)-1]
	if want := strings.ReplaceAll(text, "%", ShellExpansion); len(words) != 2 || words[1].Text != want || words[1].Vanishes != vanishes {
		t.Errorf("%q: got %+v, want text %q vanishes %v", word, words, want, vanishes)
	}
}

// TestShellArgumentsText_QuotedLists proves that a list between double quotes can be no word at all, and that a quoted scalar stays one.
func TestShellArgumentsText_QuotedLists(t *testing.T) {
	for _, tc := range []struct {
		word, text string
		vanishes   bool
	}{
		{`"$@"`, "%", true},
		{`"${@}"`, "%", true},
		{`"${@:2}"`, "%", true},
		{`"${@: -1}"`, "%", false},
		{`"${@: -1:1}"`, "%", false},
		{`"${@: -2}"`, "%", true},
		{`"${@:(-2)}"`, "%", true},
		{`"${@: -1:0}"`, "%", true},
		{`"${@:0:0}"`, "%", true},
		{`"${@:$#}"x`, "%x", false},
		{`"${@:(-1)}"`, "%", false},
		{`"${@:0}"`, "%", false},
		{`"${@:0:1}"`, "%", false},
		{`"${@:$#}"`, "%", false},
		{`"${@:$N}"`, "%", true},
		{`"${ARGS[@]: -1}"`, "%", true},
		{`$"$@"`, "%", true},
		{`$"x"`, "x", false},
		{`"${ARGS[@]}"`, "%", true},
		{`"${ARGS[@]/a/b}"`, "%", true},
		{`"${!ARGS[@]}"`, "%", true},
		{`"${!PRE@}"`, "%", true},
		{`"${!REF}"`, "%", true},
		{`"${!1}"`, "%", true},
		{`"${!ARGS[*]}"`, "%", false},
		{`"${!PRE*}"`, "%", false},
		{`"${!REF:-x}"`, "%", false},
		{`"${!#}"`, "%", false},
		{`"$@""$@"`, "%%", true},
		{`"$A$@"`, "%%", true},
		{`$A"$@"`, "%%", true},
		{`"$@"$A`, "%%", true},
		{`"$*"`, "%", false},
		{`"${ARGS[*]}"`, "%", false},
		{`"${ARGS[0]}"`, "%", false},
		{`"${@:-x}"`, "%", false},
		{`"${ARGS[@]:-}"`, "%", false},
		{`"${ARGS[@]-}"`, "%", false},
		{`"${#ARGS[@]}"`, "0", false},
		{`"$@""$A"`, "%%", false},
		{`"$@"""`, "%", false},
		{`"$@"''`, "%", false},
		{`x"$@"`, "x%", false},
		{`"x$@"`, "x%", false},
		{`"$@ "`, "% ", false},
	} {
		requireArgumentText(t, tc.word, tc.text, tc.vanishes)
	}
}

// TestShellArgumentsRedirections proves that a redirection keeps its descriptor and operand, and its place between the words. A + stands where
// no blank does.
func TestShellArgumentsRedirections(t *testing.T) {
	for script, want := range map[string]string{
		"a >b c":               "a [>b] c",
		"a 2> b c":             "a [2> b] c",
		"a c 2>&1 >b":          "a c [2>&1] [>b]",
		"a {out}>b c":          "a [{out}>b] c",
		"a {out[0]}>b c":       "a [{out[0]}>b] c",
		"a {o-t}>b c":          "a {o-t} +[>b] c",
		"a c>b":                "a c +[>b]",
		"a c>b d":              "a c +[>b] d",
		"a>b":                  "a +[>b]",
		"a c>b>d":              "a c +[>b] +[>d]",
		"a \"c\">b":            "a \"_\" +[>b]",
		"a &>>b c":             "a [&>>b] c",
		"a >\"$(true)\" c":     "a [>\"$______\"] c",
		"a <<END c\nbody\nEND": "a [<<___] c",
	} {
		commands, ok := ShellArguments(script, 3, 2)
		if !ok || len(commands) == 0 {
			t.Fatalf("%q unreadable", script)
		}
		var got []string
		for _, word := range commands[len(commands)-1] {
			text := word.Code
			if word.Redirection {
				text = "[" + text + "]"
			}
			if word.Joined {
				text = "+" + text
			}
			got = append(got, text)
		}
		if text := strings.Join(got, " "); text != want {
			t.Errorf("%q: got %q, want %q", script, text, want)
		}
	}
}

// TestShellArgumentsText_ManyExpansions reads a word of 100000 expansions.
func TestShellArgumentsText_ManyExpansions(t *testing.T) {
	const count = 100000
	commands, ok := ShellArguments("echo "+strings.Repeat("${A}", count), 1, 2)
	if !ok || len(commands) != 1 || commands[0][1].Text != strings.Repeat(ShellExpansion, count) || !commands[0][1].Vanishes {
		t.Fatalf("a word of %d expansions was misread, ok %v", count, ok)
	}
}

// TestShellCodeCommands_SourceWords tests extraction of command words, source text, and values across substitutions and continuations.
func TestShellCodeCommands_SourceWords(t *testing.T) {
	script := "NOTE=$(printf x)#tag go test -time\\\nout \"45m\" # -timeout 99m\\\ntrue"
	commands, ok := ShellCodeCommands(script, 3, nil)
	want := []ShellCodeCommand{
		{Line: 0, Words: []ShellCodeWord{
			{Code: "printf", Text: "printf", Value: "printf", Span: [2]int{7, 13}},
			{Code: "x", Text: "x", Value: "x", Span: [2]int{14, 15}},
		}},
		{Line: 0, Prefix: []ShellCodeWord{
			{Code: "NOTE=___________#tag", Text: "NOTE=$(printf x)#tag", Value: "NOTE=$(printf x)#tag", Span: [2]int{0, 20}},
		}, Words: []ShellCodeWord{
			{Code: "go", Text: "go", Value: "go", Span: [2]int{21, 23}},
			{Code: "test", Text: "test", Value: "test", Span: [2]int{24, 28}},
			{Code: "-timeout", Text: "-timeout", Value: "-timeout", Span: [2]int{29, strings.Index(script, " \"45m\"")}},
			{Code: "\"___\"", Text: "\"45m\"", Value: "45m", Span: [2]int{strings.Index(script, "\"45m\""), strings.Index(script, " # -timeout")}},
		}},
		{Line: 2, Words: []ShellCodeWord{{Code: "true", Text: "true", Value: "true", Span: [2]int{len(script) - 4, len(script)}}}},
	}
	if !ok || !reflect.DeepEqual(commands, want) {
		t.Fatalf("ShellCodeCommands = %+v, %v; want %+v", commands, ok, want)
	}
}

// TestShellCodeCommands_QuotedContinuationSource verifies retention or removal of spliced newlines within single and double quotes.
func TestShellCodeCommands_QuotedContinuationSource(t *testing.T) {
	for _, tc := range []struct {
		name string
		line string
		want string
	}{
		{"single quote preserves splice", "echo '45\\\nm'", "'45\\\nm'"},
		{"double quote removes splice", "echo \"45\\\nm\"", "\"45m\""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			commands, ok := ShellCodeCommands(tc.line, 2, nil)
			if !ok || len(commands) != 1 || len(commands[0].Words) != 2 || commands[0].Words[1].Text != tc.want {
				t.Fatalf("ShellCodeCommands = %+v, %v; want one argument with source %q", commands, ok, tc.want)
			}
		})
	}
}

// TestShellCodeCommands_Bounds pins upper limits and rejection of unclosed constructs and command counts exceeding bounds.
func TestShellCodeCommands_Bounds(t *testing.T) {
	for _, script := range []string{
		"echo a\\\n\\\n#b",
		"echo 'unclosed",
		strings.Repeat("true;", maxShellCommands) + "true",
	} {
		if commands, ok := ShellCodeCommands(script, 2, nil); ok {
			t.Errorf("ShellCodeCommands(%q) read %d commands; want unreadable", script[:min(len(script), 30)], len(commands))
		}
	}
	atBound := strings.Repeat("true;", maxShellCommands-1) + "true"
	if commands, ok := ShellCodeCommands(atBound, 1, nil); !ok || len(commands) != maxShellCommands {
		t.Fatalf("read %d commands, %v; want the %d-command boundary", len(commands), ok, maxShellCommands)
	}
}

// TestShellCodeCommands_OpaqueSourceSpans verifies handling of opaque literal spans and rejection of invalid span ranges.
func TestShellCodeCommands_OpaqueSourceSpans(t *testing.T) {
	script := "$(VAR) 'x'\\y; true"
	commands, ok := ShellCodeCommands(script, 1, map[int]int{0: len("$(VAR)")})
	if !ok || len(commands) != 2 || len(commands[0].Words) != 2 {
		t.Fatalf("ShellCodeCommands = %+v, %v; want an opaque command and true", commands, ok)
	}
	words := commands[0].Words
	if words[0].Code != "______" || words[0].Value != "$(VAR)" || words[1].Value != "xy" {
		t.Fatalf("words = %+v; want opaque $(VAR) and unquoted xy", words)
	}
	for _, spans := range []map[int]int{{0: len(script) + 1}, {0: 6, 3: 7}} {
		if _, ok := ShellCodeCommands(script, 1, spans); ok {
			t.Errorf("accepted invalid opaque spans %v", spans)
		}
	}
}

// TestShellArguments_SubstitutionKeepsItsDollarSign: a word with a command substitution never reads as a plain name.
func TestShellArguments_SubstitutionKeepsItsDollarSign(t *testing.T) {
	for _, word := range []string{"$(git branch)", "`git branch`", "HEAD:$(cat name)", "refs/heads/`cat name`", `"$(cat name)"`, "$(echo $(cat name))", "$(echo `cat $(pwd)/name`)", `$(cat "$(pwd)/name")`} {
		commands, ok := ShellArguments("git push origin "+word, 1, 4)
		if !ok {
			t.Fatalf("%s: unreadable", word)
		}
		var push []ShellArgument
		for _, command := range commands {
			if command[0].Code == "git" && command[1].Code == "push" {
				push = command
			}
		}
		if len(push) != 4 || !push[3].Expanded() || strings.Count(push[3].Code, "$") != 1 || len(push[3].Code) != len(word) {
			t.Errorf("%s: %+v", word, push)
		}
	}
}

// TestShellArguments_DataIsMarked proves that the elements of an array and the patterns of a case statement are marked, and that what runs
// beside them is not: a substitution in one, the command behind an array, the items of the statement and what follows it. The table writes a ~ in
// front of a command that is data.
func TestShellArguments_DataIsMarked(t *testing.T) {
	for script, want := range map[string]string{
		`a=("make" gcc); b`:                      "a=|~\"____\" gcc|b",
		"a=(\n  \"make\"\n  # x\n  pytest\n)\nb": "a=|~\"____\"|~pytest|b",
		`local -a a+=(make) c`:                   "local -a a+=|~make|c",
		`a=($(make x) y); b`:                     "make x|a=|~$________ y|b",
		`a=(b (make) c) d`:                       "a=|~b|~make|~c|d",
		`a=(b) make`:                             "a=|~b|make",
		`a= b (make)`:                            "a= b|make",
		"a=\n(make)":                             "a=|make",
		`case $t in make|"go") a;; (tox) b;; esac; c`:    "case $t in make|~\"__\"|a|~tox|b|esac|c",
		"case $t in\n  make) a ;;\n  *)\n    b\nesac\nc": "case $t in|~make|a|~*|b|esac|c",
		"case $t\nin make) a;; esac":                     "case $t|~in make|a|esac",
		`case $t in $(make)) a;; esac`:                   "make|case $t in $______|a|esac",
		`x=$(case $t in (make) a;; esac); b`:             "case $t in|~make|a|esac|x=$____________________________|b",
		`echo case x in make; make`:                      "echo case x in make|make",
		`case x in esac; make`:                           "case x in esac|make",
		"case x in esac\nmake":                           "case x in esac|make",
		"case x\nin esac\nmake":                          "case x|~in esac|make",
		`case x in a) case y in esac; make;; esac; b`:    "case x in a|case y in esac|make|esac|b",
	} {
		commands, ok := ShellArguments(script, 10, 20)
		if !ok {
			t.Errorf("%q unreadable", script)
			continue
		}
		var got []string
		for _, command := range commands {
			mark, words := "", make([]string, len(command))
			for i, word := range command {
				words[i] = word.Code
				if word.Data {
					mark = "~"
				}
			}
			got = append(got, mark+strings.Join(words, " "))
		}
		if text := strings.Join(got, "|"); text != want {
			t.Errorf("%q: got %q, want %q", script, text, want)
		}
	}
}

// Only a physical blank line terminates a quoted empty delimiter.
func TestShellArgumentsEmptyDelimiter(t *testing.T) {
	for _, body := range []string{"", "body\n"} {
		open := "cat <<''\n" + body
		if _, ok := ShellArguments(open, 6, 2); ok {
			t.Errorf("accepted missing empty terminator in %q", open)
		}
		if _, ok := ShellArguments(open+"\n", 6, 2); !ok {
			t.Errorf("lost real empty terminator after %q", open)
		}
	}
}
