// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"encoding/json"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// heredocFlagged is the command that no text may hide.
const heredocFlagged = "git commit -n -m x"

// heredocCase is one command and whether both guards refuse it. C in a command stands for heredocFlagged.
type heredocCase struct {
	name, command string
	refused       bool
}

// text is the command with the flagged one in the place of C.
func (c heredocCase) text() string { return strings.ReplaceAll(c.command, "C", heredocFlagged) }

// heredocWordCases are forms of a delimiter. The document of a refused form ends for the shell at the first body line, and C follows. A
// reader that takes only a part of the word waits for the last line and reads C as text. Some are controls that the guard refused before as
// well: tab stripping behind a blank, an escape at the start, and a substitution or parenthesis behind a word with a dot.
func heredocWordCases() []heredocCase {
	return []heredocCase{
		{"bare then single quoted", "cat <<E'OF'\nEOF\nC\nE", true},
		{"single quoted then bare", "cat <<'E'OF\nEOF\nC\nE", true},
		{"double quoted then bare", "cat <<\"E\"OF\nEOF\nC\nE", true},
		{"two quoted parts", "cat <<'E''OF'\nEOF\nC\nE", true},
		{"tab stripping form", "cat <<-E'OF'\nEOF\nC\nE", true},
		{"tab stripping form behind a blank", "cat <<- E'OF'\nEOF\nC\n-", true},
		{"tab stripping form with a substitution", "cat <<- $(x)\n$(x)\nC\n-", true},
		{"escaped letter", "cat <<EO\\F\nEOF\nC\nEO", true},
		{"escaped blank", "cat <<EOF\\ x\nEOF x\nC\nEOF", true},
		{"parameter text", "cat <<EOF$X\nEOF$X\nC\nEOF", true},
		{"backquoted text", "cat <<E`x`\nE`x`\nC\nE", true},
		{"escape in double quotes", "cat <<\"EOF\\$\"\nEOF$\nC\nEOF\\$", true},
		{"quotes inside quotes", "cat <<'\"EOF\"'\n\"EOF\"\nC\nEOF", true},
		{"further word characters", "cat <<EOF.txt\nEOF.txt\nC\nEOF", true},
		{"number sign inside the word", "cat <<EOF#x\nEOF#x\nC\nEOF", true},
		{"process substitution behind the word", "cat <<EOF<(x)\nEOF<(x)\nC\nEOF", true},
		{"process substitution behind a quoted word", "cat <<'E'>(x)\nE>(x)\nC\nE", true},
		{"process substitution behind an escaped word", "cat <<\\EOF<(x)\nEOF<(x)\nC\nEOF", true},
		{"process substitution behind a word with a dot", "cat <<E.F<(x)\nE.F<(x)\nC\nE.F", true},
		{"message document with a process substitution", "git commit -F - <<EOF<(x)\nfix: x\nEOF<(x)\nC\nEOF", true},
		{"process substitution on a joined line", "cat <<EOF<\\\n(x)\nEOF<(x)\nC\nEOF", true},
		{"parenthesis behind the word", "cat <<E.F(x)\nE.F(x)\nC\nE.F", true},
		{"word escaped at its start", "cat <<\\EOF\nEOF\nC\nEOF", true},
		{"process substitution behind a joined input sign", "cat <<EOF>\\\n(x)\nEOF>(x)\nC\nEOF", true},

		{"bare word", "cat <<EOF\nC\nEOF", false},
		{"single quoted word", "cat <<'EOF'\nC\nEOF", false},
		{"double quoted word", "cat <<\"EOF\"\nC\nEOF", false},
		{"escaped word", "cat <<\\EOF\nC\nEOF", false},
		{"word with a dot", "cat <<EOF.txt\nC\nEOF.txt", false},
		{"quoted words with blanks", "cat <<'END OF IT'\nC\nEND OF IT", false},
		{"tab stripping bare word", "cat <<-EOF\n\tC\n\tEOF", false},
		{"no blank in front", "cat<<EOF\nC\nEOF", false},
		{"word before a redirection", "cat <<EOF>out\nC\nEOF", false},
		{"word before an input", "cat <<EOF<in\nC\nEOF", false},
		{"word before an escaped file name", "cat <<EOF>\\out\nC\nEOF", false},
		{"word before an escaped input name", "cat << EOF<\\in\nC\nEOF", false},
		{"word before a blank and an escaped file name", "cat << EOF >\\out\nC\nEOF", false},
		{"word before a pipe", "cat <<'EOF'|sort\nC\nEOF", false},
		{"word before a list", "cat <<EOF;ls\nC\nEOF", false},
		{"word with a dot at its end", "cat <<EOF.\nC\nEOF.", false},
		{"quoted word in front", "cat \"a\"<<EOF\nC\nEOF", false},
		{"two documents", "cat <<A <<'B'\nC\nA\nC\nB", false},
	}
}

// heredocEndCases are documents and substitutions that a shell ends elsewhere than a simple reader does. The refused forms without the literal
// flag are controls, and so are some others: the guard refused them before as well.
func heredocEndCases() []heredocCase {
	return []heredocCase{
		{"closing line joined over a backslash", "cat <<EOF\nEO\\\nF\nC\nEOF", true},
		{"joined behind tabs", "cat <<-EOF\n\tEO\\\nF\nC\nEOF", true},
		{"closing line that belongs to the line before", "cat <<EOF\nx\\\nEOF\nC\nEOF", true},
		{"parenthesis behind the delimiter", "x=$(cat <<EOF\nEOF)\nC\nEOF\n)", true},
		{"the same with a quoted word", "x=$(cat <<'EOF'\nEOF y )\nC\nEOF\n)", true},
		{"the same over a joined line", "x=$(cat <<EOF\nEOF\\\n)\nC\nEOF\n)", true},
		{"the same in a process substitution", "cat <(cat <<EOF\nEOF)\nC\nEOF\n)", true},
		{"comment that a backquote ends", "x=`: # a `; C #\n`", true},
		{"backquote in a document", "x=`cat <<'EOF'\ntext `\nC\n: `\nEOF\n`", true},
		{"substitution closed before its document", "x=$(cat <<EOF)|cat\n(\nC\nEOF\n)", true},
		{"substitution closed, group before the line end", "x=$(cat <<EOF); (\nC\nEOF\n)", true},
		{"group closed, pipe into a group", "(cat <<EOF) | (\nC\nEOF\n)", true},
		{"second substitution behind the closed one", "x=$(cat <<EOF)$(\nC\nEOF\n)", true},
		{"line end in a substitution behind the document", "cat <<EOF $(\nC\n)\nEOF", true},
		{"parenthesis opened behind the document", "cat <<EOF; (\nEOF\n)\nC\nEOF", true},
		{"group with a comment behind the document", "cat <<EOF; (true # c\nEOF\n)\nC\nEOF", true},
		{"group with a joined line behind the document", "cat <<EOF; (true \\\n\nEOF\n)\nC\nEOF", true},
		{"shift behind inner parentheses", "(( x = (a*(b+1))<<n\n))\nC\nn\n))", true},
		{"shift behind inner parentheses in an expansion", "echo $(( (2*(3))<<EOF\n))\nC\nEOF\n))", true},
		{"shift in the index of an array", "a=([1<<EOF\n]=1)\nC\nEOF\n)", true},
		{"document in an array", "a=(<<EOF\nC\nEOF\n)", true},
		{"function substitution in a document", "cat <<EOF\n${ C; }\nEOF", true},
		{"value substitution in a document", "cat <<EOF\n${|C; }\nEOF", true},
		{"function substitution in a message", "git commit -m \"${ C; }\"", true},
		{"joined substitution in a document", "cat <<EOF\n$\\\n(C)\nEOF", true},
		{"joined substitution in a message", "git commit -m \"$\\\n(C)\"", true},
		{"operator joined over a line", "cat <\\\n<A\ngit commit -m '\nA\nC\n: '", true},
		{"shift in arithmetic", "((1<<EOF\n))\nC\nEOF\n))", true},
		{"shift in an arithmetic expansion", "echo $((1<<EOF\n))\nC\nEOF\n))", true},
		{"shift in old arithmetic", "echo $[1<<EOF]\nC\nEOF]", true},
		{"shift in an index", "a[1<<EOF]=1\nC\nEOF]=1", true},
		{"shift in an index before a clean word", "a[1 <<EOF ]=1\nC\nEOF", true},
		{"shift in an index with a blank", "a[1 <<EOF]=1\nC\nEOF]=1", true},
		{"shift in a parameter offset", "echo ${x:1<<EOF}\nC\nEOF}", true},
		{"opener as a default value", "echo ${x:-<<EOF}\nC\nEOF}", true},
		{"parameter over lines behind a document", "cat <<EOF; echo ${x:-\nEOF\n}\ngit commit -m '\nEOF\nC\n: '", true},
		{"case behind a separator with no blank", "git commit -m \"$(true;case x in x) C;; esac)\"", true},
		{"case behind a function head", "git commit -m \"$(f()case x in x) C;; esac; f)\"", true},
		{"case on a joined line", "git commit -m \"$( \\\ncase x in x) C;; esac)\"", true},
		{"case pattern in a message", "git commit -m \"$(case x in x) C;; esac)\"", true},
		{"parenthesis as a default value", "git commit -m \"$(echo ${x:-)}; C)\"", true},
		{"read-only words behind an ANSI string", "echo $'\\' && grep ' ; C #'", true},
		{"escaped quote in an ANSI string", "echo $'\\' <<EOF ' #'\nC\nEOF", true},

		{"flag in an ANSI string", "git commit -m x $'-n'", true},
		{"flag of am in an ANSI string", "git am $'-n' p.patch", true},
		{"unknown argument behind a default value", "F=-n; git commit -m \"${1:-a b}\" $F", true},
		{"unknown argument behind a delimiter on a joined line", "F=-n; cat <<\\EOF<\\\n(x)\nEOF<(x)\ngit commit -m x $F\nEOF", true},
		{"unknown argument behind the word case", "F=-n; echo case closed; git commit -m x $F", true},
		{"unknown argument behind a document over more lines than the bound", "echo \"$^\"; git commit -F - <<EOF\n" + strings.Repeat("x\n", 300) + "EOF", true},
	}
}

// heredocReadCases are messages, documents and arithmetic that the reader takes apart, or that hold no flag beside a form it does not know.
func heredocReadCases() []heredocCase {
	return []heredocCase{
		{"test beside a document, with the flag of a later program", "git commit -F - <<'EOF'\nfix: x\nEOF\n[[ -n x ]] && tail -n 1 log", false},
		{"word that ends in case", "git commit -m x && echo lowercase text | tail -n 1", false},
		{"assignment in an arithmetic command", "((x=1)); git commit -m 'mention -n here'", false},
		{"assignment in an arithmetic expansion in a message", "git commit -m \"mention -n $((x=1))\"", true},
		{"text line with a parenthesis behind the delimiter in a substitution", "git commit -m \"$(cat <<'EOF'\nEOF done (see above)\n-n mentioned\nEOF\n)\"", true},
		{"parameter named case", "case=word; echo $case && git commit -m 'mention -n here'", false},
		{"parameter named case behind the commit", "git commit -m 'mention -n here' && echo $case | tail -n 1", false},
		{"parameters by prefix in a message", "git commit -m \"${!prefix*}\" | tail -n 1", false},
		{"document in a message beside a document", "git commit -F - <<A -m \"$(cat <<B\nC\nB\n)\"\nC\nA", false},
		{"message of a commit", "git commit -m \"$(cat <<'EOF'\nfix(x): a (b)\n\n1) `-n` ${ x; } $((1<<2))\nEOF\n)\"", false},
		{"quoted word keeps a backslash", "cat <<'EOF'\nEO\\\nF\nC\nEOF", false},
		{"line of two backslashes", "cat <<EOF\nx\\\\\nC\nEOF", false},
		{"last text line of two backslashes", "cat <<EOF\nC\nx\\\\\nEOF", false},
		{"text line with a parenthesis outside a substitution", "cat <<EOF\nEOFError (y)\nC\nEOF", false},
		{"joined text lines", "cat <<EOF\nx\\\ny\nC\nEOF", false},
		{"delimiter at the start of a text line", "git commit -m \"$(cat <<EOF\nEOFx\nC\nEOF\n)\"", false},
		{"plain parameters", "cat <<EOF\n${HOME} ${x:-y} \\${ z $5 it's\nC\nEOF", false},
		{"function substitution in single quotes", "git commit -m '${ C; }'", false},
		{"continued command line", "git commit \\\n  -F - <<EOF\nC\nEOF", false},
		{"arithmetic and defaults beside a commit", "git commit -m x && echo \"$((1+2)) ${x:-y} ${#x} ${a[@]}\" | tail -n 1", false},
		{"unread form without the flag", "cat <<EOF; echo ${x:-a b}\ntext\nEOF\ngit commit -m x", false},
		{"unread delimiter without the flag", "cat <<E'OF'\ntext\nEOF\ngit commit -m x", true},
		{"joined line behind the output sign, without the flag", "cat <<EOF>\\\n(x)\ntext\nEOF\ngit commit -m x", true},
		{"joined line behind the input sign, without the flag", "cat <<EOF<\\\n(x)\ntext\nEOF\ngit commit -m x", true},
		{"substitution over lines behind a document, without the flag", "git commit -m x; cat <<EOF $(\nls\n)\nEOF", false},
		{"document without text in a substitution, without the flag", "git commit -m x; y=$(cat <<EOF)", true},
		{"unread form in a message without the flag", "git commit -m \"$(case x in x) echo y;; esac)\"", false},
		{"text line with a parenthesis behind the delimiter", "(git commit -F - <<'EOF'\nfix: x\nEOFError (y) handled\nEOF\n)", false},
	}
}

// heredocRefusal names the reason of a refusal: the skip flag rule, or a command that the reader cannot take apart; empty for any other.
func heredocRefusal(reason string) string {
	for _, known := range []string{BuiltinRules()[1].RefusalPrefix(), "[BLOCKED BY HISS] Invalid hook input: "} {
		if strings.HasPrefix(reason, known) {
			return known
		}
	}
	return ""
}

// TestParityHeredocForms feeds each form to the Go rule and to the engine's Python guard. Nothing is executed.
func TestParityHeredocForms(t *testing.T) {
	interpreter := testsupport.PythonInterpreter(t)
	builtin := policy(t)
	for _, tc := range slices.Concat(heredocWordCases(), heredocEndCases(), heredocReadCases()) {
		t.Run(tc.name, func(t *testing.T) {
			payload := commandPayload(t, map[string]any{"tool_input": map[string]string{"command": tc.text()}})
			python := runGuardScript(t, interpreter, pythonGuard, payload, nil, guardEnvironment())
			verdict := builtin.Command(tc.text())
			if (verdict.Outcome != Allow) != tc.refused || (python.exit != 0) != tc.refused {
				t.Fatalf("Go outcome %v, Python rc=%d, want refusal %v: %s", verdict.Outcome, python.exit, tc.refused, verdict.Reason)
			}
			if kind := heredocRefusal(verdict.Reason); tc.refused && (kind == "" || kind != heredocRefusal(string(python.stderr))) {
				t.Errorf("want one reason from both\nGo: %s\nPython: %s", verdict.Reason, python.stderr)
			}
		})
	}
}

// heredocWords are the delimiters of the random commands. The guard before this reader could not read the last two.
var heredocWords = []string{
	"EOF", "'EOF'", `"EOF"`, "EOF<(x)", "'EOF'>(x)", "EOF(x)", "EOF<\\\n(x)", "E'OF'", `'E'OF`, `EO\F`, "EOF#", "EOF$X", `'"EOF"'`, "E$(x)", "EOF)", "EOF`", "-", "EOF]", "EOF}", "$'EOF'", `EOF>\out`, `\EOF`, "EOF.x",
}

// heredocRandomCommand puts parts of documents, substitutions, arithmetic and quotes together at random, around one flagged line.
func heredocRandomCommand(random *rand.Rand, words []string, flagged string) string {
	pick := func(parts []string) string { return parts[random.IntN(len(parts))] }
	lines := []string{
		"EOF", "EO\\\nF", "\\\nEOF", "EOF)", "EOF`", "`", ")", "E", "-", "\tEOF", `x\`, `x\\`, "'", `"`, "EOF}", "${ ", "}", `$\`, "$(", "#", "text", "cat <<EOF",
		"((", "))", "${x:-", "$'", "]", "EOF]=1", ";; esac", "git commit -m '", "<\\",
	}
	heads := []string{
		"", "", "x=$(", `x="$(`, "x=`", "(", "cat <(", "git commit -m ", `git commit -m "$(`, "git commit -F - ", "((", "echo $((", "echo $[", "a[", "echo ${x:",
		"echo ${x:-", "echo $'\\' ", `git commit -m "$(case a in a) `, "time ",
	}
	tails := []string{
		"", "", "", ";", "|cat", " #c", " <<A", " \\\n", ")", " '", "; (true # c", "; (true \\\n", "; (echo 'a\nb'", ` "`, " $(", " `", " ${ ", "; (", "]", "}", "]=1", "))", ";; esac)", "' #'", " <\\\n<A",
	}
	var b strings.Builder
	b.WriteString(pick(heads) + pick([]string{"cat ", ""}) + pick([]string{"<<", "<<-", "<< ", "<<- "}) + pick(words) + pick(tails) + "\n")
	for range random.IntN(4) {
		b.WriteString(pick(lines) + "\n")
	}
	b.WriteString(flagged + "\n")
	for range random.IntN(4) {
		b.WriteString(pick(lines) + "\n")
	}
	return b.String() + pick([]string{"", ")", `)"`, "`", "A\n", "EOF\n)", "EOF\n", "}", "))"})
}

// heredocGuardProgram judges a list of commands in one process of the guard at argv[1]. Its admission check is out of scope here.
const heredocGuardProgram = `import contextlib, io, json, runpy, sys
guard = runpy.run_path(sys.argv[1])
audit = guard.get("audit_command")
if audit:
    audit.__globals__["check_admission"] = lambda command: True
def allows(command):
    if audit:
        with contextlib.redirect_stderr(io.StringIO()):
            return bool(audit(command))
    try:
        guard["check_command"](command)
    except guard["Blocked"]:
        return False
    return True
json.dump([allows(command) for command in json.load(sys.stdin)], sys.stdout)
`

// heredocPriorGuard is the interceptor that adopters got before the reader knew these forms.
const heredocPriorGuard = "../adopt/testdata/evasion/before-heredoc-delimiter-word.block_evasion.py.txt"

// heredocPythonAllows returns the answer of one Python guard to each command.
func heredocPythonAllows(t *testing.T, guard string, commands []string) []bool {
	t.Helper()
	payload, err := json.Marshal(commands)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := util.WithCommandStdin(testsupport.DeadlineContext(t), payload)
	if err != nil {
		t.Fatal(err)
	}
	result, err := util.RunCommandBytes(ctx, "", testsupport.PythonInterpreter(t), 1<<20, "-B", "-c", heredocGuardProgram, guard)
	if err != nil {
		t.Fatalf("python guard: %v: %s", err, result.Stderr)
	}
	var allows []bool
	if err := json.Unmarshal(result.Stdout, &allows); err != nil || len(allows) != len(commands) {
		t.Fatalf("%d answers for %d commands: %v", len(allows), len(commands), err)
	}
	return allows
}

// TestParityHeredocRandomCommands holds the two readers to one answer on 4,000 random commands of a fixed seed.
func TestParityHeredocRandomCommands(t *testing.T) {
	random := rand.New(rand.NewPCG(20261223, 1))
	commands := make([]string, 4000)
	for i := range commands {
		commands[i] = heredocRandomCommand(random, heredocWords, heredocFlagged)
	}
	builtin := policy(t)
	allowed := 0
	for i, python := range heredocPythonAllows(t, pythonGuard, commands) {
		verdict := builtin.Command(commands[i])
		if (verdict.Outcome == Allow) != python {
			t.Errorf("Go allows=%v Python allows=%v: %q: %s", verdict.Outcome == Allow, python, commands[i], verdict.Reason)
		}
		if python {
			allowed++
		}
	}
	if allowed == 0 || allowed == len(commands) {
		t.Fatalf("%d of %d commands allowed: the mix compares nothing", allowed, len(commands))
	}
}

// reportNewlyAllowed fails a command that was refused before and passes now. A command whose document can end on a joined line
// is left out: Bash ends it there, and the guard before this reader waited for a physical line, so it judged what stands in the
// document or refused the document as unterminated.
func reportNewlyAllowed(t *testing.T, command string) {
	t.Helper()
	if strings.Contains(command, "EO\\\nF") || strings.Contains(command, "\\\nEOF") {
		return
	}
	t.Errorf("refused before and allowed now: %q", command)
}

// TestHeredocGuardOnlyAddsRefusals: whatever the guard refused before it knew these forms, it refuses still. The two delimiters that it
// reads now and could not before are left out, and so is a refusal of a command with a joined closing line. A form that the reader does
// not know once ended its scan, and a flag in a variable or in an ANSI string behind it passed.
func TestHeredocGuardOnlyAddsRefusals(t *testing.T) {
	random := rand.New(rand.NewPCG(20261223, 2))
	flagged := []string{heredocFlagged, "F=-n; git commit -m x $F", "git commit -m x $'-n'", `git commit -m "${1:-a b}" $F`, "git commit -m x"}
	commands := make([]string, 4000)
	for i := range commands {
		commands[i] = heredocRandomCommand(random, heredocWords[:len(heredocWords)-2], flagged[i%len(flagged)])
	}
	before, now := heredocPythonAllows(t, heredocPriorGuard, commands), heredocPythonAllows(t, pythonGuard, commands)
	kept, added := 0, 0
	for i, command := range commands {
		switch {
		case !before[i] && now[i]:
			reportNewlyAllowed(t, command)
		case !before[i]:
			kept++
		case !now[i]:
			added++
		}
	}
	if kept == 0 || added == 0 || kept+added == len(commands) {
		t.Fatalf("%d refusals kept and %d added of %d commands: the mix compares nothing", kept, added, len(commands))
	}
}
