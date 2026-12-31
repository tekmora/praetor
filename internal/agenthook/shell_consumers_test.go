// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// shellInputCase is one command and whether both guards refuse it.
type shellInputCase struct {
	Name    string `json:"name"`
	Refused bool   `json:"refused"`
	Command string `json:"command"`
}

// shellInputCases reads the table of shell forms.
func shellInputCases(t *testing.T) []shellInputCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "shell-input", "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []shellInputCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

// TestParityShellInputForms feeds each shell form to the Go rule and to the engine's Python guard: a text is data only where the
// program that receives it reads data. Nothing is executed.
func TestParityShellInputForms(t *testing.T) {
	interpreter := testsupport.PythonInterpreter(t)
	builtin := policy(t)
	for _, tc := range shellInputCases(t) {
		t.Run(tc.Name, func(t *testing.T) {
			payload := commandPayload(t, map[string]any{"tool_input": map[string]string{"command": tc.Command}})
			python := runGuardScript(t, interpreter, pythonGuard, payload, nil, guardEnvironment())
			verdict := builtin.Command(tc.Command)
			if (verdict.Outcome != Allow) != tc.Refused || (python.exit != 0) != tc.Refused {
				t.Fatalf("Go outcome %v, Python rc=%d, want refusal %v: %s", verdict.Outcome, python.exit, tc.Refused, verdict.Reason)
			}
			if kind := heredocRefusal(verdict.Reason); tc.Refused && (kind == "" || kind != heredocRefusal(string(python.stderr))) {
				t.Errorf("want one reason from both\nGo: %s\nPython: %s", verdict.Reason, python.stderr)
			}
		})
	}
}

// shellInputListProgram prints the lists and patterns of the guard at argv[1], under the names of shellInputLists.
const shellInputListProgram = `import json, os, runpy, sys
guard = runpy.run_path(sys.argv[1])
guard = {**runpy.run_path(os.path.join(os.path.dirname(sys.argv[1]), "shell_words.py")), **guard}
names = ("DATA_PROGRAMS", "GLOBAL_VALUE_OPTIONS", "OPENERS", "CLOSERS", "REDIRECTORS",
         "READERS", "APPENDERS", "LISTED", "PREFIX_WORDS", "POSITIONAL_WRAPPERS", "TEXT_PROGRAMS", "PLAIN_EDITORS",
         "SCRIPT_PROGRAMS")
lists = {name: sorted(guard[name]) for name in names}
lists["WRAPPERS"] = sorted(guard["WRAPPERS"])
for name, values in guard["WRAPPERS"].items():
    lists["values of " + name] = sorted(values)
for name, values in guard["DATA_SUBCOMMANDS"].items():
    lists["subcommands of " + name] = sorted(values)
for name, pattern in guard["RUNNING_OPTIONS"].items():
    lists["running options of " + name] = [pattern.pattern]
for name in ("SHELL_TOKEN", "ARITHMETIC", "CONDITION", "REDEFINES_GIT", "INTERPRETER", "STDIN_OPTION", "ASSIGNMENT",
             "LAST_ARGUMENT", "DEFINES", "XARGS_REPLACE", "XARGS_APPEND", "SCRIPT_OPTION", "TAKES_VALUE",
             "MESSAGE_OPTION", "FILE_OPTION", "ESCAPED", "NO_VALUE", "XARGS_TAKES", "EDITOR_SET", "MESSAGE_GIVEN",
             "EDITOR_ASKED", "EDITOR_SETTING", "SCRIPT_NAME", "PLAIN_COMMIT"):
    lists[name] = [guard[name].pattern]
lists["WAY_OUT"] = [guard["WAY_OUT"]]
json.dump(lists, sys.stdout)
`

// unanchored is a pattern as the guard writes it: the guard anchors with match or fullmatch where it applies the pattern. grouped
// says that the Go pattern holds its alternation in one group, so that its anchors hold for every branch.
func unanchored(pattern *regexp.Regexp, grouped bool) []string {
	source := pattern.String()
	if grouped {
		source = strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(source, "^(?:"), "$"), ")")
	}
	return []string{strings.TrimPrefix(source, "^")}
}

// shellInputPatterns are the Go rule's patterns under the guard's names.
func shellInputPatterns() map[string][]string {
	return map[string][]string{
		"SHELL_TOKEN": {shellTokenPattern.String()}, "ARITHMETIC": {shellArithmeticSpan.String()},
		"REDEFINES_GIT": {shellRedefinesGit.String()},
		"LAST_ARGUMENT": {shellLastArgument.String()}, "DEFINES": {shellDefines.String()},
		"CONDITION": unanchored(shellConditionSpan, false), "ASSIGNMENT": unanchored(assignmentWord, false),
		"XARGS_REPLACE": unanchored(shellXargsReplace, false), "INTERPRETER": unanchored(shellInterpreterPattern, true),
		"STDIN_OPTION": unanchored(shellStdinOption, true), "EDITOR_SET": {strings.TrimSuffix(strings.TrimPrefix(shellEditorSet.String(), "^"), "$")},
		"EDITOR_SETTING": {strings.TrimSuffix(strings.TrimPrefix(shellEditorSetting.String(), "^"), "$")}, "SCRIPT_NAME": {shellScriptName.String()},
		"MESSAGE_GIVEN": unanchored(shellMessageGiven, true), "EDITOR_ASKED": unanchored(shellEditorAsked, true),
		"XARGS_APPEND": unanchored(shellXargsAppend, true), "SCRIPT_OPTION": unanchored(shellScriptOption, true),
		"TAKES_VALUE": unanchored(shellTakesValue, true), "MESSAGE_OPTION": unanchored(shellMessageOption, true),
		"FILE_OPTION": unanchored(shellFileOption, true), "ESCAPED": {shellEscaped.String()},
		"NO_VALUE": unanchored(shellNoValue, true), "XARGS_TAKES": unanchored(shellXargsTakes, true), "WAY_OUT": {skipFlagWayOut},
		"PLAIN_COMMIT": {strings.TrimSuffix(strings.TrimPrefix(shellPlainCommit.String(), "^"), "$")},
	}
}

// shellInputLists are the Go rule's lists and patterns, sorted, under the guard's names.
func shellInputLists() map[string][]string {
	sorted := func(values []string) []string { return slices.Sorted(slices.Values(values)) }
	lists := shellInputPatterns()
	for name, values := range map[string][]string{
		"DATA_PROGRAMS": shellDataPrograms, "GLOBAL_VALUE_OPTIONS": shellGlobalValueOptions, "OPENERS": shellOpeners,
		"CLOSERS": shellClosers, "REDIRECTORS": shellRedirectors, "LISTED": shellListed, "READERS": shellReaders,
		"APPENDERS": shellAppenders, "TEXT_PROGRAMS": shellTextPrograms, "WRAPPERS": shellInputWrappers,
		"PREFIX_WORDS": append(slices.Clone(admissionPrelude), "{", "time", "-p"), "PLAIN_EDITORS": shellPlainEditors,
		"SCRIPT_PROGRAMS": shellScriptPrograms,
	} {
		lists[name] = sorted(values)
	}
	positional := []string{}
	for _, name := range shellInputWrappers {
		lists["values of "+name] = sorted(shellWrapperValues(name))
		if admissionWrappers[name].positional > 0 {
			positional = append(positional, name)
		}
	}
	lists["POSITIONAL_WRAPPERS"] = sorted(positional)
	for name, values := range shellDataSubcommands {
		lists["subcommands of "+name] = sorted(values)
	}
	for name, pattern := range shellRunningOptions {
		lists["running options of "+name] = unanchored(pattern, name == "git")
	}
	return lists
}

// TestPythonGuardCarriesTheShellInputLists: both guards name the same programs, wrappers, words and patterns.
func TestPythonGuardCarriesTheShellInputLists(t *testing.T) {
	result, err := util.RunCommandBytes(testsupport.DeadlineContext(t), "", testsupport.PythonInterpreter(t), 1<<20,
		"-B", "-c", shellInputListProgram, pythonGuard)
	if err != nil {
		t.Fatalf("python guard: %v: %s", err, result.Stderr)
	}
	var python map[string][]string
	if err := json.Unmarshal(result.Stdout, &python); err != nil {
		t.Fatal(err)
	}
	want := shellInputLists()
	if len(python) != len(want) {
		t.Errorf("guard holds %d lists, Go %d", len(python), len(want))
	}
	for name, values := range want {
		if !slices.Equal(python[name], values) {
			t.Errorf("%s differs\nPython: %q\nGo: %q", name, python[name], values)
		}
	}
}

// shellInputRandomCommand puts programs, documents, constructs and list signs together at random around one flagged line.
func shellInputRandomCommand(random *rand.Rand) string {
	pick := func(parts []string) string { return parts[random.IntN(len(parts))] }
	programs := []string{
		"cat", "bash", "sh -s", "tee f", "git commit -F -", "python3 -", "nice -n 5 cat", "timeout 5 bash", "env X=1 python3",
		"xargs", "grep x", "read v", "mytool", "exec", "source /dev/stdin", "gh pr create -F -", "git -C d rebase", "$SHELL",
		"xargs git commit -m x", "cat t () ", "[[ -n a ]]", "env -iu v cat", "eval \"$x\"", "set -- a", "cat <<e\ne\\\nx\ne\n",
		"GIT_EDITOR=sh git commit", "git -c core.editor=python3 tag -a v", "tee r.sh", "cat > r.sh", "bash r.sh", "./r.sh", ". r.sh",
		"git commit -F r.sh", "git commit -m x -- docs/*", "git commit -F - -- $f", "git commit \"-m\" -- $f", "cat <<< x", "bash <<< x",
	}
	joins := []string{" | ", "; ", " && ", "\n", " |\n", " |& ", " \\\n| ", " && \\\n", "\\\n"}
	frames := []string{
		"%s", "%s", "( %s )", "{ %s; }", "for i in 1; do %s; done", "x=$(%s)", "bash -c \"$(%s)\"", "git commit -m \"$(%s)\"",
		"cat <(%s)", "f() { %s; }", "if true; then %s; fi", "echo \"`%s`\"", "case a in a) %s;; esac",
	}
	document := pick([]string{" <<'EOF'\n" + heredocFlagged + "\nEOF\n", " <<'EOF'\n" + heredocFlagged + "\nEOF\n", " <<< '" + heredocFlagged + "'\n"})
	first := pick(programs) + document
	if random.IntN(2) == 0 {
		first = pick(programs) + pick(joins) + first
	}
	if random.IntN(2) == 0 {
		first = strings.TrimSuffix(first, "\n") + "\n" + pick(programs)
	}
	command := strings.Replace(pick(frames), "%s", first, 1)
	if random.IntN(3) == 0 {
		command += pick(joins) + pick(programs)
	}
	return command
}

// TestParityShellInputRandomCommands holds the two guards to one answer on 2,000 random commands of a fixed seed.
func TestParityShellInputRandomCommands(t *testing.T) {
	random := rand.New(rand.NewPCG(20261225, 1))
	commands := make([]string, 2000)
	for i := range commands {
		commands[i] = shellInputRandomCommand(random)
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

// shellLongCommand is a document, then words assignments and as many pairs of parentheses: 240 KB at 30,000 words.
func shellLongCommand(words int) string {
	return "git commit -m x\ncat <<'E'\nx\nE\n" + strings.Repeat("a=1 ", words) + strings.Repeat("( ) ", words)
}

// TestShellReaderLongCommandAllowed reads a command of 240 KB whole and allows it: every one of its groups is opened. No clock
// bounds it; TestShellReaderWorkBound holds the reader's work.
func TestShellReaderLongCommandAllowed(t *testing.T) {
	const words = 30000
	read, _ := shellWork(t, policy(t), shellLongCommand(words))
	if read["list"] != words {
		t.Errorf("%d of %d groups opened: the command is not read whole", read["list"], words)
	}
}

// shellWorkCommand gives every counted step of the reader words to read: a long document, many short ones, words in front of
// a command, groups, substitutions, quoted texts and words "am".
func shellWorkCommand(words int) string {
	return "git commit -m x\ncat <<'E'\n" + strings.Repeat("x ", 4*words) + "\nE\n" + strings.Repeat("cat <<'E'\nx\nE\n", words/8) +
		strings.Repeat("a=1 ", words) + strings.Repeat("( ) ", words) + "\necho" + strings.Repeat(" $(a) 'b c' am", words)
}

// shellGitCall puts a command behind one that calls git, which has the reader ask for a git call at each later "am" and "commit".
func shellGitCall(rest string) string { return "git commit -m x; " + rest }

// shellWorkShape is one form of a command: most is what a count may grow by for four times the words.
type shellWorkShape struct {
	name    string
	most    int
	command func(words int) string
}

// shellWorkShapes are the commands TestShellReaderWorkBound judges at two lengths. The first gives every counted step words to
// read. The others ask for a git call at many words: in one command and in many, at "am" and at "commit", with and without a call
// at the end, and behind a first word longer than all the rest. most is what a count may grow by for four times the words: the
// end of a git call is found by halving, which adds a logarithm to the others.
var shellWorkShapes = []shellWorkShape{
	{"every step", 5, shellWorkCommand},
	{"am words", 6, func(words int) string { return shellGitCall("echo" + strings.Repeat(" am", 4*words)) }},
	{"am words, then a call", 6, func(words int) string { return shellGitCall("echo" + strings.Repeat(" am", 4*words) + " git am") }},
	{"commit words", 6, func(words int) string { return shellGitCall("echo" + strings.Repeat(" commit", 2*words)) }},
	{"am commands", 6, func(words int) string { return shellGitCall(strings.Repeat("echo am;", words)) }},
	{"commit commands", 6, func(words int) string { return shellGitCall(strings.Repeat("echo commit;", words)) }},
	{"long first word, am", 6, func(words int) string {
		return shellGitCall(strings.Repeat("p", 8*words) + strings.Repeat(" am", words))
	}},
	{"long first word, commit", 6, func(words int) string {
		return shellGitCall(strings.Repeat("p", 8*words) + strings.Repeat(" commit", words))
	}},
	{"copies in order", 6, func(words int) string { return shellCopies(words, func(i int) (int, int) { return i, i + 1 }) }},
	{"copies against the order", 6, func(words int) string { return shellCopies(words, func(i int) (int, int) { return i + 1, i }) }},
	{"copies to many names", 6, func(words int) string {
		return shellGitCall("cat <<'E'\nx\nE\necho x | tee" + strings.Repeat(" f0 am", words) + "; sh f0")
	}},
	{"many scripts", 6, func(words int) string {
		return shellGitCall("echo x > f; " + strings.Repeat("eval a; sh -c b; ", words))
	}},
}

// shellCopies is a chain of copies whose first and last names run; pair gives the numbers of the names of each copy.
func shellCopies(words int, pair func(int) (int, int)) string {
	var text strings.Builder
	for i := range words {
		from, to := pair(i)
		fmt.Fprintf(&text, "cp f%d f%d; ", from, to)
	}
	return shellGitCall(fmt.Sprintf("cat <<'E'\nx\nE\n%ssh f0; sh f%d", text.String(), words))
}

// shellStepOf names the counted step that a shape of shellWorkShapes is there for, beside the ones that every shape counts.
func shellStepOf(shape string) []string {
	switch {
	case strings.HasPrefix(shape, "copies"):
		return []string{"copy"}
	case strings.HasSuffix(shape, "scripts"):
		return []string{"script"}
	}
	return nil
}

// shellWork judges a command that the built-in policy allows. It returns what each counted step of the reader read
// (shellScanned) and the bytes allocated meanwhile. Both are work, so a slow or loaded machine does not change them. It
// replaces a package variable and reads the allocations of the whole process, so no test that calls it runs in parallel.
func shellWork(t *testing.T, builtin *Policy, command string) (map[string]int, uint64) {
	t.Helper()
	ctx := testsupport.DeadlineContext(t)
	read, before := map[string]int{}, shellScanned
	shellScanned = func(step string, size int) { read[step] += size }
	defer func() { shellScanned = before }()
	var first, last runtime.MemStats
	runtime.ReadMemStats(&first)
	verdict := builtin.CommandIn(ctx, command, "")
	runtime.ReadMemStats(&last)
	if verdict.Outcome != Allow {
		t.Fatalf("%d bytes: outcome %v: %s", len(command), verdict.Outcome, verdict.Reason)
	}
	return read, last.TotalAlloc - first.TotalAlloc
}

// TestShellReaderWorkBound holds the reader's work on shellWorkShapes to growth with the length of a command, not with its
// square: at four times the words, where a square costs sixteen times, a command may cost at most its most times as much in each
// counted step, and shellWorkCommand in bytes allocated too. The walk once read the words in front of a command again at every
// parenthesis and took 81 s for 30,000 words. The search for a git call once read the command up to every "am" and "commit", and
// the name of the program at each, minutes for 128 KB.
//
// Counted are the words asked in front of a command and the closings of a frame, each as one, and the bytes of the opening signs of
// groups and substitutions in the command list, of the words of the walk, of single-quoted texts, of here-document bodies, of the
// command text searched for a git call ("commit"), of the words read for the name of a program ("program") and of those that eval or
// a shell behind -c runs ("script"), and the names that a copy is made from ("copy"). Commands of other
// shapes are not judged. Comments, escapes and double-quoted texts, redirections and delimiter lines, the queue of nested texts,
// the walks that sum up the command list and the rules themselves have no count; a read added there that allocates nothing is not
// seen.
func TestShellReaderWorkBound(t *testing.T) {
	const words = 250
	builtin := policy(t)
	builtin.CommandIn(testsupport.DeadlineContext(t), shellWorkCommand(words), "") // what a first run sets up is not measured
	for i, shape := range shellWorkShapes {
		counted, least := append([]string{"commit", "program"}, shellStepOf(shape.name)...), 1
		if i == 0 {
			counted, least = []string{"front", "word", "list", "close", "quote", "document", "commit", "program"}, words/8
		}
		short, shortBytes := shellWork(t, builtin, shape.command(words))
		long, longBytes := shellWork(t, builtin, shape.command(4*words))
		checkShellCounted(t, shape.name, counted, least, short)
		checkShellGrowth(t, shape, words, short, long)
		// The git call shapes allocate so little that a regular expression machine built anew moves their ratio past the bound.
		if i > 0 {
			continue
		}
		t.Logf("%s: allocated %d bytes at %d words, %d at %d", shape.name, shortBytes, words, longBytes, 4*words)
		if longBytes > uint64(shape.most)*shortBytes {
			t.Errorf("%s: allocations grew from %d to %d bytes for four times the command: the reader builds from the same text again",
				shape.name, shortBytes, longBytes)
		}
	}
}

// checkShellCounted reports each step of counted that read fewer than least: a step without a count proves nothing.
func checkShellCounted(t *testing.T, name string, counted []string, least int, read map[string]int) {
	t.Helper()
	for _, step := range counted {
		if read[step] < least {
			t.Errorf("%s: %s: %d read, want at least %d: the step is not counted", name, step, read[step], least)
		}
	}
}

// checkShellGrowth reports each step whose count grew past the most of shape from words to four times words.
func checkShellGrowth(t *testing.T, shape shellWorkShape, words int, short, long map[string]int) {
	t.Helper()
	for _, step := range []string{"front", "word", "list", "close", "quote", "document", "commit", "program", "copy", "script"} {
		t.Logf("%s: %s: %d read at %d words, %d at %d", shape.name, step, short[step], words, long[step], 4*words)
		if long[step] > shape.most*short[step] {
			t.Errorf("%s: %s: read grew from %d to %d for four times the command: the step reads again", shape.name, step,
				short[step], long[step])
		}
	}
}

// TestParityLongSkipFlagInProgramText keeps the last of the 12 replayed commands of engine-hook-interpreter-heredoc-20261229: the long
// skip flag in the text of a program is refused, in the Go policy and in the Python guard.
func TestParityLongSkipFlagInProgramText(t *testing.T) {
	command := "python3 - <<'EOF'\nimport os\nos.system('git commit --no-" + "verify -m x')\nEOF"
	payload := commandPayload(t, map[string]any{"tool_input": map[string]string{"command": command}})
	python := runGuardScript(t, testsupport.PythonInterpreter(t), pythonGuard, payload, nil, guardEnvironment())
	if verdict := policy(t).Command(command); verdict.Outcome == Allow || python.exit == 0 {
		t.Fatalf("Go outcome %v, Python rc=%d, want refusal from both", verdict.Outcome, python.exit)
	}
}

// shellManyInterpreters is a here-document beside a command that names an interpreter at every word.
func shellManyInterpreters(words int) string {
	return "git commit -m x\ncat <<'E'\nx\nE\nmytool " + strings.Repeat("python3 ", words)
}

// TestShellReaderInterpreterWordsAllocateLinearly holds what the reader builds for a command that names an interpreter at many
// words to growth with its length. Joining the words behind each name once cost sixteen times at four times the words.
func TestShellReaderInterpreterWordsAllocateLinearly(t *testing.T) {
	const words = 1000
	builtin := policy(t)
	builtin.CommandIn(testsupport.DeadlineContext(t), shellManyInterpreters(words), "") // what a first run sets up is not measured
	_, short := shellWork(t, builtin, shellManyInterpreters(words))
	_, long := shellWork(t, builtin, shellManyInterpreters(4*words))
	t.Logf("allocated %d bytes at %d words, %d at %d", short, words, long, 4*words)
	if long > 8*short {
		t.Errorf("allocations grew from %d to %d bytes for four times the words: the words behind a name are read again", short, long)
	}
}

// pythonInterpretsCost prints how many characters interprets of the guard at argv[1] hands to the guard's patterns, for 1,000 and
// for 4,000 words that name an interpreter. A count, so a slow machine does not change it.
const pythonInterpretsCost = `import re, runpy, sys
guard = runpy.run_path(sys.argv[1])
names = guard["interprets"].__globals__
read = [0]

class Counted:
    def __init__(self, compiled):
        self.compiled = compiled

    def __getattr__(self, method):
        def counted(text, *rest):
            read[0] += len(text)
            return getattr(self.compiled, method)(text, *rest)
        return counted

for name, value in list(names.items()):
    if isinstance(value, re.Pattern):
        names[name] = Counted(value)
for words in (1000, 4000):
    read[0] = 0
    guard["interprets"](["mytool"] + ["python3"] * words)
    print(read[0])
`

// TestPythonGuardInterpreterWordsReadLinearly holds the Python guard to the bound of
// TestShellReaderInterpreterWordsAllocateLinearly: its patterns read each word a fixed number of times.
func TestPythonGuardInterpreterWordsReadLinearly(t *testing.T) {
	result, err := util.RunCommandBytes(testsupport.DeadlineContext(t), "", testsupport.PythonInterpreter(t), 1<<16,
		"-B", "-c", pythonInterpretsCost, pythonGuard)
	if err != nil {
		t.Fatalf("python guard: %v: %s", err, result.Stderr)
	}
	var short, long int
	if _, err := fmt.Sscan(string(result.Stdout), &short, &long); err != nil {
		t.Fatalf("read %q: %v", result.Stdout, err)
	}
	if short == 0 || long > 8*short {
		t.Errorf("patterns read %d characters for 1,000 words and %d for 4,000: the words behind a name are read again", short, long)
	}
}
