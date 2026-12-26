// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"encoding/json"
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
const shellInputListProgram = `import json, runpy, sys
guard = runpy.run_path(sys.argv[1])
names = ("DATA_PROGRAMS", "GLOBAL_VALUE_OPTIONS", "OPENERS", "CLOSERS", "REDIRECTORS",
         "READERS", "APPENDERS", "LISTED", "PREFIX_WORDS", "POSITIONAL_WRAPPERS", "TEXT_PROGRAMS")
lists = {name: sorted(guard[name]) for name in names}
lists["WRAPPERS"] = sorted(guard["WRAPPERS"])
for name, values in guard["WRAPPERS"].items():
    lists["values of " + name] = sorted(values)
for name, values in guard["DATA_SUBCOMMANDS"].items():
    lists["subcommands of " + name] = sorted(values)
for name, pattern in guard["RUNNING_OPTIONS"].items():
    lists["running options of " + name] = [pattern.pattern]
for name in ("SHELL_TOKEN", "ARITHMETIC", "CONDITION", "REDEFINES_GIT", "INTERPRETER", "ASSIGNMENT",
             "LAST_ARGUMENT", "DEFINES", "XARGS_REPLACE", "XARGS_APPEND", "SCRIPT_OPTION", "TAKES_VALUE",
             "MESSAGE_OPTION", "FILE_OPTION", "ESCAPED", "NO_VALUE", "XARGS_TAKES"):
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
		"XARGS_APPEND": unanchored(shellXargsAppend, true), "SCRIPT_OPTION": unanchored(shellScriptOption, true),
		"TAKES_VALUE": unanchored(shellTakesValue, true), "MESSAGE_OPTION": unanchored(shellMessageOption, true),
		"FILE_OPTION": unanchored(shellFileOption, true), "ESCAPED": {shellEscaped.String()},
		"NO_VALUE": unanchored(shellNoValue, true), "XARGS_TAKES": unanchored(shellXargsTakes, true), "WAY_OUT": {skipFlagWayOut},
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
		"PREFIX_WORDS": append(slices.Clone(admissionPrelude), "{", "time", "-p"),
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
	}
	joins := []string{" | ", "; ", " && ", "\n", " |\n", " |& ", " \\\n| ", " && \\\n", "\\\n"}
	frames := []string{
		"%s", "%s", "( %s )", "{ %s; }", "for i in 1; do %s; done", "x=$(%s)", "bash -c \"$(%s)\"", "git commit -m \"$(%s)\"",
		"cat <(%s)", "f() { %s; }", "if true; then %s; fi", "echo \"`%s`\"", "case a in a) %s;; esac",
	}
	document := " <<'EOF'\n" + heredocFlagged + "\nEOF\n"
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
// a command, groups, substitutions and quoted texts.
func shellWorkCommand(words int) string {
	return "git commit -m x\ncat <<'E'\n" + strings.Repeat("x ", 4*words) + "\nE\n" + strings.Repeat("cat <<'E'\nx\nE\n", words/8) +
		strings.Repeat("a=1 ", words) + strings.Repeat("( ) ", words) + "\necho" + strings.Repeat(" $(a) 'b c'", words)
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

// TestShellReaderWorkBound holds the reader's work on shellWorkCommand to growth with the length of that command, not with its
// square: at four times the words it may cost at most five times as much in each counted step and in bytes allocated. The walk
// once read the words in front of a command again at every parenthesis and took 81 s for 30,000 words.
//
// Counted are the words asked in front of a command and the closings of a frame, each as one, and the bytes of the opening signs of
// groups and substitutions in the command list, of the words of the walk, of single-quoted texts and of here-document bodies.
// Other commands are not judged: the search for a git call reads the text in front of each am and commit again. That search has
// no count, nor have comments, escapes and double-quoted texts, redirections and delimiter lines, the queue of nested texts, the
// walks that sum up the command list and the rules themselves; a read added there that allocates nothing is not seen.
func TestShellReaderWorkBound(t *testing.T) {
	const words = 250
	builtin := policy(t)
	builtin.CommandIn(testsupport.DeadlineContext(t), shellWorkCommand(words), "") // what a first run sets up is not measured
	short, shortBytes := shellWork(t, builtin, shellWorkCommand(words))
	long, longBytes := shellWork(t, builtin, shellWorkCommand(4*words))
	for _, step := range []string{"front", "word", "list", "close", "quote", "document"} {
		t.Logf("%s: %d read at %d words, %d at %d", step, short[step], words, long[step], 4*words)
		if short[step] < words/8 {
			t.Errorf("%s: %d read at %d words: the step is not counted", step, short[step], words)
		}
		if long[step] > 5*short[step] {
			t.Errorf("%s: read grew from %d to %d for four times the command: the step reads again", step, short[step], long[step])
		}
	}
	t.Logf("allocated: %d bytes at %d words, %d at %d", shortBytes, words, longBytes, 4*words)
	if longBytes > 5*shortBytes {
		t.Errorf("allocations grew from %d to %d bytes for four times the command: the reader builds from the same text again",
			shortBytes, longBytes)
	}
}
