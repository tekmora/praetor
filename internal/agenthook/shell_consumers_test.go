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
	"slices"
	"strings"
	"testing"
	"time"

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

// shellLongCommand is 240 KB of assignments and parentheses beside a document.
func shellLongCommand() string {
	return "git commit -m x\ncat <<'E'\nx\nE\n" + strings.Repeat("a=1 ", 30000) + strings.Repeat("( ) ", 30000)
}

// TestShellReaderLongCommandBound holds the built-in policy to one pass over the words of a long command. The walk once read the
// words in front of a command again at every parenthesis and took 81 s for a command of this shape.
func TestShellReaderLongCommandBound(t *testing.T) {
	command := shellLongCommand()
	builtin := policy(t)
	start := time.Now()
	verdict := builtin.Command(command)
	took := time.Since(start)
	t.Logf("%d bytes judged in %v", len(command), took)
	if verdict.Outcome != Allow {
		t.Fatalf("outcome %v: %s", verdict.Outcome, verdict.Reason)
	}
	if took > shellLongCommandLimit {
		t.Errorf("%d bytes took %v, bound %v", len(command), took, shellLongCommandLimit)
	}
}
