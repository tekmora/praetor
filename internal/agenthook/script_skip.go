package agenthook

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/util"
)

// The hook skip check of script files (order engine-hook-skip-in-script-guard-20261209): a
// command that runs a script file is refused when that file, or an environment file it
// sources, sets or exports a hook skip form the guard refuses when typed. A session ran an
// admitted commit inside a script that set the pre-commit skip variable; typed, the same
// command was refused, run from the script it was not.
//
// Which files are read: the operand of a shell (shellScriptPrograms) or a Python interpreter,
// of source or ".", and a program word naming a path, each looked up past the wrappers the
// admission check looks through, praetorctl admit's "--" included. Inside a shell script, a
// file it sources is read too (script_skip_paths.go), in the sourcing script's shell: with its
// facts, skip sets, directory and variables. A path is read once per way of reading it and
// sourcing script. A file that does not exist, is no regular file or holds a NUL byte in its
// first binaryProbeBytes (a binary, of any size) runs no script text and is not judged; nor is
// the operand of a shell whose no-execution option is on when the operand comes (bash -n;
// +n turns it off again), which runs nothing. An operand or sourced path the reader cannot
// resolve (a loop variable, an argument, a command's output) is not read and the verdict's
// notice names it, never silently; a file over maxScriptBytes, a script the shell reader
// cannot read and more than maxScriptFiles files are refused.
//
// What a shell script may not do, read with the hiss shell reader (here-document bodies are
// data, comments are dropped):
//   - assign a hook skip variable a value outside the allow-list (skipValueAllowed) where the
//     value reaches a hook: as a command's prefix assignment, through export, declare -x and
//     their kin, under set -a, or anywhere in a script that also runs git, pre-commit or
//     lefthook. A plain shell variable named SKIP in a script that runs none of them is no skip.
//   - read a value into such a variable (read, printf -v, getopts) under the same condition.
//   - run a command whose text matches the verify-skipping or hooks path rules the guard
//     refuses typed (gitSkipRuleSources), unless it is a git command naming another repository
//     (-C, --git-dir, --work-tree, GIT_DIR, GIT_WORK_TREE) or the script changes directory
//     (cd, pushd): test scripts build fixture repositories that way.
//
// A Python script is read by pythonSkipRefusal. Measured over 14207 tracked shell and Python
// files of the fleet checkouts on 2026-12-10, this reading refuses 8.

const (
	// maxScriptBytes bounds one script read; a larger one is refused unread.
	maxScriptBytes = 1 << 20
	// maxScriptFiles bounds the scripts and sourced files one command reads.
	maxScriptFiles = 16
	// maxScriptLines bounds the lines the shell reader reads from one script.
	maxScriptLines = 50000
	// maxScriptCommands bounds the commands judged in one script.
	maxScriptCommands = 100000
	// binaryProbeBytes is how much of a file is searched for a NUL byte.
	binaryProbeBytes = 1024
	// bashBinarySample is how much of a file's first line bash searches for a NUL before it
	// refuses to run or source it as a binary (check_binary_file in bash's general.c).
	bashBinarySample = 80
)

// gitConfigParameters carries -c settings to every git a process starts, core.hooksPath too.
const gitConfigParameters = "GIT_CONFIG_PARAMETERS"

// gitSkipRuleSources are the built-in rules whose typed refusal the git forms of a script meet:
// the verify-skipping flag, its short form and a hooks path override.
var gitSkipRuleSources = []string{noVerifyRule, shortSkipFlagRule, hooksPathRule}

var (
	shellScriptPrograms = map[string]bool{"sh": true, "bash": true, "dash": true, "ash": true, "zsh": true, "ksh": true, "mksh": true}
	// shellValueFlags and pythonValueFlags are the interpreter options whose value is the next word.
	shellValueFlags  = map[string]bool{"--rcfile": true, "--init-file": true}
	pythonValueFlags = map[string]bool{"-W": true, "-X": true}
	pythonProgram    = regexp.MustCompile(`^python[0-9.]*$`)
	hookPrograms     = map[string]bool{"git": true, "pre-commit": true, "lefthook": true}
	exportingRuns    = map[string]bool{"export": true, "declare": true, "typeset": true, "local": true, "readonly": true}
	readingRuns      = map[string]bool{"read": true, "printf": true, "getopts": true}
	otherRepoFlag    = regexp.MustCompile(`^(?:-C|--git-dir|--work-tree)(?:=|$)`)
	// shellAssignWord is one assignment word once its quotes are removed: name, "+" for an
	// append, value.
	shellAssignWord = regexp.MustCompile(`(?s)^([A-Za-z_][A-Za-z0-9_]*)(\+?)=(.*)$`)
)

// scriptFile is one file a command runs or a script sources, with the shell state it starts in.
type scriptFile struct {
	path   string
	python bool
	// direct is a program word naming the file: its first line decides how it is read.
	direct bool
	// zero and self are $0 and ${BASH_SOURCE[0]} as the shell sets them, zero "" when unknown
	// (the session's own $0, for a file its shell sources).
	zero, self string
	// start is the directory and variables the file starts with: the typed command's, or the
	// sourcing script's at its source line.
	start shellStart
	// parent is the script that sources the file, nil for a typed command.
	parent *shellScript
}

// key tells the reads of one file apart: a path read as shell and as Python, sourced from two
// scripts, or run with another $0, directory or variables (LIB=./a.sh bash run.sh; LIB=./b.sh
// bash run.sh) is read once each; a cycle in one state stops here, one that changes state at
// maxScriptFiles. fmt prints the variable maps in key order.
func (f scriptFile) key() string {
	parent := ""
	if f.parent != nil {
		parent = f.parent.path
	}
	// JSON quotes every string and sorts the map keys: A='x B:./bad.sh' and A=x B=./bad.sh differ.
	data, err := json.Marshal([]any{f.path, f.python, f.direct, parent, f.zero, f.self, f.start.cwd, f.start.vars, f.start.unknown})
	if err != nil {
		// Never shared: an unencodable state is read again (bounded by maxScriptFiles) rather
		// than taken for another state's read.
		return fmt.Sprintf("%s\x00unencodable %p", f.path, &f)
	}
	return string(data)
}

// scriptSkipRefusal judges the script files command runs from workDir and the files they
// source, and returns a notice naming sourced files it could not resolve and the refusal, ""
// when none sets a hook skip form.
func (p *Policy) scriptSkipRefusal(command, workDir string) (string, string) {
	files, notice := commandScripts(command, workDir)
	seen := map[string]bool{}
	for i := 0; i < len(files); i++ {
		if i >= maxScriptFiles {
			return "", fmt.Sprintf("hook skip check: over %d scripts and sourced files to read; run fewer at once", maxScriptFiles)
		}
		if seen[files[i].key()] {
			continue
		}
		seen[files[i].key()] = true
		sourced, unread, reason := p.judgeScriptFile(files[i])
		if reason != "" {
			return "", reason
		}
		notice = appendLaneNotice(notice, unread)
		files = append(files, sourced...)
	}
	return notice, ""
}

// commandScripts returns the script files a typed command runs, and a notice naming the
// operands the check cannot resolve to a literal path (a loop variable, a command's output).
func commandScripts(command, workDir string) ([]scriptFile, string) {
	commands, ok := hiss.ShellCodeCommands(command, admissionMaxLines, nil)
	if !ok {
		// The shell runs no script from a command it cannot parse either (an open quote or here-document), and the
		// admission check refuses one over its bound: the other checks give such a command their own verdict.
		return nil, ""
	}
	var files []scriptFile
	notice := ""
	for i := 0; i < len(commands) && i < admissionMaxSegments; i++ {
		file, unread := commandScript(commandValues(commands[i]), workDir)
		notice = appendLaneNotice(notice, unread)
		if file.path != "" {
			files = append(files, file)
		}
	}
	return files, notice
}

// commandValues are a command's word values, its prefix words first.
func commandValues(cmd hiss.ShellCodeCommand) []string {
	values := make([]string, 0, len(cmd.Prefix)+len(cmd.Words))
	for _, word := range append(slices.Clip(cmd.Prefix), cmd.Words...) {
		values = append(values, word.Value)
	}
	return values
}

// commandScript returns the script file one command runs, if any, or a notice naming an
// operand it cannot resolve.
func commandScript(values []string, workDir string) (scriptFile, string) {
	at, ok := programIndex(values)
	if !ok {
		return scriptFile{}, ""
	}
	operand, file := scriptOperand(values[at:])
	if operand == "" {
		return scriptFile{}, ""
	}
	path, resolved := scriptPath(operand, workDir)
	if !resolved {
		return scriptFile{}, fmt.Sprintf("hook skip check: %s runs %s, which the check cannot resolve before it runs; not judged",
			commandName(values[at]), operand)
	}
	file.path, file.self, file.start = path, operand, typedStart(values[:at], workDir)
	return file, ""
}

// programIndex looks past the prelude and the wrappers the admission check knows to the
// program a command runs; false when praetorctl admit names no step.
func programIndex(values []string) (int, bool) {
	i := skipPrelude(values)
	for depth := 0; i < len(values) && depth < admissionMaxWrappers; depth++ {
		name := commandName(values[i])
		if next, isAdmit := admitStep(name, values, i); isAdmit {
			if next < 0 {
				return 0, false
			}
			i = next
			continue
		}
		spec, wrapper := admissionWrappers[name]
		if !wrapper {
			return i, true
		}
		i = commandAfter(values, i, spec)
	}
	return i, i < len(values)
}

// scriptOperand returns the script file operand of a program and its words, "" for none; a
// shell or a path started as a program sets $0 to it, a file the session sources keeps the
// session's own $0.
func scriptOperand(values []string) (string, scriptFile) {
	name, args := commandName(values[0]), values[1:]
	switch {
	case shellScriptPrograms[name]:
		operand := interpreterOperand(args, shellOptions)
		return operand, scriptFile{zero: operand}
	case pythonProgram.MatchString(name):
		return interpreterOperand(args, pythonOptions), scriptFile{python: true}
	case name == "source" || name == ".":
		if len(args) > 0 {
			return args[0], scriptFile{}
		}
	case strings.ContainsAny(values[0], `/\`):
		return values[0], scriptFile{direct: true, zero: values[0]}
	}
	return "", scriptFile{}
}

// optionSyntax is how an interpreter reads its options: long options taking the next word,
// short letters taking the next word (bash -O extglob, also inside -nO), letters taking the
// rest of their cluster or the next word (python -Wignore, -W ignore), letters of a - cluster
// that run no file (inline code, a module, standard input), and the no-execution letter.
type optionSyntax struct {
	valueFlags                  map[string]bool
	nextWord, restOrNext, stops string
	noexec                      byte
}

var (
	shellOptions  = optionSyntax{valueFlags: shellValueFlags, nextWord: "oO", stops: "cs", noexec: 'n'}
	pythonOptions = optionSyntax{valueFlags: pythonValueFlags, restOrNext: "WX", stops: "cm"}
)

// interpreterOperand returns an interpreter's script operand: the first word after its
// options, "" when an option runs no file or the no-execution option is on when the operand
// comes: -n and -o noexec turn it on, +n and +o noexec off, the last one counting. Every word
// is read (the command bounds them).
func interpreterOperand(args []string, syntax optionSyntax) string {
	noexec := false
	for i := 0; i < len(args) && i < maxScriptBytes; i++ {
		operand, last, done := interpreterWord(args, i, syntax, &noexec)
		if done {
			if noexec {
				return ""
			}
			return operand
		}
		i = last
	}
	return ""
}

// clusterWord reads one option cluster (-xe, -nO, +n): a stop letter of a - cluster runs no
// file; a next-word letter takes the next word, each one its own; a rest-or-next letter takes
// the rest of the cluster, or the next word when it ends the cluster. Each noexec option
// sets the execution state as it is consumed.
func clusterWord(args []string, i int, syntax optionSyntax, noexec *bool) (string, int, bool) {
	arg, last := args[i], i
	for j := 1; j < len(arg) && j < maxScriptBytes; j++ {
		switch letter := arg[j]; {
		case clusterStops(arg, letter, syntax.stops):
			return "", last, true
		case strings.IndexByte(syntax.nextWord, letter) >= 0:
			last++
			if namedNoexec(args, last, letter) {
				*noexec = arg[0] == '-'
			}
		case strings.IndexByte(syntax.restOrNext, letter) >= 0:
			if j == len(arg)-1 {
				last++
			}
			return "", last, false
		case syntax.noexec != 0 && letter == syntax.noexec:
			*noexec = arg[0] == '-'
		}
	}
	return "", last, false
}

// clusterStops reports whether letter in a - cluster runs no file (a stop letter), unless the word carries a value.
func clusterStops(arg string, letter byte, stops string) bool {
	return arg[0] == '-' && strings.IndexByte(stops, letter) >= 0 && !strings.Contains(arg, "=")
}

// namedNoexec matches the o letter and the word it consumes. O reads a shopt name.
func namedNoexec(args []string, at int, letter byte) bool {
	return letter == 'o' && at < len(args) && args[at] == "noexec"
}

// interpreterWord reads the interpreter word at i: done with the operand ("" for none), or
// the index of the last word an option consumed.
func interpreterWord(args []string, i int, syntax optionSyntax, noexec *bool) (string, int, bool) {
	arg := args[i]
	switch {
	case arg == "--":
		if i+1 < len(args) {
			return args[i+1], i, true
		}
		return "", i, true
	case arg == "-":
		return "", i, true
	case syntax.valueFlags[arg]:
		return "", i + 1, false
	case strings.HasPrefix(arg, "--"):
		return "", i, false
	case strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "+"):
		// A + cluster turns settings off: +c and +s run no inline code or standard input.
		return clusterWord(args, i, syntax, noexec)
	}
	return arg, i, true
}

// scriptPath resolves a script operand against base: a literal path, one under ~ or $HOME.
func scriptPath(operand, base string) (string, bool) {
	value := operand
	for _, home := range []string{"$HOME/", "${HOME}/"} {
		if rest, found := strings.CutPrefix(value, home); found {
			value = "~/" + rest
		}
	}
	value = homeTarget(value)
	if value == "" || hasUnresolvedTargetSyntax(value) {
		return "", false
	}
	if !filepath.IsAbs(value) {
		if base == "" {
			return "", false
		}
		value = filepath.Join(base, value)
	}
	return filepath.Clean(value), true
}

// judgeScriptFile reads one script file and judges it, returning the files a shell script
// sources, a notice naming the ones it could not resolve, and the refusal.
func (p *Policy) judgeScriptFile(file scriptFile) ([]scriptFile, string, string) {
	// A native executable runs no script text whatever its size: /usr/bin/git is past
	// maxScriptBytes. A NUL byte alone makes no binary: bash runs a script with one in a comment.
	prefix, err := util.ReadFilePrefix(file.path, binaryProbeBytes)
	if err == nil && nativeExecutable(prefix) {
		return nil, "", ""
	}
	data, err := util.ReadFileLimited(file.path, maxScriptBytes)
	switch {
	case errors.Is(err, os.ErrNotExist), errors.Is(err, util.ErrNotRegularFile):
		return nil, "", ""
	case errors.Is(err, util.ErrFileTooLarge):
		return nil, "", fmt.Sprintf("hook skip check: %s is over %d bytes, too large to read before it runs", file.path, maxScriptBytes)
	case err != nil:
		return nil, "", fmt.Sprintf("hook skip check: cannot read %s before it runs: %v", file.path, err)
	}
	text, notice, skip := scriptText(file, data)
	if skip || notice != "" {
		return nil, notice, ""
	}
	if file.python || file.direct && pythonShebang(text) {
		return nil, "", pythonSkipRefusal(file.path, text)
	}
	return p.shellSkipRefusal(file, text)
}

// nativeMagic are the starts of the executable formats that hold no script text: ELF, Mach-O
// (both byte orders, both widths, fat) and PE.
var nativeMagic = [][]byte{[]byte("\x7fELF"), {0xfe, 0xed, 0xfa, 0xce}, {0xfe, 0xed, 0xfa, 0xcf}, {0xce, 0xfa, 0xed, 0xfe},
	{0xcf, 0xfa, 0xed, 0xfe}, {0xca, 0xfe, 0xba, 0xbe}, []byte("MZ")}

// nativeExecutable reports whether a file's first bytes are a native executable's: one of the
// magics and a NUL before the first newline within bashBinarySample bytes, the test bash itself
// applies before refusing a binary. Every real header has one there (ELF padding, Mach-O
// cputype, PE "MZ\x90\x00"); a script whose first line merely starts with a magic (MZ=1)
// runs as a script and is read as one.
func nativeExecutable(prefix []byte) bool {
	sample := prefix[:min(len(prefix), bashBinarySample)]
	if line, _, found := bytes.Cut(sample, []byte("\n")); found {
		sample = line
	}
	return bytes.IndexByte(sample, 0) >= 0 &&
		slices.ContainsFunc(nativeMagic, func(magic []byte) bool { return bytes.HasPrefix(prefix, magic) })
}

// scriptText is a file's text as its interpreter reads it. Bash drops NUL bytes from a
// script, so a shell or sourced file is read without them; a file started as a program with
// no #! line and a NUL on its first line is one bash refuses to run (skip); Python refuses
// NUL bytes in source, so a Python operand holding them is compiled or archived code the
// check cannot read, named in the notice.
func scriptText(file scriptFile, data []byte) (string, string, bool) {
	text := string(data)
	if bytes.IndexByte(data, 0) < 0 {
		return text, "", false
	}
	first, _, _ := strings.Cut(text, "\n")
	switch {
	case file.python || file.direct && pythonShebang(text):
		return "", fmt.Sprintf("hook skip check: %s holds NUL bytes (compiled or archived Python); not judged", file.path), false
	case file.direct && !strings.HasPrefix(text, "#!") && strings.IndexByte(first, 0) >= 0:
		return "", "", true
	}
	return strings.ReplaceAll(text, "\x00", ""), "", false
}

// pythonShebang reports whether a script's first line names a Python interpreter.
func pythonShebang(text string) bool {
	first, _, _ := strings.Cut(text, "\n")
	return strings.HasPrefix(first, "#!") && strings.Contains(first, "python")
}

// skipVariable reports whether name is an environment variable that skips or narrows hooks:
// pre-commit's SKIP, Lefthook's LEFTHOOK and narrowing variables, and GIT_CONFIG_PARAMETERS.
func skipVariable(name string) bool {
	return name == "SKIP" || name == "LEFTHOOK" || name == gitConfigParameters || slices.Contains(lefthookNarrowingVariables, name)
}

// skipValueAllowed is the value allow-list of a hook skip variable: a known value that skips
// nothing. LEFTHOOK may hold any value but the disable values, GIT_CONFIG_PARAMETERS any
// settings but core.hooksPath, and the rest only the empty value. An unknown value (an
// expansion decides it) is never allowed.
func skipValueAllowed(name, value string, known bool) bool {
	if !known {
		return false
	}
	switch name {
	case "LEFTHOOK":
		return !slices.Contains(lefthookDisableValues, value)
	case gitConfigParameters:
		return !strings.Contains(strings.ToLower(value), "core.hookspath")
	default:
		return value == ""
	}
}

// skipRefusal names a script and the skip form it sets.
func skipRefusal(path, form string) string {
	return fmt.Sprintf("hook skip check: %s sets %s, a hook skip form refused when typed; "+
		"commits and pushes from scripts pass verification gates too", path, form)
}
