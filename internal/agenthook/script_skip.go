package agenthook

import (
	"bytes"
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
)

// gitConfigParameters carries -c settings to every git a process starts, core.hooksPath too.
const gitConfigParameters = "GIT_CONFIG_PARAMETERS"

// gitSkipRuleSources are the built-in rules whose typed refusal the git forms of a script meet:
// the verify-skipping flag, its short form and a hooks path override.
var gitSkipRuleSources = []string{noVerifyRule, shortSkipFlagRule, hooksPathRule}

var (
	shellScriptPrograms = map[string]bool{"sh": true, "bash": true, "dash": true, "ash": true, "zsh": true, "ksh": true, "mksh": true}
	// shellValueFlags and pythonValueFlags are the interpreter options whose value is the next word.
	shellValueFlags  = map[string]bool{"-o": true, "+o": true, "-O": true, "+O": true, "--rcfile": true, "--init-file": true}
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
	return fmt.Sprintf("%s\x00%t\x00%t\x00%s\x00%s\x00%s\x00%s\x00%v\x00%v", f.path, f.python, f.direct, parent,
		f.zero, f.self, f.start.cwd, f.start.vars, f.start.unknown)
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
		operand := interpreterOperand(args, shellValueFlags, "cs", 'n')
		return operand, scriptFile{zero: operand}
	case pythonProgram.MatchString(name):
		return interpreterOperand(args, pythonValueFlags, "cm", 0), scriptFile{python: true}
	case name == "source" || name == ".":
		if len(args) > 0 {
			return args[0], scriptFile{}
		}
	case strings.ContainsAny(values[0], `/\`):
		return values[0], scriptFile{direct: true, zero: values[0]}
	}
	return "", scriptFile{}
}

// interpreterOperand returns an interpreter's script operand: the first word after its
// options, "" when an option in stops (inline code, a module, standard input) runs no file or
// the no-execution option (noexec, 0 for none) is on when the operand comes: -n and -o noexec
// turn it on, +n and +o noexec off, the last one counting. Every word is read (the command
// bounds them).
func interpreterOperand(args []string, valueFlags map[string]bool, stops string, noexec byte) string {
	off := false
	for i := 0; i < len(args) && i < maxScriptBytes; i++ {
		operand, last, done := interpreterWord(args, i, valueFlags, stops)
		if done {
			if off {
				return ""
			}
			return operand
		}
		off = noexecAfter(off, args, i, noexec)
		i = last
	}
	return ""
}

// noexecAfter is the no-execution state after the interpreter option at i.
func noexecAfter(off bool, args []string, i int, noexec byte) bool {
	arg := args[i]
	switch {
	case noexec == 0 || len(arg) < 2 || strings.HasPrefix(arg, "--"):
		return off
	case arg == "-o" || arg == "+o":
		if i+1 < len(args) && args[i+1] == "noexec" {
			return arg[0] == '-'
		}
		return off
	case strings.IndexByte(arg[1:], noexec) >= 0 && (arg[0] == '-' || arg[0] == '+'):
		return arg[0] == '-'
	}
	return off
}

// interpreterWord reads the interpreter word at i: done with the operand ("" for none), or
// the index of the last word an option consumed.
func interpreterWord(args []string, i int, valueFlags map[string]bool, stops string) (string, int, bool) {
	arg := args[i]
	switch {
	case arg == "--":
		if i+1 < len(args) {
			return args[i+1], i, true
		}
		return "", i, true
	case arg == "-":
		return "", i, true
	case valueFlags[arg]:
		return "", i + 1, false
	case strings.HasPrefix(arg, "--"):
		return "", i, false
	case strings.HasPrefix(arg, "-"):
		return "", i, strings.ContainsAny(arg[1:], stops) && !strings.Contains(arg, "=")
	case strings.HasPrefix(arg, "+"):
		// A + option turns a setting off: +c and +s run no inline code or standard input.
		return "", i, false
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
	// A binary (a NUL byte in its first binaryProbeBytes) runs no script text whatever its
	// size: /usr/bin/git is past maxScriptBytes.
	prefix, err := util.ReadFilePrefix(file.path, binaryProbeBytes)
	if err == nil && bytes.IndexByte(prefix, 0) >= 0 {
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
	if bytes.IndexByte(data[:min(len(data), binaryProbeBytes)], 0) >= 0 {
		return nil, "", ""
	}
	text := string(data)
	if file.python || file.direct && pythonShebang(text) {
		return nil, "", pythonSkipRefusal(file.path, text)
	}
	return p.shellSkipRefusal(file, text)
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
