package agenthook

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
)

// shellFacts is what one shell script does that decides whether a skip assignment reaches a
// hook: whether it runs git, pre-commit or lefthook, exports every assignment (set -a),
// changes directory, and which names it exports.
type shellFacts struct {
	runsHooks, allExport, changesDir bool
	exported                         map[string]bool
}

// clone copies the facts, for a file a script sources: it runs in the script's shell.
func (f shellFacts) clone() shellFacts {
	exported := maps.Clone(f.exported)
	if exported == nil {
		exported = map[string]bool{}
	}
	f.exported = exported
	return f
}

// skipSet is one assignment of, or read into, a hook skip variable outside the allow-list, in
// file. reaches is a prefix assignment or an exporting command: the value is in the environment
// of what the command runs whatever else the script does. dynamic is a name an expansion decides.
type skipSet struct {
	file, name, form string
	reaches, dynamic bool
}

// shellScript is one script's commands as values and as spelled, and what was found in them.
// A sourced file runs in the sourcing script's shell: it starts with that script's facts and
// skip sets (judged again with what the file adds) and its state at the source line.
type shellScript struct {
	path     string
	facts    shellFacts
	sets     []skipSet
	gitForms []string
	// zero and self are $0 and ${BASH_SOURCE[0]}; state the directory and the variables so far
	// (script_skip_paths.go).
	zero, self string
	state      shellStart
	// sourced are the files it sources that resolved; unread the operands that did not.
	sourced []scriptFile
	unread  []string
}

// newShellScript is the script a file starts as: a typed command's, or inside its parent's shell.
func newShellScript(file scriptFile) *shellScript {
	script := &shellScript{path: file.path, zero: file.zero, self: file.self, state: file.start.clone(),
		facts: shellFacts{exported: map[string]bool{}}}
	if file.parent != nil {
		script.facts = file.parent.facts.clone()
		script.sets = slices.Clone(file.parent.sets)
	}
	return script
}

// shellSkipRefusal judges one shell script; it returns the files it sources, a notice naming
// the sourced files it could not read, or the refusal.
func (p *Policy) shellSkipRefusal(file scriptFile, text string) ([]scriptFile, string, string) {
	source, ok := hiss.ReadShellCommandSource(text, maxScriptLines, nil)
	commands := scriptStatements(source)
	if !ok || len(commands) > maxScriptCommands {
		return nil, "", fmt.Sprintf("hook skip check: the shell reader cannot read %s before it runs (open quote, open "+
			"here-document, over %d lines or %d commands)", file.path, maxScriptLines, maxScriptCommands)
	}
	script := newShellScript(file)
	for i := 0; i < len(commands) && i < maxScriptCommands; i++ {
		p.readShellCommand(script, commands[i])
	}
	if reason := script.refusal(); reason != "" {
		return nil, "", reason
	}
	return script.sourced, script.notice(), ""
}

// scriptStatements are a script's commands and assignment-only statements in source order.
func scriptStatements(source hiss.ShellCommandSource) []hiss.ShellCodeCommand {
	statements := append(slices.Clip(source.Commands), source.Assignments...)
	slices.SortStableFunc(statements, func(a, b hiss.ShellCodeCommand) int {
		return statementStart(a) - statementStart(b)
	})
	return statements
}

// statementStart is the source offset of a statement's first word.
func statementStart(cmd hiss.ShellCodeCommand) int {
	if len(cmd.Prefix) > 0 {
		return cmd.Prefix[0].Span[0]
	}
	if len(cmd.Words) > 0 {
		return cmd.Words[0].Span[0]
	}
	return 0
}

// readShellCommand records what one command of a script does.
func (p *Policy) readShellCommand(script *shellScript, cmd hiss.ShellCodeCommand) {
	values, texts := commandValues(cmd), commandTexts(cmd)
	at, hasProgram := programIndex(values)
	if !hasProgram {
		at = len(values)
	}
	script.addSets(prefixSkipSets(values[:at], hasProgram))
	script.gitForms = append(script.gitForms, p.assignedGitForms(texts[:at])...)
	if !hasProgram {
		script.recordPaths(texts)
		return
	}
	program, args := commandName(values[at]), values[at+1:]
	script.facts.observe(program, args)
	script.recordMutation(program, args)
	script.addSets(argumentSkipSets(program, args))
	if exportingRuns[program] {
		script.recordPaths(texts[at+1:])
		script.gitForms = append(script.gitForms, p.assignedGitForms(texts[at+1:])...)
	}
	if form := p.gitSkipForm(values, texts, at); form != "" {
		script.gitForms = append(script.gitForms, form)
	}
	if (program == "source" || program == ".") && at+1 < len(texts) {
		script.source(texts[at+1])
	}
}

// addSets records skip sets found in this script's file.
func (s *shellScript) addSets(sets []skipSet) {
	for _, set := range sets {
		set.file = s.path
		s.sets = append(s.sets, set)
	}
}

// recordPaths records the path variables a list of assignment words sets.
func (s *shellScript) recordPaths(texts []string) {
	for _, text := range texts {
		s.recordPath(text)
	}
}

// source resolves one sourced operand with the state at that line; the file runs in this
// script's shell with that state.
func (s *shellScript) source(operand string) {
	if path, value, resolved := s.sourcedPath(operand); resolved {
		s.sourced = append(s.sourced, scriptFile{path: path, zero: s.zero, self: value, start: s.state.clone(), parent: s})
		return
	}
	s.unread = append(s.unread, operand)
}

// notice names the sourced files the check could not read, "" when it read all.
func (s *shellScript) notice() string {
	if len(s.unread) == 0 {
		return ""
	}
	return fmt.Sprintf("hook skip check: %s sources %s, which the check cannot resolve before it runs; not judged",
		s.path, strings.Join(s.unread[:min(len(s.unread), 3)], ", "))
}

// commandTexts are a command's words as spelled, its prefix words first.
func commandTexts(cmd hiss.ShellCodeCommand) []string {
	texts := make([]string, 0, len(cmd.Prefix)+len(cmd.Words))
	for _, word := range append(slices.Clip(cmd.Prefix), cmd.Words...) {
		texts = append(texts, word.Text)
	}
	return texts
}

// observe records the script-wide facts one program and its arguments establish.
func (f *shellFacts) observe(program string, args []string) {
	switch {
	case hookPrograms[program]:
		f.runsHooks = true
	case program == "cd" || program == "pushd":
		f.changesDir = true
	case program == "set":
		f.allExport = f.allExport || slices.ContainsFunc(args, shortFlag('a')) || slices.Contains(args, "allexport")
	case program == "export" || exportingRuns[program] && slices.ContainsFunc(args, shortFlag('x')):
		for _, arg := range args {
			name, _, _ := strings.Cut(arg, "=")
			f.exported[name] = true
		}
	}
}

// shortFlag matches a single-dash option cluster holding letter.
func shortFlag(letter byte) func(string) bool {
	return func(arg string) bool {
		return len(arg) > 1 && arg[0] == '-' && arg[1] != '-' && strings.IndexByte(arg[1:], letter) >= 0
	}
}

// prefixSkipSets are the skip assignments before a command's program, or of an
// assignment-only statement (hasProgram false), outside the allow-list.
func prefixSkipSets(values []string, hasProgram bool) []skipSet {
	var sets []skipSet
	for _, value := range values {
		if set, found := assignmentSkipSet(value); found {
			set.reaches = hasProgram
			sets = append(sets, set)
		}
	}
	return sets
}

// assignmentSkipSet reads one NAME=value or NAME+=value word: found when it assigns a skip
// variable a value outside the allow-list. An appended value and one holding an expansion are
// unknown values.
func assignmentSkipSet(word string) (skipSet, bool) {
	match := shellAssignWord.FindStringSubmatch(word)
	if match == nil {
		return skipSet{}, false
	}
	name, appended, value := match[1], match[2] != "", match[3]
	if !skipVariable(name) || skipValueAllowed(name, value, !appended && !strings.ContainsAny(value, "$`")) {
		return skipSet{}, false
	}
	return skipSet{name: name, form: word}, true
}

// argumentSkipSets are the skip assignments an exporting command makes in its arguments and
// the skip variables a reading command reads into.
func argumentSkipSets(program string, args []string) []skipSet {
	exporting := program == "export" || exportingRuns[program] && slices.ContainsFunc(args, shortFlag('x'))
	var sets []skipSet
	// Every argument is read: the script bound (maxScriptBytes) bounds the words, and a skip
	// assignment past any smaller bound would be no less exported.
	for i := 0; i < len(args) && i < maxScriptBytes; i++ {
		arg := args[i]
		switch {
		case exportingRuns[program]:
			if set, found := assignmentSkipSet(arg); found {
				set.reaches = exporting
				sets = append(sets, set)
			} else if name, _, _ := strings.Cut(arg, "="); strings.ContainsAny(name, "$`") {
				sets = append(sets, skipSet{name: name, form: arg, reaches: exporting, dynamic: true})
			}
		case readingRuns[program] && skipVariable(arg):
			sets = append(sets, skipSet{name: arg, form: program + " into " + arg})
		}
	}
	return sets
}

// gitSkipForm returns the text of a command that can take a git skip form as an argument (git
// itself, or a program an expansion names) when it matches a verify-skipping or hooks path
// rule; "" otherwise, for data commands (echo, grep, a for list) and for a git command naming
// another repository.
func (p *Policy) gitSkipForm(values, texts []string, at int) string {
	program := commandName(values[at])
	expanded := strings.HasPrefix(quoteRemover.Replace(texts[at]), "$")
	if program != "git" && !expanded || program == "git" && slices.ContainsFunc(values, namesOtherRepository) {
		return ""
	}
	return p.gitSkipText(strings.Join(texts, " "))
}

// assignedGitForms returns the assignment words whose value holds a git skip form: the
// indirection flags="--no-verify"; git commit $flags.
func (p *Policy) assignedGitForms(texts []string) []string {
	var forms []string
	for _, text := range texts {
		if match := pathAssignment.FindStringSubmatch(text); match != nil && p.gitSkipText(match[2]) != "" {
			forms = append(forms, text)
		}
	}
	return forms
}

// gitSkipText returns text when a verify-skipping or hooks path rule matches it.
func (p *Policy) gitSkipText(text string) string {
	for _, rule := range p.rules {
		if slices.Contains(gitSkipRuleSources, rule.source) && containsRequiredLiteral(text, rule.requiredAny) && rule.matches(text) {
			return text
		}
	}
	return ""
}

// namesOtherRepository matches a git option or assignment naming the repository git works on.
func namesOtherRepository(value string) bool {
	return otherRepoFlag.MatchString(value) || strings.HasPrefix(value, "GIT_DIR=") || strings.HasPrefix(value, "GIT_WORK_TREE=")
}

// refusal decides the script: a skip set that reaches a hook, a git skip form in a script
// that stays in its directory.
func (s *shellScript) refusal() string {
	for _, set := range s.sets {
		if s.setReachesHook(set) {
			return skipRefusal(set.file, set.form)
		}
	}
	if len(s.gitForms) > 0 && !s.facts.changesDir {
		return skipRefusal(s.path, firstForm(s.gitForms))
	}
	return ""
}

// setReachesHook reports whether a skip set's value reaches a hook: exported or a prefix, or
// in a script that runs one; a name an expansion decides counts only when both hold.
func (s *shellScript) setReachesHook(set skipSet) bool {
	reaches := set.reaches || s.facts.allExport || s.facts.exported[set.name]
	if set.dynamic {
		return reaches && s.facts.runsHooks
	}
	return reaches || s.facts.runsHooks
}

// firstForm is the first form, bounded for the refusal.
func firstForm(forms []string) string {
	const maxForm = 200
	return forms[0][:min(len(forms[0]), maxForm)]
}
