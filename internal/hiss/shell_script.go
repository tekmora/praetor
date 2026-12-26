// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package hiss

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// The commands of a whole script with what decides where the output of each one goes: its
// redirections, the pipe it feeds and the substitution it stands in. The source extractor of
// register.sources reads shell hooks through it.

// ShellWordPart is one run of a word: literal text with its quotes and escapes read, or one
// outermost expansion as written.
type ShellWordPart struct {
	Text      string
	Expansion bool
}

// ShellScriptWord is one word of a command.
type ShellScriptWord struct {
	// Raw is the word as written, its line splices removed; Code is its masked code.
	Raw, Code string
	// Quote is ' or " when one pair of that quote holds the whole word, and 0 otherwise.
	Quote byte
	Parts []ShellWordPart
}

// Literal returns the literal text of the word, its expansions left out.
func (w ShellScriptWord) Literal() string {
	var text strings.Builder
	for _, part := range w.Parts {
		if !part.Expansion {
			text.WriteString(part.Text)
		}
	}
	return text.String()
}

// Expanded reports whether the word holds an expansion.
func (w ShellScriptWord) Expanded() bool {
	for _, part := range w.Parts {
		if part.Expansion {
			return true
		}
	}
	return false
}

// ShellScriptRedirect is one redirection: the descriptor written before the operator, the
// operator and the word it redirects to.
type ShellScriptRedirect struct {
	Descriptor, Operator string
	Target               ShellScriptWord
}

// ShellScriptCommand is one simple command.
type ShellScriptCommand struct {
	// Line is the zero-based physical line and Offset the byte offset, in the LF-normalized
	// script, of the first word or redirection.
	Line, Offset int
	Words        []ShellScriptWord
	Redirects    []ShellScriptRedirect
	// Scope indexes ShellScript.Scopes: the substitution the command stands in.
	Scope int
	// Data marks the patterns of a case statement and the elements of an array.
	Data bool
	// Piped reports that the command reads the output of the one before it; Grouped that a
	// subshell stands between the pipe and the command.
	Piped, Grouped bool
	// Next indexes the command that reads this one's output, or is -1.
	Next int
}

// ShellScope is the script itself (index 0, no opener) or one substitution in it.
type ShellScope struct {
	Parent int
	// Opener is "$(", "`", "<(" or ">(".
	Opener string
}

// ShellHereDoc is one here-document.
type ShellHereDoc struct {
	// Offset is the byte offset of the operator, BodyLine the zero-based first body line.
	Offset, BodyLine int
	Quoted           bool
	// Body holds the lines as written, without the delimiter line.
	Body []string
}

// ShellScript is a script read by ReadShellScript.
type ShellScript struct {
	Commands []ShellScriptCommand
	Scopes   []ShellScope
	HereDocs []ShellHereDoc
}

// ShellReadError reports a script the reader cannot follow.
type ShellReadError struct {
	// Line is counted from 1.
	Line    int
	HereDoc bool
	Reason  string
}

// Error describes the construct the reader gave up on.
func (e *ShellReadError) Error() string {
	return fmt.Sprintf("line %d: %s", e.Line, e.Reason)
}

// ReadShellScript reads every command and here-document of script. maxLines bounds its
// physical lines and maxCommands its commands, substitutions included (HISS-02). A script
// with an open quote, substitution or here-document is refused with a *ShellReadError.
//
// It reads the script as the HISS scanner does first. Only one refused that way is read again with two parentheses inside [[ ... ]] as
// grouping, since a regular expression such as ^((v)?[0-9]+)$ looks like open arithmetic to the scanner.
func ReadShellScript(script string, maxLines, maxCommands int) (ShellScript, error) {
	read, err := readShellScript(script, maxLines, maxCommands, false)
	if err == nil {
		return read, nil
	}
	if grouped, groupedErr := readShellScript(script, maxLines, maxCommands, true); groupedErr == nil {
		return grouped, nil
	}
	return ShellScript{}, err
}

// readShellScript reads script once, with or without testGroups.
func readShellScript(script string, maxLines, maxCommands int, testGroups bool) (ShellScript, error) {
	reader, ok := newShellCodeReader(script, maxLines, false)
	if !ok || maxCommands < 1 {
		return ShellScript{}, &ShellReadError{Line: 1, Reason: "script exceeds its line bound"}
	}
	reader.lex.testGroups = testGroups
	reading := &shellScriptReading{limit: maxCommands, last: make(map[int]int)}
	reading.script.Scopes = []ShellScope{{}}
	reader.words = newShellCodeWords(maxCommands)
	reader.words.arguments = make([][]ShellArgument, 0)
	reader.words.script = reading
	reader.read(nil)
	if err := reader.scriptError(); err != nil {
		return ShellScript{}, err
	}
	for i := range reading.script.Commands {
		reading.script.Commands[i].Line = reader.lineOf(reading.script.Commands[i].Offset)
	}
	return reading.script, nil
}

// scriptError names what kept the reader from following the whole script, or returns nil.
func (r *shellCodeReader) scriptError() error {
	switch {
	case r.words.overBound || r.words.script.over:
		return &ShellReadError{Line: 1, Reason: "script exceeds its command bound"}
	case r.lex.misread:
		return &ShellReadError{Line: max(r.lex.at, 1), Reason: "shell construct cannot be read"}
	case len(r.lex.bodies) > 0:
		return &ShellReadError{Line: r.lex.bodies[0].line, HereDoc: true, Reason: "unterminated heredoc"}
	case len(r.lex.pending) > 0:
		return &ShellReadError{Line: r.lex.pending[0].line, HereDoc: true, Reason: "unterminated heredoc"}
	case len(r.lex.stack) > 0:
		return &ShellReadError{Line: r.lex.stack[0].line, Reason: "unterminated quote, expansion or substitution"}
	}
	return nil
}

// lineOf returns the zero-based physical line that holds the script byte at offset.
func (r *shellCodeReader) lineOf(offset int) int {
	return max(sort.Search(len(r.lines), func(i int) bool { return r.lines[i].rawStart > offset })-1, 0)
}

// bodyLine reads physical line at as a line of the oldest open here-document and hands it to
// a script reading.
func (r *shellCodeReader) bodyLine(at int) {
	line := r.lines[at]
	open, here := len(r.lex.bodies), r.lex.bodies[0]
	r.lex.bodyLine(line.raw, line.spliced)
	if r.words != nil && r.words.script != nil {
		r.words.script.body(here, at, line.raw, len(r.lex.bodies) < open)
	}
	r.finishLine()
}

// shellScriptReading collects what ReadShellScript returns.
type shellScriptReading struct {
	script ShellScript
	// last holds the latest command of each scope, which a pipe links to the next one.
	last  map[int]int
	lines []string
	limit int
	over  bool
}

// body adds one line to the open here-document, or closes it at its delimiter line.
func (s *shellScriptReading) body(here shellHeredoc, at int, raw string, closed bool) {
	if !closed {
		s.lines = append(s.lines, raw)
		return
	}
	s.script.HereDocs = append(s.script.HereDocs, ShellHereDoc{
		Offset: here.offset, BodyLine: at - len(s.lines), Quoted: here.quoted, Body: s.lines,
	})
	s.lines = nil
}

// open records the substitution raw opens inside parent and returns its scope index.
func (s *shellScriptReading) open(parent int, raw string) int {
	s.script.Scopes = append(s.script.Scopes, ShellScope{Parent: parent, Opener: raw})
	return len(s.script.Scopes) - 1
}

// add collects the commands of one logical line of view. A pipe at the end of a line is
// carried to the command on the next.
func (s *shellScriptReading) add(view *shellCodeView, commands []shellCmd) {
	for _, cmd := range commands {
		data := view.data.next(cmd)
		pipe := cmd.sep == "|" || cmd.sep == "|&"
		if len(cmd.words) == 0 && len(cmd.redirects) == 0 {
			view.pipe = view.pipe || pipe
			continue
		}
		if len(s.script.Commands) >= s.limit {
			s.over = true
			return
		}
		command := view.command(cmd)
		command.Data, command.Scope, command.Next = data, view.scope, -1
		command.Piped = pipe || view.pipe
		command.Grouped = command.Piped && cmd.sep == "("
		view.pipe = false
		s.link(command)
	}
}

// link appends command and, when it reads a pipe, points the command before it at it.
func (s *shellScriptReading) link(command ShellScriptCommand) {
	index := len(s.script.Commands)
	if previous, ok := s.last[command.Scope]; ok && command.Piped {
		s.script.Commands[previous].Next = index
	}
	s.last[command.Scope] = index
	s.script.Commands = append(s.script.Commands, command)
}

// command reads the words and redirections of cmd.
func (v *shellCodeView) command(cmd shellCmd) ShellScriptCommand {
	out := ShellScriptCommand{Offset: -1}
	for i, code := range cmd.words {
		out.Words = append(out.Words, v.word(code, cmd.at[i]))
	}
	first := v.source.Len()
	if len(cmd.at) > 0 {
		first = cmd.at[0]
	}
	for _, redirect := range cmd.redirects {
		out.Redirects = append(out.Redirects, v.redirect(redirect))
		first = min(first, redirect.at)
	}
	out.Offset = v.offset(first)
	return out
}

// redirect splits one redirection into its descriptor, operator and target word.
func (v *shellCodeView) redirect(r shellRedirect) ShellScriptRedirect {
	start := max(strings.IndexAny(r.code, "<>&"), 0)
	operator := shellRedirectStart.FindString(r.code[start:])
	at := start + len(operator)
	at += len(r.code[at:]) - len(strings.TrimLeft(r.code[at:], " \t"))
	return ShellScriptRedirect{Descriptor: r.code[:start], Operator: operator, Target: v.word(r.code[at:], r.at+at)}
}

// word reads the word of code that starts at byte at of the view.
func (v *shellCodeView) word(code string, at int) ShellScriptWord {
	source, end := v.source.String(), at+len(code)
	word := ShellScriptWord{Raw: source[at:end], Code: code, Quote: v.quote(at, end)}
	from := at
	for _, span := range v.outermost(at, end) {
		word.literal(v.spelling(from, span[0]))
		word.Parts = append(word.Parts, ShellWordPart{Text: source[span[0]:span[1]], Expansion: true})
		from = span[1]
	}
	word.literal(v.spelling(from, end))
	return word
}

// literal appends a non-empty literal part.
func (w *ShellScriptWord) literal(text string) {
	if text != "" {
		w.Parts = append(w.Parts, ShellWordPart{Text: text})
	}
}

// quote returns the quote character when one pair of it holds the whole word start..end.
func (v *shellCodeView) quote(start, end int) byte {
	source := v.source.String()
	if end-start < 2 || source[start] != source[end-1] || strings.IndexByte(`'"`, source[start]) < 0 {
		return 0
	}
	first, opened := slices.BinarySearch(v.removed, start)
	last, closed := slices.BinarySearch(v.removed, end-1)
	if !opened || !closed {
		return 0
	}
	for _, at := range v.removed[first+1 : last] {
		if source[at] == '\'' || source[at] == '"' {
			return 0
		}
	}
	return source[start]
}

// ShellListExpansion reports an expansion that becomes one word for each element between
// double quotes, as "$@" or "${ARGS[@]}".
func ShellListExpansion(expansion string) bool {
	return shellList.MatchString(expansion) && !shellFromZero.MatchString(expansion)
}

// ShellCommandStart returns the index of the command name in the masked code words of one
// command: past reserved words, assignments and redirections. It returns len(words) when the
// command names no program.
func ShellCommandStart(words []string) int {
	return commandStart(words)
}
