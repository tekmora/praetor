// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package hiss

import (
	"sort"
	"strings"
)

// ShellCodeWord pairs the masked code of a shell word with its source text after line
// splicing. Value removes POSIX quote and escape syntax without evaluating expansions.
type ShellCodeWord struct {
	Code  string
	Text  string
	Value string
	// Expansion reports runtime expansion or a dollar-quoted form the reader does not decode.
	Expansion bool
	// Span contains the start and exclusive end byte offsets in the LF-normalized script.
	Span [2]int
}

// ShellCodeCommand is a program and its arguments, starting on the zero-based logical
// line in the source. Prefix retains the words skipped by invocation resolution,
// including command-local assignments and wrappers. Words start at the program.
type ShellCodeCommand struct {
	Line int
	// Separator is the control operator immediately preceding this command on its logical line.
	Separator string
	Prefix    []ShellCodeWord
	Words     []ShellCodeWord
}

// ShellCodeCommands reads the same shell code as ShellCode and retains source text for
// each word. The caller can mark opaque literal spans (start byte to exclusive end byte,
// in LF-normalized source) for text substituted by the script's host before the shell
// runs. Opaque spans contribute a single word fragment and cannot run shell commands.
func ShellCodeCommands(script string, maxLines int, literals map[int]int) ([]ShellCodeCommand, bool) {
	source, ok := ReadShellCommandSource(script, maxLines, literals)
	return source.Commands, ok
}

// ShellCommandSource pairs resolved commands with the source intervals discarded as shell comments.
type ShellCommandSource struct {
	Commands []ShellCodeCommand
	Comments [][2]int
	// Code holds the same masked physical lines as ShellCode.
	Code []string
	// HereDocuments identifies each input redirection and its body, without the closing delimiter.
	HereDocuments []ShellHereDocument
	// List holds top-level statements, including assignment-only and redirection-only statements,
	// in source order with nested substitutions attached to their enclosing statement.
	List ShellCommandList
}

// ShellCommandList holds the statements of a script or substitution body in source order.
type ShellCommandList struct {
	// Span is the byte range of the body in LF-normalized source.
	Span       [2]int
	Statements []ShellStatement
}

// ShellStatement pairs one simple command, including assignment-only and redirection-only
// statements, with its full byte span and any nested command or process substitutions.
type ShellStatement struct {
	Command       ShellCodeCommand
	Span          [2]int
	Substitutions []ShellCommandList
}

// ShellHereDocument locates a here-document operator and its body in LF-normalized source.
type ShellHereDocument struct {
	Operator, Start, End int
	Quoted, StripTabs    bool
}

// ReadShellCommandSource retains locations so a caller can account for raw text the shell reader skipped.
func ReadShellCommandSource(script string, maxLines int, literals map[int]int) (ShellCommandSource, bool) {
	return readShellCommandSource(script, maxLines, literals, false)
}

// readShellCommandSource parses script into commands and comments, and returns false if the reader cannot be created, literal masking fails, the reader is unreadable, or the word count exceeds the bound.
func readShellCommandSource(script string, maxLines int, literals map[int]int, portableHeredoc bool) (ShellCommandSource, bool) {
	reader, ok := newShellCodeReader(script, maxLines, portableHeredoc)
	if !ok || !reader.maskLiterals(literals) {
		return ShellCommandSource{}, false
	}
	words := shellCodeWords{scopes: []*shellCodeScope{{view: &shellCodeView{}}}}
	reader.words = &words
	code := make([]string, len(reader.lines))
	reader.read(func(line int, text string) { code[line] = text })
	if !reader.readable() || words.overBound {
		return ShellCommandSource{}, false
	}
	end := 0
	if n := len(reader.lines); n > 0 {
		last := reader.lines[n-1]
		end = last.rawStart + len(last.raw)
	}
	return ShellCommandSource{
		Commands:      words.commands,
		Comments:      reader.comments,
		Code:          code,
		HereDocuments: reader.hereDocuments,
		List:          ShellCommandList{Span: [2]int{0, end}, Statements: words.scopes[0].statements},
	}, true
}

// shellCodeView retains aligned code and source for the current command context.
type shellCodeView struct {
	code, source strings.Builder
	line         int
	removed      []int
	expansions   []int
	origins      []shellSourceOrigin
}

// shellSourceOrigin maps one contiguous part of a command view to its script byte offset.
type shellSourceOrigin struct {
	at, offset int
}

// offset translates a view byte to the script, accounting for splices and nested views.
func (v *shellCodeView) offset(at int) int {
	i := sort.Search(len(v.origins), func(i int) bool { return v.origins[i].at > at }) - 1
	return v.origins[i].offset + at - v.origins[i].at
}

// write appends raw source text and emitted code bytes to the view, padding code with placeholders to align lengths.
func (v *shellCodeView) write(raw, code string, offset int) {
	at := v.source.Len()
	if n := len(v.origins); n == 0 || v.origins[n-1].offset+at-v.origins[n-1].at != offset {
		v.origins = append(v.origins, shellSourceOrigin{at: at, offset: offset})
	}
	v.source.WriteString(raw)
	v.code.WriteString(code)
	for i := len(code); i < len(raw); i++ {
		v.code.WriteByte('_')
	}
}

// shellSubstitution anchors a finished substitution list at its byte offset in the parent view.
type shellSubstitution struct {
	at   int
	list ShellCommandList
}

// shellCodeScope accumulates statements and substitutions across physical lines of one body.
type shellCodeScope struct {
	view          *shellCodeView
	bodyStart     int
	parentAt      int
	statements    []ShellStatement
	substitutions []shellSubstitution
}

// shellCodeWords keeps substitution commands separate from their enclosing word.
type shellCodeWords struct {
	scopes    []*shellCodeScope
	commands  []ShellCodeCommand
	overBound bool
}

// masked writes raw source text into active views without emitting corresponding code tokens.
func (w *shellCodeWords) masked(raw string, offset int) {
	for i := 0; i < len(w.scopes) && i <= maxShellNesting+1; i++ {
		w.scopes[i].view.write(raw, "", offset)
	}
}

// token dispatches a scanned token to active views, tracking nesting depth and stripped quote syntax.
func (w *shellCodeWords) token(raw, code string, before *shellFrame, lexer *shellLexer, depth, line, offset int) {
	last := len(w.scopes) - 1
	top := w.scopes[last]
	if shellExpansionToken(raw, before) {
		top.view.expansions = append(top.view.expansions, top.view.source.Len())
	}
	if len(lexer.stack) > depth && shellReadsCommands(lexer.top()) {
		w.openScope(top.view.source.Len(), line, raw, offset)
		return
	}
	if len(lexer.stack) < depth && shellReadsCommands(before) {
		w.closeScope(offset)
		w.masked(raw, offset)
		return
	}
	for i := 0; i < last; i++ {
		w.scopes[i].view.write(raw, "", offset)
	}
	drop := shellWordSyntax(raw, before, lexer.top(), len(lexer.stack)-depth)
	for i := 0; i < drop; i++ {
		top.view.removed = append(top.view.removed, top.view.source.Len()+i)
	}
	top.view.write(raw, code, offset)
}

// openScope pushes a nested command or process substitution scope after masking its opening token.
func (w *shellCodeWords) openScope(parentAt, line int, raw string, offset int) {
	w.masked(raw, offset)
	if len(w.scopes) > maxShellNesting {
		w.overBound = true
	}
	w.scopes = append(w.scopes, &shellCodeScope{
		view: &shellCodeView{line: line}, bodyStart: offset + len(raw), parentAt: parentAt,
	})
}

// closeScope flushes the innermost substitution scope and attaches its list to the enclosing scope.
func (w *shellCodeWords) closeScope(offset int) {
	last := len(w.scopes) - 1
	scope := w.scopes[last]
	w.flush(scope)
	w.scopes = w.scopes[:last]
	parent := w.scopes[last-1]
	if len(parent.substitutions) >= maxShellCommands {
		w.overBound = true
		return
	}
	parent.substitutions = append(parent.substitutions, shellSubstitution{
		at:   scope.parentAt,
		list: ShellCommandList{Span: [2]int{scope.bodyStart, offset}, Statements: scope.statements},
	})
}

// shellExpansionToken reports expansions and dollar-quoted forms whose values are not decoded by the reader.
func shellExpansionToken(raw string, before *shellFrame) bool {
	if !shellReadsCommands(before) && before.ctx != shellDouble {
		return false
	}
	return raw[0] == '`' || raw[0] == '$'
}

// shellWordSyntax reports the leading bytes of a token that the lexer read as quote or
// escape syntax. Expansions keep their source spelling in the enclosing word.
func shellWordSyntax(raw string, before, after *shellFrame, change int) int {
	switch {
	case change > 0 && shellLiteralQuote(after) && shellReadsCommands(before):
		return len(raw)
	case change < 0 && shellLiteralQuote(before) && shellReadsCommands(after):
		return len(raw)
	case len(raw) == 2 && raw[0] == '\\' && shellEscapeRemovesSlash(before, raw[1]):
		return 1
	default:
		return 0
	}
}

// shellLiteralQuote reports whether the shell frame represents a single or double quote context.
func shellLiteralQuote(frame *shellFrame) bool {
	return frame != nil && (frame.ctx == shellSingle || frame.ctx == shellDouble)
}

// shellEscapeRemovesSlash reports whether an escaped backslash is stripped in the given frame context.
func shellEscapeRemovesSlash(frame *shellFrame, next byte) bool {
	return shellReadsCommands(frame) || frame.ctx == shellDouble && strings.IndexByte("\"\\$`", next) >= 0
}

// newline handles line boundary transitions by flushing completed views or masking newlines.
func (w *shellCodeWords) newline(nextLine, offset int, commands bool) {
	if !commands {
		w.masked("\n", offset)
		return
	}
	last := len(w.scopes) - 1
	w.flush(w.scopes[last])
	w.scopes[last].view = &shellCodeView{line: nextLine}
	for i := 0; i < last; i++ {
		w.scopes[i].view.write("\n", "", offset)
	}
}

// flush parses accumulated view code into shell statements and appends resolved commands.
func (w *shellCodeWords) flush(scope *shellCodeScope) {
	view := scope.view
	commands := splitShellCommands(view.code.String())
	if len(commands) > maxShellCommands {
		w.overBound = true
		return
	}
	subIndex := 0
	for i := 0; i < len(commands) && i < maxShellCommands; i++ {
		stmt, hasWords, invoked := buildShellStatement(view, commands[i], scope.substitutions, &subIndex)
		if !hasWords {
			continue
		}
		scope.statements = append(scope.statements, stmt)
		if invoked {
			w.commands = append(w.commands, stmt.Command)
		}
	}
	scope.substitutions = nil
}

// buildShellStatement pairs one simple command with its source span and nested substitutions.
func buildShellStatement(
	view *shellCodeView, cmd shellCmd, subs []shellSubstitution, subIndex *int,
) (ShellStatement, bool, bool) {
	if len(cmd.words) == 0 {
		return ShellStatement{}, false, false
	}
	words := view.sourceWords(cmd, 0)
	attached := takeCommandSubstitutions(cmd, subs, subIndex)
	span := [2]int{words[0].Span[0], words[len(words)-1].Span[1]}
	invocation := resolveInvocation(cmd.words)
	if invocation.name == "" {
		return ShellStatement{
			Command:       ShellCodeCommand{Line: view.line, Separator: cmd.sep, Prefix: words},
			Span:          span,
			Substitutions: attached,
		}, true, false
	}
	start := len(cmd.words) - len(invocation.args) - 1
	var prefix []ShellCodeWord
	if start > 0 {
		prefix = words[:start:start]
	}
	return ShellStatement{
		Command:       ShellCodeCommand{Line: view.line, Separator: cmd.sep, Prefix: prefix, Words: words[start:]},
		Span:          span,
		Substitutions: attached,
	}, true, true
}

// takeCommandSubstitutions returns nested substitution lists whose anchor falls before the end of cmd.
func takeCommandSubstitutions(cmd shellCmd, subs []shellSubstitution, subIndex *int) []ShellCommandList {
	end := cmd.at[len(cmd.at)-1] + len(cmd.words[len(cmd.words)-1])
	var attached []ShellCommandList
	for step := 0; step < maxShellCommands && *subIndex < len(subs); step++ {
		if subs[*subIndex].at >= end {
			break
		}
		if subs[*subIndex].at >= cmd.at[0] {
			attached = append(attached, subs[*subIndex].list)
		}
		*subIndex++
	}
	return attached
}

// sourceWords builds ShellCodeWord records for command arguments by extracting matched source and values.
func (v *shellCodeView) sourceWords(cmd shellCmd, start int) []ShellCodeWord {
	source := v.source.String()
	words := make([]ShellCodeWord, 0, len(cmd.words)-start)
	for i := start; i < len(cmd.words); i++ {
		code, at := cmd.words[i], cmd.at[i]
		expansion := sort.SearchInts(v.expansions, at)
		words = append(words, ShellCodeWord{
			Code:      code,
			Text:      source[at : at+len(code)],
			Value:     v.spelling(at, at+len(code)),
			Expansion: expansion < len(v.expansions) && v.expansions[expansion] < at+len(code),
			Span:      [2]int{v.offset(at), v.offset(at+len(code)-1) + 1},
		})
	}
	return words
}

// spelling returns the source text between start and end with removed escape and quote characters excluded.
func (v *shellCodeView) spelling(start, end int) string {
	source := v.source.String()
	i := sort.SearchInts(v.removed, start)
	if i == len(v.removed) || v.removed[i] >= end {
		return source[start:end]
	}
	var value strings.Builder
	for ; i < len(v.removed) && v.removed[i] < end; i++ {
		value.WriteString(source[start:v.removed[i]])
		start = v.removed[i] + 1
	}
	value.WriteString(source[start:end])
	return value.String()
}
