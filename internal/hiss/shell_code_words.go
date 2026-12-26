// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package hiss

import (
	"regexp"
	"sort"
	"strings"
)

// ShellCodeWord pairs the masked code of a shell word with its source text after line
// splicing. Value removes POSIX quote and escape syntax without evaluating expansions.
type ShellCodeWord struct {
	Code  string
	Text  string
	Value string
	// Span contains the start and exclusive end byte offsets in the LF-normalized script.
	Span [2]int
}

// ShellCodeCommand is a program and its arguments, starting on the zero-based logical
// line in the source. Prefix retains the words skipped by invocation resolution,
// including command-local assignments and wrappers. Words start at the program.
type ShellCodeCommand struct {
	Line   int
	Prefix []ShellCodeWord
	Words  []ShellCodeWord
}

// ShellExpansion stands for one expansion in the text of a ShellArgument. No shell word can hold this byte.
const ShellExpansion = "\x00"

// ShellArgument is one word of a simple command, or a redirection between its words.
type ShellArgument struct {
	// Code is the masked code of the word, for diagnostics and patterns.
	Code string
	// Text is the word with its quotes and escapes read and each outermost expansion written as one ShellExpansion, a number that is
	// never empty, such as $? or an arithmetic expansion, as 0.
	Text string
	// Vanishes reports a word of expansions alone that the shell drops when they are empty: unquoted ones, and a list between double
	// quotes, as "$@" or "${ARGS[@]}".
	Vanishes bool
	// Substituted reports that the shell puts something in for a part of the word, a number included. Its Text is then not what a program gets.
	Substituted bool
	// Redirection reports a redirection with its operand, which is no argument.
	Redirection bool
	// Joined reports that no blank stands in front, as in front of the redirection of a>b.
	Joined bool
	// Data reports a word of an array or of the patterns of a case statement, where no command stands.
	Data bool
}

// Expanded reports whether the word holds an expansion that can be empty.
func (a ShellArgument) Expanded() bool {
	return strings.Contains(a.Text, ShellExpansion)
}

// Literal returns the word as the shell reads it when each of its expansions is empty.
func (a ShellArgument) Literal() string {
	return strings.ReplaceAll(a.Text, ShellExpansion, "")
}

// shellExpansionSpan is one expansion of a view: its first byte and the byte behind it. depth is the lexer depth
// that ends an expansion with a closing sign; end is 0 while it is open.
type shellExpansionSpan struct {
	start, end, depth int
}

// shellParameter is an expansion without braces: a name, one digit or one special parameter.
var shellParameter = regexp.MustCompile(`^\$(?:[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!-])`)

// ShellArguments returns simple commands before wrapper resolution, with their redirections marked as such.
// Each substitution supplies its own commands and remains part of its enclosing argument.
// maxCommands bounds the entire script, including nested commands.
func ShellArguments(script string, maxLines, maxCommands int) ([][]ShellArgument, bool) {
	reader, ok := newShellCodeReader(script, maxLines, false)
	if !ok || maxCommands < 1 {
		return nil, false
	}
	reader.words = newShellCodeWords(maxCommands)
	reader.words.arguments = make([][]ShellArgument, 0)
	reader.read(nil)
	if !reader.readable() || reader.words.overBound {
		return nil, false
	}
	return reader.words.arguments, true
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
	words := newShellCodeWords(maxShellCommands)
	reader.words = words
	reader.read(nil)
	if !reader.readable() || words.overBound {
		return ShellCommandSource{}, false
	}
	return ShellCommandSource{Commands: words.commands, Comments: reader.comments}, true
}

// shellCodeView retains aligned code and source for the current command context.
type shellCodeView struct {
	code, source strings.Builder
	line         int
	removed      []int
	expansions   []shellExpansionSpan
	// open are the positions in expansions that still wait for their closing sign, the innermost last.
	open    []int
	origins []shellSourceOrigin
	// data goes on from line to line of one command context, as do scope and pipe.
	data shellDataWords
	// scope and pipe serve a script reading: the substitution of this context, and a pipe
	// that waits for its command.
	scope int
	pipe  bool
}

// expand records the expansion that starts at the end of the source read so far.
func (v *shellCodeView) expand(text string, opened bool, depth int) {
	span := shellExpansionSpan{start: v.source.Len(), depth: depth}
	if opened {
		v.open = append(v.open, len(v.expansions))
	} else {
		span.end = span.start + len(shellParameter.FindString(text))
	}
	v.expansions = append(v.expansions, span)
}

// closeExpansions ends the open expansions whose closing sign was the last token read, now that the lexer is back at depth.
func (v *shellCodeView) closeExpansions(depth int) {
	for last := len(v.open) - 1; last >= 0 && v.expansions[v.open[last]].depth >= depth; last-- {
		v.expansions[v.open[last]].end = v.source.Len()
		v.open = v.open[:last]
	}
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

// shellCodeWords keeps substitution commands separate from their enclosing word.
type shellCodeWords struct {
	views     []*shellCodeView
	commands  []ShellCodeCommand
	arguments [][]ShellArgument
	// script, when set, collects the commands for ReadShellScript instead of arguments.
	script    *shellScriptReading
	limit     int
	overBound bool
}

// newShellCodeWords returns an empty word collector bounded by limit.
func newShellCodeWords(limit int) *shellCodeWords {
	return &shellCodeWords{views: []*shellCodeView{{}}, limit: limit}
}

// masked writes raw source text into active views without emitting corresponding code tokens.
func (w *shellCodeWords) masked(raw string, offset int) {
	for _, view := range w.views {
		view.write(raw, "", offset)
	}
}

// opened masks the token that begins a nested command. The argument it stands in keeps the dollar sign of a command substitution, also of one in
// backquotes, so a caller that reads masked words sees that the word is no plain text. The arguments further out have the sign of their own.
func (w *shellCodeWords) opened(raw string, offset int) {
	code := ""
	if w.arguments != nil && (raw[0] == '$' || raw[0] == '`') {
		code = "$"
	}
	last := len(w.views) - 1
	for _, view := range w.views[:last] {
		view.write(raw, "", offset)
	}
	w.views[last].write(raw, code, offset)
}

// token dispatches a scanned token to active views, tracking nesting depth and stripped quote syntax.
func (w *shellCodeWords) token(raw, code string, before *shellFrame, lexer *shellLexer, depth, line, offset int) {
	if len(lexer.stack) > depth && shellReadsCommands(lexer.top()) {
		w.opened(raw, offset)
		view := &shellCodeView{line: line}
		if w.script != nil {
			view.scope = w.script.open(w.views[len(w.views)-1].scope, raw)
		}
		w.views = append(w.views, view)
		return
	}
	last := len(w.views) - 1
	if len(lexer.stack) < depth && shellReadsCommands(before) {
		w.flush(w.views[last])
		w.views = w.views[:last]
		w.masked(raw, offset)
		return
	}
	for _, view := range w.views[:last] {
		view.write(raw, "", offset)
	}
	view := w.views[last]
	drop := shellWordSyntax(raw, before, lexer.top(), len(lexer.stack)-depth)
	for i := 0; i < drop; i++ {
		view.removed = append(view.removed, view.source.Len()+i)
	}
	view.write(raw, code, offset)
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
	last := len(w.views) - 1
	w.flush(w.views[last])
	done := w.views[last]
	w.views[last] = &shellCodeView{line: nextLine, data: done.data, scope: done.scope, pipe: done.pipe}
	for _, view := range w.views[:last] {
		view.write("\n", "", offset)
	}
}

// flush collects either argument lists for the full script or resolved commands per line.
func (w *shellCodeWords) flush(view *shellCodeView) {
	commands := splitShellCommandsBounded(view.code.String(), w.limit, w.arguments != nil)
	if len(commands) > w.limit {
		w.overBound = true
		return
	}
	if w.script != nil {
		w.script.add(view, commands)
		return
	}
	if w.arguments != nil {
		w.collectArguments(view, commands)
		return
	}
	for _, cmd := range commands {
		invocation := resolveInvocation(cmd.words)
		if invocation.name == "" {
			continue
		}
		start := len(cmd.words) - len(invocation.args) - 1
		words := view.sourceWords(cmd, 0)
		var prefix []ShellCodeWord
		if start > 0 {
			prefix = words[:start:start]
		}
		w.commands = append(w.commands, ShellCodeCommand{
			Line: view.line, Prefix: prefix, Words: words[start:],
		})
	}
}

// collectArguments records the argument words of each command in view, each command with its own boundaries. The patterns of a case statement and
// the elements of an array come too, marked as data: the caller decides, and a word that is marked wrongly is not lost.
func (w *shellCodeWords) collectArguments(view *shellCodeView, commands []shellCmd) {
	for _, cmd := range commands {
		data := view.data.next(cmd)
		if len(cmd.words) == 0 {
			continue
		}
		if len(w.arguments) >= w.limit {
			w.overBound = true
			return
		}
		args := view.arguments(cmd)
		for i := range args {
			args[i].Data = data
		}
		w.arguments = append(w.arguments, args)
	}
}

// arguments reads the words and redirections of a command in the order of the source.
func (v *shellCodeView) arguments(cmd shellCmd) []ShellArgument {
	args := make([]ShellArgument, 0, len(cmd.words)+len(cmd.redirects))
	end := -1
	add := func(arg ShellArgument, code string, at int) {
		arg.Code, arg.Joined = code, at == end
		args, end = append(args, arg), at+len(code)
	}
	redirects := cmd.redirects
	for i, code := range cmd.words {
		for len(redirects) > 0 && redirects[0].at < cmd.at[i] {
			add(ShellArgument{Redirection: true}, redirects[0].code, redirects[0].at)
			redirects = redirects[1:]
		}
		add(v.argumentText(cmd.at[i], cmd.at[i]+len(code)), code, cmd.at[i])
	}
	for _, redirect := range redirects {
		add(ShellArgument{Redirection: true}, redirect.code, redirect.at)
	}
	return args
}

// argumentText reads the quotes and escapes of the word start..end and writes each outermost expansion as one mark or number.
func (v *shellCodeView) argumentText(start, end int) ShellArgument {
	source := v.source.String()
	var word strings.Builder
	var kept keptWord
	at, substituted := start, false
	for _, span := range v.outermost(start, end) {
		value, quote, empties := shellExpansionText(source[span[0]:span[1]])
		kept.literal(source[at:span[0]])
		kept.expansion(source[span[0]:span[1]], empties)
		substituted = substituted || !quote
		word.WriteString(v.spelling(at, span[0]) + value)
		at = span[1]
	}
	kept.literal(source[at:end])
	word.WriteString(v.spelling(at, end))
	return ShellArgument{Text: word.String(), Vanishes: !kept.stays, Substituted: substituted}
}

// outermost returns the start and end of each expansion of the word start..end that stands in
// no other expansion.
func (v *shellCodeView) outermost(start, end int) [][2]int {
	first := sort.Search(len(v.expansions), func(i int) bool { return v.expansions[i].start >= start })
	var found [][2]int
	at := start
	for i := first; i < len(v.expansions) && v.expansions[i].start < end; i++ {
		span := v.expansions[i]
		if span.start < at {
			continue // inside the expansion before it
		}
		at = min(max(span.end, span.start+1), end)
		found = append(found, [2]int{span.start, at})
	}
	return found
}

// shellList is an expansion that can be no word at all between double quotes: the arguments, an array, the keys of one, the names with a prefix
// and what a name in a variable stands for. One with a default or an error for the empty case, as "${@:-x}", is not.
var shellList = regexp.MustCompile(`^\$(?:@|\{(?:@|[A-Za-z_][A-Za-z0-9_]*\[@\])(?:[^-=?:]|:[^-=?])` +
	`|\{!(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+)(?:@?\}|\[@\]\}|[#%/^,]|:[^-=?]))`)

// shellFromZero is a part of the arguments that holds $0 when there are none, and so a word: it starts at 0, at the last argument or behind it,
// and is not cut to nothing.
var shellFromZero = regexp.MustCompile(`^\$\{@:[ \t]*(?:\([ \t]*)?(?:-1|0|\$#)[ \t]*\)?[ \t]*(?:\}|:[ \t]*[1-9])`)

// keptWord reads a word from left to right and tells whether the shell keeps it when its expansions are empty. Letters keep it, and so does a
// pair of double quotes without a list in it, which is an empty argument.
type keptWord struct {
	stays, quoted, list bool
}

// literal reads the source text between two expansions.
func (k *keptWord) literal(text string) {
	for i := 0; i < len(text) && !k.stays; i++ {
		if !k.quoted && strings.HasPrefix(text[i:], `$"`) {
			continue // the dollar sign of a translated quote is no text
		}
		k.stays = text[i] != '"' || k.quoted && !k.list
		k.quoted, k.list = !k.quoted, false
	}
}

// expansion reads an expansion; empties reports that it can be empty.
func (k *keptWord) expansion(text string, empties bool) {
	k.stays = k.stays || !empties
	k.list = k.list || shellList.MatchString(text) && !shellFromZero.MatchString(text)
}

// shellNumber is an expansion that is always a number: the last status, the argument count, the process id, a length or arithmetic.
var shellNumber = regexp.MustCompile(`^\$(?:[?#$]$|\{[?#$]\}$|\{#|\(\()`)

// shellExpansionText returns the text for an expansion of the lexer, whether it is a $'...' quote, which is read with its escapes, and whether
// the shell can drop it when it is empty.
func shellExpansionText(source string) (text string, quote, empties bool) {
	if shellNumber.MatchString(source) {
		return "0", false, false
	}
	if inner, quoted := strings.CutPrefix(source, "$'"); quoted {
		return decodeANSIQuote(strings.TrimSuffix(inner, "'")), true, false
	}
	return ShellExpansion, false, strings.IndexByte("$`", source[0]) >= 0
}

// sourceWords builds ShellCodeWord records for command arguments by extracting matched source and values.
func (v *shellCodeView) sourceWords(cmd shellCmd, start int) []ShellCodeWord {
	source := v.source.String()
	words := make([]ShellCodeWord, 0, len(cmd.words)-start)
	for i := start; i < len(cmd.words); i++ {
		code, at := cmd.words[i], cmd.at[i]
		words = append(words, ShellCodeWord{
			Code:  code,
			Text:  source[at : at+len(code)],
			Value: v.spelling(at, at+len(code)),
			Span:  [2]int{v.offset(at), v.offset(at+len(code)-1) + 1},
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
