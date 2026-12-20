// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"
)

const (
	// MaxShellNestDepth bounds iterative re-lexing of nested command strings (env -S, sh -c, eval).
	MaxShellNestDepth = 8
	maxLexStmts       = 2048
	maxLexWords       = 512
	maxWordParts      = 512
	maxEnvSplitBytes  = 65536
)

type lexStmtItem struct {
	stmt   *syntax.Stmt
	prefix []string
}

type lexWordPart struct {
	part  syntax.WordPart
	inDbl bool
}

type shellExtractor struct {
	src        string
	commands   [][]string
	stack      []lexStmtItem
	substQueue [][]*syntax.Stmt
}

// LexShellCommands lexes command into simple-command word lists using mvdan.cc/sh/v3/syntax.
// It uses iterative stacks without recursion (HISS-01) and reports whether parsing succeeded cleanly.
func LexShellCommands(command string) ([][]string, bool) {
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(command), "")
	if err != nil {
		file = recoverPrefixAST(parser, command, file, err)
	}
	if file == nil {
		return nil, false
	}
	ex := shellExtractor{src: command}
	ex.pushStmts(file.Stmts)
	for steps := 0; steps < maxLexStmts; steps++ {
		if len(ex.stack) == 0 {
			if len(ex.substQueue) == 0 {
				break
			}
			next := ex.substQueue[0]
			ex.substQueue = ex.substQueue[1:]
			ex.pushStmts(next)
			continue
		}
		item := ex.stack[len(ex.stack)-1]
		ex.stack = ex.stack[:len(ex.stack)-1]
		ex.visitStmt(item)
	}
	return ex.commands, err == nil
}

// recoverPrefixAST re-parses the clean prefix preceding a syntax error (e.g. unclosed trailing quote).
func recoverPrefixAST(parser *syntax.Parser, command string, fallback *syntax.File, err error) *syntax.File {
	var parseErr syntax.ParseError
	if !errors.As(err, &parseErr) || !parseErr.Pos.IsValid() {
		return fallback
	}
	off := int(parseErr.Pos.Offset())
	if off <= 0 || off > len(command) {
		return fallback
	}
	prefixFile, prefixErr := parser.Parse(strings.NewReader(command[:off]), "")
	if prefixErr == nil && prefixFile != nil {
		return prefixFile
	}
	if prefixFile != nil && (fallback == nil || len(prefixFile.Stmts) >= len(fallback.Stmts)) {
		return prefixFile
	}
	return fallback
}

// pushStmts pushes statements in reverse order so LIFO pop visits them in source order.
func (e *shellExtractor) pushStmts(stmts []*syntax.Stmt) {
	for i := len(stmts) - 1; i >= 0 && len(e.stack) < maxLexStmts; i-- {
		if stmts[i] != nil {
			e.stack = append(e.stack, lexStmtItem{stmt: stmts[i]})
		}
	}
}

// enqueueSubst queues nested substitution statements for breadth-first extraction.
func (e *shellExtractor) enqueueSubst(stmts []*syntax.Stmt) {
	if len(stmts) > 0 && len(e.substQueue) < maxLexStmts {
		e.substQueue = append(e.substQueue, stmts)
	}
}

// visitStmt processes one syntax.Stmt node and its redirections.
func (e *shellExtractor) visitStmt(item lexStmtItem) {
	if item.stmt == nil {
		return
	}
	if item.stmt.Cmd != nil {
		e.visitCommand(item.stmt.Cmd, item.prefix)
	} else if len(item.prefix) > 0 && len(e.commands) < maxLexStmts {
		e.commands = append(e.commands, item.prefix)
	}
	for i := 0; i < len(item.stmt.Redirs) && i < maxLexWords; i++ {
		r := item.stmt.Redirs[i]
		e.scanWordSubstitutions(r.Word)
		e.scanWordSubstitutions(r.Hdoc)
	}
}

// visitCommand dispatches simple and compound AST commands onto the iterative stack.
func (e *shellExtractor) visitCommand(cmd syntax.Command, prefix []string) {
	switch node := cmd.(type) {
	case *syntax.CallExpr:
		e.emitCallExpr(node, prefix)
	case *syntax.DeclClause:
		e.emitDeclClause(node, prefix)
	case *syntax.TimeClause:
		e.visitTimeClause(node, prefix)
	case *syntax.BinaryCmd:
		if node.Y != nil && len(e.stack) < maxLexStmts {
			e.stack = append(e.stack, lexStmtItem{stmt: node.Y})
		}
		if node.X != nil && len(e.stack) < maxLexStmts {
			e.stack = append(e.stack, lexStmtItem{stmt: node.X, prefix: prefix})
		}
	default:
		e.visitCompoundCommand(cmd)
	}
}

// visitCompoundCommand pushes child statements of compound shell clauses.
func (e *shellExtractor) visitCompoundCommand(cmd syntax.Command) {
	switch node := cmd.(type) {
	case *syntax.Subshell:
		e.pushStmts(node.Stmts)
	case *syntax.Block:
		e.pushStmts(node.Stmts)
	case *syntax.IfClause:
		e.visitIfClause(node)
	case *syntax.WhileClause:
		e.pushStmts(node.Do)
		e.pushStmts(node.Cond)
	case *syntax.ForClause:
		e.visitForClause(node)
	case *syntax.CaseClause:
		e.visitCaseClause(node)
	case *syntax.FuncDecl:
		if node.Body != nil {
			e.pushStmts([]*syntax.Stmt{node.Body})
		}
	case *syntax.CoprocClause:
		if node.Stmt != nil {
			e.pushStmts([]*syntax.Stmt{node.Stmt})
		}
	}
}

// visitIfClause pushes if/elif/else branches iteratively without recursion.
func (e *shellExtractor) visitIfClause(root *syntax.IfClause) {
	var chain []*syntax.IfClause
	for cur := root; cur != nil && len(chain) < maxLexStmts; cur = cur.Else {
		chain = append(chain, cur)
	}
	for i := len(chain) - 1; i >= 0; i-- {
		e.pushStmts(chain[i].Then)
		e.pushStmts(chain[i].Cond)
	}
}

// visitForClause extracts substitutions in loop word lists and pushes loop body statements.
func (e *shellExtractor) visitForClause(node *syntax.ForClause) {
	if wi, ok := node.Loop.(*syntax.WordIter); ok {
		for i := 0; i < len(wi.Items) && i < maxLexWords; i++ {
			e.scanWordSubstitutions(wi.Items[i])
		}
	}
	e.pushStmts(node.Do)
}

// visitCaseClause extracts substitutions in case patterns and pushes item bodies.
func (e *shellExtractor) visitCaseClause(node *syntax.CaseClause) {
	e.scanWordSubstitutions(node.Word)
	for i := len(node.Items) - 1; i >= 0 && i < maxLexStmts; i-- {
		e.pushStmts(node.Items[i].Stmts)
	}
	for i := 0; i < len(node.Items) && i < maxLexStmts; i++ {
		for j := 0; j < len(node.Items[i].Patterns) && j < maxLexWords; j++ {
			e.scanWordSubstitutions(node.Items[i].Patterns[j])
		}
	}
}

// visitTimeClause prepends "time" (and "-p" for POSIX format) onto the timed statement.
func (e *shellExtractor) visitTimeClause(node *syntax.TimeClause, prefix []string) {
	nextPrefix := append(append([]string(nil), prefix...), "time")
	if node.PosixFormat {
		nextPrefix = append(nextPrefix, "-p")
	}
	if node.Stmt == nil {
		if len(e.commands) < maxLexStmts {
			e.commands = append(e.commands, nextPrefix)
		}
		return
	}
	if len(e.stack) < maxLexStmts {
		e.stack = append(e.stack, lexStmtItem{stmt: node.Stmt, prefix: nextPrefix})
	}
}

// emitCallExpr renders prefix assignments and arguments of a simple command.
func (e *shellExtractor) emitCallExpr(call *syntax.CallExpr, prefix []string) {
	words := append([]string(nil), prefix...)
	for i := 0; i < len(call.Assigns) && len(words) < maxLexWords; i++ {
		words = append(words, e.renderAssign(call.Assigns[i]))
	}
	for i := 0; i < len(call.Args) && len(words) < maxLexWords; i++ {
		words = append(words, e.renderWord(call.Args[i]))
	}
	if len(words) > 0 && len(e.commands) < maxLexStmts {
		e.commands = append(e.commands, words)
	}
}

// emitDeclClause renders declare/export/local/readonly/typeset clauses as argv lists.
func (e *shellExtractor) emitDeclClause(decl *syntax.DeclClause, prefix []string) {
	words := append([]string(nil), prefix...)
	for i := 0; i < len(decl.Assigns) && len(words) < maxLexWords; i++ {
		words = append(words, e.renderAssign(decl.Assigns[i]))
	}
	if decl.Variant != nil && len(words) < maxLexWords {
		words = append(words, decl.Variant.Value)
	}
	for i := 0; i < len(decl.Args) && len(words) < maxLexWords; i++ {
		words = append(words, e.renderAssign(decl.Args[i]))
	}
	if len(words) > 0 && len(e.commands) < maxLexStmts {
		e.commands = append(e.commands, words)
	}
}

// renderAssign converts one syntax.Assign node into its flat shell word representation.
func (e *shellExtractor) renderAssign(a *syntax.Assign) string {
	if a == nil {
		return ""
	}
	if a.Naked {
		if a.Name != nil {
			return a.Name.Value
		}
		return e.renderWord(a.Value)
	}
	name := ""
	if a.Name != nil {
		name = a.Name.Value
	}
	op := "="
	if a.Append {
		op = "+="
	}
	return name + op + e.renderWord(a.Value)
}

// scanWordSubstitutions visits w to enqueue nested command and process substitutions.
func (e *shellExtractor) scanWordSubstitutions(w *syntax.Word) {
	if w != nil {
		e.walkWord(w, nil)
	}
}

// renderWord resolves quotes, backslash escapes, concatenations, and substitutions iteratively.
func (e *shellExtractor) renderWord(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var out strings.Builder
	e.walkWord(w, &out)
	return out.String()
}

// walkWord traverses w's parts iteratively, writing rendered bytes to out when non-nil.
func (e *shellExtractor) walkWord(w *syntax.Word, out *strings.Builder) {
	var discard strings.Builder
	if out == nil {
		out = &discard
	}
	var stack []lexWordPart
	for i := len(w.Parts) - 1; i >= 0; i-- {
		stack = append(stack, lexWordPart{part: w.Parts[i]})
	}
	for steps := 0; len(stack) > 0 && steps < maxWordParts; steps++ {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		stack = e.appendWordPart(out, stack, cur)
	}
}

// appendWordPart renders one syntax.WordPart into out or pushes child double-quoted parts.
func (e *shellExtractor) appendWordPart(out *strings.Builder, stack []lexWordPart, cur lexWordPart) []lexWordPart {
	switch part := cur.part.(type) {
	case *syntax.Lit:
		writeUnescapedLit(out, part.Value, cur.inDbl)
	case *syntax.SglQuoted:
		if part.Dollar {
			out.WriteString(decodeANSICString(part.Value))
		} else {
			out.WriteString(part.Value)
		}
	case *syntax.DblQuoted:
		for i := len(part.Parts) - 1; i >= 0 && len(stack) < maxWordParts; i-- {
			stack = append(stack, lexWordPart{part: part.Parts[i], inDbl: true})
		}
	case *syntax.CmdSubst:
		e.enqueueSubst(part.Stmts)
		out.WriteString("$()")
	case *syntax.ProcSubst:
		e.enqueueSubst(part.Stmts)
		out.WriteString("$()")
	default:
		out.WriteString(e.sliceNodeSource(cur.part))
	}
	return stack
}

// sliceNodeSource extracts normalized source text for parameter and arithmetic expansions.
func (e *shellExtractor) sliceNodeSource(node syntax.Node) string {
	if node == nil || !node.Pos().IsValid() || !node.End().IsValid() {
		return ""
	}
	start, end := int(node.Pos().Offset()), int(node.End().Offset())
	if start < 0 || end < start || end > len(e.src) {
		return ""
	}
	raw := strings.ReplaceAll(e.src[start:end], "\\\r\n", "")
	return strings.ReplaceAll(raw, "\\\n", "")
}

// writeUnescapedLit unescapes backslash sequences according to unquoted or double-quoted POSIX rules.
func writeUnescapedLit(out *strings.Builder, val string, inDbl bool) {
	for i := 0; i < len(val); i++ {
		if val[i] != '\\' || i+1 >= len(val) {
			out.WriteByte(val[i])
			continue
		}
		next := val[i+1]
		if !inDbl || next == '"' || next == '\\' || next == '$' || next == '`' {
			out.WriteByte(next)
			i++
			continue
		}
		out.WriteByte('\\')
	}
}

// decodeANSICString decodes Bash $'...' escape sequences.
func decodeANSICString(raw string) string {
	var out strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' || i+1 >= len(raw) {
			out.WriteByte(raw[i])
			continue
		}
		consumed := writeANSICEscape(&out, raw[i+1:])
		i += consumed
	}
	return out.String()
}

// writeANSICEscape writes one ANSI-C escape starting after '\' and returns bytes consumed after '\'.
func writeANSICEscape(out *strings.Builder, rest string) int {
	if simple, ok := simpleANSICEscape(rest[0]); ok {
		out.WriteByte(simple)
		return 1
	}
	switch rest[0] {
	case 'c':
		if len(rest) >= 2 {
			if rest[1] == '?' {
				out.WriteByte(0x7f)
			} else {
				out.WriteByte(rest[1] & 0x1f)
			}
			return 2
		}
	case 'x':
		return writeHexByteEscape(out, rest)
	case 'u', 'U':
		maxDigits := 4
		if rest[0] == 'U' {
			maxDigits = 8
		}
		return writeUnicodeEscape(out, rest, maxDigits)
	default:
		if rest[0] >= '0' && rest[0] <= '7' {
			return writeOctalEscape(out, rest)
		}
	}
	out.WriteByte('\\')
	out.WriteByte(rest[0])
	return 1
}

// simpleANSICEscape maps single-character ANSI-C escapes to their decoded byte.
func simpleANSICEscape(ch byte) (byte, bool) {
	switch ch {
	case 'a':
		return '\a', true
	case 'b':
		return '\b', true
	case 'e', 'E':
		return 0x1b, true
	case 'f':
		return '\f', true
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 't':
		return '\t', true
	case 'v':
		return '\v', true
	case '\\', '\'', '"', '?':
		return ch, true
	default:
		return 0, false
	}
}

// writeHexByteEscape decodes \xH or \xHH inside $'...'.
func writeHexByteEscape(out *strings.Builder, rest string) int {
	n := countHexDigits(rest[1:], 2)
	if n == 0 {
		out.WriteString(`\x`)
		return 1
	}
	val, err := strconv.ParseUint(rest[1:1+n], 16, 8)
	if err != nil {
		out.WriteString(`\x`)
		return 1
	}
	out.WriteByte(byte(val))
	return 1 + n
}

// writeUnicodeEscape decodes \uHHHH or \UHHHHHHHH inside $'...'.
func writeUnicodeEscape(out *strings.Builder, rest string, maxDigits int) int {
	n := countHexDigits(rest[1:], maxDigits)
	if n == 0 {
		out.WriteByte('\\')
		out.WriteByte(rest[0])
		return 1
	}
	var code rune
	for i := 0; i < n; i++ {
		digit := hexByteValue(rest[1+i])
		if code > (utf8.MaxRune-digit)/16 {
			out.WriteRune(utf8.RuneError)
			return 1 + n
		}
		code = code*16 + digit
	}
	if !utf8.ValidRune(code) {
		code = utf8.RuneError
	}
	out.WriteRune(code)
	return 1 + n
}

// hexByteValue returns the 0..15 numeric value of a validated ASCII hex digit.
func hexByteValue(ch byte) rune {
	switch {
	case ch >= '0' && ch <= '9':
		return rune(ch - '0')
	case ch >= 'a' && ch <= 'f':
		return rune(ch-'a') + 10
	default:
		return rune(ch-'A') + 10
	}
}

// writeOctalEscape decodes 1 to 3 octal digits inside $'...'.
func writeOctalEscape(out *strings.Builder, rest string) int {
	n := 0
	for n < 3 && n < len(rest) && rest[n] >= '0' && rest[n] <= '7' {
		n++
	}
	val, err := strconv.ParseUint(rest[:n], 8, 16)
	if err != nil {
		return n
	}
	out.WriteByte(byte(val & 0xff))
	return n
}

// countHexDigits counts up to limit leading hexadecimal characters in s.
func countHexDigits(s string, limit int) int {
	n := 0
	for n < limit && n < len(s) && isHexByte(s[n]) {
		n++
	}
	return n
}

// isHexByte reports whether ch is an ASCII hexadecimal digit.
func isHexByte(ch byte) bool {
	return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
}

type envSplitScanner struct {
	raw    string
	pos    int
	quote  byte
	inWord bool
	stop   bool
	word   strings.Builder
	tokens []string
}

// splitEnvString tokenizes a GNU coreutils `env -S` / `--split-string` argument.
func splitEnvString(raw string) ([]string, bool) {
	if len(raw) > maxEnvSplitBytes {
		return nil, false
	}
	sc := envSplitScanner{raw: raw}
	for steps := 0; sc.pos < len(sc.raw) && !sc.stop && steps <= maxEnvSplitBytes; steps++ {
		if !sc.step() {
			sc.flush()
			return sc.tokens, false
		}
	}
	sc.flush()
	return sc.tokens, sc.quote == 0
}

// step advances one byte or escape sequence in an env -S string.
func (s *envSplitScanner) step() bool {
	switch s.quote {
	case '\'':
		return s.stepSingle()
	case '"':
		return s.stepDouble()
	default:
		return s.stepUnquoted()
	}
}

// stepSingle consumes bytes inside single quotes in env -S (where \' and \\ escape).
func (s *envSplitScanner) stepSingle() bool {
	ch := s.raw[s.pos]
	if ch == '\'' {
		s.quote = 0
		s.pos++
		return true
	}
	if ch == '\\' && s.pos+1 < len(s.raw) && (s.raw[s.pos+1] == '\'' || s.raw[s.pos+1] == '\\') {
		s.word.WriteByte(s.raw[s.pos+1])
		s.pos += 2
		return true
	}
	s.word.WriteByte(ch)
	s.pos++
	return true
}

// stepDouble consumes bytes inside double quotes in env -S.
func (s *envSplitScanner) stepDouble() bool {
	ch := s.raw[s.pos]
	if ch == '"' {
		s.quote = 0
		s.pos++
		return true
	}
	if ch == '\\' {
		return s.stepEscape(true)
	}
	s.word.WriteByte(ch)
	s.pos++
	return true
}

// stepUnquoted consumes unquoted whitespace, comments, quotes, escapes and bytes in env -S.
func (s *envSplitScanner) stepUnquoted() bool {
	ch := s.raw[s.pos]
	switch {
	case isEnvSplitSpace(ch):
		s.flush()
		s.pos++
		return true
	case ch == '#' && !s.inWord:
		nl := strings.IndexByte(s.raw[s.pos:], '\n')
		if nl < 0 {
			s.pos = len(s.raw)
		} else {
			s.pos += nl + 1
		}
		return true
	case ch == '\'' || ch == '"':
		s.inWord, s.quote = true, ch
		s.pos++
		return true
	case ch == '\\':
		return s.stepEscape(false)
	default:
		s.inWord = true
		s.word.WriteByte(ch)
		s.pos++
		return true
	}
}

// stepEscape decodes one env -S backslash escape sequence.
func (s *envSplitScanner) stepEscape(inDbl bool) bool {
	if s.pos+1 >= len(s.raw) {
		return false
	}
	next := s.raw[s.pos+1]
	if next == 'c' {
		if inDbl {
			return false
		}
		s.stop = true
		return true
	}
	if next == '_' {
		if inDbl {
			s.word.WriteByte(' ')
		} else {
			s.flush()
		}
		s.pos += 2
		return true
	}
	decoded, ok := envSplitEscapeByte(next)
	if !ok {
		return false
	}
	s.inWord = true
	s.word.WriteByte(decoded)
	s.pos += 2
	return true
}

// envSplitEscapeByte maps valid GNU env -S escape letters to their byte value.
func envSplitEscapeByte(ch byte) (byte, bool) {
	switch ch {
	case 'f':
		return '\f', true
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 't':
		return '\t', true
	case 'v':
		return '\v', true
	case '#', '$', '\'', '"', '\\':
		return ch, true
	default:
		return 0, false
	}
}

// isEnvSplitSpace reports whether ch is an ASCII whitespace separator in env -S.
func isEnvSplitSpace(ch byte) bool {
	return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\v' || ch == '\f' || ch == '\r'
}

// flush appends any accumulated word into tokens inside maxLexWords.
func (s *envSplitScanner) flush() {
	if !s.inWord {
		return
	}
	if len(s.tokens) < maxLexWords {
		s.tokens = append(s.tokens, s.word.String())
	}
	s.word.Reset()
	s.inWord = false
}
