// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"errors"
	"slices"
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

	envSplitDollarMarker = "\x00$"
)

const (
	wordMetaBrace uint8 = 1 << iota
	wordMetaDynamic
)

type stdinKind uint8

const (
	stdinNone stdinKind = iota
	stdinUnknown
	stdinScript
)

type shellStdin struct {
	kind   stdinKind
	script string
}

// shellFlow marks commands that may be skipped and continuations reached on success.
type shellFlow struct {
	conditional bool
	andNext     bool
}

type lexedShellStmt struct {
	flow  shellFlow
	argv  []string
	meta  []uint8
	stdin shellStdin
}

type lexStmtItem struct {
	flow   shellFlow
	stmt   *syntax.Stmt
	prefix []string
}

type lexWordPart struct {
	part  syntax.WordPart
	inDbl bool
}

type sourceSpan struct {
	start int
	end   int
}

type shellExtractor struct {
	flow         shellFlow
	src          string
	stmts        []lexedShellStmt
	stack        []lexStmtItem
	substQueue   [][]*syntax.Stmt
	incomplete   bool
	partOverflow bool
}

// LexShellCommands lexes command into simple-command word lists using mvdan.cc/sh/v3/syntax.
// It uses iterative stacks without recursion (HISS-01) and reports whether extraction was complete.
func LexShellCommands(command string) ([][]string, bool) {
	stmts, complete := lexShellStatements(command)
	cmds := make([][]string, len(stmts))
	for i := 0; i < len(stmts); i++ {
		cmds[i] = stmts[i].argv
	}
	return cmds, complete
}

// lexShellStatements extracts simple commands together with stdin script metadata and completeness.
func lexShellStatements(command string) ([]lexedShellStmt, bool) {
	if strings.IndexByte(command, 0) >= 0 {
		return nil, false
	}
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(command), "")
	if err != nil {
		file = recoverPrefixAST(parser, command, file, err)
	}
	if file == nil {
		return nil, false
	}
	ex := shellExtractor{src: command, incomplete: err != nil}
	ex.pushStmts(file.Stmts)
	for steps := 0; steps < maxLexStmts && !ex.partOverflow; steps++ {
		if len(ex.stack) == 0 {
			if len(ex.substQueue) == 0 {
				break
			}
			next := ex.substQueue[0]
			ex.substQueue = ex.substQueue[1:]
			ex.flow = shellFlow{}
			ex.pushStmts(next)
			continue
		}
		item := ex.stack[len(ex.stack)-1]
		ex.stack = ex.stack[:len(ex.stack)-1]
		ex.visitStmt(item)
	}
	if len(ex.stack) > 0 || len(ex.substQueue) > 0 {
		ex.incomplete = true
	}
	return ex.stmts, !ex.incomplete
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

// pushStmtItem pushes a single statement item onto the stack or marks the scan incomplete.
func (e *shellExtractor) pushStmtItem(item lexStmtItem) {
	if item.stmt == nil {
		return
	}
	if len(e.stack) >= maxLexStmts {
		e.incomplete = true
		return
	}
	item.flow.conditional = item.flow.conditional || e.flow.conditional || item.stmt.Background
	e.stack = append(e.stack, item)
}

// pushStmts pushes statements in reverse order so LIFO pop visits them in source order.
func (e *shellExtractor) pushStmts(stmts []*syntax.Stmt) {
	for i := len(stmts) - 1; i >= 0; i-- {
		if stmts[i] != nil {
			e.pushStmtItem(lexStmtItem{stmt: stmts[i]})
		}
	}
}

// enqueueSubst queues nested substitution statements for breadth-first extraction.
func (e *shellExtractor) enqueueSubst(stmts []*syntax.Stmt) {
	if len(stmts) == 0 {
		return
	}
	if len(e.substQueue) >= maxLexStmts {
		e.incomplete = true
		return
	}
	e.substQueue = append(e.substQueue, stmts)
}

// appendStmt appends a non-empty extracted command or marks the scan incomplete at maxLexStmts.
func (e *shellExtractor) appendStmt(words []string, meta []uint8, in shellStdin) {
	if len(words) == 0 {
		return
	}
	if len(e.stmts) >= maxLexStmts {
		e.incomplete = true
		return
	}
	e.stmts = append(e.stmts, lexedShellStmt{flow: e.flow, argv: words, meta: meta, stdin: in})
}

// visitStmt processes one syntax.Stmt node and its redirections.
func (e *shellExtractor) visitStmt(item lexStmtItem) {
	if item.stmt == nil {
		return
	}
	e.flow = item.flow
	in := e.scanShellRedirects(item.stmt.Redirs)
	if item.stmt.Cmd != nil {
		e.visitCommand(item.stmt.Cmd, item.prefix, in)
	} else if len(item.prefix) > 0 {
		e.appendStmt(item.prefix, make([]uint8, len(item.prefix)), in)
	}
}

// scanShellRedirects inspects every substitution. Only stdin scripts need a sole fd-0 literal.
func (e *shellExtractor) scanShellRedirects(redirs []*syntax.Redirect) shellStdin {
	if len(redirs) > maxLexWords {
		e.incomplete = true
	}
	for i := 0; i < min(len(redirs), maxLexWords); i++ {
		e.scanWordSubstitutions(redirs[i].Word)
		e.scanWordSubstitutions(redirs[i].Hdoc)
	}
	switch len(redirs) {
	case 0:
		return shellStdin{}
	case 1:
		r := redirs[0]
		if r.N == nil || r.N.Value == "0" {
			return e.classifyStdinRedir(r)
		}
	}
	return shellStdin{kind: stdinUnknown}
}

// classifyStdinRedir determines whether a stdin redirect supplies a static literal script or unknown input.
func (e *shellExtractor) classifyStdinRedir(r *syntax.Redirect) shellStdin {
	switch r.Op {
	case syntax.Hdoc, syntax.DashHdoc:
		return e.classifyHeredocStdin(r)
	case syntax.WordHdoc:
		if wordIsStaticLiteral(r.Word) {
			return shellStdin{kind: stdinScript, script: e.renderWord(r.Word)}
		}
		return shellStdin{kind: stdinUnknown}
	default:
		return shellStdin{kind: stdinUnknown}
	}
}

// classifyHeredocStdin extracts literal heredoc script text or returns stdinUnknown on outer expansions.
func (e *shellExtractor) classifyHeredocStdin(r *syntax.Redirect) shellStdin {
	quotedDelim := strings.ContainsAny(e.sliceRawSource(r.Word), "'\"\\")
	// The parser removes escaped newlines before constructing unquoted body literals.
	if !quotedDelim && e.continuedHeredoc(r) {
		return shellStdin{kind: stdinUnknown}
	}
	body, ok := literalHdocBody(r.Hdoc, quotedDelim)
	if !ok {
		return shellStdin{kind: stdinUnknown}
	}
	if r.Op == syntax.DashHdoc {
		body = stripLeadingTabsPerLine(body)
	}
	return shellStdin{kind: stdinScript, script: body}
}

// continuedHeredoc checks physical body lines, including a leading bare backslash.
func (e *shellExtractor) continuedHeredoc(r *syntax.Redirect) bool {
	start, end := int(r.Word.End().Offset()), int(r.ClosePos.Offset())
	if !r.ClosePos.IsValid() || end < start || end > len(e.src) {
		return true
	}
	_, body, _ := strings.Cut(e.src[start:end], "\n")
	return strings.Contains(body, "\\\n") || strings.Contains(body, "\\\r\n")
}

// literalHdocBody extracts raw literal heredoc lines when no outer-shell expansion occurs.
func literalHdocBody(hdoc *syntax.Word, quotedDelim bool) (string, bool) {
	if hdoc == nil {
		return "", true
	}
	if len(hdoc.Parts) > maxWordParts {
		return "", false
	}
	var out strings.Builder
	for i := 0; i < len(hdoc.Parts); i++ {
		lit, ok := hdoc.Parts[i].(*syntax.Lit)
		if !ok {
			return "", false
		}
		if !quotedDelim && strings.ContainsAny(lit.Value, "$`\\") {
			return "", false
		}
		out.WriteString(lit.Value)
	}
	return out.String(), true
}

// stripLeadingTabsPerLine strips leading tab characters on every line for <<- here-documents.
func stripLeadingTabsPerLine(body string) string {
	lines := strings.Split(body, "\n")
	for i := 0; i < len(lines); i++ {
		lines[i] = strings.TrimLeft(lines[i], "\t")
	}
	return strings.Join(lines, "\n")
}

// visitCommand keeps literal stdin local to a simple command. A compound
// redirect or pipeline cannot establish what a child interpreter will read.
func (e *shellExtractor) visitCommand(cmd syntax.Command, prefix []string, in shellStdin) {
	switch node := cmd.(type) {
	case *syntax.CallExpr:
		e.emitCallExpr(node, prefix, in)
	case *syntax.DeclClause:
		e.emitDeclClause(node, prefix, in)
	case *syntax.TimeClause:
		e.visitTimeClause(node, prefix)
	case *syntax.BinaryCmd:
		pipe := node.Op == syntax.Pipe || node.Op == syntax.PipeAll
		right := shellFlow{conditional: true, andNext: !pipe && e.flow.andNext}
		left := shellFlow{conditional: pipe, andNext: node.Op == syntax.AndStmt}
		e.pushStmtItem(lexStmtItem{stmt: node.Y, flow: right})
		e.pushStmtItem(lexStmtItem{stmt: node.X, prefix: prefix, flow: left})
	default:
		e.visitCompoundCommand(cmd)
	}
}

// wordIsStaticLiteral reports whether w consists exclusively of quote/literal text without expansions.
func wordIsStaticLiteral(w *syntax.Word) bool {
	if w == nil || len(w.Parts) > maxWordParts {
		return false
	}
	for i := 0; i < len(w.Parts); i++ {
		if !partIsStaticLiteral(w.Parts[i], i == 0) {
			return false
		}
	}
	return true
}

// partIsStaticLiteral reports whether one WordPart contains no parameter, command, glob or tilde expansion.
func partIsStaticLiteral(part syntax.WordPart, atWordStart bool) bool {
	switch p := part.(type) {
	case *syntax.Lit:
		if atWordStart && strings.HasPrefix(p.Value, "~") {
			return false
		}
		return !strings.ContainsAny(p.Value, "*?[{") && !hasUnescapedDollar(p.Value)
	case *syntax.SglQuoted:
		return true
	case *syntax.DblQuoted:
		return staticDoubleQuote(p.Parts)
	default:
		return false
	}
}

// staticDoubleQuote rejects expansions and unescaped dollars left in literal parts.
func staticDoubleQuote(parts []syntax.WordPart) bool {
	if len(parts) > maxWordParts {
		return false
	}
	for _, part := range parts {
		lit, ok := part.(*syntax.Lit)
		if !ok || hasUnescapedDollar(lit.Value) {
			return false
		}
	}
	return true
}

// hasUnescapedDollar treats escaped pairs as literal, matching the Python word scanner.
func hasUnescapedDollar(value string) bool {
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '\\':
			i++
		case '$':
			return true
		}
	}
	return false
}

// visitCompoundCommand pushes child statements or expression trees of compound shell clauses.
func (e *shellExtractor) visitCompoundCommand(cmd syntax.Command) {
	switch cmd.(type) {
	case *syntax.IfClause, *syntax.WhileClause, *syntax.ForClause, *syntax.CaseClause, *syntax.FuncDecl:
		e.flow.conditional = true
	}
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
	default:
		e.visitAuxCompoundCommand(cmd)
	}
}

// visitAuxCompoundCommand visits function/coproc bodies and test/arithmetic compound clauses.
func (e *shellExtractor) visitAuxCompoundCommand(cmd syntax.Command) {
	switch node := cmd.(type) {
	case *syntax.FuncDecl:
		e.pushStmtItem(lexStmtItem{stmt: node.Body})
	case *syntax.CoprocClause:
		e.appendStmt([]string{"coproc"}, nil, shellStdin{})
		e.scanWordSubstitutions(node.Name)
		e.pushStmtItem(lexStmtItem{stmt: node.Stmt})
	case *syntax.TestClause:
		e.scanExprSubstitutions(node.X)
	case *syntax.ArithmCmd:
		e.scanExprSubstitutions(node.X)
	case *syntax.LetClause:
		if len(node.Exprs) > maxLexWords {
			e.incomplete = true
		}
		for i := 0; i < len(node.Exprs) && i < maxLexWords; i++ {
			e.scanExprSubstitutions(node.Exprs[i])
		}
	}
}

// visitIfClause pushes if/elif/else branches iteratively without recursion.
func (e *shellExtractor) visitIfClause(root *syntax.IfClause) {
	var chain []*syntax.IfClause
	for cur := root; cur != nil; cur = cur.Else {
		if len(chain) >= maxLexStmts {
			e.incomplete = true
			break
		}
		chain = append(chain, cur)
	}
	for i := len(chain) - 1; i >= 0; i-- {
		e.pushStmts(chain[i].Then)
		e.pushStmts(chain[i].Cond)
	}
}

// visitForClause extracts substitutions in word or C-style loop headers and pushes loop body statements.
func (e *shellExtractor) visitForClause(node *syntax.ForClause) {
	switch loop := node.Loop.(type) {
	case *syntax.WordIter:
		if len(loop.Items) > maxLexWords {
			e.incomplete = true
		}
		for i := 0; i < len(loop.Items) && i < maxLexWords; i++ {
			e.scanWordSubstitutions(loop.Items[i])
		}
	case *syntax.CStyleLoop:
		e.scanExprSubstitutions(loop.Init)
		e.scanExprSubstitutions(loop.Cond)
		e.scanExprSubstitutions(loop.Post)
	}
	e.pushStmts(node.Do)
}

// visitCaseClause extracts substitutions in case patterns and pushes item bodies.
func (e *shellExtractor) visitCaseClause(node *syntax.CaseClause) {
	e.scanWordSubstitutions(node.Word)
	if len(node.Items) > maxLexStmts {
		e.incomplete = true
	}
	limit := min(len(node.Items), maxLexStmts)
	for i := limit - 1; i >= 0; i-- {
		e.pushStmts(node.Items[i].Stmts)
	}
	for i := 0; i < limit; i++ {
		if len(node.Items[i].Patterns) > maxLexWords {
			e.incomplete = true
		}
		patLimit := min(len(node.Items[i].Patterns), maxLexWords)
		for j := 0; j < patLimit; j++ {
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
		e.appendStmt(nextPrefix, make([]uint8, len(nextPrefix)), shellStdin{})
		return
	}
	e.pushStmtItem(lexStmtItem{stmt: node.Stmt, prefix: nextPrefix})
}

// emitCallExpr renders prefix assignments and arguments of a simple command, recording word truncation.
func (e *shellExtractor) emitCallExpr(call *syntax.CallExpr, prefix []string, in shellStdin) {
	words, meta := initStmtPrefix(prefix, e)
	for i := 0; i < len(call.Assigns) && !e.partOverflow; i++ {
		if len(words) >= maxLexWords {
			e.incomplete = true
			break
		}
		words = append(words, e.renderAssign(call.Assigns[i]))
		meta = append(meta, classifyAssignMeta(call.Assigns[i]))
	}
	for i := 0; i < len(call.Args) && !e.partOverflow; i++ {
		if len(words) >= maxLexWords {
			e.incomplete = true
			break
		}
		words = append(words, e.renderWord(call.Args[i]))
		meta = append(meta, classifyWordMeta(call.Args[i]))
	}
	e.appendStmt(words, meta, in)
}

// emitDeclClause renders declare/export/local/readonly/typeset clauses as argv lists, recording truncation.
func (e *shellExtractor) emitDeclClause(decl *syntax.DeclClause, prefix []string, in shellStdin) {
	words, meta := initStmtPrefix(prefix, e)
	for i := 0; i < len(decl.Assigns) && !e.partOverflow; i++ {
		if len(words) >= maxLexWords {
			e.incomplete = true
			break
		}
		words = append(words, e.renderAssign(decl.Assigns[i]))
		meta = append(meta, classifyAssignMeta(decl.Assigns[i]))
	}
	if decl.Variant != nil && !e.partOverflow {
		if len(words) >= maxLexWords {
			e.incomplete = true
		} else {
			words = append(words, decl.Variant.Value)
			meta = append(meta, 0)
		}
	}
	for i := 0; i < len(decl.Args) && !e.partOverflow; i++ {
		if len(words) >= maxLexWords {
			e.incomplete = true
			break
		}
		words = append(words, e.renderAssign(decl.Args[i]))
		meta = append(meta, classifyAssignMeta(decl.Args[i]))
	}
	e.appendStmt(words, meta, in)
}

// initStmtPrefix clones prefix words and initializes parallel zeroed metadata within maxLexWords.
func initStmtPrefix(prefix []string, e *shellExtractor) ([]string, []uint8) {
	words := append([]string(nil), prefix...)
	if len(words) > maxLexWords {
		words = words[:maxLexWords]
		e.incomplete = true
	}
	return words, make([]uint8, len(words))
}

// classifyWordMeta computes brace-expansion and dynamic-expansion bitflags for w.
func classifyWordMeta(w *syntax.Word) uint8 {
	if w == nil {
		return 0
	}
	var m uint8
	if wordHasBraceExpansion(w) {
		m |= wordMetaBrace
	}
	if !wordIsStaticLiteral(w) {
		m |= wordMetaDynamic
	}
	return m
}

// classifyAssignMeta computes brace-expansion and dynamic-expansion bitflags for an assignment.
func classifyAssignMeta(a *syntax.Assign) uint8 {
	if a == nil {
		return 0
	}
	m := classifyWordMeta(a.Value)
	if a.Index != nil || a.Array != nil {
		m |= wordMetaDynamic
	}
	return m
}

// wordHasBraceExpansion reports whether w contains an unquoted Bash brace expansion ({a,b} or {x..y}).
func wordHasBraceExpansion(w *syntax.Word) bool {
	if w == nil || len(w.Parts) > maxWordParts {
		return false
	}
	clone := syntax.Word{Parts: slices.Clone(w.Parts)}
	return syntax.SplitBraces(&clone)
}

// renderAssign converts one syntax.Assign node into its flat shell word representation.
func (e *shellExtractor) renderAssign(a *syntax.Assign) string {
	if a == nil {
		return ""
	}
	if a.Index != nil {
		e.scanExprSubstitutions(a.Index)
	}
	if a.Array != nil {
		e.scanExprSubstitutions(a.Array)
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
	if len(w.Parts) > maxWordParts {
		e.incomplete = true
		e.partOverflow = true
	}
	var stack []lexWordPart
	for i := min(len(w.Parts), maxWordParts) - 1; i >= 0; i-- {
		stack = append(stack, lexWordPart{part: w.Parts[i]})
	}
	for steps := 0; len(stack) > 0 && steps < maxWordParts; steps++ {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		stack = e.appendWordPart(out, stack, cur)
	}
	if len(stack) > 0 {
		e.incomplete = true
		e.partOverflow = true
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
		if len(part.Parts) > maxWordParts {
			e.incomplete = true
		}
		for i := min(len(part.Parts), maxWordParts) - 1; i >= 0; i-- {
			if len(stack) >= maxWordParts {
				e.incomplete = true
				break
			}
			stack = append(stack, lexWordPart{part: part.Parts[i], inDbl: true})
		}
	case *syntax.CmdSubst:
		e.enqueueSubst(part.Stmts)
		out.WriteString("$()")
	case *syntax.ProcSubst:
		e.enqueueSubst(part.Stmts)
		out.WriteString("$()")
	default:
		out.WriteString(e.renderExprPart(cur.part))
	}
	return stack
}

// scanExprSubstitutions traverses expression nodes iteratively to enqueue command/process substitutions.
func (e *shellExtractor) scanExprSubstitutions(root syntax.Node) []sourceSpan {
	if root == nil {
		return nil
	}
	stack := []syntax.Node{root}
	var spans []sourceSpan
	for steps := 0; len(stack) > 0 && steps < maxLexStmts; steps++ {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if node == nil {
			continue
		}
		if span, isSubst := e.captureSubstNode(node); isSubst {
			spans = append(spans, span)
			continue
		}
		stack = e.pushExprChildren(stack, node)
	}
	if len(stack) > 0 {
		e.incomplete = true
	}
	return spans
}

// captureSubstNode enqueues Stmts when node is CmdSubst or ProcSubst and returns its byte span.
func (e *shellExtractor) captureSubstNode(node syntax.Node) (sourceSpan, bool) {
	switch sub := node.(type) {
	case *syntax.CmdSubst:
		e.enqueueSubst(sub.Stmts)
		return nodeByteSpan(sub), true
	case *syntax.ProcSubst:
		e.enqueueSubst(sub.Stmts)
		return nodeByteSpan(sub), true
	default:
		return sourceSpan{}, false
	}
}

// pushExprChildren appends child expression/word AST nodes onto stack within maxLexStmts.
func (e *shellExtractor) pushExprChildren(stack []syntax.Node, node syntax.Node) []syntax.Node {
	switch n := node.(type) {
	case *syntax.Word:
		for i := len(n.Parts) - 1; i >= 0; i-- {
			stack = e.pushExprNode(stack, n.Parts[i])
		}
	case *syntax.DblQuoted:
		for i := len(n.Parts) - 1; i >= 0; i-- {
			stack = e.pushExprNode(stack, n.Parts[i])
		}
	case *syntax.ParamExp:
		stack = e.pushParamExpChildren(stack, n)
	case *syntax.ArithmExp:
		stack = e.pushExprNode(stack, n.X)
	case *syntax.BraceExp:
		for i := len(n.Elems) - 1; i >= 0; i-- {
			stack = e.pushWordExpr(stack, n.Elems[i])
		}
	default:
		stack = e.pushArithmOrTestChildren(stack, node)
	}
	return stack
}

// pushParamExpChildren pushes executable-bearing children of a parameter expansion onto stack.
func (e *shellExtractor) pushParamExpChildren(stack []syntax.Node, p *syntax.ParamExp) []syntax.Node {
	if p.Exp != nil {
		stack = e.pushWordExpr(stack, p.Exp.Word)
	}
	if p.Repl != nil {
		stack = e.pushWordExpr(stack, p.Repl.With)
		stack = e.pushWordExpr(stack, p.Repl.Orig)
	}
	if p.Slice != nil {
		stack = e.pushExprNode(stack, p.Slice.Length)
		stack = e.pushExprNode(stack, p.Slice.Offset)
	}
	for i := len(p.Subscripts) - 1; i >= 0; i-- {
		stack = e.pushExprNode(stack, p.Subscripts[i])
	}
	stack = e.pushExprNode(stack, p.Index)
	if p.NestedParam != nil {
		stack = e.pushExprNode(stack, p.NestedParam)
	}
	return stack
}

// pushArithmOrTestChildren pushes children of arithmetic AST nodes onto stack.
func (e *shellExtractor) pushArithmOrTestChildren(stack []syntax.Node, node syntax.Node) []syntax.Node {
	switch n := node.(type) {
	case *syntax.BinaryArithm:
		stack = e.pushExprNode(stack, n.Y)
		return e.pushExprNode(stack, n.X)
	case *syntax.UnaryArithm:
		return e.pushExprNode(stack, n.X)
	case *syntax.ParenArithm:
		return e.pushExprNode(stack, n.X)
	case *syntax.CallArithm:
		for i := len(n.Args) - 1; i >= 0; i-- {
			stack = e.pushExprNode(stack, n.Args[i])
		}
		return stack
	default:
		return e.pushTestOrArrayChildren(stack, node)
	}
}

// pushTestOrArrayChildren pushes children of test and array AST nodes onto stack.
func (e *shellExtractor) pushTestOrArrayChildren(stack []syntax.Node, node syntax.Node) []syntax.Node {
	switch n := node.(type) {
	case *syntax.BinaryTest:
		stack = e.pushExprNode(stack, n.Y)
		return e.pushExprNode(stack, n.X)
	case *syntax.UnaryTest:
		return e.pushExprNode(stack, n.X)
	case *syntax.ParenTest:
		return e.pushExprNode(stack, n.X)
	case *syntax.ArrayExpr:
		for i := len(n.Elems) - 1; i >= 0; i-- {
			if n.Elems[i] != nil {
				stack = e.pushExprNode(stack, n.Elems[i])
			}
		}
		return stack
	case *syntax.ArrayElem:
		stack = e.pushWordExpr(stack, n.Value)
		return e.pushExprNode(stack, n.Index)
	default:
		return stack
	}
}

// pushWordExpr pushes a non-nil *syntax.Word onto stack without boxing a typed-nil pointer.
func (e *shellExtractor) pushWordExpr(stack []syntax.Node, w *syntax.Word) []syntax.Node {
	if w == nil {
		return stack
	}
	return e.pushExprNode(stack, w)
}

// pushExprNode appends child onto stack when non-nil or marks the scan incomplete on overflow.
func (e *shellExtractor) pushExprNode(stack []syntax.Node, child syntax.Node) []syntax.Node {
	if child == nil {
		return stack
	}
	if len(stack) >= maxLexStmts {
		e.incomplete = true
		return stack
	}
	return append(stack, child)
}

// nodeByteSpan returns the [start, end) byte offsets of node when valid.
func nodeByteSpan(node syntax.Node) sourceSpan {
	if node == nil || !node.Pos().IsValid() || !node.End().IsValid() {
		return sourceSpan{-1, -1}
	}
	return sourceSpan{int(node.Pos().Offset()), int(node.End().Offset())}
}

// sliceRawSource returns the exact substring of e.src covered by node.
func (e *shellExtractor) sliceRawSource(node syntax.Node) string {
	sp := nodeByteSpan(node)
	if sp.start < 0 || sp.end < sp.start || sp.end > len(e.src) {
		return ""
	}
	return e.src[sp.start:sp.end]
}

// renderExprPart scans nested substitutions inside node and renders source with "$()" markers.
func (e *shellExtractor) renderExprPart(node syntax.Node) string {
	spans := e.scanExprSubstitutions(node)
	sp := nodeByteSpan(node)
	if sp.start < 0 || sp.end < sp.start || sp.end > len(e.src) {
		return ""
	}
	if len(spans) == 0 {
		return stripLineContinuations(e.src[sp.start:sp.end])
	}
	slices.SortFunc(spans, func(a, b sourceSpan) int { return a.start - b.start })
	var out strings.Builder
	cursor := sp.start
	for i := 0; i < len(spans); i++ {
		sub := spans[i]
		if sub.start < cursor || sub.end > sp.end || sub.start > sub.end {
			continue
		}
		out.WriteString(stripLineContinuations(e.src[cursor:sub.start]))
		out.WriteString("$()")
		cursor = sub.end
	}
	out.WriteString(stripLineContinuations(e.src[cursor:sp.end]))
	return out.String()
}

// stripLineContinuations removes backslash-newline continuations from raw source text.
func stripLineContinuations(s string) string {
	raw := strings.ReplaceAll(s, "\\\r\n", "")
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

// decodeANSICString decodes Bash $'...' escape sequences and truncates at the first decoded NUL.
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
	decoded, _, _ := strings.Cut(out.String(), "\x00")
	return decoded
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
	raw      string
	pos      int
	quote    byte
	inWord   bool
	stop     bool
	overflow bool
	word     strings.Builder
	tokens   []string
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
	if sc.pos < len(sc.raw) && !sc.stop {
		return sc.tokens, false
	}
	sc.flush()
	return sc.tokens, sc.quote == 0 && !sc.overflow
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

// stepSingle consumes bytes inside single quotes in env -S (where \' and \\ escape and $ is literal).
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

// stepDouble consumes bytes inside double quotes in env -S, marking unescaped $ expansions.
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
	if ch == '$' {
		s.word.WriteString(envSplitDollarMarker)
		s.pos++
		return true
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
	case ch == '$':
		s.inWord = true
		s.word.WriteString(envSplitDollarMarker)
		s.pos++
		return true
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

// flush appends any accumulated word into tokens inside maxLexWords or records overflow.
func (s *envSplitScanner) flush() {
	if !s.inWord {
		return
	}
	if len(s.tokens) >= maxLexWords {
		s.overflow = true
	} else {
		s.tokens = append(s.tokens, s.word.String())
	}
	s.word.Reset()
	s.inWord = false
}
