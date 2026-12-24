// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package hiss

import (
	"fmt"
	"strings"
)

// A shell script or sh/bash run: block that was not read has no finding and is counted as unscanned. This file names such a unit,
// with the line where it is known and the cause, so that a gate which judges the unit can say so. It reads the state of the lexer
// and the scanner and changes neither.

// UnreadUnit is one shell script, one sh or bash run: block, or one workflow that no shell rule ran over.
type UnreadUnit struct {
	// Path is the file, relative to the scan root.
	Path string `json:"path"`
	// Line is the line of the file the cause starts on, 0 where it has none.
	Line int `json:"line,omitempty"`
	// Cause says why the unit was not read.
	Cause string `json:"cause"`
}

// The causes of a unit that no line of the reader decides.
const (
	causeNUL        = "holds a NUL byte"
	causeExpression = "run: block with a ${{ that no }} closes"
	causeWorkflow   = "workflow that cannot be parsed, so none of its run: blocks is read"
	causeBlockCount = "run: block past the number one workflow is scanned for"
)

// openSpanNames names the span the lexer is still inside at the end of a script.
var openSpanNames = map[shellContext]string{
	shellDouble:         "double quote",
	shellSingle:         "single quote",
	shellAnsi:           "$' quote",
	shellParam:          "${ expansion",
	shellCommand:        "substitution",
	shellBacktick:       "backquote",
	shellArithExpansion: "$(( arithmetic",
	shellArithCommand:   "(( arithmetic",
}

// noteUnread lists one unit that no shell rule ran over.
func (r *ScanReport) noteUnread(path string, line int, cause string) {
	r.Unread = append(r.Unread, UnreadUnit{Path: path, Line: line, Cause: cause})
}

// runBlockBound returns why a run: block is not read whatever its text says, or "" when it is read.
func runBlockBound(script string) string {
	switch {
	case len(script) > maxRunBlockBytes:
		return fmt.Sprintf("run: block over %d bytes", maxRunBlockBytes)
	case strings.IndexByte(script, 0) >= 0:
		return causeNUL
	}
	return ""
}

// shellTrail remembers, line by line, where a script that ends up declined went wrong.
type shellTrail struct {
	// declined is the line the lexer gave up on, stray the line of the first brace that closes no group.
	declined, stray int
	// closed is the last line behind which no quote, substitution or here-document was open, balanced the last one behind which
	// no brace group was.
	closed, balanced int
}

// note reads the state behind the line with the given number.
func (t *shellTrail) note(s *shellScanner, line int) {
	if s.lex.misread && t.declined == 0 {
		t.declined = line
	}
	if !s.lex.open() {
		t.closed = line
	}
	if s.depth == 0 {
		t.balanced = line
	}
	if s.unbalanced && t.stray == 0 {
		t.stray = line
	}
}

// cause names why the scanner declined the script, and the line that starts on: the line the lexer gave up on, the first line of
// the text that never closes again, or the first closing brace with no group.
func (t *shellTrail) cause(s *shellScanner) (int, string) {
	switch {
	case t.declined > 0:
		return t.declined, fmt.Sprintf("here-document form, or nesting deeper than %d, that the shell reader does not follow", maxShellNesting)
	case len(s.lex.bodies) > 0:
		return t.closed + 1, fmt.Sprintf("here-document without a closing line %q", s.lex.bodies[0].delimiter)
	case len(s.lex.stack) > 0:
		return t.closed + 1, openSpanNames[s.lex.stack[0].ctx] + " still open at the end of the script"
	case len(s.lex.pending) > 0:
		return t.closed + 1, "here-document still waits for its text at the end of the script"
	case t.stray > 0:
		return t.stray, "'}' closes no brace group"
	}
	return t.balanced + 1, "brace group still open at the end of the script"
}
