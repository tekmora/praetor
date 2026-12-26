// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package hiss

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

// A shell script or sh/bash run: block that was not read has no finding and is counted as unscanned. This file names such a unit,
// with the line where it is known and the cause, so that a gate which judges the unit can say so. It reads the state of the lexer
// and the scanner and changes neither.

// UnreadUnit is one shell script, one sh or bash run: block, or one workflow that no shell rule ran over.
type UnreadUnit struct {
	// Path is the file, relative to the scan root, with slashes on every platform.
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
	causeWorkflow   = "workflow the parser refuses (%s), so none of its run: blocks is read"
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

// noteUnread lists one unit that no shell rule ran over. The path is recorded with slashes, so that a report saved on one
// platform names the same file on another; a backslash of a Unix file name is no separator and stays.
func (r *ScanReport) noteUnread(path string, line int, cause string) {
	r.Unread = append(r.Unread, UnreadUnit{Path: filepath.ToSlash(path), Line: line, Cause: cause})
}

// maxWorkflowReasonBytes bounds the parser's reason inside a cause (HISS-02).
const maxWorkflowReasonBytes = 200

// workflowCause names why a workflow was not read, with the parser's reason on one line: a syntax fault, or a bound such as its
// number of jobs or of the steps of one job.
func workflowCause(err error) string {
	reason := util.TruncateExcerpt(strings.Join(strings.Fields(err.Error()), " "), maxWorkflowReasonBytes)
	return fmt.Sprintf(causeWorkflow, strings.ToValidUTF8(reason, ""))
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

// shellTrail remembers the two lines of a declined script that the lexer and the scanner do not keep: where each happened first.
type shellTrail struct {
	// declined is the line the lexer gave up on, stray the line of the first brace that closes no group.
	declined, stray int
}

// note reads the state behind the line with the given number.
func (t *shellTrail) note(s *shellScanner, line int) {
	if s.lex.misread && t.declined == 0 {
		t.declined = line
	}
	if s.unbalanced && t.stray == 0 {
		t.stray = line
	}
}

// cause names why the scanner declined the script, and the line that starts on: the line the lexer gave up on, the line the
// quote, substitution, here-document or brace group that never ends opened on, or the first closing brace with no group.
func (t *shellTrail) cause(s *shellScanner) (int, string) {
	switch {
	case t.declined > 0:
		return t.declined, fmt.Sprintf("here-document form, or nesting deeper than %d, that the shell reader does not follow", maxShellNesting)
	case len(s.lex.bodies) > 0:
		return s.lex.bodies[0].line, fmt.Sprintf("here-document without a closing line %q", s.lex.bodies[0].delimiter)
	case len(s.lex.stack) > 0:
		return s.lex.stack[0].line, openSpanNames[s.lex.stack[0].ctx] + " still open at the end of the script"
	case len(s.lex.pending) > 0:
		return s.lex.pending[0].line, "here-document still waits for its text at the end of the script"
	case t.stray > 0:
		return t.stray, "'}' closes no brace group"
	}
	return s.groupLine, "brace group still open at the end of the script"
}
