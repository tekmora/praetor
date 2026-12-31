// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package testsupport

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

// MarkdownLineLimit is markdownlint's default MD013 line length.
const MarkdownLineLimit = 80

// ReadmeHeader is a compliant first screen for presentation, adoption and CLI tests.
const ReadmeHeader = "# Widgets\n\nWidgets builds small tools.\n\n" +
	"[![Release](https://img.shields.io/badge/release-v1-blue?style=for-the-badge)](releases)\n" +
	"![Checks](https://img.shields.io/badge/checks-passing-green?style=for-the-badge)\n" +
	"![Licence](https://img.shields.io/badge/licence-MIT-blue?style=for-the-badge)\n\n"

// maxMarkdownLines bounds one MarkdownFindings scan (HISS-02).
const maxMarkdownLines = 20000

// maxQuoteDepth bounds the block quote markers unquote strips from one line (HISS-02).
const maxQuoteDepth = 16

// maxCaptureDepth bounds the stack of captured rule states (HISS-02).
const maxCaptureDepth = 16

var (
	markdownHeading  = regexp.MustCompile(`^#{1,6} `)
	markdownListItem = regexp.MustCompile(`^\s*(?:[-*+]|\d+[.)]) `)
	markdownFence    = regexp.MustCompile("^\\s*(`{3,}|~{3,})(.*)$")
	markdownDisable  = regexp.MustCompile(`^<!-- markdownlint-(disable|enable)((?: MD\d{3})*) -->$`)
	markdownScope    = regexp.MustCompile(`^<!-- markdownlint-(capture|restore) -->$`)
	markdownQuote    = regexp.MustCompile(`^ {0,3}> ?`)
)

// markdownScan is the state of one pass over a document.
type markdownScan struct {
	lines         []string
	offset        int
	inFence       bool
	marker        string // the opening fence's run of backticks or tildes while inFence
	inList        bool
	inTable       bool
	checkMD041    bool
	allowPreamble bool
	md041Done     bool
	disabled      map[string]bool
	initial       map[string]bool
	stack         []map[string]bool
	h1            int
	findings      []string
}

// MarkdownFindings reports where md breaks the markdownlint rules Praetor's generators
// must hold under markdownlint's default configuration: blank lines around headings
// (MD022), fences (MD031), lists (MD032) and tables (MD058), no repeated blank lines
// (MD012), no line over MarkdownLineLimit with whitespace from the limit's last column on
// (MD013, default strict: false), a single H1 (MD025) and one final newline (MD047). The
// block rules read a line inside a block quote by its content, so a quoted heading, list,
// fence or table needs its blank lines too, and a line holding only quote markers is one. A
// `<!-- markdownlint-disable MDnnn -->` line suspends that rule until the matching enable
// line, as markdownlint does, so a scoped disable is honoured and a file-wide one shows up
// as exactly that. `<!-- markdownlint-capture -->` saves the active rule state onto a stack
// and `<!-- markdownlint-restore -->` restores it; a restore without a capture resets rule
// state back to the initial configuration. A leading YAML front matter block is skipped, as
// markdownlint skips it, so the first line after it counts as the document's first line.
//
// The documentation gate runs the real markdownlint library (tools/markdownlint) with MD013
// off and generated agent paths excluded; an adopter's own lint may run the defaults on
// every file Praetor writes. This subset holds a generator to those defaults in a unit test
// without the gate's Node toolchain.
func MarkdownFindings(md string) []string {
	return MarkdownFindingsWith(md)
}

// MarkdownFindingsWith reports where md breaks markdownlint rules with the rules in off
// turned off at document start, simulating a repository-level markdownlint configuration.
func MarkdownFindingsWith(md string, off ...string) []string {
	return scanMarkdown(md, false, false, off...)
}

// MarkdownFindingsMD041 reports MarkdownFindings alongside MD041 (first-line-heading) under
// allowPreamble, sharing one front-matter, pragma and capture/restore pass (HISS-19).
func MarkdownFindingsMD041(md string, allowPreamble bool, off ...string) []string {
	return scanMarkdown(md, true, allowPreamble, off...)
}

// scanMarkdown runs one bounded rule pass over md.
func scanMarkdown(md string, checkMD041, allowPreamble bool, off ...string) []string {
	md = strings.ReplaceAll(md, "\r\n", "\n")
	lines := strings.Split(strings.TrimSuffix(md, "\n"), "\n")
	if len(lines) > maxMarkdownLines {
		return []string{fmt.Sprintf("document exceeds %d lines", maxMarkdownLines)}
	}
	start, _ := util.FrontMatterEnd(lines, maxMarkdownLines)
	disabled := make(map[string]bool, len(off))
	for _, rule := range off {
		disabled[rule] = true
	}
	scan := &markdownScan{
		lines:         lines[start:],
		offset:        start,
		checkMD041:    checkMD041,
		allowPreamble: allowPreamble,
		disabled:      disabled,
		initial:       cloneRules(disabled),
	}
	if !strings.HasSuffix(md, "\n") || strings.HasSuffix(md, "\n\n") {
		scan.report(len(scan.lines)-1, "MD047", "document must end with exactly one newline")
	}
	for i := 0; i < len(scan.lines) && i < maxMarkdownLines; i++ {
		scan.line(i)
	}
	return scan.findings
}

// report records one finding unless its rule is disabled at this point.
func (s *markdownScan) report(index int, rule, detail string) {
	if s.disabled[rule] {
		return
	}
	s.findings = append(s.findings, fmt.Sprintf("line %d: %s %s", s.offset+index+1, rule, detail))
}

// unquote returns text without its leading block quote markers, at most maxQuoteDepth of
// them, which is the content the block rules apply to.
func unquote(text string) string {
	for depth := 0; depth < maxQuoteDepth; depth++ {
		loc := markdownQuote.FindStringIndex(text)
		if loc == nil {
			return text
		}
		text = text[loc[1]:]
	}
	return text
}

// blank reports whether line index separates blocks: an empty line, a line holding only
// block quote markers or an HTML comment (markdownlint blanks comment text before its rules
// run), or a position outside the document.
func (s *markdownScan) blank(index int) bool {
	if index < 0 || index >= len(s.lines) {
		return true
	}
	text := strings.TrimSpace(unquote(s.lines[index]))
	return text == "" || (strings.HasPrefix(text, "<!--") && strings.HasSuffix(text, "-->"))
}

// empty reports whether line index holds nothing at all, the MD012 notion of blank.
func (s *markdownScan) empty(index int) bool {
	return index >= 0 && index < len(s.lines) && strings.TrimSpace(s.lines[index]) == ""
}

// line applies every rule to one line.
func (s *markdownScan) line(i int) {
	s.lineLength(i, s.lines[i])
	text := unquote(s.lines[i])
	if !s.inFence {
		s.table(i, text)
	}
	if m := markdownFence.FindStringSubmatch(text); m != nil && s.fenceLine(m[1], m[2]) {
		s.fence(i, m[1])
		return
	}
	if s.inFence {
		return
	}
	s.pragma(text)
	if s.blank(i) && !s.empty(i) {
		// A comment-only line separates blocks the way a blank line does.
		s.inList = false
		return
	}
	s.firstHeading(i, text)
	s.structure(i, text)
}

// pragma applies a markdownlint disable, enable, capture or restore comment on text.
func (s *markdownScan) pragma(text string) {
	trimmed := strings.TrimSpace(text)
	if m := markdownDisable.FindStringSubmatch(trimmed); m != nil {
		s.toggle(m[1] == "disable", strings.Fields(m[2]))
		return
	}
	if m := markdownScope.FindStringSubmatch(trimmed); m != nil {
		if m[1] == "capture" {
			s.capture()
		} else {
			s.restore()
		}
	}
}

// firstHeading applies MD041 (first-line-heading) when checkMD041 is enabled.
func (s *markdownScan) firstHeading(i int, text string) {
	if !s.checkMD041 || s.md041Done || s.blank(i) {
		return
	}
	trimmed := strings.TrimSpace(text)
	if markdownHeading.MatchString(trimmed) {
		if !strings.HasPrefix(trimmed, "# ") {
			s.report(i, "MD041", "first line in a file should be a top-level heading")
		}
		s.md041Done = true
		return
	}
	if !s.allowPreamble {
		s.report(i, "MD041", "first line in a file should be a top-level heading")
		s.md041Done = true
	}
}

// lineLength applies MD013 as markdownlint's relaxed pattern `^.{79}.*\s.*$` does: a line
// past the limit fails only when whitespace appears from its last column on, so an
// unbreakable token running past the limit is allowed.
func (s *markdownScan) lineLength(i int, text string) {
	if len(text) > MarkdownLineLimit && strings.ContainsAny(text[MarkdownLineLimit-1:], " \t") {
		s.report(i, "MD013", fmt.Sprintf("line length %d exceeds %d", len(text), MarkdownLineLimit))
	}
}

// table applies MD058 to a line outside fences. A table is a run of lines whose content opens
// with a pipe, the form Praetor's generators write; a table without leading pipes is not
// seen. The missing blank line below is reported on the table's last row, as markdownlint
// reports it.
func (s *markdownScan) table(i int, text string) {
	row := strings.HasPrefix(strings.TrimSpace(text), "|")
	if row && !s.inTable && !s.blank(i-1) {
		s.report(i, "MD058", "table must follow a blank line")
	}
	if !row && s.inTable && !s.blank(i) {
		s.report(i-1, "MD058", "table must be followed by a blank line")
	}
	s.inTable = row
}

// fenceLine reports whether a line made of the fence run marker and the text after it opens or
// closes a fence. Inside one, only a run of the same character at least as long as the opening
// run, followed by nothing, closes it; every other fence-like line is content, as in CommonMark,
// so a four-backtick fence can hold a three-backtick one.
func (s *markdownScan) fenceLine(marker, rest string) bool {
	if !s.inFence {
		return true
	}
	return marker[0] == s.marker[0] && len(marker) >= len(s.marker) && strings.TrimSpace(rest) == ""
}

// fence applies MD031 to an opening or closing fence line whose run is marker.
func (s *markdownScan) fence(i int, marker string) {
	if !s.inFence {
		s.firstHeading(i, marker)
		if !s.blank(i - 1) {
			s.report(i, "MD031", "fence must follow a blank line")
		}
	} else if !s.blank(i + 1) {
		s.report(i, "MD031", "fence must be followed by a blank line")
	}
	s.inFence = !s.inFence
	s.marker = marker
}

// cloneRules returns an independent copy of rules.
func cloneRules(rules map[string]bool) map[string]bool {
	cp := make(map[string]bool, len(rules))
	for k, v := range rules {
		cp[k] = v
	}
	return cp
}

// capture pushes a copy of active rule states onto the stack up to maxCaptureDepth (HISS-02).
func (s *markdownScan) capture() {
	if len(s.stack) >= maxCaptureDepth {
		return
	}
	s.stack = append(s.stack, cloneRules(s.disabled))
}

// restore pops the last captured rule state from the stack, or resets active rules to the
// document's initial configuration when the stack is empty, matching markdownlint.
func (s *markdownScan) restore() {
	if len(s.stack) == 0 {
		s.disabled = cloneRules(s.initial)
		return
	}
	s.disabled = s.stack[len(s.stack)-1]
	s.stack = s.stack[:len(s.stack)-1]
}

// toggle applies a disable or enable comment; no rule names means every rule.
func (s *markdownScan) toggle(disable bool, rules []string) {
	if len(rules) == 0 {
		rules = []string{"MD012", "MD013", "MD022", "MD025", "MD031", "MD032", "MD041", "MD058"}
	}
	for i := 0; i < len(rules); i++ {
		s.disabled[rules[i]] = disable
	}
}

// structure applies the heading, list and blank-line rules to a line outside fences.
func (s *markdownScan) structure(i int, text string) {
	switch {
	case strings.TrimSpace(text) == "":
		if s.empty(i) && s.empty(i-1) {
			s.report(i, "MD012", "multiple consecutive blank lines")
		}
	case markdownListItem.MatchString(text):
		if !s.inList && !s.blank(i-1) {
			s.report(i, "MD032", "list must follow a blank line")
		}
		s.inList = true
	default:
		s.leaveList(i, text)
		if markdownHeading.MatchString(text) {
			s.heading(i, text)
		}
	}
}

// leaveList applies MD032 to the first unindented line after a list. It is stricter than
// markdownlint in one place: a paragraph line directly after an item, which CommonMark reads
// as a lazy continuation of that item, is reported too, since a generator that emits one
// has lost track of the item it is writing.
func (s *markdownScan) leaveList(i int, text string) {
	if !s.inList || strings.HasPrefix(text, " ") {
		return
	}
	if !s.blank(i - 1) {
		s.report(i, "MD032", "list must be followed by a blank line")
	}
	s.inList = false
}

// heading applies MD022 and MD025 to one heading line.
func (s *markdownScan) heading(i int, text string) {
	if !s.blank(i - 1) {
		s.report(i, "MD022", "heading must follow a blank line")
	}
	if !s.blank(i + 1) {
		s.report(i, "MD022", "heading must be followed by a blank line")
	}
	if strings.HasPrefix(text, "# ") {
		s.h1++
		if s.h1 > 1 {
			s.report(i, "MD025", "more than one top-level heading")
		}
	}
}

// MarkdownTableRowsUnderHeading extracts table rows located after heading up to the next
// heading (a line beginning with '#'). It returns only rows whose first cell opens with a
// backtick. Each returned row is a slice of strings containing the trimmed content of each cell.
// CRLF line endings are normalized to LF so Windows checkouts behave identically (HISS-21).
func MarkdownTableRowsUnderHeading(text, heading string) [][]string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	_, section, found := strings.Cut(text, heading)
	if !found {
		return nil
	}
	if idx := strings.IndexByte(section, '\n'); idx >= 0 {
		section = section[idx+1:]
	}
	lines := strings.Split(section, "\n")
	var rows [][]string
	for i := 0; i < len(lines) && i < maxMarkdownLines; i++ {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "#") {
			break
		}
		if !strings.HasPrefix(line, "| `") && !strings.HasPrefix(line, "|`") {
			continue
		}
		cells := splitTableRow(lines[i])
		if len(cells) > 0 {
			rows = append(rows, cells)
		}
	}
	return rows
}

// splitTableRow splits a markdown table row into trimmed cell contents, omitting the
// outer empty elements produced by leading and trailing pipes.
func splitTableRow(line string) []string {
	raw := strings.Split(line, "|")
	var cells []string
	for i, c := range raw {
		if (i == 0 || i == len(raw)-1) && strings.TrimSpace(c) == "" {
			continue
		}
		cells = append(cells, strings.TrimSpace(c))
	}
	return cells
}
