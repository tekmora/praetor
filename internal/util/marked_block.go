package util

import (
	"errors"
	"fmt"
	"strings"
)

// MaxMarkedBlockLines bounds the document a marked-block scan will walk (HISS-02).
const MaxMarkedBlockLines = 1 << 16

var (
	// ErrMarkedBlockArguments is returned for an empty marker, identical markers or a
	// non-positive line budget.
	ErrMarkedBlockArguments = errors.New("util: marked block requires two distinct markers and a positive line budget")
	// ErrMarkedBlockUnbalanced is returned when one marker is present without the other,
	// or the end marker precedes the start marker.
	ErrMarkedBlockUnbalanced = errors.New("util: marked block markers are unbalanced")
	// ErrMarkedBlockDuplicated is returned when either marker appears more than once.
	ErrMarkedBlockDuplicated = errors.New("util: marked block markers are duplicated")
	// ErrMarkedBlockBudget is returned when the document exceeds its line budget.
	ErrMarkedBlockBudget = errors.New("util: marked block document exceeds its line budget")
)

// MarkdownFence follows Markdown fenced code across a single ordered line scan so that a
// marker, a checkbox or a table row quoted inside an example is never mistaken for a live
// record. It is the repository's one fence-tracking implementation: the scanners that
// have to follow fences across a whole document drive it rather than restate the
// two-branch algorithm (HISS-19) - the marked-block finder and the section remover here
// (RemoveMarkdownSection, which internal/milestone drives over BACKLOG.md), the OPEN.md
// task parser (internal/state/tasks.go), the BUGS.md table parser
// (internal/state/bugs_document.go), the caveman line scanner (internal/caveman/scan.go),
// the AGENTS.md vendor splitter (internal/agentcontext/render.go), the AGENTS.md
// gated-invariant parser (internal/hisscatalog/catalog.go) and the PR checklist and receipt
// readers (internal/forge/pr.go), which must neither count a box quoted in an example nor
// take a receipt label quoted inside another fence. The ADR constraint block reader
// (internal/adr/constraint.go) extracts one labelled block and stops, so it matches its own
// label instead and carries no fence state.
//
// The zero value is a scan positioned outside any fence.
type MarkdownFence struct {
	// marker is the opening delimiter of the fence being skipped, empty outside a fence.
	marker string
}

// Open reports whether the scan is currently inside a fenced block. A scan that ends with
// Open still true read an unterminated fence and swallowed the rest of the document;
// callers that must not silently drop records check it after the last line.
func (f *MarkdownFence) Open() bool { return f.marker != "" }

// Marker returns the opening delimiter run of the fence being skipped, empty outside a
// fence. A scanner that needs the info string of a fence takes it from the rest of the
// opening line rather than recomputing the run.
func (f *MarkdownFence) Marker() string { return f.marker }

// MarkdownIndentedCode reports whether a line reaches the four-column code indent.
// A tab in the first four columns always advances to at least that boundary.
func MarkdownIndentedCode(line string) bool {
	for i := 0; i < len(line) && i < 4; i++ {
		if line[i] != ' ' {
			return line[i] == '\t'
		}
	}
	return len(line) >= 4
}

// MarkdownBlockLine trims a source line for block recognition. Indented code
// cannot open or close a fence or supply a live marker.
func MarkdownBlockLine(line string) string {
	if MarkdownIndentedCode(line) {
		return ""
	}
	return strings.TrimSpace(line)
}

// Inside advances the tracker by one line and reports whether that line is fenced content
// or a fence delimiter. Callers pass an already whitespace-trimmed line, exactly once per
// line, in document order, and skip every line for which it returns true.
//
// A closing delimiter has at least the opening run length and no trailing info string.
//
// A line opens a fence when it starts with three or more backticks or tildes. CommonMark
// forbids a backtick inside the info string of a backtick fence, so "```make``` passes"
// is an inline code span and opens nothing; a tilde fence's info string may carry
// backticks. Pinned by TestMarkdownFenceBacktickInfoStringIsAnInlineSpan.
func (f *MarkdownFence) Inside(trimmed string) bool {
	if f.marker != "" {
		if strings.HasPrefix(trimmed, f.marker) && strings.TrimSpace(strings.TrimLeft(trimmed, f.marker[:1])) == "" {
			f.marker = ""
		}
		return true
	}
	if !strings.HasPrefix(trimmed, "```") && !strings.HasPrefix(trimmed, "~~~") {
		return false
	}
	run := len(trimmed) - len(strings.TrimLeft(trimmed, trimmed[:1]))
	if trimmed[0] == '`' && strings.Contains(trimmed[run:], "`") {
		return false
	}
	f.marker = trimmed[:run]
	return true
}

// FindMarkedBlock locates the single start..end span of a tool-written region in a
// hand-edited Markdown document. Markers are compared after trimming whitespace and are
// ignored inside fenced code. It returns the zero-based line indexes of both markers, or
// (-1, -1) when neither marker is present.
func FindMarkedBlock(content, start, end string) (first, last int, err error) {
	return FindMarkedBlockWithinBudget(content, start, end, MaxMarkedBlockLines)
}

// FindMarkdownBlock applies FindMarkedBlock's checks outside Markdown examples.
// List and quote containers determine the indentation of each code block.
func FindMarkdownBlock(content, start, end string) (first, last int, err error) {
	return findMarkedBlock(content, start, end, MaxMarkedBlockLines, readmeMarkerLines)
}

// FindMarkedBlockWithinBudget locates a marked block using the caller's positive line
// budget while retaining FindMarkedBlock's marker, duplication and fenced-code rules.
func FindMarkedBlockWithinBudget(content, start, end string, maxLines int) (first, last int, err error) {
	return findMarkedBlock(content, start, end, maxLines, trimmedMarkerLines)
}

// findMarkedBlock applies the canonical marker and fenced-code rules within an explicit
// line budget.
func findMarkedBlock(content, start, end string, maxLines int, prepare func([]string)) (first, last int, err error) {
	if !distinctMarkers(start, end) || maxLines < 1 {
		return -1, -1, ErrMarkedBlockArguments
	}
	lines := strings.Split(content, "\n")
	if len(lines) > maxLines {
		return -1, -1, fmt.Errorf("%w: more than %d lines", ErrMarkedBlockBudget, maxLines)
	}
	prepare(lines)
	starts, ends := markerLines(lines, start, end)
	switch {
	case len(starts) > 1 || len(ends) > 1:
		return -1, -1, fmt.Errorf("%w: %s .. %s", ErrMarkedBlockDuplicated, start, end)
	case len(starts) == 0 && len(ends) == 0:
		return -1, -1, nil
	case len(starts) != len(ends) || ends[0] < starts[0]:
		return -1, -1, fmt.Errorf("%w: %s .. %s", ErrMarkedBlockUnbalanced, start, end)
	}
	return starts[0], ends[0], nil
}

func distinctMarkers(start, end string) bool {
	return start != "" && end != "" && start != end
}

// trimmedMarkerLines retains indentation-insensitive fence handling for non-README callers.
func trimmedMarkerLines(lines []string) {
	fence := MarkdownFence{}
	for i, line := range lines {
		lines[i] = strings.TrimSpace(line)
		if fence.Inside(lines[i]) {
			lines[i] = ""
		}
	}
}

// readmeMarkerLines exposes only standalone markers outside literal source ranges.
func readmeMarkerLines(lines []string) {
	for i, line := range ParseReadme(lines) {
		if line.Code || line.Text != lines[i] {
			lines[i] = ""
		} else {
			lines[i] = strings.TrimSpace(lines[i])
		}
	}
}

// markerLines returns the line indexes of each marker in the prepared document.
func markerLines(lines []string, start, end string) (starts, ends []int) {
	for i, trimmed := range lines {
		if trimmed == start {
			starts = append(starts, i)
		}
		if trimmed == end {
			ends = append(ends, i)
		}
	}
	return starts, ends
}

// RemoveMarkdownSection removes an exact ATX heading and its body through the next ATX
// heading. Headings inside fenced code remain literal examples rather than structure.
func RemoveMarkdownSection(content, heading string, maxLines int) (string, error) {
	heading = strings.TrimSpace(heading)
	if heading == "" || maxLines < 1 {
		return "", ErrMarkedBlockArguments
	}
	lines := strings.Split(content, "\n")
	if len(lines) > maxLines {
		return "", fmt.Errorf("%w: more than %d lines", ErrMarkedBlockBudget, maxLines)
	}
	kept := make([]string, 0, len(lines))
	fence := MarkdownFence{}
	inside := false
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		fenced := fence.Inside(trimmed)
		if startsMarkdownSection(trimmed, heading, fenced) {
			inside = true
			continue
		}
		if endsMarkdownSection(trimmed, inside, fenced) {
			inside = false
		}
		if !inside {
			kept = append(kept, lines[i])
		}
	}
	return strings.Join(kept, "\n"), nil
}

func startsMarkdownSection(trimmed, heading string, fenced bool) bool {
	if fenced {
		return false
	}
	return trimmed == heading
}

func endsMarkdownSection(trimmed string, inside, fenced bool) bool {
	if !inside || fenced {
		return false
	}
	_, heading := MarkdownHeadingText(trimmed)
	return heading
}

// MarkdownHeadingText returns the text of an ATX heading line ("## In-Flight Tasks" yields
// "In-Flight Tasks") and reports whether the trimmed line is one: one to six '#' followed by a
// space, a tab or the end of the line. A closing '#' run is dropped only when a space or tab
// precedes it, so "## C#" keeps its text. It is the one heading rule of this package and of
// every ledger reader that groups rows by heading.
func MarkdownHeadingText(trimmed string) (string, bool) {
	text := strings.TrimLeft(trimmed, "#")
	hashes := len(trimmed) - len(text)
	if hashes < 1 || hashes > 6 || (text != "" && text[0] != ' ' && text[0] != '\t') {
		return "", false
	}
	text = strings.TrimSpace(text)
	if open := strings.TrimRight(text, "#"); open == "" || strings.HasSuffix(open, " ") || strings.HasSuffix(open, "\t") {
		text = strings.TrimSpace(open)
	}
	return text, true
}

// ReplaceMarkedBlock replaces the start..end span of content, markers included, with
// body, or appends a blank line and body when the document carries no markers yet. It
// reports whether the document changed and refuses a result longer than maxLines.
func ReplaceMarkedBlock(content, start, end, body string, maxLines int) (out string, changed bool, err error) {
	return replaceMarkedBlock(content, start, end, body, maxLines, MaxMarkedBlockLines)
}

// ReplaceMarkedBlockWithinBudget replaces or appends a marked block while using maxLines
// for both the canonical marker scan and the resulting document.
func ReplaceMarkedBlockWithinBudget(content, start, end, body string, maxLines int) (out string, changed bool, err error) {
	return replaceMarkedBlock(content, start, end, body, maxLines, maxLines)
}

func replaceMarkedBlock(content, start, end, body string, maxLines, scanLines int) (out string, changed bool, err error) {
	if maxLines < 1 || scanLines < 1 {
		return "", false, ErrMarkedBlockArguments
	}
	first, last, err := FindMarkedBlockWithinBudget(content, start, end, scanLines)
	if err != nil {
		return "", false, err
	}
	body = strings.TrimRight(body, "\n")
	switch {
	case first >= 0:
		lines := strings.Split(content, "\n")
		merged := append(append(append([]string{}, lines[:first]...), body), lines[last+1:]...)
		out = strings.Join(merged, "\n")
	case strings.TrimSpace(content) == "":
		out = body + "\n"
	default:
		out = strings.TrimRight(content, "\n") + "\n\n" + body + "\n"
	}
	if err := CheckLineBudget(out, maxLines); err != nil {
		return "", false, err
	}
	return out, out != content, nil
}

// CheckLineBudget reports an error if content has more lines than maxLines.
func CheckLineBudget(content string, maxLines int) error {
	if count := strings.Count(strings.TrimRight(content, "\n"), "\n") + 1; count > maxLines {
		return fmt.Errorf("%w: %d lines, budget %d", ErrMarkedBlockBudget, count, maxLines)
	}
	return nil
}
