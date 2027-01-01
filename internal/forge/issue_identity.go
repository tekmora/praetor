// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
)

// issueMarkerLine is the one line of an issue body that says which planned issue it is (IssueSpec.Identity). It is a line of its own that
// starts in the first column, so a sentence, a quote or a code block that shows one names no issue.
var issueMarkerLine = regexp.MustCompile(`^<!-- praetor-issue: ([a-z0-9][a-z0-9._/-]{0,127}) -->$`)

// issueMarkerStart begins every marker line.
const issueMarkerStart = "<!-- praetor-issue: "

// nestedTooDeep finds a line that opens more than 100 quotes and list items. The parser takes minutes for a body of thousands of them, which
// anybody who may open an issue could plant.
var nestedTooDeep = regexp.MustCompile(`(?m)^(?:[ \t]*(?:>|(?:[-+*]|[0-9]{1,9}[.)])[ \t])){101}`)

// IssueNestingError says that an issue has a marker line in a body nested too deeply to be read.
type IssueNestingError struct {
	Number int
}

// Error names the issue and the repair.
func (e *IssueNestingError) Error() string {
	return fmt.Sprintf("issue #%d has a marker line, and a line that opens more than 100 quotes or list items, so its body is not read: remove one of the two",
		e.Number)
}

// IssueIdentityConflictError says that two issues of a forge carry the marker of one planned issue, so which of them to keep is not for a
// publish to decide.
type IssueIdentityConflictError struct {
	Identity      string
	First, Second int
}

// Error names the marker and both issues.
func (e *IssueIdentityConflictError) Error() string {
	return fmt.Sprintf("issues #%d and #%d both carry the marker %q: remove its line from the body of the one that is not the planned issue",
		e.First, e.Second, e.Identity)
}

// IssueMarkerHiddenError says that the only marker of an issue stands in a code block that never closes, so nobody can tell whether the issue
// is the planned one or shows the marker of another.
type IssueMarkerHiddenError struct {
	Identity string
	Number   int
}

// Error names the issue and both repairs.
func (e *IssueMarkerHiddenError) Error() string {
	return fmt.Sprintf("issue #%d has the marker %q behind a code block that never closes: close that block if the issue is the planned one, else remove the line",
		e.Number, e.Identity)
}

// issueMarker renders the marker line of identity.
func issueMarker(identity string) string {
	return issueMarkerStart + identity + " -->"
}

// issueIdentity returns the identity the body of an issue carries, or "" where no HTML block of the body itself has a marker line. The last
// line counts, since a publish writes its own below a text that may show another. The whole body is read, however long it is.
func issueIdentity(body string) string {
	identity, _ := readIssueMarkers(body)
	return identity
}

// issueBody parses the blocks of an issue body as CommonMark, which GitHub renders too. The text inside a block is not parsed.
var issueBody = parser.NewParser(parser.WithBlockParsers(parser.DefaultBlockParsers()...))

// readIssueMarkers returns the identity a body carries and those of the markers behind a code fence that never closes. A marker is a line of
// an HTML block of the body itself, so none in a code block, a quote or a list item counts. A marker that ends an open comment above it is
// the closing line of that block, which the parser keeps apart from the others.
func readIssueMarkers(body string) (identity string, hidden []string) {
	if !strings.Contains(body, issueMarkerStart) {
		return "", nil
	}
	source := []byte(body)
	for block := issueBody.Parse(text.NewReader(source)).FirstChild(); block != nil; block = block.NextSibling() {
		switch block := block.(type) {
		case *ast.HTMLBlock:
			for _, found := range markersOf(htmlLines(block), source) {
				identity = found
			}
		case *ast.FencedCodeBlock:
			if lines := block.Lines(); lines.Len() > 0 && len(bytes.TrimSpace(source[lines.At(lines.Len()-1).Stop:])) == 0 {
				hidden = markersOf(lines, source) // nothing stands behind the last line, so no fence closes the block
			}
		}
	}
	return identity, hidden
}

// htmlLines returns the lines of an HTML block with the closing one, which the parser keeps apart.
func htmlLines(block *ast.HTMLBlock) *text.Segments {
	lines := block.Lines()
	if block.HasClosure() {
		lines.Append(block.ClosureLine)
	}
	return lines
}

// fencedLines returns the lines of a fenced code block with the words behind the mark that opens it, which the forge does not show as text.
func fencedLines(block *ast.FencedCodeBlock) *text.Segments {
	lines := block.Lines()
	if block.Info != nil {
		lines.Append(block.Info.Segment)
	}
	return lines
}

// rawBlocks returns the lines of each code block and HTML block of a body, at any depth. The walk is by hand and not by recursion: open holds the
// blocks that are still to be read.
func rawBlocks(source []byte) (raw []*text.Segments) {
	for open := []ast.Node{issueBody.Parse(text.NewReader(source))}; len(open) > 0; open = open[1:] {
		for block := open[0].FirstChild(); block != nil && block.Type() != ast.TypeInline; block = block.NextSibling() {
			switch kind := block.(type) {
			case *ast.HTMLBlock:
				raw = append(raw, htmlLines(kind))
			case *ast.FencedCodeBlock:
				raw = append(raw, fencedLines(kind))
			case *ast.CodeBlock:
				raw = append(raw, block.Lines())
			default:
				open = append(open, block)
			}
		}
	}
	return raw
}

// NestedTooDeep reports whether a line of body opens more than 100 quotes and list items. PlainLines reads none of such a body.
func NestedTooDeep(body string) bool { return nestedTooDeep.MatchString(body) }

// PlainLines returns the lines of an issue body that the forge shows as text of its own: outside code blocks and raw HTML, comments included,
// at any depth of a list or a quote. A body that is nested too deeply to be parsed has none. Each line counts, however long the body is: a line
// that was left out would be taken for one that names nothing.
func PlainLines(body string) []int {
	if NestedTooDeep(body) {
		return nil
	}
	starts, plain := []int{0}, []int(nil)
	for i := range len(body) {
		if body[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	hidden := make([]bool, len(starts))
	for _, lines := range rawBlocks([]byte(body)) {
		for i := range lines.Len() {
			at, found := slices.BinarySearch(starts, lines.At(i).Start)
			if !found {
				at-- // the line of a block in a list or a quote starts behind its first column
			}
			hidden[at] = true
		}
	}
	for i := range hidden {
		if !hidden[i] {
			plain = append(plain, i)
		}
	}
	return plain
}

// markersOf returns the identities of the marker lines among lines, those that start in the first column.
func markersOf(lines *text.Segments, source []byte) (identities []string) {
	for i := range lines.Len() {
		line := lines.At(i)
		if line.Start > 0 && source[line.Start-1] != '\n' {
			continue
		}
		if match := issueMarkerLine.FindSubmatch(bytes.TrimRight(line.Value(source), " \t\r\n")); match != nil {
			identities = append(identities, string(match[1]))
		}
	}
	return identities
}

// withIssueMarker returns body with the marker line of identity below it, and body itself where it has one or identity is empty. A body
// that leaves a code block open would swallow the line, so it goes above that one. A body in which it is not read back either way is an
// error, since every later run would add another line.
func withIssueMarker(body, identity string) (string, error) {
	if identity == "" {
		return body, nil
	}
	if nestedTooDeep.MatchString(body) {
		return "", fmt.Errorf("the body for the marker %q has a line that opens more than 100 quotes or list items", identity)
	}
	marker, below := issueMarker(identity)+"\n", strings.TrimRight(body, "\n")
	if issueIdentity(body) == identity {
		return body, nil
	}
	if below != "" {
		below += "\n\n"
	}
	for _, marked := range [...]string{below + marker, marker + "\n" + body} {
		if issueIdentity(marked) == identity {
			return marked, nil
		}
	}
	return "", fmt.Errorf("the marker %q cannot be read back from the body: close its code block or remove the other marker line", identity)
}

// validateIdentities refuses an identity of another form and one that two planned issues share.
func validateIdentities(planned []IssueSpec) error {
	seen := make(map[string]string, len(planned))
	for i := 0; i < len(planned) && i < MaxIssuesLimit; i++ {
		identity := planned[i].Identity
		if identity == "" {
			continue
		}
		if !issueMarkerLine.MatchString(issueMarker(identity)) {
			return fmt.Errorf("planned issue %q has the identity %q, which is no lower-case path of letters, digits, dots, underscores and dashes",
				planned[i].Title, identity)
		}
		if other, exists := seen[identity]; exists {
			return fmt.Errorf("planned issues %q and %q share the identity %q", other, planned[i].Title, identity)
		}
		seen[identity] = planned[i].Title
	}
	return nil
}

// issuesByIdentity indexes the issues of current that carry a marker one of planned asks for. Two issues with one marker are an error, and so is
// a marker that every issue with it has behind an open code block alone, and a body with a marker that is nested too deeply to be read.
func issuesByIdentity(planned, current []IssueSpec) (map[string]IssueSpec, error) {
	wanted := make(map[string]bool, len(planned))
	for i := 0; i < len(planned) && i < MaxIssuesLimit; i++ {
		wanted[planned[i].Identity] = planned[i].Identity != ""
	}
	marked, behind := make(map[string]IssueSpec, len(wanted)), make(map[string]int)
	for i := 0; i < len(current) && i < MaxListedIssuesLimit; i++ {
		if strings.Contains(current[i].Body, issueMarkerStart) && nestedTooDeep.MatchString(current[i].Body) {
			return nil, &IssueNestingError{Number: current[i].ID}
		}
		identity, hidden := readIssueMarkers(current[i].Body)
		for _, one := range hidden {
			behind[one] = current[i].ID
		}
		if !wanted[identity] {
			continue
		}
		if first, exists := marked[identity]; exists {
			return nil, &IssueIdentityConflictError{Identity: identity, First: first.ID, Second: current[i].ID}
		}
		marked[identity] = current[i]
	}
	return marked, hiddenMarkerError(planned, marked, behind)
}

// hiddenMarkerError names the first planned issue that no issue shows the marker of while the one of number behind may hold it.
func hiddenMarkerError(planned []IssueSpec, marked map[string]IssueSpec, behind map[string]int) error {
	for i := 0; i < len(planned) && i < MaxIssuesLimit; i++ {
		identity := planned[i].Identity
		if _, visible := marked[identity]; !visible && behind[identity] != 0 {
			return &IssueMarkerHiddenError{Identity: identity, Number: behind[identity]}
		}
	}
	return nil
}

// resolveIssues returns the existing issue of each planned one under its trimmed title: the one with the marker of its identity, else the
// one with that title. An issue with the marker of another identity is never taken for its title, and neither is one that another planned
// issue has by its marker. Where no planned issue has an identity, no body is read. An issue found by its title and one still to create get the
// marker later, so a body that takes none fails here, before anything is written.
func resolveIssues(planned, current []IssueSpec) (map[string]IssueSpec, error) {
	var marked map[string]IssueSpec
	if slices.ContainsFunc(planned, func(spec IssueSpec) bool { return spec.Identity != "" }) {
		var err error
		if marked, err = issuesByIdentity(planned, current); err != nil {
			return nil, err
		}
	}
	index := make(map[string]IssueSpec, len(planned))
	byTitle := make(map[string]string, len(planned)) // the trimmed titles still to find, and the identity each has
	for i := 0; i < len(planned) && i < MaxIssuesLimit; i++ {
		title := strings.TrimSpace(planned[i].Title)
		if issue, found := marked[planned[i].Identity]; found {
			index[title] = issue
		} else {
			byTitle[title] = planned[i].Identity
		}
	}
	if err := addIssuesByTitle(index, byTitle, marked, current); err != nil {
		return nil, err
	}
	return index, checkMarkers(planned, byTitle, index)
}

// checkMarkers fails for the first planned issue whose marker is still to be written and whose body takes none: the body of the issue found by
// its title, or the planned one where the issue does not exist yet.
func checkMarkers(planned []IssueSpec, byTitle map[string]string, index map[string]IssueSpec) error {
	for i := 0; i < len(planned) && i < MaxIssuesLimit; i++ {
		title := strings.TrimSpace(planned[i].Title)
		body, which := planned[i].Body, "planned issue"
		if issue, found := index[title]; found {
			body, which = issue.Body, fmt.Sprintf("issue #%d", issue.ID)
		}
		if _, err := withIssueMarker(body, byTitle[title]); err != nil {
			return fmt.Errorf("%s %q cannot be marked: %w", which, title, err)
		}
	}
	return nil
}

// addIssuesByTitle adds to index the issue of current for each title of byTitle that has one, or fails where two have the same. A nil marked
// says that no planned issue has an identity.
func addIssuesByTitle(index map[string]IssueSpec, byTitle map[string]string, marked map[string]IssueSpec, current []IssueSpec) error {
	for i := 0; i < len(current) && i < MaxListedIssuesLimit; i++ {
		title := strings.TrimSpace(current[i].Title)
		identity, wanted := byTitle[title]
		carried := ""
		if wanted && marked != nil {
			carried = issueIdentity(current[i].Body)
		}
		_, taken := marked[carried]
		if !wanted || taken || identity != "" && carried != "" {
			continue
		}
		if _, exists := index[title]; exists {
			return &IssueTitleConflictError{Title: title, Source: "existing"}
		}
		index[title] = current[i]
	}
	return nil
}

// adopt writes the marker of spec into current, an issue found by its title alone, so that later runs find it under any title.
func (b *IssueBatch) adopt(ctx context.Context, spec, current IssueSpec) (*IssueUpsertResult, error) {
	current, outcome, err := b.markFresh(ctx, spec.Identity, current.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to mark issue %q (#%d) on %s: %w", spec.Title, current.ID, b.forge.Name(), err)
	}
	b.existing[strings.TrimSpace(spec.Title)] = current
	return &IssueUpsertResult{IssueResponse: IssueResponse{Number: current.ID, State: current.State}, Outcome: outcome}, nil
}

// markFresh writes the marker into the body the issue has now, not into the one of the inventory, which a person may have edited since: the
// issues in front of this one were written in between. The forges take no condition with the edit of an issue, so an edit in the moment
// between this read and this write is still lost.
func (b *IssueBatch) markFresh(ctx context.Context, identity string, number int) (IssueSpec, IssueUpsertOutcome, error) {
	fresh, err := b.forge.GetIssue(ctx, number)
	if err != nil {
		return IssueSpec{ID: number}, IssueUnchanged, err
	}
	fresh.ID = number
	body, err := withIssueMarker(fresh.Body, identity) // refuses a body that is not safe to parse
	if err != nil || body == fresh.Body {
		return fresh, IssueUnchanged, err
	}
	if carried := issueIdentity(fresh.Body); carried != "" {
		return fresh, IssueUnchanged, fmt.Errorf("it got the marker %q since the issues were listed", carried)
	}
	fresh.Body = body
	return fresh, IssueUpdated, b.forge.EditIssueBody(ctx, number, body)
}
