// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import (
	"bytes"
	"iter"
	"sort"
	"strings"

	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
	"golang.org/x/net/html"
)

// ReadmeLine retains the original source for exact comparisons. Text masks
// markup in inline code at the same byte offsets for structural checks.
type ReadmeLine struct {
	Original string
	Text     string
	Code     bool
	ListItem bool
	Fence    *ReadmeFence
	Images   []ReadmeImage
}

// ReadmeFence describes a fence on its opening line. Lines excludes delimiters.
type ReadmeFence struct {
	Language string
	Lines    int
	Closed   bool
}

// ReadmeImage records the image destination and its source through line Last
// (zero-based). The source includes a link whose only child is the image.
// HTML retains the original image tag alongside its decoded alt and src values.
type ReadmeImage struct {
	Source, Destination, HTML, Alt string
	Last                           int
}

// ReadmeHTMLImages yields each image's byte offset and original tag. Last is
// relative to the tag's opening line until placed in the document.
func ReadmeHTMLImages(source string) iter.Seq2[int, ReadmeImage] {
	return func(yield func(int, ReadmeImage) bool) {
		for tag := range readmeHTMLTags(source, "img") {
			if tag.closing {
				continue
			}
			raw := source[tag.start:tag.end]
			image := ReadmeImage{
				Source: raw, HTML: raw, Last: strings.Count(raw, "\n"),
				Destination: tag.attribute("src"), Alt: tag.attribute("alt"),
			}
			if !yield(tag.start, image) {
				return
			}
		}
	}
}

type readmeHTMLTag struct {
	start, end int
	closing    bool
	attrs      []html.Attribute
}

func (tag readmeHTMLTag) attribute(name string) string {
	for _, attr := range tag.attrs {
		if attr.Key == name {
			return attr.Val
		}
	}
	return ""
}

// readmeHTMLTags yields named tags in source order. Raw lengths must be read
// before Token normalizes names, newlines and character references.
func readmeHTMLTags(source, name string) iter.Seq[readmeHTMLTag] {
	return func(yield func(readmeHTMLTag) bool) {
		z := html.NewTokenizer(strings.NewReader(source))
		for pos := 0; pos < len(source); {
			kind := z.Next()
			if kind == html.ErrorToken {
				return
			}
			start := pos
			pos += len(z.Raw())
			if kind != html.StartTagToken && kind != html.SelfClosingTagToken && kind != html.EndTagToken {
				continue
			}
			token := z.Token()
			if token.Data == name && !yield(readmeHTMLTag{start, pos, kind == html.EndTagToken, token.Attr}) {
				return
			}
		}
	}
}

// readmeSource maps Goldmark byte positions to the original line indexes.
type readmeSource struct {
	lines     []ReadmeLine
	starts    []int
	source    string
	masked    []byte
	preEnd    int
	projected []ReadmeLine
}

// ParseReadme projects Goldmark's source ranges onto the caller's bounded lines.
// All parser state belongs to this document. The input remains untouched.
func ParseReadme(lines []string) []ReadmeLine {
	return parseReadme(lines, nil)
}

// ParseReadmeRemovingLinks accounts for indented code exposed by replacing
// standalone links with blank lines. Goldmark measures indentation in context,
// including list offsets. The projected breaks are conditional until the inline
// parser reaches each link outside a code span.
func ParseReadmeRemovingLinks(lines []string, remove func(string) bool) []ReadmeLine {
	var projected []string
	for i := 0; i+1 < len(lines); i++ {
		if !MarkdownIndentedCode(lines[i+1]) || !remove(lines[i]) {
			continue
		}
		if projected == nil {
			projected = append([]string(nil), lines...)
		}
		projected[i] = ""
	}
	if projected == nil {
		return ParseReadme(lines)
	}
	return parseReadme(lines, ParseReadme(projected))
}

func parseReadme(lines []string, projected []ReadmeLine) []ReadmeLine {
	doc := &readmeSource{
		lines:     make([]ReadmeLine, len(lines)),
		starts:    make([]int, len(lines)),
		source:    strings.Join(lines, "\n"),
		projected: projected,
	}
	doc.masked = []byte(doc.source)
	for i := 1; i < len(lines); i++ {
		doc.starts[i] = doc.starts[i-1] + len(lines[i-1]) + 1
	}
	doc.parse()
	masked := string(doc.masked)
	for i, start := range doc.starts {
		doc.lines[i].Original = lines[i]
		doc.lines[i].Text = masked[start : start+len(lines[i])]
	}
	return doc.lines
}

// parse observes the reader where Goldmark nodes omit source ends. Replace
// the corresponding default instances in place to retain their priorities.
func (d *readmeSource) parse() {
	blocks := parser.DefaultBlockParsers()
	for i, entry := range blocks {
		switch entry.Value {
		case parser.NewCodeBlockParser():
			blocks[i].Value = readmeBlock{parser.NewCodeBlockParser(), d}
		case parser.NewFencedCodeBlockParser():
			blocks[i].Value = readmeBlock{parser.NewFencedCodeBlockParser(), d}
		case parser.NewListItemParser():
			blocks[i].Value = readmeBlock{parser.NewListItemParser(), d}
		case parser.NewHTMLBlockParser():
			blocks[i].Value = readmeHTMLBlock{parser.NewHTMLBlockParser(), d}
		}
	}
	inlines := parser.DefaultInlineParsers()
	for i, entry := range inlines {
		switch entry.Value {
		case parser.NewLinkParser():
			inlines[i].Value = readmeInline{parser.NewLinkParser(), d}
		case parser.NewCodeSpanParser():
			inlines[i].Value = readmeInline{parser.NewCodeSpanParser(), d}
		}
	}
	p := parser.NewParser(parser.WithBlockParsers(blocks...), parser.WithInlineParsers(inlines...),
		parser.WithParagraphTransformers(parser.DefaultParagraphTransformers()...))
	p.Parse(text.NewReader([]byte(d.source)))
}

// lineAt returns the line containing a byte in the source.
func (d *readmeSource) lineAt(offset int) int {
	return sort.SearchInts(d.starts, offset+1) - 1
}

// readmeHTMLBlock lets the inline parser see a comment opener after a soft
// break. Otherwise a line beginning with <!-- can interrupt a paired code span.
type readmeHTMLBlock struct {
	parser.BlockParser
	doc *readmeSource
}

// Open defers only paragraph-continuation comments to the inline parsers.
func (b readmeHTMLBlock) Open(parent ast.Node, r text.Reader, pc parser.Context) (ast.Node, parser.State) {
	if ast.IsParagraph(pc.LastOpenedBlock().Node) {
		line, _ := r.PeekLine()
		if bytes.HasPrefix(bytes.TrimLeft(line, " \t"), []byte("<!--")) {
			return nil, parser.NoChildren
		}
	}
	return b.BlockParser.Open(parent, r, pc)
}

// Close protects literal HTML blocks such as <pre>. Goldmark stores their
// closing line separately. Comments and layout blocks remain visible.
func (b readmeHTMLBlock) Close(node ast.Node, r text.Reader, pc parser.Context) {
	b.BlockParser.Close(node, r, pc)
	block, ok := node.(*ast.HTMLBlock)
	if !ok {
		return
	}
	lines := block.Lines()
	switch block.HTMLBlockType {
	case ast.HTMLBlockType1:
		b.doc.markCodeLines(lines)
		if block.HasClosure() {
			b.doc.lines[b.doc.lineAt(block.ClosureLine.Start)].Code = true
		}
	case ast.HTMLBlockType6, ast.HTMLBlockType7:
		b.doc.markNestedPre(lines.At(0).Start, lines.At(lines.Len()-1).Stop)
	}
}

// A layout block ends at a blank line even when a nested pre is still open.
// Follow only that open element beyond the block, skipping the covered bytes
// when Goldmark later reports another layout block in the same example.
func (d *readmeSource) markNestedPre(start, end int) {
	start = max(start, d.preEnd)
	if start >= end {
		return
	}
	for tag := range readmeHTMLTags(d.source[start:end], "pre") {
		if tag.closing || start+tag.start < d.preEnd {
			continue
		}
		// Start just after the opener so a comment or quoted attribute crossing a
		// blank line cannot supply a false closing tag.
		body := start + tag.end
		d.preEnd = body + preClosure(d.source[body:])
		last := d.lineAt(d.preEnd - 1)
		for i := d.lineAt(start + tag.start); i <= last; i++ {
			d.lines[i].Code = true
		}
	}
}

func preClosure(source string) int {
	depth := 1
	for tag := range readmeHTMLTags(source, "pre") {
		if tag.closing {
			depth--
		} else {
			depth++
		}
		if depth == 0 {
			return tag.end
		}
	}
	return len(source)
}

// readmeBlock observes list items and code after Goldmark resolves indentation.
type readmeBlock struct {
	parser.BlockParser
	doc *readmeSource
}

// Continue records explicit fence closers, which are absent from the node's lines.
func (b readmeBlock) Continue(node ast.Node, r text.Reader, pc parser.Context) parser.State {
	state := b.BlockParser.Continue(node, r, pc)
	if _, fenced := node.(*ast.FencedCodeBlock); fenced && state == parser.Close {
		line, _ := r.Position()
		b.doc.lines[line].Code = true
		b.doc.lines[b.doc.lineAt(node.Pos())].Fence = &ReadmeFence{Closed: true}
	}
	return state
}

// Close marks list openers and every line of a code block, even at EOF.
func (b readmeBlock) Close(node ast.Node, r text.Reader, pc parser.Context) {
	b.BlockParser.Close(node, r, pc)
	open := &b.doc.lines[b.doc.lineAt(node.Pos())]
	if _, item := node.(*ast.ListItem); item {
		open.ListItem = true
		return
	}
	open.Code = true
	segments := node.Lines()
	if fence, ok := node.(*ast.FencedCodeBlock); ok {
		if open.Fence == nil {
			open.Fence = &ReadmeFence{}
		}
		open.Fence.Language = MarkdownFenceLanguage(string(fence.Language(r.Source())), "")
		open.Fence.Lines = segments.Len()
	}
	b.doc.markCodeLines(segments)
}

func (d *readmeSource) markCodeLines(segments *text.Segments) {
	for i := 0; i < segments.Len(); i++ {
		d.lines[d.lineAt(segments.At(i).Start)].Code = true
	}
}

// readmeInline observes complete spans before the reader advances to the next token.
type readmeInline struct {
	parser.InlineParser
	doc *readmeSource
}

// Parse keeps inline code visible but inert and records images at their opening delimiter.
func (p readmeInline) Parse(parent ast.Node, r text.Reader, pc parser.Context) ast.Node {
	_, start := r.Position()
	if p.doc.projected != nil && p.doc.exposedCode(start.Start) {
		return nil
	}
	node := p.InlineParser.Parse(parent, r, pc)
	_, end := r.Position()
	switch n := node.(type) {
	case *ast.CodeSpan:
		for i := start.Start; i < end.Start; i++ {
			switch p.doc.masked[i] {
			case '`', '<', '>', '!', '[', ']':
				p.doc.masked[i] = '*'
			}
		}
	case *ast.Image:
		line := &p.doc.lines[p.doc.lineAt(n.Pos())]
		line.Images = append(line.Images, ReadmeImage{
			Source:      p.doc.source[n.Pos():end.Start],
			Destination: string(n.Destination),
			Last:        p.doc.lineAt(end.Start - 1),
		})
	case *ast.Link:
		p.doc.includeImageLink(n, end.Start)
	}
	return node
}

// A span consumes its contents before the link parser can see the opening
// bracket. Only a live link makes the following indented run literal, so its
// backticks cannot mask a later link or change how subsequent spans pair.
func (d *readmeSource) exposedCode(offset int) bool {
	i := d.lineAt(offset)
	if d.lines[i].Code {
		return true
	}
	if offset != d.starts[i] || d.projected[i].Original != "" {
		return false
	}
	for j := i + 1; j < len(d.lines) && d.projected[j].Code && MarkdownIndentedCode(d.projected[j].Original); j++ {
		d.lines[j].Code = true
	}
	return false
}

// includeImageLink records the full link span for a Markdown or raw HTML image.
// A label with any other content must remain visible to the prose checks.
func (d *readmeSource) includeImageLink(link *ast.Link, end int) {
	if link.ChildCount() != 1 {
		return
	}
	switch image := link.FirstChild().(type) {
	case *ast.Image:
		images := d.lines[d.lineAt(image.Pos())].Images
		last := &images[len(images)-1]
		last.Source = d.source[link.Pos():end]
		last.Last = d.lineAt(end - 1)
	case *ast.RawHTML:
		segments := image.Segments
		tag := d.source[segments.At(0).Start:segments.At(segments.Len()-1).Stop]
		for _, parsed := range ReadmeHTMLImages(tag) {
			parsed.Source = d.source[link.Pos():end]
			parsed.Last = d.lineAt(end - 1)
			line := &d.lines[d.lineAt(link.Pos())]
			line.Images = append(line.Images, parsed)
			break
		}
	}
}

// CloseBlock forwards the link parser's cleanup of unresolved labels.
func (p readmeInline) CloseBlock(parent ast.Node, r text.Reader, pc parser.Context) {
	if closer, ok := p.InlineParser.(parser.CloseBlocker); ok {
		closer.CloseBlock(parent, r, pc)
	}
}
