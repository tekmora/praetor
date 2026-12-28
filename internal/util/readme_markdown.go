// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import (
	"bytes"
	"regexp"
	"sort"
	"strings"

	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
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
// For a linked HTML image, HTML holds just the tag that supplies its attributes.
type ReadmeImage struct {
	Source, Destination, HTML string
	Last                      int
}

var readmeImageTag = regexp.MustCompile(`(?i)^<img(?:\s|/?>)`)

// readmeSource maps Goldmark byte positions to the original line indexes.
type readmeSource struct {
	lines  []ReadmeLine
	starts []int
	source string
	masked []byte
}

// ParseReadme projects Goldmark's source ranges onto the caller's bounded lines.
// All parser state belongs to this document. The input remains untouched.
func ParseReadme(lines []string) []ReadmeLine {
	doc := &readmeSource{
		lines:  make([]ReadmeLine, len(lines)),
		starts: make([]int, len(lines)),
		source: strings.Join(lines, "\n"),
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
	if !ok || block.HTMLBlockType != ast.HTMLBlockType1 {
		return
	}
	b.doc.markCodeLines(block.Lines())
	if block.HasClosure() {
		b.doc.lines[b.doc.lineAt(block.ClosureLine.Start)].Code = true
	}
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
		if readmeImageTag.MatchString(tag) {
			line := &d.lines[d.lineAt(link.Pos())]
			line.Images = append(line.Images, ReadmeImage{
				Source: d.source[link.Pos():end], HTML: tag, Last: d.lineAt(end - 1),
			})
		}
	}
}

// CloseBlock forwards the link parser's cleanup of unresolved labels.
func (p readmeInline) CloseBlock(parent ast.Node, r text.Reader, pc parser.Context) {
	if closer, ok := p.InlineParser.(parser.CloseBlocker); ok {
		closer.CloseBlock(parent, r, pc)
	}
}
