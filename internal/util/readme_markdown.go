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
// inline markup and preformatted spans on mixed lines at the same byte offsets.
// Code protects whole lines, including mixed lines, from destructive rewrites.
// Paragraph identifies a top-level paragraph or HTML layout block, zero otherwise.
// Heading is the level at the start of a top-level heading, zero otherwise.
type ReadmeLine struct {
	Original   string
	Text       string
	Code       bool
	Paragraph  int
	Heading    int
	HeadingEnd int // Last source line of the title, excluding any Setext underline.
	Fence      *ReadmeFence
	Images     []ReadmeImage
	mixed      bool
	layout     bool
}

// VisibleText exposes only the nonliteral parts of a protected line.
func (line ReadmeLine) VisibleText() string {
	if line.Code && !line.mixed {
		return ""
	}
	return line.Text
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
		for tag := range ReadmeHTMLTags(source) {
			if tag.Name != "img" || tag.Closing {
				continue
			}
			raw := source[tag.Start:tag.End]
			image := ReadmeImage{
				Source: raw, HTML: raw, Last: strings.Count(raw, "\n"),
				Destination: tag.attribute("src"), Alt: tag.attribute("alt"),
			}
			if !yield(tag.Start, image) {
				return
			}
		}
	}
}

// ReadmeHTMLTag identifies a tag by its normalized name and original byte range.
type ReadmeHTMLTag struct {
	Start, End int
	Name       string
	Closing    bool
	attrs      []html.Attribute
}

func (tag ReadmeHTMLTag) attribute(name string) string {
	for _, attr := range tag.attrs {
		if attr.Key == name {
			return attr.Val
		}
	}
	return ""
}

// ReadmeHTMLTags yields tags in source order. Raw lengths must be read
// before Token normalizes names, newlines and character references.
func ReadmeHTMLTags(source string) iter.Seq[ReadmeHTMLTag] {
	return func(yield func(ReadmeHTMLTag) bool) {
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
			if !yield(ReadmeHTMLTag{start, pos, token.Data, kind == html.EndTagToken, token.Attr}) {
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
	html      []text.Segment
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
	doc.maskPreformatted()
	masked := string(doc.masked)
	for i, start := range doc.starts {
		line := &doc.lines[i]
		line.Original = lines[i]
		line.Text = masked[start : start+len(lines[i])]
		if line.mixed && strings.TrimSpace(line.Text) == "" {
			line.Text, line.mixed = line.Original, false
		}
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
		case parser.NewRawHTMLParser():
			inlines[i].Value = readmeInline{parser.NewRawHTMLParser(), d}
		}
	}
	p := parser.NewParser(parser.WithBlockParsers(blocks...), parser.WithInlineParsers(inlines...),
		parser.WithParagraphTransformers(parser.DefaultParagraphTransformers()...))
	root := p.Parse(text.NewReader([]byte(d.source)))
	block := root.FirstChild()
	for id := 1; id <= root.ChildCount(); id++ {
		d.markBlock(block, id)
		block = block.NextSibling()
	}
}

// Only direct children can provide opening prose or delimit README sections.
// A setext heading may have started as a paragraph.
func (d *readmeSource) markBlock(block ast.Node, id int) {
	if heading, ok := block.(*ast.Heading); ok {
		line := &d.lines[d.lineAt(heading.Pos())]
		line.Heading = heading.Level
		if title := heading.Lines(); title.Len() > 0 {
			line.HeadingEnd = d.lineAt(title.At(title.Len() - 1).Start)
		}
		return
	}
	if !ast.IsParagraph(block) && !readmeLayout(block) {
		return
	}
	lines := block.Lines()
	for i := 0; i < lines.Len(); i++ {
		d.lines[d.lineAt(lines.At(i).Start)].Paragraph = id
	}
}

func readmeLayout(block ast.Node) bool {
	layout, ok := block.(*ast.HTMLBlock)
	return ok && (layout.HTMLBlockType == ast.HTMLBlockType6 || layout.HTMLBlockType == ast.HTMLBlockType7)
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

// Close includes the separately stored closure line in the tokenizer's input.
func (b readmeHTMLBlock) Close(node ast.Node, r text.Reader, pc parser.Context) {
	b.BlockParser.Close(node, r, pc)
	block, ok := node.(*ast.HTMLBlock)
	if !ok {
		return
	}
	if block.HTMLBlockType == ast.HTMLBlockType1 || readmeLayout(block) {
		lines := block.Lines()
		end := lines.At(lines.Len() - 1).Stop
		if block.HasClosure() {
			end = block.ClosureLine.Stop
		}
		first := lines.At(0)
		// Nested HTML is raw too, even where markBlock skips the container.
		for i, last := b.doc.lineAt(first.Start), b.doc.lineAt(end-1); i <= last; i++ {
			b.doc.lines[i].layout = true
		}
		b.doc.html = append(b.doc.html, first.WithStop(end))
	}
}

// Goldmark parses blocks before inlines. Visit their HTML in source order so
// a literal element crossing a blank line protects all intervening blocks.
func (d *readmeSource) maskPreformatted() {
	sort.Slice(d.html, func(i, j int) bool { return d.html[i].Start < d.html[j].Start })
	end := 0
	for _, span := range d.html {
		if span.Stop <= end {
			continue
		}
		start := max(end, span.Start)
		for tag := range ReadmeHTMLTags(d.source[start:span.Stop]) {
			open := start + tag.Start
			if open < end || tag.Closing || !literalElement(tag.Name) {
				continue
			}
			end = open + literalEnd(d.source[open:], tag.Name)
			d.maskLiteral(open, end)
		}
	}
}

// Start at the opener to preserve raw-text tokenizer state. Only a confirmed
// literal element can extend the scan beyond its Goldmark block.
func literalEnd(source, name string) int {
	depth := 0
	for tag := range ReadmeHTMLTags(source) {
		if tag.Name != name {
			continue
		}
		if !tag.Closing {
			depth++
			continue
		}
		depth--
		if depth == 0 {
			return tag.End
		}
	}
	return len(source)
}

func literalElement(name string) bool {
	return name == "pre" || name == "script" || name == "style" || name == "textarea"
}

func (d *readmeSource) maskLiteral(start, end int) {
	last := d.lineAt(end - 1)
	for i := d.lineAt(start); i <= last; i++ {
		d.lines[i].Code, d.lines[i].mixed = true, true
	}
	for i := start; i < end; i++ {
		d.masked[i] = ' '
	}
}

// readmeBlock observes code after Goldmark resolves indentation.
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

// Close marks every line of a code block, even at EOF.
func (b readmeBlock) Close(node ast.Node, r text.Reader, pc parser.Context) {
	b.BlockParser.Close(node, r, pc)
	open := &b.doc.lines[b.doc.lineAt(node.Pos())]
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
	case *ast.RawHTML:
		segments := n.Segments
		first := segments.At(0)
		p.doc.html = append(p.doc.html, first.WithStop(segments.At(segments.Len()-1).Stop))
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

var htmlComments = CommentSyntax{Block: [][2]string{{"<!--", "-->"}}}

// PresentationText preserves paired code spans as visible text. A comment
// that starts first owns all backticks through its closing delimiter.
func (line ReadmeLine) PresentationText(open string) (string, string) {
	raw := line.VisibleText()
	if !strings.Contains(raw, "<!--") && open == "" {
		return raw, ""
	}
	syntax := htmlComments
	syntax.EscapeBlockOpen = !line.layout
	if !strings.Contains(raw, "`") {
		return StripComments(raw, syntax, open)
	}
	var text strings.Builder
	for pos := 0; pos < len(raw); {
		spans := MarkdownCodeSpans(raw[pos:], 1)
		if len(spans) == 0 {
			tail, closer := StripComments(raw[pos:], syntax, open)
			text.WriteString(tail)
			return text.String(), closer
		}
		// Include the opening run so StripComments keeps whitespace before it.
		body, end := pos+spans[0].Start+spans[0].Run, pos+spans[0].End
		prefix, closer := StripComments(raw[pos:body], syntax, open)
		text.WriteString(prefix)
		open = ""
		if closer != "" {
			offset := strings.Index(raw[body:], closer)
			if offset < 0 {
				return text.String(), closer
			}
			text.WriteByte(' ')
			pos = body + offset + len(closer)
			continue
		}
		text.WriteString(raw[body:end])
		pos = end
	}
	return text.String(), open
}
