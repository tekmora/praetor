// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package readmepresentation

import (
	"regexp"
	"strings"

	"github.com/cordanaLLM/praetor/internal/readmegovernance"
	"github.com/cordanaLLM/praetor/internal/util"
)

// Keep source indexes even when a fence, a comment or a multiline image
// occupies several lines. README-03 shares this view with README-01 and -02.
type presentationLine struct {
	raw       string
	text      string
	heading   string
	last      int
	group     int
	badges    []int
	images    []util.ReadmeImage
	figure    bool
	code      bool
	paragraph int
	pTags     int
	managed   bool
	isH2      bool
}

var (
	// Shortcut images omit the destination and use their alt text as the reference label.
	// Permit one balanced parenthetical label such as (unreleased) in badge URLs.
	// Match the image alone so its outer link cannot affect classification.
	imageRe = regexp.MustCompile(`(?i)!\[([^\]]*)\]` +
		`(?:\(\s*<?((?:[^\s()<>]|\([^\s()<>]*\))+)>?(?:\s+["'][^"']*["'])?\s*\)|\[([^\]]*)\])?`)
	// imageRefRe allows an empty remainder when the destination follows on the next line.
	imageRefRe = regexp.MustCompile(`^ {0,3}\[([^\[\]]+)\]:[ \t]*(.*)$`)
	// refTargetRe requires a complete destination and optional title. A following
	// image or definition must remain available to the scanner.
	refTargetRe = regexp.MustCompile(`^(<[^<>\s]+>|(?:[^\s()<>\[\]]|\([^\s()<>]*\))+)` +
		`(?:[ \t]+(?:"[^"]*"|'[^']*'|\([^()]*\)))?[ \t]*$`)
	badgeStyleRe = regexp.MustCompile(`(?:^|&)style=for-the-badge(?:&|$)`)
	badgePathRe  = regexp.MustCompile(`(?i)/(?:badge/|github/(?:v/)?)([^/?#-]+)`)
	htmlComments = util.CommentSyntax{Block: [][2]string{{"<!--", "-->"}}}
)

// presentationLines builds a per-line presentation view of a README while skipping code
// blocks outside comments and recording badge groups and managed governance starts.
func presentationLines(lines []util.ReadmeLine) []presentationLine {
	view := make([]presentationLine, len(lines))
	clean := make([]string, len(lines))
	var comment string
	for i, line := range lines {
		clean[i], comment = view[i].source(line, comment)
	}
	refs := collectImageReferences(clean)
	for i := 0; i < len(clean) && i < MaxLines; i++ {
		raw := view[i].imageLine(lines, clean, i)
		if lines[i].Heading == 2 && strings.TrimSpace(raw) != "" {
			// Goldmark already resolved the level, including Setext headings.
			view[i].isH2 = true
			view[i].heading = strings.TrimSpace(raw)
			if title, atx := sectionHeading(view[i].heading); atx {
				view[i].heading = title
			}
		}
		view[i].parse(raw, refs)
		i = view[i].last
	}
	stripEmptyAnchors(view, clean)
	return view
}

// stripEmptyAnchors pairs tags after image removal, including openers and
// closing tags split across lines. Keep linked prose and unmatched tags.
func stripEmptyAnchors(lines []presentationLine, scratch []string) {
	hasTags := false
	for i, line := range lines {
		scratch[i] = line.text
		hasTags = hasTags || strings.Contains(line.text, "<")
	}
	if !hasTags {
		return
	}
	text := maskEmptyAnchors(strings.Join(scratch, "\n"))
	start := 0
	for i := range lines {
		end := start + len(lines[i].text)
		lines[i].text = strings.TrimSpace(text[start:end])
		start = end + 1
	}
}

func maskEmptyAnchors(source string) string {
	var open util.ReadmeHTMLTag
	masked := []byte(source)
	for tag := range util.ReadmeHTMLTags(source) {
		if tag.Name != "a" {
			continue
		}
		if !tag.Closing {
			open = tag
			continue
		}
		if open.End > 0 && strings.TrimSpace(source[open.End:tag.Start]) == "" {
			for i := open.Start; i < tag.End; i++ {
				masked[i] = ' '
			}
		}
		open = util.ReadmeHTMLTag{}
	}
	return string(masked)
}

// imageLine joins the lines consumed by a parsed image, its link or an HTML image tag.
// The opening line owns the finding and the final line sets the header boundary.
func (line *presentationLine) imageLine(lines []util.ReadmeLine, clean []string, start int) string {
	line.last = start
	for i := start; i <= line.last && i < len(lines); i++ {
		for _, image := range lines[i].Images {
			line.images = append(line.images, image)
			line.last = max(line.last, image.Last)
		}
		if i == line.last {
			line.last = htmlImageEnd(clean, i)
		}
	}
	return strings.Join(clean[start:line.last+1], "\n")
}

// collectImageReferences keeps the first definition for each label. A destination
// may follow on the very next line. Clear both lines only after a complete match.
func collectImageReferences(lines []string) map[string]string {
	refs := make(map[string]string)
	for i := 0; i < len(lines) && i < MaxLines; i++ {
		m := imageRefRe.FindStringSubmatch(lines[i])
		if m == nil || strings.TrimSpace(m[1]) == "" {
			continue
		}
		end, target := i, m[2]
		if target == "" && i+1 < len(lines) {
			end++
			target = strings.TrimLeft(lines[end], " \t")
		}
		dest := imageAttribute(refTargetRe, target)
		if dest == "" {
			continue
		}
		key := strings.ToLower(m[1])
		if refs[key] == "" {
			refs[key] = strings.Trim(dest, "<>")
		}
		clear(lines[i : end+1])
		i = end
	}
	return refs
}

// source keeps code blocks out of comment state and records live control comments.
func (line *presentationLine) source(source util.ReadmeLine, comment string) (string, string) {
	line.paragraph = source.Paragraph
	line.code = source.Code
	raw := source.VisibleText()
	if raw == "" {
		return "", comment
	}
	if comment == "" {
		if !strings.Contains(raw, "<!--") {
			return raw, ""
		}
		line.group, _ = parseBadgeGroup(stripInlineCode(raw))
		line.managed = !source.Code && strings.TrimSpace(raw) == readmegovernance.Start
	}
	return presentationText(raw, comment)
}

// presentationText preserves paired code spans as visible text. A comment
// that starts first owns all backticks through its closing delimiter.
func presentationText(raw, open string) (string, string) {
	if !strings.Contains(raw, "`") {
		return util.StripComments(raw, htmlComments, open)
	}
	var text strings.Builder
	for pos := 0; pos < len(raw); {
		spans := util.MarkdownCodeSpans(raw[pos:], 1)
		if len(spans) == 0 {
			tail, closer := util.StripComments(raw[pos:], htmlComments, open)
			text.WriteString(tail)
			return text.String(), closer
		}
		// Include the opening run so StripComments keeps whitespace before it.
		body, end := pos+spans[0].Start+spans[0].Run, pos+spans[0].End
		prefix, closer := util.StripComments(raw[pos:body], htmlComments, open)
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

// parse classifies images as figures or badges and retains the surrounding prose.
func (line *presentationLine) parse(raw string, refs map[string]string) {
	line.raw = raw
	var text strings.Builder
	pos := 0
	for _, span := range util.MarkdownCodeSpans(raw, len(raw)) {
		text.WriteString(line.visibleProse(raw[pos:span.Start], refs))
		text.WriteString(raw[span.Start:span.End])
		pos = span.End
	}
	text.WriteString(line.visibleProse(raw[pos:], refs))
	line.text = strings.TrimSpace(text.String())
}

// visibleProse removes image and layout markup only outside literal code spans.
func (line *presentationLine) visibleProse(text string, refs map[string]string) string {
	if strings.Contains(text, "![") || strings.Contains(strings.ToLower(text), "<img") {
		text = line.stripImages(text, refs)
	}
	if !strings.Contains(text, "<") {
		return text
	}
	var visible strings.Builder
	pos := 0
	for tag := range util.ReadmeHTMLTags(text) {
		switch tag.Name {
		case "p":
			if !tag.Closing {
				line.pTags++
			}
		case "header", "div", "picture", "source", "br":
		default:
			continue
		}
		visible.WriteString(text[pos:tag.Start])
		pos = tag.End
	}
	visible.WriteString(text[pos:])
	return visible.String()
}

// imageMatch locates an image in visible prose after comments have been removed.
type imageMatch struct {
	start, end int
	image      util.ReadmeImage
}

// imageMatches prefers complete Goldmark images. Unresolved references and
// images embedded in raw HTML blocks still need the existing source fallback.
func (line *presentationLine) imageMatches(text string) []imageMatch {
	var matches []imageMatch
	pos := 0
	for _, image := range line.images {
		offset := strings.Index(text[pos:], image.Source)
		if offset < 0 || (image.Destination == "" && image.HTML == "") {
			continue
		}
		start := pos + offset
		matches = appendFallbackImages(matches, text[pos:start], pos)
		pos = start + len(image.Source)
		matches = append(matches, imageMatch{start, pos, image})
	}
	return appendFallbackImages(matches, text[pos:], pos)
}

// appendFallbackImages confines each fallback match to a gap between parsed images.
func appendFallbackImages(matches []imageMatch, text string, offset int) []imageMatch {
	pos := 0
	if strings.Contains(text, "<") {
		for start, image := range util.ReadmeHTMLImages(text) {
			matches = appendMarkdownImages(matches, text[pos:start], offset+pos)
			pos = start + len(image.Source)
			matches = append(matches, imageMatch{offset + start, offset + pos, image})
		}
	}
	return appendMarkdownImages(matches, text[pos:], offset+pos)
}

func appendMarkdownImages(matches []imageMatch, text string, offset int) []imageMatch {
	for _, pair := range imageRe.FindAllStringIndex(text, -1) {
		matches = append(matches, imageMatch{start: offset + pair[0], end: offset + pair[1]})
	}
	return matches
}

// stripImages classifies resolved images and leaves literal shortcuts and surrounding text visible.
func (line *presentationLine) stripImages(text string, refs map[string]string) string {
	var visible strings.Builder
	pos := 0
	matches := line.imageMatches(text)
	for i, span := range matches {
		start, end := span.start, span.end
		alt, src := imageSource(text[start:end], span.image, refs)
		if src == "" {
			continue
		}
		if !hasBadgeStyle(src, span.image.HTML != "") {
			line.figure = true
		} else if len(line.badges) < 4 {
			// Four images already prove overflow, even on one line.
			line.badges = append(line.badges, badgeRank(alt, src))
		}
		limit := len(text)
		if i+1 < len(matches) {
			limit = matches[i+1].start
		}
		if start > pos && text[start] != '[' && text[start-1] == '[' {
			if n := outerLinkLength(text[end:limit]); n > 0 {
				start--
				end += n
			}
		}
		visible.WriteString(text[pos:start])
		pos = end
	}
	visible.WriteString(text[pos:])
	return visible.String()
}

// outerLinkLength consumes a complete reference or inline link suffix up to the next image.
// EnclosedParens returns the entire remainder for an unmatched opening, which must stay visible.
func outerLinkLength(tail string) int {
	if strings.HasPrefix(tail, "][") {
		if end := strings.IndexByte(tail[2:], ']'); end >= 0 {
			return end + 3
		}
	}
	if !strings.HasPrefix(tail, "](") {
		return 0
	}
	closeAt := 2 + len(util.EnclosedParens(tail, 1))
	if closeAt == len(tail) {
		return 0
	}
	return closeAt + 1
}

// HTML tokenization already decoded character references in the attribute.
func hasBadgeStyle(src string, decoded bool) bool {
	target, _, _ := strings.Cut(src, "#")
	_, query, _ := strings.Cut(target, "?")
	if !decoded {
		query = strings.ReplaceAll(query, "&amp;", "&")
	}
	return badgeStyleRe.MatchString(query)
}

// imageAttribute returns the first capture of an image pattern, or an empty string on a miss.
func imageAttribute(re *regexp.Regexp, text string) string {
	if m := re.FindStringSubmatch(text); len(m) > 1 {
		return m[1]
	}
	return ""
}

// imageSource returns the alt text and source of a Markdown or HTML image and resolves
// reference-style Markdown images through the refs map.
func imageSource(image string, parsed util.ReadmeImage, refs map[string]string) (alt, src string) {
	if parsed.HTML != "" {
		return parsed.Alt, parsed.Destination
	}
	if parsed.Destination != "" {
		// A parsed link can surround the image. Only the image supplies the subject.
		return imageAttribute(imageRe, image), parsed.Destination
	}
	m := imageRe.FindStringSubmatch(image)
	if m[2] != "" {
		return m[1], m[2]
	}
	key := m[3]
	if key == "" {
		key = m[1]
	}
	return m[1], refs[strings.ToLower(key)]
}

// badgeRank uses alt text only when the image path supplies no badge subject.
func badgeRank(alt, src string) int {
	path, _, _ := strings.Cut(src, "?")
	if strings.Contains(path, "/github/actions/workflow/status/") {
		return 2
	}
	label := strings.ToLower(imageAttribute(badgePathRe, path))
	switch label {
	case "v":
		return 1
	case "":
		label = strings.ToLower(strings.TrimSpace(alt))
	}
	rank, _ := matchNamedBadgeGroup(label)
	return rank
}
