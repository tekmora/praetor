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
	raw     string
	text    string
	heading string
	last    int
	group   int
	badges  []int
	figure  bool
	managed bool
	isH2    bool
}

var (
	// Shortcut images omit the destination and use their alt text as the reference label.
	// Permit one balanced parenthetical label such as (unreleased) in badge URLs.
	// Consume an optional outer link without using it to classify the image.
	imageRe = regexp.MustCompile(`(?i)\[?!\[([^\]]*)\]` +
		`(?:\(\s*<?((?:[^\s()<>]|\([^\s()<>]*\))+)>?(?:\s+["'][^"']*["'])?\s*\)|\[([^\]]*)\])?` +
		`(?:\](?:\([^)]*\)|\[[^\]]*\]))?|<img\b[^>]*>`)
	imageRefRe   = regexp.MustCompile(`^ {0,3}\[([^\]]+)\]:\s*<?([^>\s]+)`)
	imageSrcRe   = regexp.MustCompile(`(?i)\ssrc\s*=\s*["']?([^\s"'<>]+)`)
	imageAltRe   = regexp.MustCompile(`(?i)\salt\s*=\s*["']?([^"'>]+)`)
	badgeStyleRe = regexp.MustCompile(`(?:^|&)style=for-the-badge(?:&|$)`)
	badgePathRe  = regexp.MustCompile(`(?i)/(?:badge/|github/(?:v/)?)([^/?#-]+)`)
	layoutTagRe  = regexp.MustCompile(`(?i)</?(?:header|div|p|picture|source|br|a)\b[^>]*>`)
	htmlComments = util.CommentSyntax{Block: [][2]string{{"<!--", "-->"}}}
)

// presentationLines builds a per-line presentation view of a README while skipping fenced code
// outside comments and recording badge groups and managed governance starts.
func presentationLines(lines []string) []presentationLine {
	view := make([]presentationLine, len(lines))
	clean := make([]string, len(lines))
	refs := make(map[string]string)
	var fence util.MarkdownFence
	var comment string
	for i, line := range lines {
		if comment == "" && fence.Inside(strings.TrimSpace(stripBlockquote(line))) {
			continue
		}
		if comment == "" {
			view[i].group, _ = parseBadgeGroup(line)
			view[i].managed = strings.TrimSpace(line) == readmegovernance.Start
		}
		clean[i], comment = util.StripComments(line, htmlComments, comment)
		if m := imageRefRe.FindStringSubmatch(clean[i]); m != nil {
			key := strings.ToLower(m[1])
			if refs[key] == "" {
				refs[key] = m[2]
			}
			clean[i] = ""
		}
	}
	for i := 0; i < len(clean) && i < MaxLines; i++ {
		raw, end := collectImgLine(clean, i, len(clean)-1)
		view[i].last = end
		view[i].parse(raw, refs)
		i = end
	}
	return view
}

// parse fills a presentation line from raw text by detecting level-two headings and classifying
// images as figures or badges using reference links.
func (line *presentationLine) parse(raw string, refs map[string]string) {
	if leadingSpaces(stripBlockquote(raw)) > 3 {
		return // Indented code, including examples inside blockquotes.
	}
	line.raw = raw
	line.heading, line.isH2 = sectionHeading(strings.TrimSpace(raw))
	text := raw
	if strings.Contains(text, "![") || strings.Contains(strings.ToLower(text), "<img") {
		text = imageRe.ReplaceAllStringFunc(stripInlineCode(text), func(image string) string {
			alt, src := imageSource(image, refs)
			if src == "" {
				return image // An unresolved shortcut is literal text.
			}
			if !hasBadgeStyle(src) {
				line.figure = true
			} else if len(line.badges) < 4 {
				// Four images already prove overflow, even on one line.
				line.badges = append(line.badges, badgeRank(alt, src))
			}
			return ""
		})
	}
	line.text = strings.TrimSpace(layoutTagRe.ReplaceAllString(text, ""))
}

// hasBadgeStyle reports whether an image source query string contains a recognized badge style after
// stripping fragments and decoding HTML ampersands.
func hasBadgeStyle(src string) bool {
	target, _, _ := strings.Cut(src, "#")
	_, query, _ := strings.Cut(target, "?")
	return badgeStyleRe.MatchString(strings.ReplaceAll(query, "&amp;", "&"))
}

// imageAttribute returns the first captured attribute value from an HTML image tag or an empty string
// when the pattern does not match.
func imageAttribute(re *regexp.Regexp, tag string) string {
	if m := re.FindStringSubmatch(tag); len(m) > 1 {
		return m[1]
	}
	return ""
}

// imageSource returns the alt text and source of a Markdown or HTML image and resolves
// reference-style Markdown images through the refs map.
func imageSource(image string, refs map[string]string) (alt, src string) {
	if strings.HasPrefix(image, "<") {
		return imageAttribute(imageAltRe, image), imageAttribute(imageSrcRe, image)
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

// A release label in alt text can describe an opaque image, but cannot
// override a badge path that displays a different subject, such as Go.
func badgeRank(alt, src string) int {
	rank, _ := matchNamedBadgeGroup(strings.ToLower(strings.TrimSpace(alt)))
	if rank > 1 {
		return rank
	}
	path, _, _ := strings.Cut(src, "?")
	if strings.Contains(path, "/github/actions/workflow/status/") {
		return 2
	}
	label := strings.ToLower(imageAttribute(badgePathRe, path))
	switch label {
	case "v":
		return 1
	case "":
		return rank
	}
	rank, _ = matchNamedBadgeGroup(label)
	return rank
}
