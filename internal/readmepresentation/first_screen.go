// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package readmepresentation

import (
	"regexp"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

var (
	htmlTitleRe      = regexp.MustCompile(`(?i)^<h1\b[^>]*>\s*[^<\s].*</h1>$`)
	sentenceEndRe    = regexp.MustCompile(`[.!?](?:\s|$)`)
	sentenceLetterRe = regexp.MustCompile(`\pL`)
)

// checkFirstScreenLayout checks the introduction and badge groups and returns the header boundary.
func checkFirstScreenLayout(lines []util.ReadmeLine, relPath string, findings *[]Finding) int {
	view := presentationLines(lines)
	first, limit := -1, len(view)
	for i, line := range view {
		if line.isH2 {
			limit = i
			break
		}
		if first < 0 && strings.TrimSpace(line.raw) != "" {
			first = i
		}
	}
	start, end := topBadgeRange(view[:limit])
	headerEnd := end
	if first >= 0 && (projectTitle(view[first].text) || headerTagDelta(view[first].raw) > 0) {
		headerEnd = max(end, wrappedHeaderEnd(view, first, limit))
	}
	checkHeroBanner(view, first, headerEnd, relPath, findings)
	if start < 0 {
		// Preserve the single missing-block finding and its baseline anchor.
		*findings = append(*findings, Finding{
			File:    relPath,
			Line:    max(first+1, 1),
			RuleID:  RuleIDBadgeBlock,
			Message: "missing style=for-the-badge badge block under header",
		})
	} else {
		checkTopBadges(view, start, end, relPath, findings)
		checkTagline(view, first, start, relPath, findings)
	}
	checkLowerBadges(view, end+1, relPath, findings)
	return headerEnd
}

// breaksBadgeBlock reports visible content that separates badges, including code blocks.
func (line *presentationLine) breaksBadgeBlock() bool {
	return line.text != "" || line.figure || line.code
}

// topBadgeRange returns the first and last lines of the opening badge block.
func topBadgeRange(lines []presentationLine) (int, int) {
	start, end := -1, -1
	for i, line := range lines {
		if len(line.badges) > 0 {
			if start < 0 {
				start = i
			}
			end = line.last
		} else if start >= 0 && line.breaksBadgeBlock() {
			break
		}
	}
	return start, end
}

// checkTopBadges verifies badge group order in the top block and reports a finding when the block is
// not exactly three for-the-badge images in version, checks, and licence order.
func checkTopBadges(lines []presentationLine, start, end int, relPath string, findings *[]Finding) {
	groupStart := start
	for groupStart > 0 && lines[groupStart-1].text == "" {
		groupStart--
	}
	checkBadgeGroupsOrder(lines, groupStart, end, relPath, findings)
	if i := invalidTopBadgeLine(lines, start, end); i >= 0 {
		*findings = append(*findings, Finding{
			File:    relPath,
			Line:    i + 1,
			RuleID:  RuleIDBadgeBlock,
			Message: "expected exactly three style=for-the-badge images in order (version/release, checks/build, licence)",
		})
	}
}

// invalidTopBadgeLine finds interruptions and deviations from the required badge order.
func invalidTopBadgeLine(lines []presentationLine, start, end int) int {
	want := [...]int{1, 2, 5}
	count := 0
	for i := start; i <= end && i < MaxLines; i++ {
		if lines[i].breaksBadgeBlock() {
			return i
		}
		for _, rank := range lines[i].badges {
			if count >= len(want) || rank != want[count] {
				return i
			}
			count++
		}
	}
	if count != len(want) {
		return end
	}
	return -1
}

// projectTitle accepts a nonempty top-level Markdown title or an HTML title.
func projectTitle(text string) bool {
	if htmlTitleRe.MatchString(text) {
		return true
	}
	title, ok := util.MarkdownHeadingText(text)
	return ok && title != "" && !strings.HasPrefix(text, "##")
}

// plainSentence reports whether text is a single unmarked sentence that ends at the last character
// and contains a letter.
func plainSentence(text string) bool {
	if strings.ContainsAny(text, "*_[]<>`") || strings.HasPrefix(text, "#") {
		return false
	}
	ends := sentenceEndRe.FindAllStringIndex(text, 2)
	return len(ends) == 1 && ends[0][1] == len(text) && sentenceLetterRe.MatchString(text)
}

// nextHeaderText returns the index of the next non-empty presentation line between from and limit or
// limit when none is found.
func nextHeaderText(lines []presentationLine, from, limit int) int {
	for i := from; i < limit && i < MaxLines; i++ {
		if lines[i].text != "" {
			return i
		}
	}
	return limit
}

// plainParagraph permits soft wraps within one top-level block. Goldmark
// keeps consecutive HTML paragraphs in a single layout block.
func plainParagraph(lines []presentationLine) bool {
	if len(lines) == 0 || lines[0].paragraph == 0 {
		return false
	}
	var text strings.Builder
	// The first visible line may already be inside a <p> opened above it.
	newParagraph := lines[0].pTags > 1
	for i, line := range lines {
		if line.code {
			return false
		}
		newParagraph = newParagraph || (i > 0 && line.pTags > 0)
		if line.text == "" {
			continue
		}
		if newParagraph || line.paragraph != lines[0].paragraph {
			return false
		}
		text.WriteString(line.text)
		text.WriteByte(' ')
	}
	return plainSentence(strings.TrimSpace(text.String()))
}

// checkTagline requires a plain one-sentence tagline after a project title and before the top badge
// block.
func checkTagline(lines []presentationLine, first, start int, relPath string, findings *[]Finding) {
	title := nextHeaderText(lines, first, start)
	report := first
	if title < start && projectTitle(lines[title].text) {
		report = nextHeaderText(lines, title+1, start)
		if plainParagraph(lines[report:start]) {
			return
		}
	}
	*findings = append(*findings, Finding{
		File:    relPath,
		Line:    report + 1,
		RuleID:  RuleIDTagline,
		Message: "place the project title and one plain sentence before the three badges",
	})
}

// badgeSection recognizes status, support and governance headings that can hold additional badges.
func badgeSection(lower string) bool {
	padded := normalizeHeadingWords(lower)
	return matchesHeadingKeyword(padded, "status") || matchesHeadingKeyword(padded, "project status") ||
		matchesHeadingKeyword(padded, "build status") || matchesHeadingKeyword(padded, "support") ||
		matchHeadingKeywordClass(lower) == matchHeadingKeywordClass("governance")
}

// Scan sections backwards. A badge section is near the end
// only if no main content follows it. Name, roadmap, licence and governance
// sections may still follow in the order enforced by README-05.
func checkLowerBadges(lines []presentationLine, from int, relPath string, findings *[]Finding) {
	// Sections after the managed footer are reported by README-05. They do
	// not move the preceding status block. Reject badges in that tail.
	for i := from; i < len(lines); i++ {
		if lines[i].managed {
			refuseExtraBadges(lines[i:], i, relPath, findings)
			lines = lines[:i]
			break
		}
	}
	end := len(lines)
	nearEnd := true
	roadmap := matchHeadingKeywordClass("roadmap")
	for i := len(lines) - 1; i >= from; i-- {
		if !lines[i].isH2 {
			continue
		}
		lower := strings.ToLower(lines[i].heading)
		labelled := badgeSection(lower)
		if nearEnd && labelled {
			checkBadgeGroupsOrder(lines, i+1, end-1, relPath, findings)
		} else {
			refuseExtraBadges(lines[i:end], i, relPath, findings)
		}
		name := strings.TrimSpace(normalizeHeadingWords(lower))
		if !labelled && name != "name" && name != "the name" && matchHeadingKeywordClass(lower) < roadmap {
			nearEnd = false
		}
		end = i
	}
	refuseExtraBadges(lines[from:end], from, relPath, findings)
}

// refuseExtraBadges appends a badge-block finding for every remaining line that still contains badges
// and asks that they move to a Status, Support or Governance section near the end.
func refuseExtraBadges(lines []presentationLine, offset int, relPath string, findings *[]Finding) {
	for i, line := range lines {
		if len(line.badges) > 0 {
			*findings = append(*findings, Finding{
				File:    relPath,
				Line:    offset + i + 1,
				RuleID:  RuleIDBadgeBlock,
				Message: "move additional badges to a Status, Support or Governance section near the end",
			})
		}
	}
}
