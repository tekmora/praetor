// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package readmepresentation

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	imgHeightAttrRe    = regexp.MustCompile(`(?i)(?:^|[\s"'/])height\s*=\s*["']?([0-9]+)(?:px)?["']?`)
	imgHeightStyleRe   = regexp.MustCompile(`(?i)(?:^|[\s"';])height\s*:\s*([0-9]+)px`)
	heroWidthPercentRe = regexp.MustCompile(`(?i)(?:width\s*=\s*["']100%["']|width\s*:\s*100%)`)
	htmlCommentRe      = regexp.MustCompile(`<!--\s*(.*?)\s*-->`)
	openImageRe        = regexp.MustCompile(`(?i)<img\b[^>]*$`)
)

func headerTagDelta(s string) int {
	lower := strings.ToLower(stripInlineComments(s))
	opens := strings.Count(lower, "<div") + strings.Count(lower, "<header")
	closes := strings.Count(lower, "</div>") + strings.Count(lower, "</header>")
	return opens - closes
}

// A centred wrapper may extend past the badges. Stop at its closing tag
// or the first body heading so body figures still get README-04 checks.
func wrappedHeaderEnd(lines []presentationLine, start, limit int) int {
	depth := 0
	for i := start; i < limit && i < MaxLines; i++ {
		depth += headerTagDelta(lines[i].raw)
		if depth <= 0 {
			return i
		}
	}
	return limit - 1
}

// collectImgLine returns a possibly joined HTML image tag starting at start by appending following
// lines until a closing angle bracket, the header end, or sixteen extra lines.
func collectImgLine(lines []string, start, headerEnd int) (string, int) {
	line := lines[start]
	if len(line) > 4096 || !openImageRe.MatchString(line) {
		return line, start
	}
	var b strings.Builder
	b.WriteString(line)
	end := min(headerEnd, min(len(lines)-1, start+16))
	j := start
	for j < end {
		j++
		b.WriteByte(' ')
		b.WriteString(lines[j])
		before, _, closed := strings.Cut(lines[j], ">")
		if strings.Contains(before, "<") {
			return line, start
		}
		if closed {
			return b.String(), j
		}
	}
	return line, start
}

// checkHeroBanner reports a finding when an HTML image in the header range declares a height above
// HeroMaxHeight.
func checkHeroBanner(lines []presentationLine, headerStart, headerEnd int, relPath string, findings *[]Finding) {
	if headerStart < 0 {
		return
	}
	for i := headerStart; i <= headerEnd && i < len(lines); i++ {
		startLine := i + 1
		line := lines[i].raw
		if !strings.Contains(strings.ToLower(line), "<img") {
			continue
		}
		if h, ok := parseHeroHeight(line); ok && h > HeroMaxHeight {
			*findings = append(*findings, Finding{
				File:    relPath,
				Line:    startLine,
				RuleID:  RuleIDHero,
				Message: fmt.Sprintf("hero banner height %d exceeds maximum height %d", h, HeroMaxHeight),
			})
		}
		if heroWidthPercentRe.MatchString(line) {
			*findings = append(*findings, Finding{
				File:    relPath,
				Line:    startLine,
				RuleID:  RuleIDHero,
				Message: `hero banner width="100%" is not permitted`,
			})
		}
	}
}

func maxRegexInt(matches [][]string) (int, bool) {
	best, found := 0, false
	for i := 0; i < len(matches) && i < 16; i++ {
		if len(matches[i]) > 1 {
			if val, err := strconv.Atoi(matches[i][1]); err == nil && (!found || val > best) {
				best, found = val, true
			}
		}
	}
	return best, found
}

func parseHeroHeight(line string) (int, bool) {
	if len(line) > 4096 {
		line = line[:4096]
	}
	best, found := maxRegexInt(imgHeightAttrRe.FindAllStringSubmatch(line, 16))
	if m := imgHeightStyleRe.FindStringSubmatch(line); len(m) > 1 {
		if styleBest, ok := maxRegexInt(imgHeightStyleRe.FindAllStringSubmatch(line, 16)); ok && (!found || styleBest > best) {
			best, found = styleBest, true
		}
	}
	return best, found
}

func advanceCommentState(trimmed string, inComment *bool) bool {
	if *inComment {
		if strings.Contains(trimmed, "-->") {
			*inComment = false
		}
		return true
	}
	if strings.HasPrefix(trimmed, "<!--") && !strings.Contains(trimmed, "-->") {
		*inComment = true
		return true
	}
	return false
}

// checkBadgeGroupsOrder reports a badge-block finding when a later badge group comment has a rank
// that is not greater than the previous group rank.
func checkBadgeGroupsOrder(lines []presentationLine, blockStart, blockEnd int, relPath string, findings *[]Finding) {
	lastRank := 0
	for i := blockStart; i <= blockEnd && i < len(lines); i++ {
		rank := lines[i].group
		if rank == 0 {
			continue
		}
		if rank <= lastRank {
			*findings = append(*findings, Finding{
				File:    relPath,
				Line:    i + 1,
				RuleID:  RuleIDBadgeBlock,
				Message: fmt.Sprintf("badge group comment out of order (group %d appears after group %d)", rank, lastRank),
			})
		} else {
			lastRank = rank
		}
	}
}

func parseBadgeGroup(line string) (int, bool) {
	matches := htmlCommentRe.FindStringSubmatch(line)
	if len(matches) < 2 {
		return 0, false
	}
	text := strings.TrimSpace(matches[1])
	if text == "" || strings.HasPrefix(strings.ToLower(text), "readme-standard") {
		return 0, false
	}
	return matchBadgeGroupRank(text)
}

type badgeGroupPrefix struct {
	prefix string
	rank   int
}

var badgeGroupPrefixes = [...]badgeGroupPrefix{
	{"release", 1}, {"version", 1},
	{"ci", 2}, {"build", 2}, {"checks", 2},
	{"security", 3}, {"scorecard", 3},
	{"standards", 4},
	{"license", 5}, {"licence", 5},
	{"support", 6},
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

func matchNamedBadgeGroup(lower string) (int, bool) {
	for _, bg := range badgeGroupPrefixes {
		if strings.HasPrefix(lower, bg.prefix) && (len(lower) == len(bg.prefix) || !isWordByte(lower[len(bg.prefix)])) {
			return bg.rank, true
		}
	}
	return 0, false
}

func matchBadgeGroupRank(text string) (int, bool) {
	if len(text) > 0 && text[0] >= '1' && text[0] <= '6' {
		if len(text) == 1 || text[1] < '0' || text[1] > '9' {
			return int(text[0] - '0'), true
		}
		return 0, false
	}
	return matchNamedBadgeGroup(strings.ToLower(text))
}
