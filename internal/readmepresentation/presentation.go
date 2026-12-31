// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package readmepresentation

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/cordanaLLM/praetor/internal/readmegovernance"
	"github.com/cordanaLLM/praetor/internal/util"
)

// CheckFile inspects the repository file at relPath (defaulting to README.md) against rules README-01..README-05.
func CheckFile(ctx context.Context, rootDir, relPath string) ([]Finding, error) {
	findings, _, err := CheckFileWithInfo(ctx, rootDir, relPath)
	return findings, err
}

// CheckFileWithInfo inspects relPath and returns both counted findings and informational lines.
func CheckFileWithInfo(ctx context.Context, rootDir, relPath string) ([]Finding, []Finding, error) {
	if ctx == nil {
		return nil, nil, errors.New("context required")
	}
	if relPath == "" {
		relPath = FileName
	}
	data, err := util.ReadConfinedLimited(rootDir, relPath, MaxFileBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return []Finding{{
			File:    relPath,
			Line:    1,
			RuleID:  RuleIDAbsent,
			Message: fmt.Sprintf("%s is absent", relPath),
		}}, nil, nil
	}
	if err != nil {
		return []Finding{{
			File:    relPath,
			Line:    1,
			RuleID:  RuleIDAbsent,
			Message: describeReadFailure(relPath, err),
		}}, nil, nil
	}
	return CheckContentWithInfo(rootDir, relPath, string(data))
}

func describeReadFailure(relPath string, err error) string {
	switch {
	case errors.Is(err, util.ErrPathEscapesRoot):
		return fmt.Sprintf("%s escapes repository root", relPath)
	case errors.Is(err, util.ErrAbsoluteRelPath):
		return fmt.Sprintf("%s must be a relative path", relPath)
	case errors.Is(err, util.ErrNotRegularFile):
		return fmt.Sprintf("%s is not a regular file", relPath)
	case errors.Is(err, util.ErrFileTooLarge):
		return fmt.Sprintf("%s exceeds maximum size (%d bytes)", relPath, MaxFileBytes)
	case errors.Is(err, fs.ErrPermission):
		return fmt.Sprintf("%s cannot be read (permission denied)", relPath)
	default:
		return fmt.Sprintf("%s cannot be read", relPath)
	}
}

// CheckContent evaluates the presentation rules over the provided document content.
func CheckContent(rootDir, relPath, content string) ([]Finding, error) {
	findings, _, err := CheckContentWithInfo(rootDir, relPath, content)
	return findings, err
}

// CheckContentWithInfo evaluates the presentation rules and returns counted findings and informational lines.
func CheckContentWithInfo(rootDir, relPath, content string) ([]Finding, []Finding, error) {
	content = strings.TrimPrefix(content, "\xef\xbb\xbf")
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	lines := strings.Split(normalized, "\n")
	if len(lines) > MaxLines {
		return []Finding{{
			File:    relPath,
			Line:    1,
			RuleID:  RuleIDSections,
			Message: fmt.Sprintf("document exceeds %d lines", MaxLines),
		}}, nil, nil
	}
	var findings []Finding
	var infos []Finding
	source := util.ParseReadme(lines)
	headerLimit := checkFirstScreenLayout(source, relPath, &findings)
	scanBodyLines(rootDir, relPath, source, headerLimit, &findings, &infos)
	return findings, infos, nil
}

type bodyScanContext struct {
	rootDir              string
	relPath              string
	headerLimit          int
	findings             *[]Finding
	infos                *[]Finding
	inComment            bool
	secState             *sectionState
	mermaidWait          bool
	mermaidLine          int
	inMermaidFrontmatter bool
	mermaidFrontmatter   strings.Builder
}

// checkFence inspects only the content Goldmark assigned to this opening line.
func (c *bodyScanContext) checkFence(lines []util.ReadmeLine, idx int) {
	fence := lines[idx].Fence
	if fence.Language == "mermaid" {
		c.mermaidWait = true
		c.mermaidLine = idx + 1
		for i := idx + 1; i <= idx+fence.Lines && i < len(lines) && c.mermaidWait; i++ {
			c.checkFenceInside(stripBlockquote(lines[i].Text), i)
		}
	}
	if !fence.Closed && !c.mermaidWait {
		*c.findings = append(*c.findings, Finding{
			File:    c.relPath,
			Line:    idx + 1,
			RuleID:  RuleIDDiagrams,
			Message: "unterminated code fence",
		})
	}
	c.finishFence()
}

func (c *bodyScanContext) checkFenceInside(line string, idx int) {
	if !c.mermaidWait {
		return
	}
	trimmed := strings.TrimSpace(line)
	if c.consumeMermaidPreamble(trimmed, idx) {
		return
	}
	checkMermaidBlock(trimmed, idx+1, c.relPath, c.findings)
	c.mermaidWait = false
}

func (c *bodyScanContext) consumeMermaidPreamble(trimmed string, idx int) bool {
	if !c.inMermaidFrontmatter {
		if trimmed == "" {
			return true
		}
		if trimmed == "---" {
			c.inMermaidFrontmatter = true
			c.mermaidLine = idx + 1
			return true
		}
		return false
	}
	if trimmed != "---" {
		if c.mermaidFrontmatter.Len() < 4096 {
			c.mermaidFrontmatter.WriteString(trimmed)
			c.mermaidFrontmatter.WriteByte(' ')
		}
		return true
	}
	c.inMermaidFrontmatter = false
	checkMermaidBlock("%%{init: "+c.mermaidFrontmatter.String()+"}%%", c.mermaidLine, c.relPath, c.findings)
	c.mermaidWait = false
	return true
}

func (c *bodyScanContext) finishFence() {
	if c.mermaidWait {
		checkMermaidBlock("", c.mermaidLine, c.relPath, c.findings)
		c.mermaidWait = false
	}
	c.inMermaidFrontmatter = false
	c.mermaidFrontmatter.Reset()
}

// step checks visible spans for governance, headings and figures.
func (c *bodyScanContext) step(line util.ReadmeLine, idx int) {
	unquoted := stripBlockquote(line.VisibleText())
	trimmed := strings.TrimSpace(unquoted)
	if advanceCommentState(trimmed, &c.inComment) || trimmed == "" {
		return
	}
	if strings.Contains(trimmed, readmegovernance.Start) {
		c.secState.governanceSeen = true
	}
	if idx <= c.headerLimit {
		return
	}
	clean := stripInlineComments(unquoted)
	checkSvgBelowHeader(c.rootDir, stripInlineCode(clean), c.relPath, idx+1, c.findings)
	if line.Heading != 2 {
		return
	}
	if !line.Code && line.Original != line.Text {
		original := line.Original[len(line.Text)-len(unquoted):]
		clean = removeInlineComments(unquoted, original)
	}
	checkSectionHeading(clean, idx+1, c.relPath, c.secState, c.findings, c.infos)
}

// scanBodyLines shares source positions and literal ranges with the header checks.
func scanBodyLines(rootDir, relPath string, lines []util.ReadmeLine, headerLimit int, findings, infos *[]Finding) {
	ctx := &bodyScanContext{
		rootDir:     rootDir,
		relPath:     relPath,
		headerLimit: headerLimit,
		findings:    findings,
		infos:       infos,
		secState:    newSectionState(),
	}
	for i, line := range lines {
		if line.Fence != nil {
			ctx.checkFence(lines, i)
		} else {
			ctx.step(line, i)
		}
	}
}
