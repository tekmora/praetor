// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package readmepresentation

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

type firstScreenCase struct {
	name, doc, rule string
	line            int
}

// TestPresentationFirstScreen checks first-screen README presentation cases against expected rule
// identifiers and line numbers.
func TestPresentationFirstScreen(t *testing.T) {
	const (
		intro   = "# Widgets\nWidgets builds tools.\n"
		version = "[![Version](https://img.shields.io/badge/v-1-blue?style=for-the-badge)](releases)"
		checks  = `<a href="ci"><img alt="Build" src="ci.svg?x=1&amp;style=for-the-badge"></a>`
		licence = `<img src='l.svg?style=for-the-badge' alt='License'>`
		extra   = "![Security](https://img.shields.io/badge/security-ok-blue?style=for-the-badge)"
		badges  = version + " " + checks + " " + licence
		body    = intro + badges + "\n## Usage\nRun it.\n"
	)
	for _, tc := range []firstScreenCase{
		{"unreleased badge", intro + strings.Replace(badges, "v-1-blue", "v-1_(unreleased)-blue", 1), "", 0},
		{"unterminated badge", intro + strings.Replace(badges, "v-1-blue", "v-1_(unreleased-blue", 1), RuleIDBadgeBlock, 3},
		{"three on one line", intro + badges, "", 0},
		{"reference image", intro + "[![Version][v]][home]" + checks + licence + "\n[v]: v?style=for-the-badge\n[home]: /", "", 0},
		{"split definition", intro + "![Version][v]\n\n[v]:\n  v?style=for-the-badge\n\n" + checks + licence, "", 0},
		{"shortcut image", intro + "[![Version]](home)" + checks + licence + "\n\n[version]: v?style=for-the-badge", "", 0},
		{"old Go badge", intro + "![Go Version](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=for-the-badge)" + checks + licence, RuleIDBadgeBlock, 3},
		{"relabeled Go badge", intro + "[![Version: Go 1.27+](https://img.shields.io/badge/Go-1.27%2B-00ADD8?style=for-the-badge&logo=go)](https://go.dev)" + checks + licence, RuleIDBadgeBlock, 3},
		{"release link around language", intro + "[![Release](https://img.shields.io/badge/Python-3.14-blue?style=for-the-badge)](releases)" + checks + licence, RuleIDBadgeBlock, 3},
		{"project release", intro + "[![Release](https://img.shields.io/github/v/release/acme/widgets?style=for-the-badge)](releases)" + checks + licence, "", 0},
		{"linked html", intro + version + checks + "<a href=\"/LICENSE\">" + licence + "</a>", "", 0},
		{"wrapped licence", intro + version + checks + "\n<a href=\"/LICENSE\">\n" + licence + "\n</a>", "", 0},
		{"banner below title", "# Tools\n<img src='banner.png' height='120'>\nBuild tools.\n" + badges, "", 0},
		{"linked banner", "[![Banner](header.png)](home)\n" + intro + badges, "", 0},
		{"html", "<header>\n<h1>Tools</h1>\n<p>Build tools.</p>\n<p>" + badges + "</p>\n</header>", "", 0},
		{"soft wrap", "# Tools\nBuild tools\nfor everyone.\n" + badges, "", 0},
		{"multiline img", intro + strings.Replace(badges, "<img alt", "<img\n alt", 1), "", 0},
		{"fenced header", "~~~md\n# Sample\n" + extra + "\n~~~\n" + intro + badges, "", 0},
		{"comments", intro + "<!-- " + extra + " -->" + badges + "<!--\n" + extra + "\n-->", "", 0},
		{"fourth inline", intro + badges + extra, RuleIDBadgeBlock, 3},
		{"fourth next line", intro + badges + "\n" + extra, RuleIDBadgeBlock, 4},
		{"missing licence", intro + version + checks, RuleIDBadgeBlock, 3},
		{"wrong type", intro + version + extra + licence, RuleIDBadgeBlock, 3},
		{"misleading link", intro + version + "[" + extra + "](checks)" + licence, RuleIDBadgeBlock, 3},
		{"commented third", intro + version + checks + "<!-- " + licence + " -->", RuleIDBadgeBlock, 3},
		{"fenced definition", intro + version + checks + "![Licence][l]\n~~~\n[l]: l?style=for-the-badge\n~~~", RuleIDBadgeBlock, 3},
		{"duplicate", intro + version + version + licence, RuleIDBadgeBlock, 3},
		{"swapped", intro + checks + version + licence, RuleIDBadgeBlock, 3},
		{"wrong style", intro + strings.Replace(badges, "for-the-badge", "flat", 1), RuleIDBadgeBlock, 3},
		{"style in fragment", intro + strings.Replace(badges, "?style", "#?style", 1), RuleIDBadgeBlock, 3},
		{"link target only", intro + version + checks + "[Licence](x?style=for-the-badge)", RuleIDBadgeBlock, 3},
		{"fenced third", intro + version + checks + "\n~~~\n" + licence + "\n~~~", RuleIDBadgeBlock, 3},
		{"split block", intro + version + "\nMore text.\n" + checks + licence, RuleIDBadgeBlock, 3},
		{"body figure before extra", intro + badges + "\n![Wide](docs/assets/wide-figure.svg)\n" + extra, RuleIDDiagrams, 4},
		{"no title", "Widgets builds tools.\n" + badges, RuleIDTagline, 1},
		{"banner alone", "![Widgets](banner.png)\nBuild tools.\n" + badges, RuleIDTagline, 1},
		{"no prose", "# Widgets\n" + badges, RuleIDTagline, 2},
		{"hidden prose", "# Widgets\n<!-- Build tools. -->\n" + badges, RuleIDTagline, 3},
		{"prose after", "# Widgets\n" + badges + "\nBuild tools.", RuleIDTagline, 2},
		{"old header", "# Widgets\n" + badges + "\n**Build tools.**", RuleIDTagline, 2},
		{"formatted", "# Widgets\n<strong>Build tools.</strong>\n" + badges, RuleIDTagline, 2},
		{"two sentences", "# Widgets\nBuild tools. Ship them.\n" + badges, RuleIDTagline, 2},
		{"fragment", "# Widgets\nTool builder\n" + badges, RuleIDTagline, 2},
	} {
		t.Run(tc.name, func(t *testing.T) { checkFirstScreen(t, tc.doc, tc.rule, tc.line) })
	}
	checkFooterBadges(t, body, extra)
}

// TestTaglineParagraph allows a soft wrap only within one opening paragraph.
func TestTaglineParagraph(t *testing.T) {
	const sentence = "Widgets builds small tools."
	for _, split := range []string{
		"Widgets builds\n\n### small tools.",
		"Widgets builds\n### small tools.",
		"Widgets builds\n\nsmall tools.",
		"Widgets builds\n\n> small tools.",
		"Widgets builds\n\n---\n\nsmall tools.",
		"Widgets builds\nsmall tools.\n===",
		"<p>Widgets builds</p>\n<p>small tools.</p>",
		"<p>Widgets builds</p><p>small tools.</p>",
	} {
		checkFirstScreen(t, strings.Replace(testsupport.ReadmeHeader, sentence, split, 1), RuleIDTagline, 3)
	}
	paragraphs := "<p>\nWidgets builds\n</p>\n<p>\nsmall tools.\n</p>"
	checkFirstScreen(t, strings.Replace(testsupport.ReadmeHeader, sentence, paragraphs, 1), RuleIDTagline, 4)
	for _, wrapped := range []string{"Widgets builds\nsmall tools.", "Widgets builds\n#1 tools.", "<p>Widgets builds\nsmall tools.</p>"} {
		checkFirstScreen(t, strings.Replace(testsupport.ReadmeHeader, sentence, wrapped, 1), "", 0)
	}
}

// TestTaglineListItems distinguishes list markers from punctuation in prose.
func TestTaglineListItems(t *testing.T) {
	const sentence = "Widgets builds small tools."
	for _, marker := range []string{"+ ", "+\t", "   - ", "* ", "1) ", "42) ", "Widgets builds\n+ "} {
		doc := strings.Replace(testsupport.ReadmeHeader, sentence, marker+sentence, 1)
		checkFirstScreen(t, doc, RuleIDTagline, 3)
	}
	for _, prose := range []string{"+Widgets builds small tools.", "C++ builds tools.", "Widgets builds\n2) small tools."} {
		checkFirstScreen(t, strings.Replace(testsupport.ReadmeHeader, sentence, prose, 1), "", 0)
	}
}

// TestTaglineHTMLLinks distinguishes linked prose from layout and image links.
func TestTaglineHTMLLinks(t *testing.T) {
	const sentence = "Widgets builds small tools."
	for _, linked := range []string{
		`<a href="docs/">` + sentence + "</a>",
		`Widgets builds <a href="docs/">small tools</a>.`,
		`<p><A href="docs/">` + sentence + "</A></p>",
		"<a href=\"docs/\">\n" + sentence + "\n</a>",
	} {
		checkFirstScreen(t, strings.Replace(testsupport.ReadmeHeader, sentence, linked, 1), RuleIDTagline, 3)
	}
	for _, plain := range []string{
		"<p>" + sentence + "</p>",
		`<a href="docs/"><img src="banner.png"></a>` + "\n" + sentence,
	} {
		checkFirstScreen(t, strings.Replace(testsupport.ReadmeHeader, sentence, plain, 1), "", 0)
	}
}

// TestMultilineBadgeLinks keeps the enclosing link separate from visible prose.
func TestMultilineBadgeLinks(t *testing.T) {
	for _, target := range []string{"(\n  releases)", "(releases\n  \"Release notes\")", "(\n  releases\n)"} {
		doc := strings.Replace(testsupport.ReadmeHeader, "(releases)", target, 1)
		checkFirstScreen(t, doc, "", 0)
		checkFirstScreen(t, strings.Replace(doc, target, target+" notes", 1), RuleIDBadgeBlock, 5)
	}
	for _, suffix := range []string{"](\n  releases", " notes](\n  releases)"} {
		doc := strings.Replace(testsupport.ReadmeHeader, "](releases)", suffix, 1)
		checkFirstScreen(t, doc, RuleIDBadgeBlock, 5)
	}
}

// TestHeadingCodeIdentity compares literal punctuation while ignoring real comments.
func TestHeadingCodeIdentity(t *testing.T) {
	const first = testsupport.ReadmeHeader + "## `a < b`\n"
	checkFirstScreen(t, first+"## `a > b`\n", "", 0)
	checkFirstScreen(t, first+"## `a < b` <!-- note -->\n", RuleIDSections, strings.Count(first, "\n")+1)
	checkFirstScreen(t, testsupport.ReadmeHeader+"## `<!-- one -->`\n## `<!-- two -->`\n", "", 0)
}

// TestTopBadgeLinkParentheses checks links around Markdown and HTML images
// and keeps incomplete destinations and trailing text visible.
func TestTopBadgeLinkParentheses(t *testing.T) {
	html := strings.Split(testsupport.ReadmeHeader, "\n")
	html[4] = `[<img alt="Release" src="v.png?style=for-the-badge">](releases)`
	htmlHeader := strings.Join(html, "\n")
	checkFirstScreen(t, strings.Replace(htmlHeader, "<img alt", "<img\n    alt", 1), "", 0)
	multiline := strings.Replace(htmlHeader, "(releases)", "(\n  releases)", 1)
	checkFirstScreen(t, strings.Replace(multiline, "<img alt", "<IMG\n    alt", 1), "", 0)
	checkFirstScreen(t, strings.Replace(multiline, ">]", "> notes]", 1), RuleIDBadgeBlock, 5)
	for _, tc := range []struct {
		target, rule string
		line         int
	}{
		{"(releases)", "", 0},
		{"(\n  releases)", "", 0},
		{"(releases\n  \"Release notes\")", "", 0},
		{"(\n  releases", RuleIDBadgeBlock, 5},
		{"(\n  releases) notes", RuleIDBadgeBlock, 5},
		{"(docs/Releases_(stable).md)", "", 0},
		{"(docs/Releases_(stable).md", RuleIDBadgeBlock, 5},
		{"(docs/Releases_(stable).md) notes", RuleIDBadgeBlock, 5},
	} {
		for _, header := range []string{testsupport.ReadmeHeader, htmlHeader} {
			doc := strings.Replace(header, "(releases)", tc.target, 1)
			checkFirstScreen(t, doc, tc.rule, tc.line)
		}
	}
}

// TestTopBadgeSubjectsAndContinuity rejects misleading labels and code between badges.
func TestTopBadgeSubjectsAndContinuity(t *testing.T) {
	const header = testsupport.ReadmeHeader
	checkFirstScreen(t, strings.Replace(header, "checks-passing-green", "Go-1.27-blue", 1), RuleIDBadgeBlock, 6)
	checkFirstScreen(t, strings.Replace(header, "licence-MIT-blue", "Go-1.27-blue", 1), RuleIDBadgeBlock, 7)
	for _, code := range []string{"~~~sh\necho hello\n~~~", "\n    echo hello\n", "\n\techo hello\n", "\n>     echo hello\n"} {
		split := strings.Replace(header, "![Checks]", code+"\n![Checks]", 1)
		checkFirstScreen(t, split, RuleIDBadgeBlock, 5)
	}
	checkFirstScreen(t, strings.Replace(header, "![Checks]", "    \n\t\n![Checks]", 1), "", 0)
}

// TestBadgePreformattedRanges counts images outside each literal span on its source line.
func TestBadgePreformattedRanges(t *testing.T) {
	const prefix = testsupport.ReadmeHeader + "## Usage\n\n"
	const badge = `<img src="security.svg?style=for-the-badge">`
	for _, example := range []string{
		"<pre>demo</pre>",
		"<PRE title='a > b'>\n" + badge + "\n</PRE>",
		"<div><pre>\n\n" + badge + "\n</pre></div>",
		"<pre><!-- </pre> -->" + badge + "</pre>",
		"<pre>demo</pre><pre>" + badge + "</pre>",
		"Example <pre>" + badge + "</pre>",
	} {
		checkFirstScreen(t, prefix+example, "", 0)
		checkFirstScreen(t, prefix+example+badge, RuleIDBadgeBlock, strings.Count(prefix+example, "\n")+1)
	}
	checkFirstScreen(t, prefix+"<div>"+badge+"<pre>demo</pre></div>", RuleIDBadgeBlock, strings.Count(prefix, "\n")+1)
}

// TestBodySVGPreformattedRanges checks both sides of a literal span on the same line.
func TestBodySVGPreformattedRanges(t *testing.T) {
	const prefix = testsupport.ReadmeHeader + "## Usage\n\n"
	const wide = "![Wide](docs/assets/wide-figure.svg)"
	line := strings.Count(prefix, "\n") + 1
	for _, body := range []string{wide + " <pre>demo</pre>", "<pre>demo</pre> " + wide} {
		got, err := CheckContent("testdata", FileName, prefix+body)
		if err != nil || len(got) != 1 || got[0].RuleID != RuleIDDiagrams || got[0].Line != line ||
			!strings.Contains(got[0].Message, "exceeds column limit") {
			t.Fatalf("expected wide SVG at line %d for %q, got %v, err=%v", line, body, got, err)
		}
	}
	checkFirstScreen(t, prefix+"Example <pre>"+wide+"</pre>", "", 0)
}

// TestBadgeAnchorRanges keeps prose visible even when the opener contains a quoted delimiter.
func TestBadgeAnchorRanges(t *testing.T) {
	const open = `<a href="ci" title="a > b">`
	const image = `<img alt="Checks" src="ci.svg?style=for-the-badge">`
	lines := strings.Split(testsupport.ReadmeHeader, "\n")
	for _, linked := range []string{
		open + image + "</a>",
		open + "\n" + image + "\n</a>",
		"<A title='π > β'\n href='ci'>" + image + "</A>",
	} {
		lines[5] = linked
		checkFirstScreen(t, strings.Join(lines, "\n"), "", 0)
	}
	for _, linked := range []string{open + image + " notes</a>", open + image, open + image + "</a> notes"} {
		lines[5] = linked
		checkFirstScreen(t, strings.Join(lines, "\n"), RuleIDBadgeBlock, 6)
	}
}

// TestLinkedHTMLBadgeAttributes checks both HTML anchors and Markdown image links.
func TestLinkedHTMLBadgeAttributes(t *testing.T) {
	const prefix = testsupport.ReadmeHeader + "## Usage\n\n"
	for _, image := range []string{
		`<a href="report"><img alt="Security" title="Previous src=old.png" src="security.png?style=for-the-badge"></a>`,
		`<a href="report"><IMG title="a > b" SRC='s.png?x=1&amp;style=for-the-badge' /></a>`,
		"<a href='report'><img title='a > b'\n src='s.png?style=for-the-badge'></a>",
		`[<img title="Previous src=old.png" src="s.png?style=for-the-badge">](report)`,
	} {
		checkFirstScreen(t, prefix+image, RuleIDBadgeBlock, strings.Count(prefix, "\n")+1)
	}
	checkFirstScreen(t, prefix+`<a href="report"><img title=" src=s?style=for-the-badge" src="figure.png"></a>`, "", 0)
	checkFirstScreen(t, prefix+`<img src="figure.png?x=1&amp;amp;style=for-the-badge">`, "", 0)
	checkFirstScreen(t, prefix+"<img\n<img src='s?style=for-the-badge'>", RuleIDBadgeBlock, strings.Count(prefix, "\n")+2)
	header := strings.Split(testsupport.ReadmeHeader, "\n")
	header[4] = `[<img title=" alt=Security" alt="Release" src="v.png?style=for-the-badge">](releases)`
	checkFirstScreen(t, strings.Join(header, "\n"), "", 0)
}

// TestBadgeInlineCode keeps visible code beside real badges while ignoring images inside spans.
func TestBadgeInlineCode(t *testing.T) {
	const header = testsupport.ReadmeHeader
	const example = "![Security](icon.png?style=for-the-badge)"
	for _, text := range []string{"install", "`install`", "``run `it` now``", "`" + example + "`"} {
		doc := strings.Replace(header, "(releases)", "(releases) "+text, 1)
		checkFirstScreen(t, doc, RuleIDBadgeBlock, 5)
	}
	const prefix = header + "## Usage\n\n"
	for _, literal := range []string{"`" + example + "`", "``" + example + " ` sample``", "`<img src='s?style=for-the-badge'>`"} {
		checkFirstScreen(t, prefix+literal, "", 0)
		checkFirstScreen(t, prefix+literal+example, RuleIDBadgeBlock, strings.Count(prefix, "\n")+1)
	}
}

// TestPresentationFenceIndentation checks that the header and body scans agree on literal runs.
func TestPresentationFenceIndentation(t *testing.T) {
	const prefix = testsupport.ReadmeHeader + "## Usage\n\n"
	const extra = "![Security](s?style=for-the-badge)\n"
	for _, indent := range []string{"    ", "\t", "  \t"} {
		checkFirstScreen(t, prefix+indent+"~~~\n", "", 0)
		checkFirstScreen(t, prefix+indent+"~~~\n"+extra, RuleIDBadgeBlock, strings.Count(prefix, "\n")+2)
		checkFirstScreen(t, prefix+"   ~~~\n"+indent+"~~~\n"+extra+"   ~~~\n", "", 0)
	}
}

// TestMultilineInlineBadges reports the image opener, including inside a link or list.
func TestMultilineInlineBadges(t *testing.T) {
	const prefix = testsupport.ReadmeHeader + "## Usage\n\n"
	const dest = "https://img.shields.io/badge/security-ok-blue?style=for-the-badge"
	const image = "![Security](\n  " + dest + ")"
	line := strings.Count(prefix, "\n") + 1
	for _, sample := range []string{image, "[" + image + "](report)", "![Security](\n    <" + dest + ">\n  \"report\")"} {
		checkFirstScreen(t, prefix+sample, RuleIDBadgeBlock, line)
	}
	checkFirstScreen(t, prefix+"- Example\n\n    "+image, RuleIDBadgeBlock, line+2)
	checkFirstScreen(t, prefix+"Use `literal\ncode` "+image+" `after`", RuleIDBadgeBlock, line+1)
	for _, sample := range []string{
		"    " + image, "- Example\n\n    ~~~md\n  " + image + "\n  ~~~",
		"- Outer\n  - Inner\n\n        ![Security](" + dest + ")",
		"<!--\n" + image + "\n-->", "Use `this\n" + image + "` here.",
		"[Security](\n  " + dest + ")", "![Security](\n\n" + dest + ")",
	} {
		checkFirstScreen(t, prefix+sample, "", 0)
	}
	checkFirstScreen(t, strings.Replace(testsupport.ReadmeHeader, "![Checks](", "![Checks](\n  ", 1), "", 0)
}

// TestStatusCodeAndComments distinguishes literal delimiters from real comments
// on either side of code spans and across line boundaries.
func TestStatusCodeAndComments(t *testing.T) {
	const prefix = testsupport.ReadmeHeader + "## Status\n"
	const status = prefix + "![Security](security.png?style=for-the-badge)\n\n"
	const usage = "\n\n## Usage\nRun it.\n"
	line := strings.Count(prefix, "\n") + 1
	checkFirstScreen(t, status+"## <!-- hidden --> `Usage`\n", RuleIDBadgeBlock, line)
	for _, sample := range []string{
		"Use `<!--` to start a comment.",
		"Use `the delimiter\n<!--` here.",
		"Use ``the ` delimiter\n<!--`` here.",
		"Use `the delimiter\n<!--` here. <!-- hidden -->",
		"Use ``a ` <!--`` and `-->`.",
		"`<!--`<!-- hidden -->`<!--`",
		"<!-- hidden\n-->`<!--`",
		"<!-- hidden ` -->`<!--`",
		"    <!--",
	} {
		checkFirstScreen(t, status+sample+usage, RuleIDBadgeBlock, line)
	}
	for _, sample := range []string{"`<!--`<!-- hidden", "`-->`<!-- hidden", "Use `literal <!-- hidden"} {
		checkFirstScreen(t, status+sample+usage+"-->\n", "", 0)
	}
}

// TestStatusParagraphContinuation distinguishes an indented soft wrap from a new section.
func TestStatusParagraphContinuation(t *testing.T) {
	const prefix = testsupport.ReadmeHeader + "## Usage\n\nExample output\n"
	const extra = "![Security](security.png?style=for-the-badge)"
	checkFirstScreen(t, prefix+"    ## Status\n"+extra, RuleIDBadgeBlock, strings.Count(prefix, "\n")+2)
	checkFirstScreen(t, prefix+"   ## Status\n"+extra, "", 0)
	checkFirstScreen(t, prefix+"    ## Status\n\n## Status\n"+extra, "", 0)
}

// TestStatusSectionBoundaries checks which headings end a Status section containing extra badges.
func TestStatusSectionBoundaries(t *testing.T) {
	const extra = "![Security](https://img.shields.io/badge/security-ok-blue?style=for-the-badge)"
	const prefix = testsupport.ReadmeHeader + "## Status\n"
	line := strings.Count(prefix, "\n") + 1
	checkFirstScreen(t, prefix+extra+"\n##\tUsage\nMore.\n", RuleIDBadgeBlock, line)
	checkFirstScreen(t, prefix+extra+"\n\nUsage\n-----\n\nRun it.\n", RuleIDBadgeBlock, line)
	checkFirstScreen(t, prefix+extra+"\n\nStandards\nand Governance\n--------------\n", "", 0)
	checkFirstScreen(t, testsupport.ReadmeHeader+"Status\n------\n\n"+extra+"\n", "", 0)
	checkFirstScreen(t, prefix+extra+"\n  ##\tUsage ###\nMore.\n", RuleIDBadgeBlock, line)
	checkFirstScreen(t, prefix+extra+"\n##\nMore.\n", RuleIDBadgeBlock, line)
	checkFirstScreen(t, prefix+extra+"\n##\tStatus\nMore.\n", RuleIDSections, line+1)
	checkFirstScreen(t, testsupport.ReadmeHeader+"##\tStatus\n"+extra+"\n##\tLicence\n", "", 0)
	for _, sample := range []string{"###\tUsage", "##Usage", "    ##\tUsage", "~~~\n##\tUsage\n~~~"} {
		checkFirstScreen(t, prefix+extra+"\n\n"+sample+"\n", "", 0)
	}
	for _, sample := range []string{
		"[Release](https://img.shields.io/github/v/release/acme/widgets?style=for-the-badge)",
		"![Release](diagram.png)", "[![Go Version](go.png)](https://go.dev)",
	} {
		checkFirstScreen(t, prefix+sample+"\n##\tUsage\nMore.\n", "", 0)
	}
}

// TestShortcutBadgePlacement checks the image's line and ignores literal examples and unused definitions.
func TestShortcutBadgePlacement(t *testing.T) {
	const prefix = testsupport.ReadmeHeader + "## Usage\n\n"
	const definition = "\n\n[Security]: https://img.shields.io/badge/security-ok-blue?style=for-the-badge\n"
	line := strings.Count(prefix, "\n") + 1
	for _, sample := range []string{"![Security]", "   ![security]", "[![Security]](report)", "![Security][]"} {
		checkFirstScreen(t, prefix+sample+definition, RuleIDBadgeBlock, line)
	}
	for _, sample := range []string{
		"[Security]", "![Security](icon.png)", "![Security][other]", "<!-- ![Security] -->",
		"`![Security]`", "~~~md\n![Security]\n~~~", "    ![Security]", "\t![Security]",
	} {
		checkFirstScreen(t, prefix+sample+definition, "", 0)
	}
	checkFirstScreen(t, prefix+"![Security]\n\n~~~md"+definition+"~~~\n", "", 0)
	checkFirstScreen(t, testsupport.ReadmeHeader+"## Status\n\n![Security]"+definition, "", 0)
}

// TestMultilineBadgeReferences resolves a single continuation and reports the image's source line.
func TestMultilineBadgeReferences(t *testing.T) {
	const prefix = testsupport.ReadmeHeader + "## Usage\n\n"
	const image = "![Security][sec]\n\n"
	const dest = "https://img.shields.io/badge/security-ok-blue?style=for-the-badge"
	line := strings.Count(prefix, "\n") + 1
	for _, def := range []string{
		"[sec]:\n  " + dest,
		"   [SEC]: \t\n   <" + dest + "> \"Security\"",
		"[sec]:\n" + dest + "\n[sec]: plain.png",
		"[sec]:\n\n[sec]: " + dest,
		"[sec]:\n<>\n[sec]: " + dest,
		"[other]:\n[sec]:\n  " + dest,
	} {
		checkFirstScreen(t, prefix+image+def, RuleIDBadgeBlock, line)
	}
	for _, def := range []string{
		"[sec]:", "[sec]:\n  \t", "[sec]:\n\n" + dest, "[sec]:\n  <>",
		"[sec]:\n  <" + dest, "[sec]:\n" + dest + ">", "[sec]:\n" + dest + " trailing text",
		"[sec]: <" + dest, "[sec]: plain.png\n[sec]:\n  " + dest,
		"    [sec]:\n  " + dest, "\t[sec]:\n  " + dest,
		"~~~\n[sec]:\n  " + dest + "\n~~~", "<!--\n[sec]:\n  " + dest + "\n-->",
	} {
		checkFirstScreen(t, prefix+image+def, "", 0)
	}
	checkFirstScreen(t, prefix+"[sec]:\n  "+dest, "", 0)
	checkFirstScreen(t, prefix+"[sec]:\n![Security]("+dest+")", RuleIDBadgeBlock, line+1)
}

// checkFooterBadges distinguishes closing sections from badges above substantive content.
func checkFooterBadges(t *testing.T, body, extra string) {
	t.Helper()
	for _, tc := range []struct {
		name, doc, rule string
		line            int
	}{
		{"standards footer", body + "## Standards & Governance\n" + extra, "", 0},
		{"standards before usage", body + "## Standards and governance\n" + extra + "\n## Usage\nMore.", RuleIDBadgeBlock, 7},
		{"extra badge past footer", body + "<!-- praetor:readme-governance:start -->\n<!-- praetor:readme-governance:end -->\n## Status\n" + extra, RuleIDBadgeBlock, 9},
		{"status before name and licence", body + "## Status\n" + extra + "\n## Name\nWidgets.\n## Licence\n", "", 0},
		{"status before namespaced API", body + "## Status\n" + extra + "\n## Name resolution\n", RuleIDBadgeBlock, 7},
		{"status before licence", body + "## Project status\n" + extra + "\n## Licence\n", "", 0},
		{"support", body + "## 💖 Support Widgets\n" + extra, "", 0},
		{"mid page", body + extra, RuleIDBadgeBlock, 6},
		{"early status", body + "## Status\n" + extra + "\n## Examples\n", RuleIDBadgeBlock, 7},
		{"end of status", body + "## Status\n## Licence\n" + extra, RuleIDBadgeBlock, 8},
		{"lower group order", body + "## Status\n<!-- 4 standards -->\n<!-- 3 security -->\n" + extra, RuleIDBadgeBlock, 8},
	} {
		t.Run(tc.name, func(t *testing.T) { checkFirstScreen(t, tc.doc, tc.rule, tc.line) })
	}
}

// checkFirstScreen runs CheckContent on a README document and fails unless findings are empty for a
// blank rule or a finding matches the expected rule and line.
func checkFirstScreen(t *testing.T, doc, rule string, line int) {
	t.Helper()
	got, err := CheckContent("testdata", FileName, doc)
	if err != nil {
		t.Fatal(err)
	}
	if rule == "" && len(got) == 0 {
		return
	}
	for _, f := range got {
		if f.RuleID == rule && f.Line == line {
			return
		}
	}
	t.Fatalf("want %q at line %d, got %v", rule, line, got)
}

func TestPresentation_Positive_ExemplarPasses(t *testing.T) {
	testDir := filepath.Join("testdata")
	exemplarPath := filepath.Join(testDir, "README-vmafx-2929.md")
	data, err := os.ReadFile(exemplarPath)
	if err != nil {
		t.Fatalf("failed to read exemplar: %v", err)
	}

	findings, err := CheckContent(testDir, "README.md", string(data))
	if err != nil {
		t.Fatalf("CheckContent error: %v", err)
	}
	if len(findings) > 0 {
		for _, f := range findings {
			t.Errorf("unexpected finding: %s", f.String())
		}
		t.Fatalf("exemplar had %d findings, expected 0", len(findings))
	}
}

func readTestExemplar(t *testing.T, testDir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(testDir, "README-vmafx-2929.md"))
	if err != nil {
		t.Fatalf("failed to read exemplar: %v", err)
	}
	return string(data)
}

func hasRuleID(findings []Finding, id string) bool {
	for _, f := range findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

type plantedCase struct {
	name       string
	mutate     func(string) string
	wantRuleID string
}

var plantedTestCases = []plantedCase{
	{
		name: "planted badge block mid-page",
		mutate: func(content string) string {
			return strings.Replace(content, "## 🚀 Get started",
				"## 🚀 Get started\n\n[![Bad](https://img.shields.io/badge/bad-midpage-red?style=for-the-badge)](https://example.com)\n", 1)
		},
		wantRuleID: RuleIDBadgeBlock,
	},
	{
		name: "wrong group order",
		mutate: func(content string) string {
			return strings.Replace(content, "<!-- 2 CI/build -->", "<!-- 1 release -->", 1)
		},
		wantRuleID: RuleIDBadgeBlock,
	},
	{
		name: "600 px hero",
		mutate: func(content string) string {
			return strings.Replace(content, `height="120"`, `height="600"`, 1)
		},
		wantRuleID: RuleIDHero,
	},
	{
		name: "width 100 percent hero",
		mutate: func(content string) string {
			return strings.Replace(content, `height="120"`, `height="120" width="100%"`, 1)
		},
		wantRuleID: RuleIDHero,
	},
	{
		name: "duplicate H2",
		mutate: func(content string) string {
			return strings.Replace(content, "## 🚀 Get started", "## 🚀 Get started\n\n## 🚀 Get started", 1)
		},
		wantRuleID: RuleIDSections,
	},
	{
		name: "unthemed mermaid",
		mutate: func(content string) string {
			return strings.Replace(content, "%%{init: {\"theme\": \"base\"", "%%{init: {\"theme\": \"default\"", 1)
		},
		wantRuleID: RuleIDDiagrams,
	},
	{
		name: "wide svg figure",
		mutate: func(content string) string {
			return strings.Replace(content, "## 🚀 Get started",
				"## 🚀 Get started\n\n![Wide](docs/assets/wide-figure.svg)\n", 1)
		},
		wantRuleID: RuleIDDiagrams,
	},
	{
		name: "sections out of order",
		mutate: func(content string) string {
			return strings.Replace(content, "## 🤝 Contribute",
				"## 🤝 Contribute\n\n## 🚀 Get started later", 1)
		},
		wantRuleID: RuleIDSections,
	},
	{
		name: "bold tagline",
		mutate: func(content string) string {
			return strings.Replace(content,
				"VMAFx measures video quality with GPU and SIMD acceleration.",
				"**VMAFx measures video quality.**", 1)
		},
		wantRuleID: RuleIDTagline,
	},
	{
		name: "no badge block",
		mutate: func(_ string) string {
			return "# widgets\n"
		},
		wantRuleID: RuleIDBadgeBlock,
	},
}

func TestPresentation_Negative_PlantedCasesRefused(t *testing.T) {
	testDir := filepath.Join("testdata")
	exemplar := readTestExemplar(t, testDir)

	for _, tc := range plantedTestCases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := tc.mutate(exemplar)
			findings, err := CheckContent(testDir, "README.md", mutated)
			if err != nil {
				t.Fatalf("CheckContent unexpected error: %v", err)
			}
			if !hasRuleID(findings, tc.wantRuleID) {
				t.Errorf("expected finding with RuleID %q, got: %v", tc.wantRuleID, findings)
			}
		})
	}
	t.Run("governance block not last section emits info line and zero counted findings", func(t *testing.T) {
		mutated := exemplar + "\n\n## Trailing Section After Governance\n\nContent here.\n\n## Second Trailing\n"
		findings, infos, err := CheckContentWithInfo(testDir, "README.md", mutated)
		if err != nil {
			t.Fatalf("CheckContentWithInfo unexpected error: %v", err)
		}
		if len(findings) != 0 {
			t.Errorf("expected 0 counted findings for governance block position, got: %v", findings)
		}
		if len(infos) != 1 || infos[0].RuleID != RuleIDSections {
			t.Errorf("expected 1 README-05 info line for governance block position, got: %v", infos)
		}
	})
}

func TestPresentation_Negative_AbsentReadme(t *testing.T) {
	tempDir := t.TempDir()
	findings, err := CheckFile(t.Context(), tempDir, "README.md")
	if err != nil {
		t.Fatalf("unexpected CheckFile error: %v", err)
	}
	if len(findings) != 1 || findings[0].RuleID != RuleIDAbsent {
		t.Fatalf("expected 1 finding with RuleID %q, got: %v", RuleIDAbsent, findings)
	}
}

func TestPresentation_Boundary_HeroHeightLimits(t *testing.T) {
	testDir := filepath.Join("testdata")
	exemplar := readTestExemplar(t, testDir)

	t.Run("height 120 passes", func(t *testing.T) {
		content := strings.Replace(exemplar, `height="120"`, `height="120"`, 1)
		findings, err := CheckContent(testDir, "README.md", content)
		if err != nil {
			t.Fatalf("CheckContent error: %v", err)
		}
		if hasRuleID(findings, RuleIDHero) {
			t.Fatalf("unexpected hero finding for height 120")
		}
	})

	t.Run("height 121 refused", func(t *testing.T) {
		content := strings.Replace(exemplar, `height="120"`, `height="121"`, 1)
		findings, err := CheckContent(testDir, "README.md", content)
		if err != nil {
			t.Fatalf("CheckContent error: %v", err)
		}
		if !hasRuleID(findings, RuleIDHero) {
			t.Fatalf("expected README-03 finding for height 121, got: %v", findings)
		}
	})
}

func TestPresentation_Boundary_SvgWidthLimits(t *testing.T) {
	testDir := filepath.Join("testdata")
	exemplar := readTestExemplar(t, testDir)

	t.Run("width 830 passes", func(t *testing.T) {
		content := strings.Replace(exemplar, "## 🚀 Get started",
			"## 🚀 Get started\n\n![Valid](docs/assets/valid-figure.svg)\n", 1)
		findings, err := CheckContent(testDir, "README.md", content)
		if err != nil {
			t.Fatalf("CheckContent error: %v", err)
		}
		if hasRuleID(findings, RuleIDDiagrams) {
			t.Fatalf("unexpected diagram finding for SVG width 830")
		}
	})

	t.Run("width 831 refused", func(t *testing.T) {
		tmp := t.TempDir()
		svg831 := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 831 200"><text>test</text></svg>`
		if err := os.WriteFile(filepath.Join(tmp, "b831.svg"), []byte(svg831), 0o600); err != nil {
			t.Fatal(err)
		}
		content := strings.Replace(exemplar, "## 🚀 Get started",
			"## 🚀 Get started\n\n![Boundary](b831.svg)\n", 1)
		findings, err := CheckContent(tmp, "README.md", content)
		if err != nil {
			t.Fatalf("CheckContent error: %v", err)
		}
		if !hasRuleID(findings, RuleIDDiagrams) {
			t.Fatalf("expected README-04 finding for SVG width 831, got: %v", findings)
		}
	})

	t.Run("width 1000 refused", func(t *testing.T) {
		content := strings.Replace(exemplar, "## 🚀 Get started",
			"## 🚀 Get started\n\n![Wide](docs/assets/wide-figure.svg)\n", 1)
		findings, err := CheckContent(testDir, "README.md", content)
		if err != nil {
			t.Fatalf("CheckContent error: %v", err)
		}
		if !hasRuleID(findings, RuleIDDiagrams) {
			t.Fatalf("expected README-04 finding for wide SVG, got: %v", findings)
		}
	})
}

// TestPresentation_Positive_EdgeCasesPass checks that presentation audit accepts badges inside fences
// and comments, headings inside comments and indented code, whole-word heading phrases, body images
// after an h1 header, nested wrappers, and mermaid blocks with blank lines or YAML front matter.
func TestPresentation_Positive_EdgeCasesPass(t *testing.T) {
	testDir := filepath.Join("testdata")
	exemplar := readTestExemplar(t, testDir)

	cases := map[string]string{
		"badge in code fence and comment": exemplar + "\n```md\n[![x](https://img.shields.io/badge/a-b-red?style=for-the-badge)](https://x)\n<!-- praetor:readme-governance:start -->\n```\n<!-- style=for-the-badge -->\n",
		"heading in multiline comment and indented code": strings.Replace(exemplar, "## 🚀 Get started",
			"<!--\n## Support\n-->\n\n    ## Support\n\n## 🚀 Get started", 1),
		"whole-word heading phrases": strings.Replace(exemplar, "## 🚀 Get started",
			"## 🚀 Get started\n\n## Supported platforms\n\n## Release notes\n\n## Standards compliance", 1),
		"h1 header ignores body img": testsupport.ReadmeHeader + "## 🚀 Get started\n\n<img src=\"a.png\" width=\"100%\" height=\"600\">\n",
		"nested div and p wrappers": "<div align=\"center\">\n<div><img src=\"a.png\" data-height=\"999\" height=\"120\"></div>\n" +
			"<!-- 2026 refresh -->\n<!-- circleci -->\n<p>\n" + testsupport.ReadmeHeader + "</p>\n</div>\n",
		"mermaid blank line and yaml frontmatter": exemplar + "\n```mermaid\n\n%%{init: {'theme': 'base', 'themeVariables': {'primaryColor': '#111'}}}%%\ngraph LR\nA-->B\n```\n```mermaid\n---\nconfig:\n  theme: base\n  themeVariables:\n    primaryColor: \"#111\"\n---\ngraph LR\nA-->B\n```\n",
		"svg with title and remote svg skipped": strings.Replace(exemplar, "## 🚀 Get started",
			"## 🚀 Get started\n\n![Valid](docs/assets/valid-figure.svg \"title\")\n![Remote](https://example.com/x.svg)\n![CDN](//cdn.example.com/x.svg)\n", 1),
		"crlf exemplar": strings.ReplaceAll(exemplar+strings.Repeat("\n", 2600), "\n", "\r\n"),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			findings, err := CheckContent(testDir, "README.md", content)
			if err != nil {
				t.Fatalf("CheckContent error: %v", err)
			}
			if len(findings) != 0 {
				t.Fatalf("expected 0 findings for %s, got: %v", name, findings)
			}
		})
	}
}

var plantedEdgeDefectCases = []plantedCase{
	{"multiline hero img", func(_ string) string {
		return "<div align=\"center\">\n<img\n  src=\"a.png\"\n  height=\"600\"\n>\n" + testsupport.ReadmeHeader + "</div>\n"
	}, RuleIDHero},
	{"second img on same line", func(_ string) string {
		return "<div align=\"center\">\n<img src=\"a.png\" height=\"80\"> <img src=\"b.png\" height=\"600\">\n" + testsupport.ReadmeHeader + "</div>\n"
	}, RuleIDHero},
	{"style height 121px", func(c string) string {
		return strings.Replace(c, `height="120"`, `style="height:121px"`, 1)
	}, RuleIDHero},
	{"named badge groups out of order", func(_ string) string {
		return strings.Replace(testsupport.ReadmeHeader, "[![Release]", "<!-- security -->\n<!-- release -->\n[![Release]", 1)
	}, RuleIDBadgeBlock},
	{"mermaid dark theme with database word", func(c string) string {
		return c + "\n```mermaid\n%%{init: {'theme': 'dark', 'themeVariables': {'note': 'database'}}}%%\ngraph LR\nA-->B\n```\n"
	}, RuleIDDiagrams},
	{"mermaid missing themeVariables", func(c string) string {
		return c + "\n```mermaid\n%%{init: {'theme': 'base'}}%%\ngraph LR\nA-->B\n```\n"
	}, RuleIDDiagrams},
	{"mermaid missing init directive with theme keywords", func(c string) string {
		return c + "\n```mermaid\ngraph LR %% 'theme': 'base' themeVariables\nA-->B\n```\n"
	}, RuleIDDiagrams},
	{"tilde mermaid fence", func(c string) string {
		return c + "\n~~~mermaid\ngraph LR\nA-->B\n~~~\n"
	}, RuleIDDiagrams},
	{"brace mermaid fence", func(c string) string {
		return c + "\n```{mermaid}\ngraph LR\nA-->B\n```\n"
	}, RuleIDDiagrams},
	{"blockquote mermaid fence", func(c string) string {
		return c + "\n> ```mermaid\n> graph LR\n> A-->B\n> ```\n"
	}, RuleIDDiagrams},
	{"unterminated mermaid fence", func(c string) string {
		return c + "\n```mermaid\ngraph LR\nA-->B\n"
	}, RuleIDDiagrams},
	{"html img wide svg", func(c string) string {
		return c + "\n<img src=\"docs/assets/wide-figure.svg\">\n"
	}, RuleIDDiagrams},
	{"unreadable svg link", func(c string) string {
		return c + "\n![Missing](docs/assets/missing.svg)\n"
	}, RuleIDDiagrams},
	{"parent traversal svg link", func(c string) string {
		return c + "\n![Escape](../outside.svg)\n"
	}, RuleIDDiagrams},
	{"late tagline cannot replace the opening sentence", func(_ string) string {
		return strings.Replace(testsupport.ReadmeHeader, "Widgets builds small tools.", "", 1) + strings.Repeat("\n", 55) + "**Too far**\n"
	}, RuleIDTagline},
}

func TestPresentation_Negative_PlantedEdgeDefectsRefused(t *testing.T) {
	testDir := filepath.Join("testdata")
	exemplar := readTestExemplar(t, testDir)
	for _, tc := range plantedEdgeDefectCases {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := CheckContent(testDir, "README.md", tc.mutate(exemplar))
			if err != nil {
				t.Fatalf("CheckContent error: %v", err)
			}
			if !hasRuleID(findings, tc.wantRuleID) {
				t.Fatalf("expected %s finding for %s, got: %v", tc.wantRuleID, tc.name, findings)
			}
		})
	}
}

// TestPresentation_Boundary_LineCapAndControlCharScrub checks that a 5000-line README passes, a
// 5001-line README reports README-05, and finding messages scrub escape characters.
func TestPresentation_Boundary_LineCapAndControlCharScrub(t *testing.T) {
	testDir := filepath.Join("testdata")
	base := testsupport.ReadmeHeader
	lines5000 := base + strings.Repeat("line\n", 4999-strings.Count(base, "\n"))
	if findings, err := CheckContent(testDir, "README.md", lines5000); err != nil || len(findings) != 0 {
		t.Fatalf("5000 lines should pass, got findings=%v err=%v", findings, err)
	}
	lines5001 := lines5000 + "line\n"
	if findings, err := CheckContent(testDir, "README.md", lines5001); err != nil || !hasRuleID(findings, RuleIDSections) {
		t.Fatalf("5001 lines should report README-05, got findings=%v err=%v", findings, err)
	}
	escFindings, err := CheckContent(testDir, "README.md", base+"\n![esc](\x1b[31mred.svg)\n")
	if err != nil || len(escFindings) == 0 || strings.Contains(escFindings[0].Message, "\x1b") {
		t.Fatalf("expected scrubbed ESC in finding message, got: %v (err=%v)", escFindings, err)
	}
}

// TestPresentation_Smoke_ExemplarAndRepoReadme requires a clean exemplar and a valid repository introduction.
func TestPresentation_Smoke_ExemplarAndRepoReadme(t *testing.T) {
	testDir := filepath.Join("testdata")
	exemplar := readTestExemplar(t, testDir)
	exFindings, exInfos, err := CheckContentWithInfo(testDir, "README.md", exemplar)
	if err != nil || len(exFindings) != 0 || len(exInfos) != 0 {
		t.Fatalf("exemplar smoke: findings=%d infos=%d err=%v", len(exFindings), len(exInfos), err)
	}
	repoRoot := filepath.Join("..", "..")
	repoFindings, repoInfos, err := CheckFileWithInfo(t.Context(), repoRoot, "README.md")
	if err != nil {
		t.Fatalf("repo README smoke error: %v", err)
	}
	for _, finding := range repoFindings {
		switch finding.RuleID {
		case RuleIDAbsent, RuleIDBadgeBlock, RuleIDTagline:
			t.Errorf("repository README introduction: %s", finding.String())
		}
	}
	t.Logf("smoke counts: exemplar findings=%d infos=%d; repo README.md findings=%d infos=%d",
		len(exFindings), len(exInfos), len(repoFindings), len(repoInfos))
}

func TestPresentation_Negative_FirstH2AfterTitleOnlyHeader(t *testing.T) {
	testDir := filepath.Join("testdata")

	t.Run("duplicate at first H2", func(t *testing.T) {
		findings, err := CheckContent(testDir, "README.md", "# T\n\n## X\n\n## X\n")
		if err != nil {
			t.Fatalf("CheckContent error: %v", err)
		}
		if !hasRuleID(findings, RuleIDSections) {
			t.Fatalf("expected README-05 duplicate H2 finding, got: %v", findings)
		}
	})

	t.Run("section order at first H2", func(t *testing.T) {
		findings, err := CheckContent(testDir, "README.md", "# T\n\n## Support\n\n## Install\n")
		if err != nil {
			t.Fatalf("CheckContent error: %v", err)
		}
		if !hasRuleID(findings, RuleIDSections) {
			t.Fatalf("expected README-05 section order finding, got: %v", findings)
		}
	})

	t.Run("governance info line names first H2 line", func(t *testing.T) {
		doc := "# T\n\n<!-- praetor:readme-governance:start -->\ngoverned\n<!-- praetor:readme-governance:end -->\n\n## First\n\n## Second\n"
		_, infos, err := CheckContentWithInfo(testDir, "README.md", doc)
		if err != nil {
			t.Fatalf("CheckContentWithInfo error: %v", err)
		}
		if len(infos) != 1 || infos[0].Line != 7 || !strings.Contains(infos[0].Message, `"First"`) {
			t.Fatalf("expected info at line 7 naming First, got: %+v", infos)
		}
	})
}

func TestPresentation_Boundary_RootRelativeAndSrcsetSvg(t *testing.T) {
	testDir := filepath.Join("testdata")
	exemplar := readTestExemplar(t, testDir)

	t.Run("root-relative valid svg passes", func(t *testing.T) {
		doc := strings.Replace(exemplar, "## 🚀 Get started",
			"## 🚀 Get started\n\n![Valid](/docs/assets/valid-figure.svg)\n<source srcset=\"/docs/assets/valid-figure.svg 1x\">\n", 1)
		findings, err := CheckContent(testDir, "README.md", doc)
		if err != nil || hasRuleID(findings, RuleIDDiagrams) {
			t.Fatalf("expected root-relative valid svg to pass, got findings=%v err=%v", findings, err)
		}
	})

	t.Run("root-relative wide svg refused", func(t *testing.T) {
		doc := strings.Replace(exemplar, "## 🚀 Get started",
			"## 🚀 Get started\n\n![Wide](/docs/assets/wide-figure.svg)\n", 1)
		findings, err := CheckContent(testDir, "README.md", doc)
		if err != nil || !hasRuleID(findings, RuleIDDiagrams) {
			t.Fatalf("expected README-04 for root-relative wide svg, got findings=%v err=%v", findings, err)
		}
	})

	t.Run("source srcset wide svg refused", func(t *testing.T) {
		doc := strings.Replace(exemplar, "## 🚀 Get started",
			"## 🚀 Get started\n\n<picture><source media=\"(prefers-color-scheme: dark)\" srcset=\"/docs/assets/wide-figure.svg 1x, /docs/assets/valid-figure.svg 2x\"></picture>\n", 1)
		findings, err := CheckContent(testDir, "README.md", doc)
		if err != nil || !hasRuleID(findings, RuleIDDiagrams) {
			t.Fatalf("expected README-04 for source srcset wide svg, got findings=%v err=%v", findings, err)
		}
	})
}

func TestPresentation_GuideKeywordListMatchesCode(t *testing.T) {
	guidePath := filepath.Join("..", "..", "docs", "guides", "readme-presentation.md")
	data, err := os.ReadFile(guidePath)
	if err != nil {
		t.Fatalf("read guide: %v", err)
	}
	guide := string(data)
	for i := 0; i < len(sectionKeywords); i++ {
		sk := sectionKeywords[i]
		if !strings.Contains(guide, "`"+sk.name+"`") {
			t.Errorf("guide missing section class %q", sk.name)
		}
		for j := 0; j < len(sk.keywords); j++ {
			kw := sk.keywords[j]
			if !strings.Contains(guide, "`"+kw+"`") {
				t.Errorf("guide missing keyword %q for class %q", kw, sk.name)
			}
		}
	}
}

func TestPresentation_ThirdReviewFindings_D3D4D5D7(t *testing.T) {
	testDir := filepath.Join("testdata")
	exemplar := readTestExemplar(t, testDir)

	noBadgeDoc := "# Proj\n\nIntro paragraph.\n\n<img src=\"a.png\" height=\"400\">\n\n![Wide](docs/assets/wide-figure.svg)\n\n## 🚀 Get started\n"
	findings, err := CheckContent(testDir, "README.md", noBadgeDoc)
	if err != nil || hasRuleID(findings, RuleIDHero) || !hasRuleID(findings, RuleIDDiagrams) {
		t.Fatalf("D3 no-badge doc: findings=%v err=%v", findings, err)
	}

	noTaglineDoc := "# Proj\n\n[![a](https://img.shields.io/badge/a-b-blue?style=for-the-badge)](https://x)\n\nPlain intro.\n\n<img src=\"a.png\" height=\"400\">\n\n![Wide](docs/assets/wide-figure.svg)\n\n## 🚀 Get started\n"
	findings2, err := CheckContent(testDir, "README.md", noTaglineDoc)
	if err != nil || hasRuleID(findings2, RuleIDHero) || !hasRuleID(findings2, RuleIDDiagrams) {
		t.Fatalf("D3 no-tagline doc: findings=%v err=%v", findings2, err)
	}

	platformSupportDoc := strings.Replace(exemplar, "## 🚀 Get started", "## 🚀 Get started\n\n## Platform support", 1)
	if findings3, err := CheckContent(testDir, "README.md", platformSupportDoc); err != nil || len(findings3) != 0 {
		t.Fatalf("D5 Platform support before Contributing: findings=%v err=%v", findings3, err)
	}
}

// TestPresentation_D4D7_SvgPathsAndFragments checks that README image checks resolve escaped SVG
// filenames, ignore images inside inline and indented code, and prefer src over data-src on HTML
// images.
func TestPresentation_D4D7_SvgPathsAndFragments(t *testing.T) {
	testDir := filepath.Join("testdata")
	exemplar := readTestExemplar(t, testDir)
	tmp := t.TempDir()
	validSvg := `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 100"></svg>`
	if err := os.WriteFile(filepath.Join(tmp, "my fig.svg"), []byte(validSvg), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := testsupport.ReadmeHeader +
		"![Escaped](my%20fig.svg)\n" +
		"Use `![x](missing.svg)` and `<img src=\"missing.svg\">` in inline code.\n\n" +
		"    ![indented](missing.svg)\n" +
		"    <img src=\"missing.svg\">\n\n" +
		"<img data-src=\"missing.svg\" src=\"my%20fig.svg\">\n"
	if findings, err := CheckContent(tmp, "README.md", doc); err != nil || len(findings) != 0 {
		t.Fatalf("D4 positive cases: findings=%v err=%v", findings, err)
	}
	assertBackslashDriveAndFragmentSvg(t, testDir, exemplar)
	assertReadFailureBranches(t)
}

func assertBackslashDriveAndFragmentSvg(t *testing.T, testDir, exemplar string) {
	t.Helper()
	winValid := strings.Replace(exemplar, "## 🚀 Get started",
		"## 🚀 Get started\n\n![Valid](docs\\assets\\valid-figure.svg)\n![Frag](docs/assets/valid-figure.svg#view)\n<picture><source src=\"docs/assets/valid-figure.svg#view\"></picture>\n", 1)
	if findings, err := CheckContent(testDir, "README.md", winValid); err != nil || len(findings) != 0 {
		t.Fatalf("expected backslash and fragment valid svg paths to pass, got findings=%v err=%v", findings, err)
	}
	for _, tc := range []struct {
		snippet string
		wantMsg string
	}{
		{"![Escape](..\\outside.svg)", "escapes repository root"},
		{"![Drive](C:\\outside.svg)", "must be a relative path"},
		{"<picture><source src=\"docs/assets/wide-figure.svg#frag\"></picture>", "exceeds column limit"},
		{"![Wide](docs/assets/wide-figure.svg#frag)", "exceeds column limit"},
	} {
		doc := strings.Replace(exemplar, "## 🚀 Get started", "## 🚀 Get started\n\n"+tc.snippet+"\n", 1)
		findings, err := CheckContent(testDir, "README.md", doc)
		if err != nil || len(findings) != 1 || !strings.Contains(findings[0].Message, tc.wantMsg) {
			t.Fatalf("snippet %s: got findings=%v err=%v, want %q", tc.snippet, findings, err, tc.wantMsg)
		}
	}
}

func assertReadFailureBranches(t *testing.T) {
	t.Helper()
	readmeCases := []struct {
		err  error
		want string
	}{
		{util.ErrPathEscapesRoot, "README.md escapes repository root"},
		{util.ErrAbsoluteRelPath, "README.md must be a relative path"},
		{util.ErrNotRegularFile, "README.md is not a regular file"},
		{util.ErrFileTooLarge, "README.md exceeds maximum size"},
		{fs.ErrPermission, "README.md cannot be read (permission denied)"},
		{errors.New("io error"), "README.md cannot be read"},
	}
	for _, tc := range readmeCases {
		if got := describeReadFailure("README.md", tc.err); !strings.Contains(got, tc.want) {
			t.Errorf("describeReadFailure(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
	svgCases := []struct {
		err  error
		want string
	}{
		{util.ErrPathEscapesRoot, "SVG image fig.svg escapes repository root"},
		{util.ErrAbsoluteRelPath, "SVG image fig.svg must be a relative path"},
		{fs.ErrNotExist, "SVG image fig.svg does not exist"},
		{util.ErrNotRegularFile, "SVG image fig.svg is not a regular file"},
		{util.ErrFileTooLarge, "SVG image fig.svg exceeds maximum size"},
		{fs.ErrPermission, "SVG image fig.svg cannot be read (permission denied)"},
		{errors.New("io error"), "SVG image fig.svg cannot be read"},
	}
	for _, tc := range svgCases {
		if got := describeSvgReadFailure("fig.svg", tc.err); !strings.Contains(got, tc.want) {
			t.Errorf("describeSvgReadFailure(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}
