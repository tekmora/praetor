package util

import (
	"errors"
	"strings"
	"testing"
)

const (
	testBlockStart = "<!-- test:start -->"
	testBlockEnd   = "<!-- test:end -->"
)

func testBlock(inner string) string {
	return testBlockStart + "\n" + inner + "\n" + testBlockEnd
}

// TestFindMarkdownBlockIndentation checks both fence delimiters and literal markers.
func TestFindMarkdownBlockIndentation(t *testing.T) {
	for _, indent := range []string{"    ", "\t", " \t", "   \t"} {
		for _, tc := range []struct {
			prefix string
			start  int
		}{
			{indent + "~~~\n", 1},
			{indent + testBlockStart + "\n" + indent + testBlockEnd + "\n", 2},
			{"   ~~~\n" + indent + "~~~\n" + testBlock("quoted") + "\n   ~~~\n", 6},
		} {
			first, last, err := FindMarkdownBlock(tc.prefix+testBlock("live"), testBlockStart, testBlockEnd)
			if err != nil || first != tc.start || last != tc.start+2 {
				t.Errorf("after %q: span %d..%d, err=%v", tc.prefix, first, last, err)
			}
		}
	}
}

// TestFindMarkdownBlockListIndentation measures literal indentation from the list content.
func TestFindMarkdownBlockListIndentation(t *testing.T) {
	for _, tc := range []struct {
		prefix, indent string
		live           bool
	}{
		{"", "    ", false},
		{"- Example\n\n", "    ", true},
		{"- Example\n\n", "     ", true},
		{"- Example\n\n", "      ", false},
		{"- Outer\n  - Inner\n\n", "       ", true},
		{"- Outer\n  - Inner\n\n", "        ", false},
	} {
		doc := tc.prefix + tc.indent + testBlockStart + "\n" + tc.indent + testBlockEnd
		wantFirst, wantLast := -1, -1
		if tc.live {
			wantFirst = strings.Count(tc.prefix, "\n")
			wantLast = wantFirst + 1
		}
		first, last, err := FindMarkdownBlock(doc, testBlockStart, testBlockEnd)
		if err != nil || first != wantFirst || last != wantLast {
			t.Errorf("document %q: span %d..%d, err=%v", doc, first, last, err)
		}
	}
}

// TestParseReadmeList checks the closing delimiter and the first line outside the fence.
func TestParseReadmeList(t *testing.T) {
	view := ParseReadme([]string{"- Example", "", "    ~~~md", "  " + testBlockStart, "  ~~~", "    prose"})
	if fence := view[2].Fence; fence == nil || !fence.Closed || fence.Language != "md" || fence.Lines != 1 {
		t.Fatalf("nested fence = %+v", fence)
	}
	if !view[2].Code || !view[3].Code || !view[4].Code || view[5].Code {
		t.Fatal("code boundaries do not match the list example")
	}
}

// TestParseReadmeSource checks byte offsets and unmodified input across soft breaks.
func TestParseReadmeSource(t *testing.T) {
	const image = "![Check](\n  badge.png)"
	const content = "π " + image + "\n\nUse `a\n<!--` here."
	lines := strings.Split(content, "\n")
	view := ParseReadme(lines)
	if len(view) != len(lines) || strings.Join(lines, "\n") != content {
		t.Fatal("source text or line count changed")
	}
	want := ReadmeImage{Source: image, Destination: "badge.png", Last: 1}
	if got := view[0].Images; len(got) != 1 || got[0] != want {
		t.Fatalf("images = %+v, want %+v", got, want)
	}
	if strings.Contains(view[4].Text, "<!--") || !strings.Contains(view[4].Text, "here.") {
		t.Fatalf("literal opener or missing prose in %q", view[4].Text)
	}
}

// TestParseReadmeHTMLRanges checks the closing line and both nested byte ranges.
func TestParseReadmeHTMLRanges(t *testing.T) {
	const tag = "<IMG\n  alt='Release' src='v.png'>"
	const link = "[" + tag + "](\n  releases)"
	const content = "<pre>\n" + testBlockStart + "\n</pre>\n" + testBlockEnd + "\n\nπ " + link + " tail"
	lines := strings.Split(content, "\n")
	view := ParseReadme(lines)
	for i, line := range view {
		if line.Code != (i < 3) || line.Original != lines[i] || line.Text != lines[i] {
			t.Fatalf("line %d: %+v", i, line)
		}
	}
	want := ReadmeImage{Source: link, HTML: tag, Alt: "Release", Destination: "v.png", Last: 7}
	if images := view[5].Images; len(images) != 1 || images[0] != want {
		t.Fatalf("images = %+v, want %+v", images, want)
	}
}

// TestParseReadmeMixedHTML protects source bytes while exposing both sides of each example.
func TestParseReadmeMixedHTML(t *testing.T) {
	const literal = "<PRE title='π > β'><pre>demo</pre></PRE>"
	const suffix = "<img src='shown'>"
	lines := []string{"π " + literal + suffix, "", "<pre>", "hidden", "</pre>" + suffix}
	view := ParseReadme(lines)
	for i, want := range []string{
		"π " + strings.Repeat(" ", len(literal)) + suffix, "", "", "", "      " + suffix,
	} {
		if view[i].Original != lines[i] || view[i].Code != (i != 1) || view[i].VisibleText() != want {
			t.Fatalf("line %d: %+v, want visible %q", i, view[i], want)
		}
	}
}

// TestReadmeHTMLImages checks source offsets independently of decoded attribute values.
func TestReadmeHTMLImages(t *testing.T) {
	const prefix = "π <!-- <img src='comment'> --><a title='<img src=fake>'>"
	const tag = "<IMG title='a > b' ALT='A &amp; B' SRC='a&amp;b' src='other' />"
	count := 0
	for start, image := range ReadmeHTMLImages(prefix + tag + "</a></img><img") {
		count++
		if start != len(prefix) || image.Source != tag || image.HTML != tag || image.Alt != "A & B" || image.Destination != "a&b" {
			t.Fatalf("image at %d: %+v", start, image)
		}
	}
	if count != 1 {
		t.Fatalf("got %d images, want one", count)
	}
}

// TestParseReadmeNestedPre distinguishes real tags from quoted and commented text.
func TestParseReadmeNestedPre(t *testing.T) {
	lines := []string{
		"<div title='<pre>'>", "<!-- <pre> -->", "visible",
		"<PRE", " class='π'>", "  sample  ", "</pre>", "visible", "</div>",
	}
	for i, line := range ParseReadme(lines) {
		if line.Code != (i >= 3 && i <= 6) || line.Original != lines[i] || line.Text != lines[i] {
			t.Fatalf("line %d: %+v", i, line)
		}
	}
}

// TestParseReadmeBoundary covers an empty input, literal images and an open fence at EOF.
func TestParseReadmeBoundary(t *testing.T) {
	if got := ParseReadme(nil); len(got) != 0 {
		t.Fatalf("empty document = %+v", got)
	}
	view := ParseReadme([]string{"    ![A](example)", "", "~~~", "![B](example)"})
	if !view[0].Code || len(view[0].Images) != 0 || !view[3].Code || len(view[3].Images) != 0 {
		t.Fatalf("literal images leaked into prose: %+v", view)
	}
	if fence := view[2].Fence; fence == nil || fence.Closed || fence.Lines != 1 {
		t.Fatalf("open fence = %+v", fence)
	}
}

// TestFindMarkedBlockTrimmedFence preserves the indentation-insensitive scan for existing callers.
func TestFindMarkedBlockTrimmedFence(t *testing.T) {
	doc := "\t~~~\n" + testBlock("quoted") + "\n    ~~~\n" + testBlock("live")
	first, last, err := FindMarkedBlock(doc, testBlockStart, testBlockEnd)
	if err != nil || first != 5 || last != 7 {
		t.Fatalf("trimmed scan: span %d..%d, err=%v", first, last, err)
	}
}

func TestFindMarkedBlockPositive(t *testing.T) {
	content := "# Title\n\n  " + testBlockStart + "  \nold\n" + testBlockEnd + "\ntail\n"
	first, last, err := FindMarkedBlock(content, testBlockStart, testBlockEnd)
	if err != nil {
		t.Fatalf("FindMarkedBlock: %v", err)
	}
	if first != 2 || last != 4 {
		t.Fatalf("span = %d..%d, want 2..4", first, last)
	}
}

func TestFindMarkedBlockNegative(t *testing.T) {
	cases := map[string]struct {
		content    string
		start, end string
		want       error
	}{
		"start without end": {"a\n" + testBlockStart + "\nb\n", testBlockStart, testBlockEnd, ErrMarkedBlockUnbalanced},
		"end without start": {"a\n" + testBlockEnd + "\n", testBlockStart, testBlockEnd, ErrMarkedBlockUnbalanced},
		"end before start":  {testBlockEnd + "\n" + testBlockStart + "\n", testBlockStart, testBlockEnd, ErrMarkedBlockUnbalanced},
		"duplicated start":  {testBlockStart + "\n" + testBlockStart + "\n" + testBlockEnd, testBlockStart, testBlockEnd, ErrMarkedBlockDuplicated},
		"duplicated end":    {testBlock("x") + "\n" + testBlockEnd, testBlockStart, testBlockEnd, ErrMarkedBlockDuplicated},
		"empty marker":      {"a", "", testBlockEnd, ErrMarkedBlockArguments},
		"identical markers": {"a", testBlockStart, testBlockStart, ErrMarkedBlockArguments},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := FindMarkedBlock(tc.content, tc.start, tc.end); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestFindMarkedBlockBoundary(t *testing.T) {
	first, last, err := FindMarkedBlock("", testBlockStart, testBlockEnd)
	if err != nil || first != -1 || last != -1 {
		t.Fatalf("empty document = %d..%d, %v; want -1..-1, nil", first, last, err)
	}
	fenced := "~~~~md\n" + testBlock("example") + "\n~~~\nstill fenced\n~~~~\n" + testBlock("live")
	first, last, err = FindMarkedBlock(fenced, testBlockStart, testBlockEnd)
	if err != nil || first != 7 || last != 9 {
		t.Fatalf("fenced document = %d..%d, %v; want 7..9, nil", first, last, err)
	}
	atLimit := strings.Repeat("\n", MaxMarkedBlockLines-1)
	if _, _, err := FindMarkedBlock(atLimit, testBlockStart, testBlockEnd); err != nil {
		t.Fatalf("document of exactly %d lines: %v", MaxMarkedBlockLines, err)
	}
	if _, _, err := FindMarkedBlock(atLimit+"\n", testBlockStart, testBlockEnd); !errors.Is(err, ErrMarkedBlockBudget) {
		t.Fatalf("document one line over the scan bound: error = %v, want %v", err, ErrMarkedBlockBudget)
	}
}

func TestFindMarkedBlockWithinBudgetPositive(t *testing.T) {
	content := strings.Repeat("keep\n", MaxMarkedBlockLines) + testBlock("old")
	budget := MaxMarkedBlockLines + 3
	first, last, err := FindMarkedBlockWithinBudget(content, testBlockStart, testBlockEnd, budget)
	if err != nil || first != MaxMarkedBlockLines || last != budget-1 {
		t.Fatalf("span=%d..%d err=%v, want %d..%d", first, last, err, MaxMarkedBlockLines, budget-1)
	}
}

func TestFindMarkedBlockWithinBudgetNegative(t *testing.T) {
	for name, tc := range map[string]struct {
		content string
		budget  int
		want    error
	}{
		"unbalanced":  {testBlockStart + "\n", 2, ErrMarkedBlockUnbalanced},
		"duplicated":  {testBlock("a") + "\n" + testBlock("b"), 7, ErrMarkedBlockDuplicated},
		"zero budget": {"", 0, ErrMarkedBlockArguments},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := FindMarkedBlockWithinBudget(tc.content, testBlockStart, testBlockEnd, tc.budget); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestFindMarkedBlockWithinBudgetBoundary(t *testing.T) {
	content := "```md\n" + testBlock("example") + "\n```\n" + testBlock("live")
	lineCount := strings.Count(content, "\n") + 1
	first, last, err := FindMarkedBlockWithinBudget(content, testBlockStart, testBlockEnd, lineCount)
	if err != nil || first != 5 || last != 7 {
		t.Fatalf("exact-budget fenced scan = %d..%d, %v; want 5..7, nil", first, last, err)
	}
	if _, _, err := FindMarkedBlockWithinBudget(content, testBlockStart, testBlockEnd, lineCount-1); !errors.Is(err, ErrMarkedBlockBudget) {
		t.Fatalf("budget minus one: error = %v, want %v", err, ErrMarkedBlockBudget)
	}
}

func TestReplaceMarkedBlockPositive(t *testing.T) {
	content := "# Title\n\n## Section\n" + testBlock("old") + "\n\n## After\ntext\n"
	out, changed, err := ReplaceMarkedBlock(content, testBlockStart, testBlockEnd, testBlock("new"), 100)
	if err != nil || !changed {
		t.Fatalf("replace: changed=%v err=%v", changed, err)
	}
	want := "# Title\n\n## Section\n" + testBlock("new") + "\n\n## After\ntext\n"
	if out != want {
		t.Fatalf("replaced document:\n%q\nwant:\n%q", out, want)
	}
	again, changed, err := ReplaceMarkedBlock(out, testBlockStart, testBlockEnd, testBlock("new"), 100)
	if err != nil || changed || again != out {
		t.Fatalf("second replace must be a no-op: changed=%v err=%v", changed, err)
	}

	appended, changed, err := ReplaceMarkedBlock("# Title\ntext\n\n\n", testBlockStart, testBlockEnd, testBlock("new"), 100)
	if err != nil || !changed {
		t.Fatalf("append: changed=%v err=%v", changed, err)
	}
	if want := "# Title\ntext\n\n" + testBlock("new") + "\n"; appended != want {
		t.Fatalf("appended document:\n%q\nwant:\n%q", appended, want)
	}
	if _, changed, err = ReplaceMarkedBlock(appended, testBlockStart, testBlockEnd, testBlock("new"), 100); err != nil || changed {
		t.Fatalf("append then replace must be a no-op: changed=%v err=%v", changed, err)
	}
}

func TestReplaceMarkedBlockNegative(t *testing.T) {
	if _, _, err := ReplaceMarkedBlock("a\n"+testBlockStart+"\nrest of file\n", testBlockStart, testBlockEnd, testBlock("new"), 100); !errors.Is(err, ErrMarkedBlockUnbalanced) {
		t.Fatalf("unterminated marker: error = %v, want %v", err, ErrMarkedBlockUnbalanced)
	}
	duplicated := testBlock("a") + "\n" + testBlock("b") + "\n"
	if _, _, err := ReplaceMarkedBlock(duplicated, testBlockStart, testBlockEnd, testBlock("new"), 100); !errors.Is(err, ErrMarkedBlockDuplicated) {
		t.Fatalf("duplicated markers: error = %v, want %v", err, ErrMarkedBlockDuplicated)
	}
	if _, _, err := ReplaceMarkedBlock("one\ntwo\n", testBlockStart, testBlockEnd, testBlock("new"), 5); !errors.Is(err, ErrMarkedBlockBudget) {
		t.Fatalf("over budget: error = %v, want %v", err, ErrMarkedBlockBudget)
	}
	if _, _, err := ReplaceMarkedBlock("one\n", testBlockStart, testBlockEnd, testBlock("new"), 0); !errors.Is(err, ErrMarkedBlockArguments) {
		t.Fatalf("zero budget: error = %v, want %v", err, ErrMarkedBlockArguments)
	}
}

func TestReplaceMarkedBlockBoundary(t *testing.T) {
	// Markers on the first and last line, replaced by an empty body.
	out, changed, err := ReplaceMarkedBlock(testBlock("only"), testBlockStart, testBlockEnd, "", 10)
	if err != nil || !changed || out != "" {
		t.Fatalf("empty body over a whole-document span: out=%q changed=%v err=%v", out, changed, err)
	}
	// An empty document receives the body without a leading blank line.
	out, _, err = ReplaceMarkedBlock("", testBlockStart, testBlockEnd, testBlock("new"), 3)
	if err != nil || out != testBlock("new")+"\n" {
		t.Fatalf("empty document: out=%q err=%v", out, err)
	}
	// A marker inside fenced code is documentation, not the live block.
	fenced := "```md\n" + testBlock("example") + "\n```\n"
	out, changed, err = ReplaceMarkedBlock(fenced, testBlockStart, testBlockEnd, testBlock("new"), 100)
	if err != nil || !changed || !strings.Contains(out, "example") || !strings.HasSuffix(out, testBlock("new")+"\n") {
		t.Fatalf("fenced marker: out=%q changed=%v err=%v", out, changed, err)
	}
	// maxLines equal to the resulting line count passes; one less fails.
	content := "a\n" + testBlock("old") + "\nb\n"
	if _, _, err := ReplaceMarkedBlock(content, testBlockStart, testBlockEnd, testBlock("new"), 5); err != nil {
		t.Fatalf("exact budget: %v", err)
	}
	if _, _, err := ReplaceMarkedBlock(content, testBlockStart, testBlockEnd, testBlock("new"), 4); !errors.Is(err, ErrMarkedBlockBudget) {
		t.Fatalf("budget minus one: error = %v, want %v", err, ErrMarkedBlockBudget)
	}
}

func TestReplaceMarkedBlockWithinBudgetPositive(t *testing.T) {
	content := strings.Repeat("keep\n", MaxMarkedBlockLines) + testBlock("old")
	budget := MaxMarkedBlockLines + 3
	out, changed, err := ReplaceMarkedBlockWithinBudget(content, testBlockStart, testBlockEnd, testBlock("new"), budget)
	if err != nil || !changed {
		t.Fatalf("replace above default scan budget: changed=%v err=%v", changed, err)
	}
	if !strings.HasSuffix(out, testBlock("new")) || strings.Contains(out, "old") {
		t.Fatal("caller-bounded replacement did not replace the marked block")
	}
	if _, _, err := ReplaceMarkedBlock(content, testBlockStart, testBlockEnd, testBlock("new"), budget); !errors.Is(err, ErrMarkedBlockBudget) {
		t.Fatalf("legacy entrypoint scan changed: error = %v, want %v", err, ErrMarkedBlockBudget)
	}
}

func TestReplaceMarkedBlockWithinBudgetNegative(t *testing.T) {
	duplicated := testBlock("a") + "\n" + testBlock("b")
	for name, tc := range map[string]struct {
		content string
		budget  int
		want    error
	}{
		"unbalanced":  {testBlockStart + "\nrest", 2, ErrMarkedBlockUnbalanced},
		"duplicated":  {duplicated, 7, ErrMarkedBlockDuplicated},
		"zero budget": {"", 0, ErrMarkedBlockArguments},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ReplaceMarkedBlockWithinBudget(tc.content, testBlockStart, testBlockEnd, testBlock("new"), tc.budget); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestReplaceMarkedBlockWithinBudgetBoundary(t *testing.T) {
	content := "a\n" + testBlock("old") + "\nb"
	if _, _, err := ReplaceMarkedBlockWithinBudget(content, testBlockStart, testBlockEnd, testBlock("new"), 5); err != nil {
		t.Fatalf("exact budget: %v", err)
	}
	if _, _, err := ReplaceMarkedBlockWithinBudget(content, testBlockStart, testBlockEnd, testBlock("new"), 4); !errors.Is(err, ErrMarkedBlockBudget) {
		t.Fatalf("budget minus one: error = %v, want %v", err, ErrMarkedBlockBudget)
	}
}

func TestRemoveMarkdownSectionPositive(t *testing.T) {
	content := "# Top\n\n## Legacy\nold\n\n### Keep\ntail\n"
	out, err := RemoveMarkdownSection(content, "## Legacy", 8)
	if err != nil {
		t.Fatal(err)
	}
	if want := "# Top\n\n### Keep\ntail\n"; out != want {
		t.Fatalf("removed section = %q, want %q", out, want)
	}
}

func TestRemoveMarkdownSectionNegative(t *testing.T) {
	if _, err := RemoveMarkdownSection("a\nb", "", 2); !errors.Is(err, ErrMarkedBlockArguments) {
		t.Fatalf("empty heading: error = %v, want %v", err, ErrMarkedBlockArguments)
	}
	if _, err := RemoveMarkdownSection("a\nb", "## Legacy", 1); !errors.Is(err, ErrMarkedBlockBudget) {
		t.Fatalf("over budget: error = %v, want %v", err, ErrMarkedBlockBudget)
	}
}

func TestRemoveMarkdownSectionBoundaryPreservesFencedExample(t *testing.T) {
	content := "```md\n## Legacy\nexample\n```\n\n## Legacy\nold\n###\tKeep\ntail"
	out, err := RemoveMarkdownSection(content, "## Legacy", 9)
	if err != nil {
		t.Fatal(err)
	}
	if want := "```md\n## Legacy\nexample\n```\n\n###\tKeep\ntail"; out != want {
		t.Fatalf("fenced heading was not preserved: got %q want %q", out, want)
	}
}

// Positive: an ATX heading yields its text without the opening and closing '#' runs.
func TestMarkdownHeadingTextPositive(t *testing.T) {
	for line, want := range map[string]string{
		"## In-Flight Tasks":               "In-Flight Tasks",
		"# Title ##":                       "Title",
		"###\tTabbed\t#":                   "Tabbed",
		"## Discharged Tasks [2026-10-07]": "Discharged Tasks [2026-10-07]",
	} {
		if got, ok := MarkdownHeadingText(line); !ok || got != want {
			t.Errorf("MarkdownHeadingText(%q) = %q, %v; want %q, true", line, got, ok, want)
		}
	}
}

// Negative: a hashtag, a seventh level, a checkbox row and an empty line are no heading.
func TestMarkdownHeadingTextNegative(t *testing.T) {
	for _, line := range []string{"#hashtag", "####### seven", "- [ ] ## not a heading", "", "text"} {
		if got, ok := MarkdownHeadingText(line); ok || got != "" {
			t.Errorf("MarkdownHeadingText(%q) = %q, %v; want no heading", line, got, ok)
		}
	}
}

// Boundary: six '#' is the deepest level, a bare run is an empty heading, and a closing run
// without a space before it is part of the text.
func TestMarkdownHeadingTextBoundary(t *testing.T) {
	for line, want := range map[string]string{"###### six": "six", "#": "", "## ##": "", "## C#": "C#"} {
		if got, ok := MarkdownHeadingText(line); !ok || got != want {
			t.Errorf("MarkdownHeadingText(%q) = %q, %v; want %q, true", line, got, ok, want)
		}
	}
}

// Positive: within budget returns nil.
func TestCheckLineBudget_Positive(t *testing.T) {
	if err := CheckLineBudget("one\ntwo\n", 5); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
}

// Negative: over budget returns ErrMarkedBlockBudget.
func TestCheckLineBudget_Negative(t *testing.T) {
	err := CheckLineBudget("one\ntwo\nthree\n", 2)
	if !errors.Is(err, ErrMarkedBlockBudget) {
		t.Fatalf("expected ErrMarkedBlockBudget, got %v", err)
	}
}

// Boundary: exactly at budget returns nil.
func TestCheckLineBudget_Boundary(t *testing.T) {
	if err := CheckLineBudget("one\ntwo\n", 2); err != nil {
		t.Fatalf("expected nil error at exact budget, got %v", err)
	}
}

// TestMarkdownFenceRequiresFullClosingRun checks short and interleaved closers.
func TestMarkdownFenceRequiresFullClosingRun(t *testing.T) {
	var f MarkdownFence
	f.Inside("````go")
	f.Inside("```")
	if !f.Open() {
		t.Fatal("short closer closed fence")
	}
	f.Inside("```` ````")
	if !f.Open() {
		t.Fatal("interleaved closer closed fence")
	}
	f.Inside("````")
	if f.Open() {
		t.Fatal("valid closer left fence open")
	}
}
