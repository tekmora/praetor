package forge

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestAnalyzeCommit_Boundary_BodyWidth accepts 72 characters, including multibyte runes.
func TestAnalyzeCommit_Boundary_BodyWidth(t *testing.T) {
	for name, body := range map[string]string{
		"ASCII":     "A " + strings.Repeat("x", 70),
		"multibyte": "界 " + strings.Repeat("界", 70),
		"CRLF":      "A " + strings.Repeat("x", 70) + "\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			analysis, err := AnalyzeCommit("fix: wrap body\n\n" + body)
			if err != nil || !analysis.Valid {
				t.Fatalf("72-rune body: %+v, %v", analysis, err)
			}
		})
	}
}

// TestAnalyzeCommit_Negative_BodyWidth plants overlong prose and checks its line and rune width.
func TestAnalyzeCommit_Negative_BodyWidth(t *testing.T) {
	for name, body := range map[string]string{
		"ASCII":                      "A " + strings.Repeat("x", 71),
		"multibyte":                  "界 " + strings.Repeat("界", 71),
		"after closed fence":         "```sh\nignored\n```\nA " + strings.Repeat("x", 71),
		"middle paragraph with Note": "Note: " + strings.Repeat("x", 67) + "\n\nSigned-off-by: Author <author@example.invalid>",
	} {
		t.Run(name, func(t *testing.T) {
			message := "fix: wrap body\n\n" + body
			analysis, err := AnalyzeCommit(message)
			lines := strings.Split(message, "\n")
			expectedLine := 0
			for idx := 0; idx < len(lines) && idx < maxCommitMessageLines; idx++ {
				l := lines[idx]
				if utf8.RuneCountInString(strings.TrimSuffix(l, "\r")) > maxCommitBodyColumns {
					expectedLine = idx + 1
					break
				}
			}
			want := fmt.Sprintf("body line %d is 73 columns", expectedLine)
			if err != nil || analysis.Valid || len(analysis.Errors) != 1 || !strings.Contains(analysis.Errors[0], want) {
				t.Fatalf("want %q, got %+v, %v", want, analysis, err)
			}
		})
	}
}

// TestAnalyzeCommit_Positive_BodyWidthExceptions keeps unwrappable and structured lines intact.
func TestAnalyzeCommit_Positive_BodyWidthExceptions(t *testing.T) {
	long := strings.Repeat("long ", 20)
	for name, message := range map[string]string{
		"subject":                 "fix: " + long,
		"signoff":                 "fix: wrap body\n\nSigned-off-by: " + long + "<person@example.invalid>",
		"coauthor":                "fix: wrap body\n\nCo-authored-by: " + long + "<person@example.invalid>",
		"other trailer":           "fix: wrap body\n\nReviewed-by: " + long,
		"lowercase trailer":       "fix: wrap body\n\nreviewed-by: " + long,
		"breaking change trailer": "fix: wrap body\n\nBREAKING CHANGE: " + long + "\nMigration: see guide",
		"breaking-change trailer": "fix: wrap body\n\nBREAKING-CHANGE: " + long + "\nMigration: see guide",
		"backtick fence":          "fix: wrap body\n\n```sh\n" + long + "\n```",
		"tilde fence":             "fix: wrap body\n\n~~~sh\n" + long + "\n~~~",
		"longer fence":            "fix: wrap body\n\n````sh\n```\n" + long + "\n````",
		"URL":                     "fix: wrap body\n\nhttps://example.invalid/" + strings.Repeat("x", 80),
		"path":                    "fix: wrap body\n\n./" + strings.Repeat("path/", 20),
		"command":                 "fix: wrap body\n\n./command-" + strings.Repeat("x", 80),
		"quote":                   "fix: wrap body\n\n> " + long,
	} {
		t.Run(name, func(t *testing.T) {
			analysis, err := AnalyzeCommit(message)
			if err != nil || !analysis.Valid {
				t.Fatalf("width exception: %+v, %v", analysis, err)
			}
		})
	}
}

// TestAnalyzeCommit_Positive_ConventionalAndGitGeneratedSubjects (#61): every accepted type, with
// and without a scope and the breaking marker, and the subjects git writes for a merge and a
// revert meet the policy.
func TestAnalyzeCommit_Positive_ConventionalAndGitGeneratedSubjects(t *testing.T) {
	for _, message := range []string{
		"build: bump", "chore(deps): update", "ci: cache", "docs(guide): explain", "feat: add",
		"fix(audit): fail closed", "perf: faster", "refactor: split", "revert: undo", "style: format",
		"test(hooks): cover", "feat(api)!: remove\n\nMigration: call the replacement",
		"Merge branch 'side'", `Revert "feat: add"`,
	} {
		if analysis, err := AnalyzeCommit(message); err != nil || !analysis.Valid {
			t.Fatalf("%q: %+v, %v", message, analysis, err)
		}
	}
}

// TestAnalyzeCommit_Negative_SubjectBreaksThePolicy (#61): a subject without a type, with an
// unknown or capitalised type, an empty scope, no space after the colon, no description, or a
// fixup prefix fails, quoting the subject.
func TestAnalyzeCommit_Negative_SubjectBreaksThePolicy(t *testing.T) {
	for _, subject := range []string{
		"bad subject", "deps: bump", "Feat: add", "feat(): add", "feat:add", "feat: ", "fixup! feat: add",
		"feat(a(b)): nested scope",
	} {
		analysis, err := AnalyzeCommit(subject + "\n\nSigned-off-by: Test <test@example.invalid>")
		if err != nil || analysis.Valid || len(analysis.Errors) != 1 ||
			!strings.HasPrefix(analysis.Errors[0], "Commit subject must be 'type(scope): description' (scope optional)") ||
			!strings.Contains(analysis.Errors[0], quoteSubject(subject)) {
			t.Fatalf("%q: %+v, %v", subject, analysis, err)
		}
	}
}

// TestAnalyzeCommit_Boundary_SubjectAndFooterTogether (#61): a breaking commit whose subject breaks
// the policy reports both failures; a CRLF subject is read without its carriage return; an
// overlong subject is quoted cut.
func TestAnalyzeCommit_Boundary_SubjectAndFooterTogether(t *testing.T) {
	analysis, err := AnalyzeCommit("change!: remove\n\nBREAKING CHANGE: gone")
	if err != nil || len(analysis.Errors) != 2 || !strings.Contains(analysis.Errors[1], "HISS-14 violation") {
		t.Fatalf("bad subject and missing footer: %+v, %v", analysis, err)
	}
	if analysis, err := AnalyzeCommit("fix: carriage return\r\n\r\nbody\r\n"); err != nil || !analysis.Valid {
		t.Fatalf("CRLF message: %+v, %v", analysis, err)
	}
	long := strings.Repeat("x", maxQuotedSubjectBytes+10)
	analysis, err = AnalyzeCommit(long)
	if err != nil || len(analysis.Errors) != 1 || !strings.HasSuffix(analysis.Errors[0], strings.Repeat("x", maxQuotedSubjectBytes)+`..."`) {
		t.Fatalf("overlong subject: %+v, %v", analysis, err)
	}
}

// TestCleanCommitMessage_Boundary (#61): comment lines go, git's own included, and so does the
// scissors line with everything after it; a '#' inside a line and an empty message stay.
func TestCleanCommitMessage_Boundary(t *testing.T) {
	raw := "# Use type(scope): description\nfix: subject #12\n\nbody\n# Please enter the commit message\n" +
		commitScissors + "\ndiff --git a/x b/x\n+BREAKING CHANGE: not part of the message\n"
	cleaned, err := CleanCommitMessage(raw)
	if want := "fix: subject #12\n\nbody"; err != nil || cleaned != want {
		t.Fatalf("got %q, %v, want %q", cleaned, err, want)
	}
	if got, err := CleanCommitMessage(""); err != nil || got != "" {
		t.Fatalf("empty message: %q, %v", got, err)
	}
	analysis, err := AnalyzeCommit(cleaned)
	if err != nil || !analysis.Valid || analysis.IsBreaking {
		t.Fatalf("cleaned message: %+v, %v", analysis, err)
	}
	comments, err := CleanCommitMessage("# only a comment\n")
	if err != nil {
		t.Fatalf("comments only: %v", err)
	}
	if _, err := AnalyzeCommit(comments); err == nil {
		t.Fatal("a message of comments only must be refused as empty")
	}
}

// TestCleanCommitMessage_Boundary_LineBound (#61): a message of exactly maxCommitMessageLines
// lines is cleaned whole, its final newline included, and so is one whose lines past the bound
// follow the scissors line, which cuts them anyway. One line more is refused with an error naming
// the bound, rather than cleaned without the lines past it: there they held a BREAKING CHANGE:
// footer the policy then never read.
func TestCleanCommitMessage_Boundary_LineBound(t *testing.T) {
	subject := "fix: at the bound"
	exact := subject + strings.Repeat("\nb", maxCommitMessageLines-1)
	for name, message := range map[string]string{
		"exactly the bound":                exact,
		"exactly the bound, final newline": exact + "\n",
		"cut lines past the bound":         exact + "\n" + commitScissors + strings.Repeat("\nd", 10),
	} {
		cleaned, err := CleanCommitMessage(message)
		if err != nil || strings.Count(cleaned, "\n") != maxCommitMessageLines-1 {
			t.Fatalf("%s: %d lines, %v", name, strings.Count(cleaned, "\n")+1, err)
		}
	}
	over := exact + "\nBREAKING CHANGE: the footer past the bound"
	cleaned, err := CleanCommitMessage(over)
	if err == nil || !strings.Contains(err.Error(), strconv.Itoa(maxCommitMessageLines)) || cleaned != "" {
		t.Fatalf("one line past the bound: %d bytes cleaned, %v", len(cleaned), err)
	}
}

// TestAnalyzeCommit_Positive_AttributionAllowed verifies that human co-authors,
// words inside prose, and trailer-like lines in middle body paragraphs pass the policy.
func TestAnalyzeCommit_Positive_AttributionAllowed(t *testing.T) {
	cases := []struct {
		name    string
		message string
	}{
		{name: "OpenAI errors subject", message: "fix: handle errors produced by OpenAI"},
		{
			name: "human co-author passes",
			message: "feat(planning): implement commit check\n\n" +
				"Co-authored-by: Jane Doe <jane@example.org>\n" +
				"Signed-off-by: Author <author@example.com>",
		},
		{
			name: "folded human co-author passes",
			message: "feat(planning): implement commit check\n\n" +
				"Co-authored-by: Jane Doe\n" +
				" <jane@example.org>\n" +
				"Signed-off-by: Author <author@example.com>",
		},
		{
			name: "word inside prose passes",
			message: "feat(parser): add token scanner\n\n" +
				"This commit improves the gemini parser inside body prose.\n\n" +
				"Signed-off-by: Author <author@example.com>",
		},
		{
			name: "normal prose containing generated mid-sentence passes",
			message: "fix(adopt): regenerate the harness\n\n" +
				"The harness files are generated by the adoption step from the manifest.\n\n" +
				"Signed-off-by: Author <author@example.com>",
		},
		{
			name: "robot emoji inside a sentence passes",
			message: "docs(readme): describe the bot badge\n\n" +
				"The badge shows a 🤖 next to automated pull requests.\n\n" +
				"Signed-off-by: Author <author@example.com>",
		},
		{
			name: "trailer-like line in body middle passes as git does",
			message: "feat(planning): document migration\n\n" +
				"Co-authored-by: Claude <noreply@anthropic.com>\n\n" +
				"More body paragraph here.\n\n" +
				"Signed-off-by: Author <author@example.com>",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			analysis, err := AnalyzeCommit(tc.message)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !analysis.Valid {
				t.Fatalf("expected valid commit, got errors: %v", analysis.Errors)
			}
		})
	}
}

// TestAnalyzeCommit_Negative_AttributionRefused verifies that tool attribution
// in trailers, footers, or robot emoji lines is refused naming line, rule, and fix.
var attributionRefusedCases = []struct {
	name          string
	message       string
	offendingLine string
}{
	{
		name:          "producer in conventional subject",
		message:       "fix: Written by Codex.",
		offendingLine: "fix: Written by Codex.",
	},
	{
		name:          "producer after scope with colon",
		message:       "fix(parser: errors): Written by Codex.",
		offendingLine: "fix(parser: errors): Written by Codex.",
	},
	{
		name: "banned coauthor no colon",
		message: "feat(planning): implement commit check\n\n" +
			"Co-authored-by Claude <noreply@anthropic.com>",
		offendingLine: "Co-authored-by Claude <noreply@anthropic.com>",
	},
	{
		name: "banned coauthor copilot",
		message: "feat(planning): implement commit check\n\n" +
			"Co-authored-by: GitHub Copilot",
		offendingLine: "Co-authored-by: GitHub Copilot",
	},
	{
		name: "banned coauthor lowercase",
		message: "feat(planning): implement commit check\n\n" +
			"co-authored-by: claude",
		offendingLine: "co-authored-by: claude",
	},
	{
		name: "generated with footer",
		message: "feat(planning): implement commit check\n\n" +
			"Generated with Claude Code",
		offendingLine: "Generated with Claude Code",
	},
	{
		name: "generated with unknown tool",
		message: "feat(planning): implement commit check\n\n" +
			"Generated with SomeTool",
		offendingLine: "Generated with SomeTool",
	},
	{
		name: "created by unknown tool",
		message: "feat(planning): implement commit check\n\n" +
			"Created by SomeTool",
		offendingLine: "Created by SomeTool",
	},
	{
		name: "robot emoji line",
		message: "feat(planning): implement commit check\n\n" +
			"🤖 Generated by AI",
		offendingLine: "🤖 Generated by AI",
	},
	{
		name: "banned coauthor bot bracket",
		message: "feat(planning): implement commit check\n\n" +
			"Co-authored-by: Bot-[bot] <bot@example.com>",
		offendingLine: "Co-authored-by: Bot-[bot] <bot@example.com>",
	},
	{
		name: "banned coauthor dependabot",
		message: "feat(planning): implement commit check\n\n" +
			"Co-authored-by: dependabot[bot] <dependabot[bot]@users.noreply.github.com>",
		offendingLine: "Co-authored-by: dependabot[bot] <dependabot[bot]@users.noreply.github.com>",
	},
	{
		name: "banned token anthropic",
		message: "feat(test): check\n\n" +
			"Co-authored-by: Anthropic <dev@anthropic.com>",
		offendingLine: "Co-authored-by: Anthropic <dev@anthropic.com>",
	},
	{
		name: "banned token openai",
		message: "feat(test): check\n\n" +
			"Co-authored-by: OpenAI <dev@openai.com>",
		offendingLine: "Co-authored-by: OpenAI <dev@openai.com>",
	},
	{
		name: "banned token chatgpt",
		message: "feat(test): check\n\n" +
			"Co-authored-by: ChatGPT <dev@openai.com>",
		offendingLine: "Co-authored-by: ChatGPT <dev@openai.com>",
	},
	{
		name: "banned token gpt",
		message: "feat(test): check\n\n" +
			"Co-authored-by: GPT-4 <dev@openai.com>",
		offendingLine: "Co-authored-by: GPT-4 <dev@openai.com>",
	},
	{
		name: "banned token codex",
		message: "feat(test): check\n\n" +
			"Co-authored-by: Codex <dev@openai.com>",
		offendingLine: "Co-authored-by: Codex <dev@openai.com>",
	},
	{
		name: "banned token gemini",
		message: "feat(test): check\n\n" +
			"Co-authored-by: Gemini <dev@google.com>",
		offendingLine: "Co-authored-by: Gemini <dev@google.com>",
	},
	{
		name: "banned token cursor",
		message: "feat(test): check\n\n" +
			"Co-authored-by: Cursor <dev@cursor.sh>",
		offendingLine: "Co-authored-by: Cursor <dev@cursor.sh>",
	},
	{
		name: "banned token opencode",
		message: "feat(test): check\n\n" +
			"Co-authored-by: OpenCode <dev@example.org>",
		offendingLine: "Co-authored-by: OpenCode <dev@example.org>",
	},
	{
		name: "banned token antigravity",
		message: "feat(test): check\n\n" +
			"Co-authored-by: Antigravity <dev@example.org>",
		offendingLine: "Co-authored-by: Antigravity <dev@example.org>",
	},
	{
		name: "folded coauthor continuation names claude",
		message: "feat(planning): implement commit check\n\n" +
			"Co-authored-by: Human\n" +
			" Claude <human@example.com>\n" +
			"Signed-off-by: Human <human@example.com>",
		offendingLine: "Co-authored-by: Human Claude <human@example.com>",
	},
	{
		name: "folded coauthor tab continuation names anthropic noreply",
		message: "feat(planning): implement commit check\n\n" +
			"Co-authored-by: Helper\n" +
			"\t<noreply@anthropic.com>",
		offendingLine: "Co-authored-by: Helper <noreply@anthropic.com>",
	},
	{
		name: "folded coauthor multi-line continuation",
		message: "feat(planning): implement commit check\n\n" +
			"Co-authored-by: Jane Doe\n" +
			" <jane@example.org>\n" +
			" (pair session with Codex)",
		offendingLine: "Co-authored-by: Jane Doe <jane@example.org> (pair session with Codex)",
	},
	{
		name: "comment-prefixed generated-with footer in stored commit",
		message: "feat(planning): implement commit check\n\n" +
			"# Generated with SomeTool",
		offendingLine: "# Generated with SomeTool",
	},
	{
		name: "markdown heading created-by footer in stored commit",
		message: "feat(planning): implement commit check\n\n" +
			"### Created by Claude Code",
		offendingLine: "### Created by Claude Code",
	},
}

func TestAnalyzeCommit_Negative_AttributionRefused(t *testing.T) {
	for _, tc := range attributionRefusedCases {
		t.Run(tc.name, func(t *testing.T) { assertAttributionRefused(t, tc.message, tc.offendingLine) })
	}
}

// TestCommitAndPRAttribution exercises both public checks with otherwise valid messages.
func TestCommitAndPRAttribution(t *testing.T) {
	const subject = "fix(lanes): a reset codex window clears a stale marker"
	checklist := prChecklistBoxes + fencedReceipt(t, "~~~receipt", "~~~")
	for _, tc := range []struct {
		name   string
		body   string
		refuse bool
	}{
		{"agy lane", "Lane: agy gemini-4-carbon-high lane-2178-cr-20261220, judged.", true},
		{"codex lane", "Lane: codex gpt-6.3-astra lane-2181-fix-20261220, judged.", true},
		{"wrapped lane", "Lane: gemini-4-carbon-high fix-engine-caveman-tracked-g1, judged in\n review.", true},
		{"implemented", "Order: X. Implemented by an agy lane (gemini-4-carbon-high) and judged here.", true},
		{"drafted", "The fix was drafted by a Codex lane and judged here.", true},
		{"folded model", "Lane: review\n gpt-6.3-astra", true},
		{"assisted", "Assisted-by: agy", true},
		{"generated", "Generated-by: GitHub Copilot", true},
		{"co-developed", "Co-developed-by: claude-sonnet-4", true},
		{"produced", "Produced-by: Cursor", true},
		{"written in", "Written in the OpenCode client.", true},
		{"generated mid-line", "The patch was generated with Gemini.", true},
		{"produced with", "Produced with an AGY lane.", true},
		{"authored", "Authored by ChatGPT.", true},
		{"lane model", "A lane (gpt-6.3-astra) did the work.", true},
		{"lane claude", "A lane (claude-opus-4) did the work.", true},
		{"patch producer", "The patch was produced by OpenAI.", true},
		{"described errors", "We handle errors produced by OpenAI.", false},
		{"described output", "This change parses files written by Codex.", false},
		{"next sentence", "Tests passed. Drafted with Gemini.", true},
		{"change producer", "This change was implemented by Codex.", true},
		{"commit producer", "This commit is authored by OpenCode.", true},
		{"PR producer", "This PR was drafted with Gemini.", true},
		{"by lane", "Work by an agy lane.", true},
		{"in lane", "Work in a Codex lane.", true},
		{"written by lane", "Written by Codex lane X; judged in-session.", true},
		{"bare producer", "Written by Codex.", true},
		{"fenced example", "```text\nWritten by Codex.\n```", false},
		{"tilde fence", "~~~\n\nWritten by Codex.\n~~~", false},
		{"inline example", "Example: `Written by Codex.`", false},
		{"multiline example", "Example: `\nWritten by Codex.\n`", false},
		{"plain lane", "Lane: lane-2181-fix3-20261220, judged.", false},
		{"exemption", "Lane-Exemption: engine-codex-stale-exhausted-marker-20261219-exemption", false},
		{"routing", "The agy model lineup routes reviews to gemini-4-neon-high.", false},
		{"code span", "Set the routing default to `gemini-4-neon-high`.", false},
		{"quoted syntax", "Document the `lane (gemini-4-neon-high)` syntax.", false},
		{"person", "Co-authored-by: Jane Doe <jane@example.org>", false},
		{"signoff", "Signed-off-by: Jane Doe <jane@openai.com>", false},
		{"substring", "Lane: codexterity", false},
		{"middle paragraph", "Lane: Gemini\n\nDocument this example.", false},
		{"non-model", "The lane (review only) has no write access.", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkCommitAndPRAttribution(t, subject, checklist, tc.body, tc.refuse)
		})
	}
}

// checkCommitAndPRAttribution expects identical diagnostics on otherwise valid inputs.
func checkCommitAndPRAttribution(t *testing.T, subject, checklist, body string, refuse bool) {
	t.Helper()
	var want []string
	if refuse {
		line := strings.ReplaceAll(body, "\n ", " ")
		want = []string{"no tool attribution (fleet rule): " + line + "; fix: drop the line"}
	}
	commit, err := AnalyzeCommit(subject + "\n\n" + body)
	if err != nil || commit.Valid == refuse || !slices.Equal(commit.Errors, want) {
		t.Errorf("commit: want errors %v, got %+v, %v", want, commit, err)
	}
	pr, err := ValidatePRChecklist(checklist + "\n" + body)
	if err != nil || pr.Valid == refuse || !slices.Equal(pr.Errors, want) {
		t.Errorf("PR: want errors %v, got %+v, %v", want, pr, err)
	}
}

// TestCommitAndPRLaneAttribution distinguishes client credits from routing and labels.
func TestCommitAndPRLaneAttribution(t *testing.T) {
	const subject = "fix: clear a stale codex window"
	checklist := prChecklistBoxes + fencedReceipt(t, "~~~receipt", "~~~")
	for _, tc := range []struct {
		name, body string
		refuse     bool
	}{
		{"shared lanes", "The changes were drafted on the agy and Codex lanes.", true},
		{"lane round", "Lane round engine-admit-r1 (codex).", true},
		{"lane ID", "Lane engine-f5-r8 (codex) wrote it.", true},
		{"draft by ID", "Draft by lane ops-card-r1 (gemini-3.8-flash-high);", true},
		{"written on", "Written on the Codex lane.", true},
		{"produced on", "Produced on the agy lane.", true},
		{"by clients", "Work by the agy and Codex lanes.", true},
		{"in clients", "Work in the agy and Codex and Gemini lanes.", true},
		{"with clients", "Work with Codex and Gemini lanes.", true},
		{"lane held job", "The Codex lane held one job.", false},
		{"model routing", "Route the model to the Codex lane.", false},
		{"neutral round", "Lane round release-2 (review only).", false},
		{"client in label", "Lane: lane-codex-stale-marker-fix-20261220", false},
		{"judged label", "Lane: lane-codex-stale-marker-fix-20261220, judged.", false},
		{"outside label", "Lane: lane-codex-fix Codex, judged.", true},
		{"after suffix", "Lane: lane-codex-fix, judged by Gemini.", true},
		{"other key", "Assisted-by: lane-codex-fix", true},
		{"windsurf", "Drafted by Windsurf.", true},
		{"aider", "Written with Aider.", true},
		{"cline", "Implemented in Cline.", true},
		{"coauthored", "Coauthored-by: Codex", true},
		{"coauthored bot", "Coauthored-by : helper[bot]", true},
		{"spaced colon", "Assisted-by : Gemini", true},
		{"human", "Coauthored-by : Jane Doe", false},
		{"wrapped input", "We handle errors\nproduced by OpenAI.", false},
		{"paragraph break", "Implemented by\n \t\na Codex lane.", false},
		{"fence break", "Written by\n~~~\nexample\n~~~\nCodex.", false},
		{"masked round", "Example: `Lane round x\n(codex)`.", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkCommitAndPRAttribution(t, subject, checklist, tc.body, tc.refuse)
		})
	}
}

// Move each claim across the wrap column one byte at a time. A width or
// checklist finding alone must never satisfy the attribution assertion.
func TestCommitAndPRAttributionWraps(t *testing.T) {
	for _, claim := range []string{
		"Implemented by a Codex lane.", "A lane (gpt-6.3-astra) did the work.",
		"Drafted on the agy and Codex lanes.", "Lane round engine-r1 (codex).",
		"Lane engine-r1 (codex) wrote it.", "Draft by lane ops-r1 (gemini-3.8-flash-high);",
		"Written on the Codex lane.", "Produced on the agy lane.",
	} {
		t.Run(claim, func(t *testing.T) {
			for offset := 0; offset < maxCommitBodyColumns; offset++ {
				body := strings.Repeat("x", offset) + ". " + claim
				if len(body) > maxCommitBodyColumns {
					split := strings.LastIndexByte(body[:maxCommitBodyColumns+1], ' ')
					body = body[:split] + "\n" + body[split+1:]
				}
				assertWrappedAttribution(t, body)
			}
		})
	}
}

// assertWrappedAttribution requires a credit finding on both public paths.
func assertWrappedAttribution(t *testing.T, body string) {
	t.Helper()
	commit, err := AnalyzeCommit("fix: wrap\n\n" + body)
	if err != nil {
		t.Fatal(err)
	}
	pr, err := ValidatePRChecklist(body)
	if err != nil {
		t.Fatal(err)
	}
	if !hasAttributionFinding(commit.Errors) || !hasAttributionFinding(pr.Errors) {
		t.Errorf("escaped %q: commit %v, PR %v", body, commit.Errors, pr.Errors)
	}
}

// hasAttributionFinding distinguishes attribution from unrelated validation errors.
func hasAttributionFinding(errs []string) bool {
	return slices.ContainsFunc(errs, func(err string) bool { return strings.HasPrefix(err, "no tool attribution") })
}

// A PR can consist of a single paragraph. Missing checklist errors must not
// obscure the attribution finding, even when a trailer starts with indentation.
func TestValidatePRAttribution_Boundary(t *testing.T) {
	for _, tc := range []struct{ name, body, line string }{
		{"single paragraph", "Lane: Codex", "Lane: Codex"},
		{"indented lane", "Order: X\n Lane: Codex", " Lane: Codex"},
		{"early prose", "Written by agy.\n\nMore text.", "Written by agy."},
		{"wrapped client", "Implemented by\na Codex lane.", "Implemented by"},
		{"wrapped model", "A lane\n(gpt-6.3-astra) did the work.", "A lane"},
		{"later sentence", "Details.\nWritten\non the Codex lane.", "Written"},
		{"wrapped change", "Notes about this pull\nrequest. The patch\nwas drafted by\nAider.", "request. The patch"},
		{"wrapped round", "Notes.\r\nLane round\r\nengine-r1\r\n(codex).", "Lane round"},
		{"after fence", "```\nExample\n```\nWritten by Codex.", "Written by Codex."},
		{"after span", "`Example\nends here`\nWritten by Codex.", "Written by Codex."},
		{"separate paragraphs", "`Example\n\nWritten by Codex.\n`", "Written by Codex."},
		{"whitespace break", "`Example\n \t\nWritten by Codex.\n`", "Written by Codex."},
		{"fenced robot", "~~~\n🤖 credit\n~~~", "🤖 credit"},
		{"inline footer", "`\nGenerated with SomeTool\n`", "Generated with SomeTool"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertAttributionRefused(t, "fix: validate attribution\n\n"+tc.body, tc.line)
			res, err := ValidatePRChecklist(tc.body)
			want := "no tool attribution (fleet rule): " + tc.line + "; fix: drop the line"
			if err != nil || !slices.Contains(res.Errors, want) {
				t.Fatalf("missing %q: %+v, %v", want, res, err)
			}
		})
	}
}

func TestAnalyzeCommit_Boundary_CommentedFooterCleanedInHookRefusedInStoredCommit(t *testing.T) {
	rawHookMessage := "feat(planning): implement commit check\n\n# Generated with SomeTool\n"
	cleaned, err := CleanCommitMessage(rawHookMessage)
	if err != nil {
		t.Fatalf("CleanCommitMessage: %v", err)
	}
	hookAnalysis, err := AnalyzeCommit(cleaned)
	if err != nil || !hookAnalysis.Valid {
		t.Fatalf("cleaned hook message should pass, got %+v, %v", hookAnalysis, err)
	}
	assertAttributionRefused(t, rawHookMessage, "# Generated with SomeTool")
}

func TestAnalyzeCommit_Boundary_AttributionDeduplicationOrderAndScale(t *testing.T) {
	dupMsg := "feat(planning): check deduplication\n\n" +
		"Generated with AlphaTool\n" +
		"Generated with BetaTool\n" +
		"Generated with AlphaTool\n\n" +
		"Co-authored-by: Claude <noreply@anthropic.com>\n" +
		"Co-authored-by: GitHub Copilot\n" +
		"Co-authored-by: Claude <noreply@anthropic.com>"
	analysis, err := AnalyzeCommit(dupMsg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantOrder := []string{
		"no tool attribution (fleet rule): Generated with AlphaTool; fix: drop the line",
		"no tool attribution (fleet rule): Generated with BetaTool; fix: drop the line",
		"no tool attribution (fleet rule): Co-authored-by: Claude <noreply@anthropic.com>; fix: drop the line",
		"no tool attribution (fleet rule): Co-authored-by: GitHub Copilot; fix: drop the line",
	}
	if len(analysis.Errors) != len(wantOrder) {
		t.Fatalf("got %d errors %v, want %d", len(analysis.Errors), analysis.Errors, len(wantOrder))
	}
	for i := 0; i < len(wantOrder); i++ {
		if analysis.Errors[i] != wantOrder[i] {
			t.Fatalf("Errors[%d] = %q, want %q", i, analysis.Errors[i], wantOrder[i])
		}
	}

	const distinctLines = 60000
	var b strings.Builder
	b.WriteString("feat(planning): scale check\n\n")
	for i := 0; i < distinctLines; i++ {
		fmt.Fprintf(&b, "Generated with Tool-%d\n", i)
	}
	// Scale is checked by count only: a wall-clock bound depends on host load and fails under it.
	errs := commitAttributionErrors(b.String())
	if len(errs) != distinctLines {
		t.Fatalf("got %d attribution errors, want %d", len(errs), distinctLines)
	}
}

func assertAttributionRefused(t *testing.T, message, offendingLine string) {
	t.Helper()
	analysis, err := AnalyzeCommit(message)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if analysis.Valid {
		t.Fatalf("expected commit to be refused for attribution, but was valid")
	}
	for _, e := range analysis.Errors {
		if strings.Contains(e, "no tool attribution") && strings.Contains(e, "fleet rule") &&
			strings.Contains(e, "drop the line") && strings.Contains(e, offendingLine) {
			return
		}
	}
	t.Fatalf("did not find expected refusal message for %q in %v", offendingLine, analysis.Errors)
}

// TestCommitAttributionErrors_Boundary_LineBound verifies that a stored message over the line
// bound is refused outright, so a footer past the bound cannot pass unchecked, while a message of
// exactly the bound is analysed as usual.
func TestCommitAttributionErrors_Boundary_LineBound(t *testing.T) {
	filler := strings.Repeat("body line\n", maxCommitMessageLines-2)
	atBound := "feat(forge): bound\n" + filler + "plain last line"
	if errs := commitAttributionErrors(atBound); len(errs) != 0 {
		t.Fatalf("message of exactly %d lines: got %v, want no errors", maxCommitMessageLines, errs)
	}
	over := "feat(forge): bound\n" + filler + "plain line\nGenerated with AlphaTool"
	errs := commitAttributionErrors(over)
	if len(errs) != 1 || !strings.Contains(errs[0], "more than") {
		t.Fatalf("message of %d lines with a footer past the bound: got %v, want the over-bound refusal",
			maxCommitMessageLines+1, errs)
	}
}

// TestCommitBodyWidthErrors_Boundary_LineBound verifies that a stored message over the line
// bound is refused outright, so body lines past the bound cannot pass unchecked.
func TestCommitBodyWidthErrors_Boundary_LineBound(t *testing.T) {
	filler := strings.Repeat("body line\n", maxCommitMessageLines-2)
	atBound := "feat(forge): bound\n" + filler + "plain last line"
	if errs := commitBodyWidthErrors(atBound); len(errs) != 0 {
		t.Fatalf("message of exactly %d lines: got %v, want no errors", maxCommitMessageLines, errs)
	}
	over := "feat(forge): bound\n" + filler + "plain line\n" + strings.Repeat("x", 80)
	errs := commitBodyWidthErrors(over)
	if len(errs) != 1 || !strings.Contains(errs[0], "more than") || !strings.Contains(errs[0], "body width") {
		t.Fatalf("message of %d lines over bound: got %v, want over-bound refusal",
			maxCommitMessageLines+1, errs)
	}
}
