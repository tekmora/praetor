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
// in trailers and footers is refused naming line, rule, and fix without echoing text.
var attributionRefusedCases = []struct {
	name          string
	message       string
	wantLine      int
	offendingLine string
}{
	{
		name:          "footer in conventional subject",
		message:       "fix: Generated with Codex.",
		wantLine:      1,
		offendingLine: "Generated with Codex",
	},
	{
		name:          "footer after scope with colon",
		message:       "fix(parser: errors): Generated with Codex.",
		wantLine:      1,
		offendingLine: "Generated with Codex",
	},
	{
		name: "banned coauthor no colon",
		message: "feat(planning): implement commit check\n\n" +
			"Co-authored-by Claude <noreply@anthropic.com>",
		wantLine:      3,
		offendingLine: "Co-authored-by Claude",
	},
	{
		name: "banned coauthor copilot",
		message: "feat(planning): implement commit check\n\n" +
			"Co-authored-by: GitHub Copilot",
		wantLine:      3,
		offendingLine: "GitHub Copilot",
	},
	{
		name: "banned coauthor lowercase",
		message: "feat(planning): implement commit check\n\n" +
			"co-authored-by: claude",
		wantLine:      3,
		offendingLine: "co-authored-by: claude",
	},
	{
		name: "generated with footer",
		message: "feat(planning): implement commit check\n\n" +
			"Generated with Claude Code",
		wantLine:      3,
		offendingLine: "Generated with Claude Code",
	},
	{
		name: "robot emoji footer",
		message: "feat(planning): implement commit check\n\n" +
			"🤖 Generated with [Claude Code](https://example.org)",
		wantLine:      3,
		offendingLine: "🤖",
	},
	{
		name: "banned coauthor bot bracket",
		message: "feat(planning): implement commit check\n\n" +
			"Co-authored-by: Bot-[bot] <bot@example.com>",
		wantLine:      3,
		offendingLine: "Bot-[bot]",
	},
	{
		name: "banned coauthor dependabot",
		message: "feat(planning): implement commit check\n\n" +
			"Co-authored-by: dependabot[bot] <dependabot[bot]@users.noreply.github.com>",
		wantLine:      3,
		offendingLine: "dependabot",
	},
	{
		name: "banned token anthropic",
		message: "feat(test): check\n\n" +
			"Co-authored-by: Anthropic <dev@anthropic.com>",
		wantLine:      3,
		offendingLine: "Anthropic",
	},
	{
		name: "banned token openai",
		message: "feat(test): check\n\n" +
			"Co-authored-by: OpenAI <dev@openai.com>",
		wantLine:      3,
		offendingLine: "OpenAI",
	},
	{
		name: "banned token chatgpt",
		message: "feat(test): check\n\n" +
			"Co-authored-by: ChatGPT <dev@openai.com>",
		wantLine:      3,
		offendingLine: "ChatGPT",
	},
	{
		name: "banned token gpt",
		message: "feat(test): check\n\n" +
			"Co-authored-by: GPT-4 <dev@openai.com>",
		wantLine:      3,
		offendingLine: "GPT-4",
	},
	{
		name: "banned token codex",
		message: "feat(test): check\n\n" +
			"Co-authored-by: Codex <dev@openai.com>",
		wantLine:      3,
		offendingLine: "Codex",
	},
	{
		name: "banned token gemini",
		message: "feat(test): check\n\n" +
			"Co-authored-by: Gemini <dev@google.com>",
		wantLine:      3,
		offendingLine: "Gemini",
	},
	{
		name: "banned token cursor",
		message: "feat(test): check\n\n" +
			"Co-authored-by: Cursor <dev@cursor.sh>",
		wantLine:      3,
		offendingLine: "Cursor",
	},
	{
		name: "banned token opencode",
		message: "feat(test): check\n\n" +
			"Co-authored-by: OpenCode <dev@example.org>",
		wantLine:      3,
		offendingLine: "OpenCode",
	},
	{
		name: "banned token antigravity",
		message: "feat(test): check\n\n" +
			"Co-authored-by: Antigravity <dev@example.org>",
		wantLine:      3,
		offendingLine: "Antigravity",
	},
	{
		name: "folded coauthor continuation names claude",
		message: "feat(planning): implement commit check\n\n" +
			"Co-authored-by: Human\n" +
			" Claude <human@example.com>\n" +
			"Signed-off-by: Human <human@example.com>",
		wantLine:      3,
		offendingLine: "Claude",
	},
	{
		name: "folded coauthor tab continuation names anthropic noreply",
		message: "feat(planning): implement commit check\n\n" +
			"Co-authored-by: Helper\n" +
			"\t<noreply@anthropic.com>",
		wantLine:      3,
		offendingLine: "anthropic",
	},
	{
		name: "folded coauthor multi-line continuation",
		message: "feat(planning): implement commit check\n\n" +
			"Co-authored-by: Jane Doe\n" +
			" <jane@example.org>\n" +
			" (pair session with Codex)",
		wantLine:      3,
		offendingLine: "Codex",
	},
	{
		name: "comment-prefixed generated-with footer in stored commit",
		message: "feat(planning): implement commit check\n\n" +
			"# Generated with Codex",
		wantLine:      3,
		offendingLine: "Codex",
	},
	{
		name: "markdown heading co-authored footer in stored commit",
		message: "feat(planning): implement commit check\n\n" +
			"### Co-authored by Claude Code",
		wantLine:      3,
		offendingLine: "Claude",
	},
}

// TestAnalyzeCommit_Negative_AttributionRefused checks every refused attribution form.
func TestAnalyzeCommit_Negative_AttributionRefused(t *testing.T) {
	for _, tc := range attributionRefusedCases {
		t.Run(tc.name, func(t *testing.T) { assertAttributionRefused(t, tc.message, tc.wantLine, tc.offendingLine) })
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
		{"folded model", "Lane: review\n gpt-6.3-astra", true},
		{"assisted", "Assisted-by: agy", true},
		{"generated", "Generated-by: GitHub Copilot", true},
		{"co-developed", "Co-developed-by: claude-sonnet-4", true},
		{"produced", "Produced-by: Cursor", true},
		{"described errors", "We handle errors produced by OpenAI.", false},
		{"described output", "This change parses files written by Codex.", false},
		{"wrapped prose", "The patch was\ndrafted by Aider.", false},
		{"free prose", "This change was implemented by Codex.", false},
		{"second sentence", "Tests passed. Generated with Gemini.", false},
		{"inline label", "Check the Attribution: Codex example.", false},
		{"plain label", "Disclosure Written by Codex.", false},
		{"unknown key", "Settings: Codex", false},
		{"leading robot", "🤖 Automation status", false},
		{"bare verb", "Written by Codex.", false},
		{"lane verbs", "The changes were drafted on the agy and Codex lanes.", false},
		{"no identifier", "A lane (gpt-6.3-astra) did the work.", false},
		{"plain lane", "Lane: lane-2181-fix3-20261220, judged.", false},
		{"exemption", "Lane-Exemption: engine-codex-stale-exhausted-marker-20261219-exemption", false},
		{"routing", "The agy model lineup routes reviews to gemini-4-neon-high.", false},
		{"code span", "Set the routing default to `gemini-4-neon-high`.", false},
		{"quoted syntax", "Document the `lane (gemini-4-neon-high)` syntax.", false},
		{"person", "Co-authored-by: Jane Doe <jane@example.org>", false},
		{"signoff", "Signed-off-by: Jane Doe <jane@openai.com>", false},
		{"substring", "Lane: codexterity", false},
		{"non-model", "The lane (review only) has no write access.", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkCommitAndPRAttribution(t, subject, checklist, tc.body, tc.refuse)
		})
	}
}

// assertDiagnosticVerdict verifies one check's validity, exact diagnostics, and absence of echoed text.
func assertDiagnosticVerdict(t *testing.T, label string, valid, refuse bool, got, want []string, forbidden string) {
	t.Helper()
	if valid == refuse || !slices.Equal(got, want) {
		t.Errorf("%s: want valid=%v errors=%v, got valid=%v errors=%v", label, !refuse, want, valid, got)
	}
	if refuse && strings.Contains(strings.Join(got, "\n"), forbidden) {
		t.Errorf("%s diagnostic echoed %q: %v", label, forbidden, got)
	}
}

// checkCommitAndPRAttribution expects location-only diagnostics without echoed text on otherwise valid inputs.
func checkCommitAndPRAttribution(t *testing.T, subject, checklist, body string, refuse bool) {
	t.Helper()
	var wantCommit, wantPR []string
	firstLine, _, _ := strings.Cut(body, "\n")
	if refuse {
		wantCommit = []string{attributionDiagnostic("commit message", 3)}
		wantPR = []string{attributionDiagnostic("pull request body", strings.Count(checklist, "\n")+2)}
	}
	commit, err := AnalyzeCommit(subject + "\n\n" + body)
	if err != nil {
		t.Fatalf("commit analyze error: %v", err)
	}
	assertDiagnosticVerdict(t, "commit", commit.Valid, refuse, commit.Errors, wantCommit, firstLine)
	pr, err := ValidatePRChecklist(checklist + "\n" + body)
	if err != nil {
		t.Fatalf("PR validate error: %v", err)
	}
	assertDiagnosticVerdict(t, "PR", pr.Valid, refuse, pr.Errors, wantPR, firstLine)
}

// TestCommitAndPRLaneAttribution distinguishes client credits from routing and labels.
func TestCommitAndPRLaneAttribution(t *testing.T) {
	const subject = "fix: clear a stale codex window"
	checklist := prChecklistBoxes + fencedReceipt(t, "~~~receipt", "~~~")
	for _, tc := range []struct {
		name, body string
		refuse     bool
	}{
		{"plain lane slug", "lane-ops (Codex)", true},
		{"single letter ID", "Lane X (Codex).", true},
		{"client with display name", "lane-ops (Claude Code)", true},
		{"numeric ID", "Lane 42 (Codex)", true},
		{"lane round", "Lane round engine-admit-r1 (codex).", true},
		{"lane ID", "Lane engine-f5-r8 (codex) wrote it.", true},
		{"draft by ID", "Draft by lane ops-card-r1 (gemini-3.8-flash-high);", true},
		{"hyphenated lane", "Draft by lane-ops-r1 (Codex).", true},
		{"round colon", "Lane round: x (codex).", true},
		{"lane routing", "Lane routing (Codex) now reads the ledger.", false},
		{"lane selection", "Lane selection (claude) is documented in docs.", false},
		{"no lane ID", "Add a lane (codex) selector to the router.", false},
		{"lane held job", "The Codex lane held one job.", false},
		{"model routing", "Route the model to the Codex lane.", false},
		{"neutral round", "Lane round release-2 (review only).", false},
		{"bold key plain label", "**Lane:** lane-codex-fix", false},
		{"formatted ID", "**Lane**: lane-codex-fix, judged.", false},
		{"client in label", "Lane: lane-codex-stale-marker-fix-20261220", false},
		{"judged label", "Lane: lane-codex-stale-marker-fix-20261220, judged.", false},
		{"outside label", "Lane: lane-codex-fix Codex, judged.", true},
		{"after suffix", "Lane: lane-codex-fix, judged by Gemini.", true},
		{"other key", "Assisted-by: lane-codex-fix", true},
		{"coauthored", "Coauthored-by: Codex", true},
		{"coauthored bot", "Coauthored-by : helper[bot]", true},
		{"spaced colon", "Assisted-by : Gemini", true},
		{"human", "Coauthored-by : Jane Doe", false},
		{"wrapped input", "We handle errors\nproduced by OpenAI.", false},
		{"masked round", "Example: `Lane round x\n(codex)`.", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkCommitAndPRAttribution(t, subject, checklist, tc.body, tc.refuse)
		})
	}
}

// TestCommitAndPRAttributionMarkup checks structured footers and code examples on both paths.
func TestCommitAndPRAttributionMarkup(t *testing.T) {
	checklist := prChecklistBoxes + fencedReceipt(t, "~~~receipt", "~~~")
	for _, tc := range []struct {
		name, body string
		refuse     bool
	}{
		{"linked name", "Generated with [Claude Code](https://example.org)", true},
		{"linked footer", "[Generated with Claude Code](https://example.org)", true},
		{"bold", "Generated with **Claude Code**", true},
		{"bold prefix", "**Generated with** [Claude Code](https://example.org)", true},
		{"emoji variant", "🤖️ Generated with 🤖️ _Claude Code_", true},
		{"italic", "Generated with _Codex_", true},
		{"subscript", "<sub>Generated with <sub>Gemini</sub></sub>", true},
		{"robot", "Generated with 🤖 **Codex** 🤖", true},
		{"full italic", "_Generated with Codex_", true},
		{"name only in prose", "The patch was generated with Codex.", false},
		{"nonbreaking", "Generated\u00a0with\u00a0Claude Code", true},
		{"coauthor label", "Co-authored: **Codex**", true},
		{"decorated coauthor key", "**Co-authored-by**: Codex", true},
		{"coauthor link", "Co-authored by [Codex](https://example.org)", true},
		{"coauthor italic", "Co-authored-by: _Codex_", true},
		{"coauthor with", "Co-authored with **GitHub Copilot**", true},
		{"coauthor sub", "<sub>Co-authored-by: 🤖 Gemini</sub>", true},
		{"human", "Co-authored by [Jane Doe](https://example.org)", false},
		{"link destination", "Generated with [a script](https://codex.example)", false},
		{"code client", "Generated with `Codex`", false},
		{"inline bullet", "- `Generated with Codex.`", false},
		{"code prefix", "`files` Generated with Codex", false},
		{"paragraph break", "Generated with\n \t\nCodex", false},
		{"fence break", "Generated with\n~~~\nexample\n~~~\nCodex.", false},
		{"tilde trailer", "~~~text\nLane: Codex\n~~~", false},
		{"backtick trailer", "```text\nLane: Codex\n```", false},
		{"inline trailer", "Example: `\nLane: Codex\n`", false},
		{"masked continuation", "Lane: review\n `Codex`", false},
		{"visible trailer", "Lane: Codex\n~~~\nexample\n~~~", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkCommitAndPRAttribution(t, "fix: parse credits", checklist, tc.body, tc.refuse)
		})
	}
}

// TestCommitAndPRLaneRouting covers conventional subjects and ordinary PR prose.
func TestCommitAndPRLaneRouting(t *testing.T) {
	checklist := prChecklistBoxes + fencedReceipt(t, "~~~receipt", "~~~")
	for _, tc := range []struct{ name, description string }{
		{"in lane", "route reviews in a Codex lane"},
		{"route the patch", "route the patch in a Codex lane"},
		{"on lanes", "schedule jobs on the agy and Codex lanes"},
		{"with lane", "route reviews with a Gemini lane"},
		{"by lane", "parse reports produced by a Codex lane"},
		{"work", "Work on the Codex lane resumes after the reset."},
		{"worktree", "The commit was created in the Claude Code worktree."},
		{"author", "Implemented by Codex Harris."},
		{"settings", "Created in the Claude Code settings directory."},
		{"format", "Authored in the Cursor rules format."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkCommitAndPRAttribution(t, "fix: "+tc.description, checklist, tc.description, false)
		})
	}
}

// TestValidatePRAttribution_Boundary checks single-paragraph PRs, folded trailers, leading blank lines
// and untyped attribution subjects without echoing refused lines.
func TestValidatePRAttribution_Boundary(t *testing.T) {
	for _, tc := range []struct {
		name     string
		body     string
		wantLine int
		refused  string
	}{
		{"single paragraph", "Lane: Codex", 1, "Codex"},
		{"unspaced lane value", "Lane:review-1 (Gemini)\n\nMore.", 1, "Gemini"},
		{"parenthesised client", "Lane: lane-review-r1 (Codex)\n\nMore.", 1, "Codex"},
		{"indented lane", "Order: X\n Lane: Codex", 2, "Codex"},
		{"middle footer", "Generated with agy.\n\nMore text.", 1, "agy"},
		{"later list item", "- Details\n- Generated with Codex.", 2, "Codex"},
		{"later heading", "Summary\n## Generated with Codex", 2, "Codex"},
		{"later quote", "Summary\n> Generated with Codex.", 2, "Codex"},
		{"later checkbox", "Next\n- [x] Generated with Codex.", 2, "Codex"},
		{"later label", "Summary\n**Credit:** Generated with Codex.", 2, "Codex"},
		{"trailer after example", "~~~\nLane: sample\n~~~\nLane: review\n Codex", 4, "Codex"},
		{"after fence", "```\nExample\n```\nGenerated with Codex.", 4, "Codex"},
		{"after span", "`Example\nends here`\nGenerated with Codex.", 3, "Codex"},
		{"separate paragraphs", "`Example\n\nGenerated with Codex.\n`", 3, "Codex"},
		{"whitespace break", "`Example\n \t\nGenerated with Codex.\n`", 3, "Codex"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertAttributionRefused(t, "fix: validate attribution\n\n"+tc.body, tc.wantLine+2, tc.refused)
			res, err := ValidatePRChecklist(tc.body)
			want := attributionDiagnostic("pull request body", tc.wantLine)
			if err != nil || !slices.Contains(res.Errors, want) {
				t.Fatalf("missing %q: %+v, %v", want, res, err)
			}
			if strings.Contains(strings.Join(res.Errors, "\n"), tc.refused) {
				t.Fatalf("PR diagnostic echoed %q: %v", tc.refused, res.Errors)
			}
		})
	}
	assertAttributionRefused(t, "\n\nfix: leading blank lines\n\nLane: Codex", 5, "Codex")
	assertAttributionRefused(t, "Generated with Codex-Untyped.", 1, "Codex-Untyped")
}

// TestAnalyzeCommit_Boundary_CommentedFooterCleanedInHookRefusedInStoredCommit verifies git comment cleanup vs stored commits.
func TestAnalyzeCommit_Boundary_CommentedFooterCleanedInHookRefusedInStoredCommit(t *testing.T) {
	rawHookMessage := "feat(planning): implement commit check\n\n# Generated with Codex\n"
	cleaned, err := CleanCommitMessage(rawHookMessage)
	if err != nil {
		t.Fatalf("CleanCommitMessage: %v", err)
	}
	hookAnalysis, err := AnalyzeCommit(cleaned)
	if err != nil || !hookAnalysis.Valid {
		t.Fatalf("cleaned hook message should pass, got %+v, %v", hookAnalysis, err)
	}
	assertAttributionRefused(t, rawHookMessage, 3, "Codex")
}

// TestAnalyzeCommit_Boundary_AttributionDeduplicationOrderAndScale verifies same-line deduplication,
// ascending physical line order across folded trailers, zero echoed text, and 60k-line scale.
func TestAnalyzeCommit_Boundary_AttributionDeduplicationOrderAndScale(t *testing.T) {
	dupMsg := "feat(planning): check deduplication\n\n" +
		"Generated with Gemini\n" +
		"Attribution: Generated with Codex and Gemini.\n\n" +
		"Co-authored-by: Human\n" +
		" Claude <noreply@anthropic.com>\n" +
		"Lane: Written by Codex\n" +
		"Co-authored-by: GitHub Copilot"
	analysis, err := AnalyzeCommit(dupMsg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantOrder := []string{
		attributionDiagnostic("commit message", 3),
		attributionDiagnostic("commit message", 4),
		attributionDiagnostic("commit message", 6),
		attributionDiagnostic("commit message", 8),
		attributionDiagnostic("commit message", 9),
	}
	if !slices.Equal(analysis.Errors, wantOrder) {
		t.Fatalf("got errors %v, want %v", analysis.Errors, wantOrder)
	}
	for _, token := range []string{"Codex", "Gemini", "Claude", "Copilot"} {
		if strings.Contains(strings.Join(analysis.Errors, "\n"), token) {
			t.Fatalf("diagnostic echoed %q: %v", token, analysis.Errors)
		}
	}

	const distinctLines = 60000
	message := "feat: scale\n\n" + strings.Repeat("Lane: Codex\n", distinctLines)
	if got := len(attributionRefusedLines(message)); got != distinctLines {
		t.Fatalf("got %d distinct locations, want %d", got, distinctLines)
	}
}

// assertAttributionRefused checks that message fails attribution at wantLine and never echoes forbidden.
func assertAttributionRefused(t *testing.T, message string, wantLine int, forbidden string) {
	t.Helper()
	analysis, err := AnalyzeCommit(message)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if analysis.Valid {
		t.Fatalf("expected commit to be refused for attribution, but was valid")
	}
	want := attributionDiagnostic("commit message", wantLine)
	if !slices.Contains(analysis.Errors, want) {
		t.Fatalf("did not find expected refusal %q in %v", want, analysis.Errors)
	}
	if forbidden != "" && strings.Contains(strings.ToLower(strings.Join(analysis.Errors, "\n")), strings.ToLower(forbidden)) {
		t.Fatalf("commit errors echoed forbidden %q in %v", forbidden, analysis.Errors)
	}
}

// TestCommitAttributionErrors_Boundary_LineBound verifies that a stored message over the line
// bound is refused outright, so a footer past the bound cannot pass unchecked, while a message of
// exactly the bound is analysed as usual.
func TestCommitAttributionErrors_Boundary_LineBound(t *testing.T) {
	filler := strings.Repeat("body line\n", maxCommitMessageLines-2)
	atBound := "feat(forge): bound\n" + filler + "plain last line"
	if errs, _ := attributionErrors(atBound, commitMessage); len(errs) != 0 {
		t.Fatalf("message of exactly %d lines: got %v, want no errors", maxCommitMessageLines, errs)
	}
	over := "feat(forge): bound\n" + filler + "plain line\nGenerated with Gemini"
	errs, _ := attributionErrors(over, commitMessage)
	if len(errs) != 1 || !strings.Contains(errs[0], "more than") {
		t.Fatalf("message of %d lines with a footer past the bound: got %v, want the over-bound refusal",
			maxCommitMessageLines+1, errs)
	}
}

// TestAnalyzeCommit_AttributionOverBound checks subject diagnostics when the full scan is refused.
func TestAnalyzeCommit_AttributionOverBound(t *testing.T) {
	for _, tc := range []struct {
		name, subject string
		redact        bool
	}{
		{"credit", "Generated with Codex-SubjectMarker.", true},
		{"prose", "Written by Codex-SubjectMarker.", true},
		{"robot", "🤖 SubjectMarker", true},
		{"leading blanks", "\n \t\r\nLane: Codex-SubjectMarker", true},
		{"ordinary subject", "Invalid SubjectMarker", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			message := tc.subject + strings.Repeat("\n", maxCommitMessageLines) + "end"
			result, err := AnalyzeCommit(message)
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(result.Errors, "\n")
			if result.Valid || !strings.Contains(got, "Commit subject must") || !strings.Contains(got, "check its attribution in part") {
				t.Fatal("expected both subject and attribution bound refusals")
			}
			if strings.Contains(got, "SubjectMarker") == tc.redact {
				t.Errorf("incorrect subject redaction, want redact=%v", tc.redact)
			}
		})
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

// TestCommitAndPRAttributionPrefixes pairs each credit with a description of its subject matter.
func TestCommitAndPRAttributionPrefixes(t *testing.T) {
	checklist := prChecklistBoxes + fencedReceipt(t, "~~~receipt", "~~~")
	for _, prefix := range []string{"- ", "* ", "+ ", "1) ", "> ", "## ", "- [ ] ", "- [x] ", "Note: ", "> - [x] "} {
		t.Run(prefix, func(t *testing.T) {
			checkCommitAndPRAttribution(t, "fix: parse credits", checklist, prefix+"Generated with Codex.", true)
			checkCommitAndPRAttribution(t, "fix: parse credits", checklist, prefix+"Parse files written by Codex.", false)
		})
	}
}

// TestValidatePRAttribution_MiddleTrailers checks keys anywhere outside code on both paths.
func TestValidatePRAttribution_MiddleTrailers(t *testing.T) {
	checklist := prChecklistBoxes + fencedReceipt(t, "~~~receipt", "~~~")
	for _, key := range []string{
		"Lane", "Co-authored-by", "Coauthored-by", "Assisted-by", "Generated-by", "Produced-by", "Co-developed-by",
		"Attribution", "Disclosure", "AI disclosure", "Provenance", "Credit", "Origin", "Source",
		"Agent", "Tool", "Model", "Author", "AI", "Reviewer",
	} {
		t.Run(key, func(t *testing.T) {
			checkCommitAndPRAttribution(t, "docs: explain examples", checklist, key+": Gemini\n\nMore.", true)
			checkCommitAndPRAttribution(t, "docs: explain examples", checklist, "`"+key+": Gemini`\n\nMore.", false)
		})
	}
}

// TestCommitAndPRAttributionDisplayNames keeps display names specific to trailer values.
func TestCommitAndPRAttributionDisplayNames(t *testing.T) {
	checklist := prChecklistBoxes + fencedReceipt(t, "~~~receipt", "~~~")
	for _, model := range []string{"Opus", "Sonnet", "Haiku", "Fable", "Grok", "Llama", "Qwen", "Kiro", "DeepSeek", "Carbon", "Junie", "Goose", "Devin", "Kimi", "AI"} {
		t.Run(model, func(t *testing.T) {
			for _, name := range []string{model, model + "-4.2-high", model + "3.5"} {
				checkCommitAndPRAttribution(t, "fix: parse names", checklist, "Assisted-by: "+name, true)
				checkCommitAndPRAttribution(t, "fix: parse names", checklist, "Written by "+name+".", false)
			}
			checkCommitAndPRAttribution(t, "fix: parse names", checklist, "Lane: "+model+"wood", false)
		})
	}
}

// TestCommitAndPRAttributionClaims checks structured credits against engineering prose.
func TestCommitAndPRAttributionClaims(t *testing.T) {
	checklist := prChecklistBoxes + fencedReceipt(t, "~~~receipt", "~~~")
	for _, tc := range []struct{ name, credit, description string }{
		{"Gemini ID", "Generated with gemini-4-carbon-high.", "Route on the gemini-4-carbon-high lane."},
		{"GPT ID", "Generated with gpt-6.3-astra.", "Schedule work on a gpt-6.3-astra lane."},
		{"two words", "Generated with GitHub Copilot.", "Parse files written by GitHub Copilot."},
		{"disclosure", "Disclosure: Written by Codex.", "Disclosure settings in Codex."},
		{"attribution", "**Attribution:** Written by Gemini.", "Attribution in Gemini logs."},
		{"list key", "- Lane: Codex", "- Lane: lane-codex-fix"},
		{"quote key", "> Generated-by: Gemini", "> Generated-by: standardsctl"},
		{"visible after code", "Lane: `review`Codex", "Lane: `review Codex`"},
		{"coauthor", "Coauthored-by Codex", "Coauthored-by Jane Doe"},
		{"colon", "Assisted-by:Codex", "Assisted-by Codex"},
		{"label", "Lane : lane-codex-fix (Gemini)", "Lane : lane-codex-fix"},
		{"judged", "Lane : lane-codex-fix, judged by Gemini", "Lane : lane-codex-fix, judged"},
		{"HTML footer", "<!-- Generated with Gemini -->", "<!-- Generated with go generate -->"},
		{"generator", "- Generated with Codex", "- Generated with go generate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkCommitAndPRAttribution(t, "fix: parse claims", checklist, tc.credit, true)
			checkCommitAndPRAttribution(t, "fix: parse claims", checklist, tc.description, false)
		})
	}
}

// TestCommitAndPRAttributionExamples keeps code in subject position and hides example footers.
func TestCommitAndPRAttributionExamples(t *testing.T) {
	checklist := prChecklistBoxes + fencedReceipt(t, "~~~receipt", "~~~")
	for name, body := range map[string]string{
		"inline subject":           "`errors` produced by OpenAI",
		"inline after punctuation": "Details. `files` written by Codex",
		"full line":                "Check\n`files`\nwritten by Codex",
		"span across lines":        "`sample\noutput` produced by OpenAI",
		"fenced robot":             "~~~\n🤖 credit\n~~~",
		"inline footer":            "`\nGenerated with Codex\n`",
		"shell":                    "```sh\n# Generated by Gemini\n```",
		"yaml":                     "~~~yaml\n# Created with Claude Code\n~~~",
		"wrapped generator":        "The files are\ngenerated by standardsctl adopt",
		"unknown generator":        "Generated with SomeTool",
		"client substring":         "Generated with CopilotUniqueMarker",
		"commented generator":      "# Generated with SomeTool",
		"inline unknown footer":    "`\nGenerated with SomeTool\n`",
		"unknown creator":          "Created by SomeTool",
		"wrapped files":            "Parse files\nwritten by Codex.",
		"wrapped routing":          "Schedule jobs\non a Codex lane.",
		"fable":                    "This fable describes a sonnet.",
	} {
		t.Run(name, func(t *testing.T) {
			checkCommitAndPRAttribution(t, "docs: explain examples", checklist, body, false)
		})
	}
}

// TestCommitAndPRAttributionLimit checks the exact cap and the first omitted location.
func TestCommitAndPRAttributionLimit(t *testing.T) {
	for _, count := range []int{20, 21} {
		body := strings.Repeat("Lane: Codex\n", count)
		for _, where := range []string{"commit message", "pull request body"} {
			errs, lines := attributionErrors(body, where)
			var want []string
			for i := 1; i <= 20; i++ {
				want = append(want, attributionDiagnostic(where, i))
			}
			if count > 20 {
				want = append(want, "no tool attribution (fleet rule): "+where+" has 21 offending lines in total")
			}
			if len(lines) != count || !slices.Equal(errs, want) {
				t.Errorf("%s: %d locations, got %v, want %v", where, len(lines), errs, want)
			}
		}
	}
}
