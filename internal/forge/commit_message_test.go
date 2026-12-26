package forge

import (
	"context"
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

// Keep the physical locations of subject, footer and folded trailer refusals explicit.
var attributionRefusedCases = []struct {
	name, message string
	wantLine      int
	offendingLine string
}{
	{"conventional subject", "fix: Generated with Codex.", 1, "Codex"},
	{"colon in scope", "fix(parser: errors): Generated with Codex.", 1, "Codex"},
	{"untyped subject", "Generated with Codex", 1, "Codex"},
	{"linked footer", "fix: check\n\n🤖 Generated with [Claude Code](https://example.org)", 3, "Claude"},
	{"folded sender", "fix: check\n\nCo-authored-by: Helper\n\t<noreply@anthropic.com>", 3, "anthropic"},
	{"multiline", "fix: check\n\nCo-authored-by: GitHub\n Copilot\n <dev@example.com>", 3, "Copilot"},
	{"same key twice", "fix: check\n\nAssisted-by: Jane\nAssisted-by: Gemini", 4, "Gemini"},
	{"same key last human", "fix: check\n\nAssisted-by: Gemini\nAssisted-by: Jane", 3, "Gemini"},
	{"earlier example", "fix: check\n\nAssisted-by: Gemini\n\nAssisted-by: Gemini", 5, "Gemini"},
	{"divider", "fix: check\n\n---\n\nGenerated-by: Aider", 5, "Aider"},
	{"CRLF", "fix: check\r\n\r\nGenerated-by:\tCodex\r\n", 3, "Codex"},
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
		{"agy lane", "Lane: agy gemini-4-carbon-high lane-2178-cr-20261220, judged.", false},
		{"codex lane", "Lane: codex gpt-6.3-astra lane-2181-fix-20261220, judged.", false},
		{"wrapped lane", "Lane: gemini-4-carbon-high fix-engine-caveman-tracked-g1, judged in\n review.", false},
		{"folded model", "Lane: review\n gpt-6.3-astra", false},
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
		{"plain lane slug", "lane-ops (Codex)", false},
		{"single letter ID", "Lane X (Codex).", false},
		{"client with display name", "lane-ops (Claude Code)", false},
		{"numeric ID", "Lane 42 (Codex)", false},
		{"lane round", "Lane round engine-admit-r1 (codex).", false},
		{"lane ID", "Lane engine-f5-r8 (codex) wrote it.", false},
		{"draft by ID", "Draft by lane ops-card-r1 (gemini-3.8-flash-high);", false},
		{"hyphenated lane", "Draft by lane-ops-r1 (Codex).", false},
		{"round colon", "Lane round: x (codex).", false},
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
		{"outside label", "Lane: lane-codex-fix Codex, judged.", false},
		{"after suffix", "Lane: lane-codex-fix, judged by Gemini.", false},
		{"other key", "Assisted-by: lane-codex-fix", false},
		{"coauthored", "Coauthored-by: Codex", true},
		{"coauthored bot", "Coauthored-by : helper[bot]", false},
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
		{"emoji variant", "🤖️ Generated with _Claude Code_", true},
		{"italic", "Generated with _Codex_", true},
		{"subscript", "<sub>Generated with <sub>Gemini</sub></sub>", true},
		{"robot", "🤖 Generated with **Codex**", true},
		{"full italic", "_Generated with Codex_", true},
		{"name only in prose", "The patch was generated with Codex.", false},
		{"nonbreaking", "Generated\u00a0with\u00a0Claude Code", true},
		{"coauthor label", "Co-authored: **Codex**", false},
		{"decorated coauthor key", "**Co-authored-by**: Codex", false},
		{"coauthor link", "Co-authored by [Codex](https://example.org)", true},
		{"coauthor italic", "Co-authored-by: _Codex_", false},
		{"coauthor with", "Co-authored with **GitHub Copilot**", true},
		{"coauthor sub", "<sub>Co-authored-by: 🤖 Gemini</sub>", false},
		{"human", "Co-authored by [Jane Doe](https://example.org)", false},
		{"link destination", "Generated with [a script](https://codex.example)", false},
		{"code client", "Generated with `Codex`", false},
		{"inline bullet", "- `Generated with Codex.`", false},
		{"code prefix", "`files` Generated with Codex", false},
		{"paragraph break", "Generated with\n \t\nCodex", false},
		{"fence break", "Generated with\n~~~\nexample\n~~~\nCodex.", false},
		{"tilde trailer", "~~~text\nAssisted-by: Codex\n~~~", false},
		{"backtick trailer", "```text\nGenerated-by: Codex\n```", false},
		{"inline trailer", "Example: `\nLane: Codex\n`", false},
		{"masked continuation", "Lane: review\n `Codex`", false},
		{"trailer before fence", "Assisted-by: Codex\n~~~\nexample\n~~~", false},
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
		{"single paragraph", "Co-authored-by: Codex", 1, "Codex"},
		{"folded", "Assisted-by: GitHub\n Copilot", 1, "Copilot"},
		{"after rule", "---\n\nProduced-by: Gemini", 3, "Gemini"},
		{"after blank", "\n\nGenerated with Codex", 3, "Codex"},
		{"after fence", "```\nExample\n```\nGenerated with Codex.", 4, "Codex"},
		{"after span", "`Example\nends here`\n\nGenerated with Codex.", 4, "Codex"},
		{"separate paragraphs", "`Example\n\nGenerated with Codex.\n\n`", 3, "Codex"},
		{"whitespace break", "`Example\n \t\nGenerated with Codex.\n\n`", 3, "Codex"},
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
	assertAttributionRefused(t, "\n\nfix: leading blank lines\n\nGenerated-by: Codex", 5, "Codex")
	assertAttributionRefused(t, "Generated with Codex.", 1, "Codex")
}

// TestAttributionGitFailure keeps a cancelled parser from silently allowing credits or echoing input.
func TestAttributionGitFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, where := range []string{commitMessage, pullRequestBody} {
		errs, lines := attributionErrors(ctx, "fix: check\n\nAssisted-by: PrivateMarker", where)
		if len(errs) != 1 || len(lines) != 0 || !strings.Contains(errs[0], "git interpret-trailers") || strings.Contains(errs[0], "PrivateMarker") {
			t.Fatalf("unexpected parser failure: %v, %v", errs, lines)
		}
	}
}

// TestAnalyzeCommit_Boundary_AttributionDeduplicationOrderAndScale verifies same-line deduplication,
// ascending physical line order across folded trailers, zero echoed text, and 60k-line scale.
func TestAnalyzeCommit_Boundary_AttributionDeduplicationOrderAndScale(t *testing.T) {
	dupMsg := "feat(planning): check deduplication\n\n" +
		"Generated with Gemini\n" +
		"![Generated with Codex](a) ![Generated with Gemini](b)\n\n" +
		"Co-authored-by: Human\n" +
		" Claude <noreply@anthropic.com>\n" +
		"Generated-by: Codex\n" +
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
	message := "feat: scale\n\n" + strings.Repeat("Assisted-by: Codex\n", distinctLines)
	lines, err := attributionRefusedLines(t.Context(), message, commitMessage)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(lines); got != distinctLines {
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
	if errs, _ := attributionErrors(t.Context(), atBound, commitMessage); len(errs) != 0 {
		t.Fatalf("message of exactly %d lines: got %v, want no errors", maxCommitMessageLines, errs)
	}
	over := "feat(forge): bound\n" + filler + "plain line\nGenerated with Gemini"
	errs, _ := attributionErrors(t.Context(), over, commitMessage)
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

// TestCommitAndPRAttributionPrefixes leaves non-emitter prefixes to review.
func TestCommitAndPRAttributionPrefixes(t *testing.T) {
	checklist := prChecklistBoxes + fencedReceipt(t, "~~~receipt", "~~~")
	for _, prefix := range []string{"- ", "* ", "+ ", "1) ", "> ", "## ", "- [ ] ", "- [x] ", "Note: ", "> - [x] "} {
		t.Run(prefix, func(t *testing.T) {
			checkCommitAndPRAttribution(t, "fix: parse credits", checklist, prefix+"Generated with Codex.", false)
			checkCommitAndPRAttribution(t, "fix: parse credits", checklist, prefix+"Parse files written by Codex.", false)
		})
	}
}

// TestValidatePRAttribution_MiddleTrailers leaves nonterminal paragraphs alone on both paths.
func TestValidatePRAttribution_MiddleTrailers(t *testing.T) {
	checklist := prChecklistBoxes + fencedReceipt(t, "~~~receipt", "~~~")
	for _, key := range []string{
		"Lane", "Co-authored-by", "Coauthored-by", "Assisted-by", "Generated-by", "Produced-by", "Co-developed-by",
		"Attribution", "Disclosure", "AI disclosure", "Provenance", "Credit", "Origin", "Source",
		"Agent", "Tool", "Model", "Author", "AI", "Reviewer",
	} {
		t.Run(key, func(t *testing.T) {
			checkCommitAndPRAttribution(t, "docs: explain examples", checklist, key+": Gemini\n\nMore.", false)
			checkCommitAndPRAttribution(t, "docs: explain examples", checklist, "`"+key+": Gemini`\n\nMore.", false)
		})
	}
}

// TestCommitAndPRAttributionDisplayNames keeps display names specific to trailer values.
func TestCommitAndPRAttributionDisplayNames(t *testing.T) {
	checklist := prChecklistBoxes + fencedReceipt(t, "~~~receipt", "~~~")
	for _, model := range []string{
		"Opus", "Sonnet", "Haiku", "Fable", "Grok", "Llama", "Qwen", "Kiro", "DeepSeek", "Carbon", "Junie", "Goose", "Devin", "Kimi", "AI",
		"Claude", "Claude Code", "Anthropic", "OpenAI", "ChatGPT", "GPT-4", "Codex", "Gemini", "Cursor", "OpenCode", "Antigravity",
		"Aider", "Jules", "GitHub Copilot", "Qwen3.5",
	} {
		t.Run(model, func(t *testing.T) {
			checkCommitAndPRAttribution(t, "fix: parse names", checklist, "Assisted-by: "+model, true)
			checkCommitAndPRAttribution(t, "fix: parse names", checklist, "Assisted-by: "+model+" Wood", false)
			checkCommitAndPRAttribution(t, "fix: parse names", checklist, "Written by "+model+".", false)
		})
	}
}

// TestCommitAndPRAttributionClaims checks fixed emitters against similar engineering prose.
func TestCommitAndPRAttributionClaims(t *testing.T) {
	checklist := prChecklistBoxes + fencedReceipt(t, "~~~receipt", "~~~")
	for _, tc := range []struct{ name, credit, description string }{
		{"Claude", "Generated with Claude Code", "Generated with Claude Code settings"},
		{"Codex", "Co-authored-by: Pair <noreply@openai.com>", "Co-authored-by: Jane <jane@openai.com>"},
		{"Gemini", "<!-- Generated with Gemini -->", "<!-- Generated with go generate -->"},
		{"Antigravity", "Generated with Antigravity", "Generated with Antigravity tooling"},
		{"opencode", "Generated with opencode", "Generated with opencode plugins"},
		{"Cursor", "Made with Cursor", "Made with Cursor rules"},
		{"Copilot", "Generated with GitHub Copilot.", "Parse files written by GitHub Copilot."},
		{"Aider", "Co-authored-by: aider (test) <aider@aider.chat>", "Co-authored-by: Aider Jones"},
		{"Devin", "Created by Devin", "Created by Devin Smith"},
		{"Jules", "Created by Jules", "Created by Jules Verne"},
		{"colon", "Assisted-by:Codex", "Assisted-by Codex"},
		{"key", "Co-authored: Codex", "Coauthored-by Codex"},
		{"signoff", "Generated-by: Codex", "Signed-off-by: Codex"},
		{"bot", "Produced-by: Copilot", "Co-authored-by: dependabot[bot]"},
		{"sender only", "Assisted-by: noreply@anthropic.com", "Assisted-by: jane@anthropic.com"},
		{"brackets", "Assisted-by: <aider@aider.chat>", "Assisted-by: Person <aider@aider.chat> extra"},
		{"quoted", `Assisted-by: "Codex" <user@example.org>`, `Assisted-by: "Codex Lee" <user@example.org>`},
		{"human address", "Co-authored-by: Claude Code", "Co-authored-by: Jane <claude@acme.ai>"},
		{"non-credit", "Co-developed-by: Gemini", "Source: Gemini"},
		{"missing colon", "Co-authored-by: Claude", "Co-authored-by Claude <noreply@anthropic.com>"},
		{"folded human", "Co-authored-by: Claude\n Code", "Co-authored-by: Human\n Claude <human@example.com>"},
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
		body := strings.Repeat("Generated with Codex\n", count)
		for _, where := range []string{"commit message", "pull request body"} {
			errs, lines := attributionErrors(t.Context(), body, where)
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

// TestCommitAndPRAttributionBoundaries pairs exact credits with lookalikes on both surfaces.
func TestCommitAndPRAttributionBoundaries(t *testing.T) {
	checklist := prChecklistBoxes + fencedReceipt(t, "~~~receipt", "~~~")
	for _, tc := range []struct {
		name, credit, allowed string
	}{
		{"wrapped", "Generated with Codex", "The files were\ngenerated with Codex."},
		{"wrapped suffix", "Generated with Codex", "Generated with Codex\nplugins installed locally."},
		{"surname", "Co-authored-by: Devin", "Co-authored-by: Devin Smith <devin@acme.ai>"},
		{"domain", "Co-authored-by: Jane <noreply@anthropic.com>", "Co-authored-by: Jane <jane@acme.ai>"},
		{"family name", "Assisted-by: Kimi", "Assisted-by: Wang Ai <wang@example.org>"},
		{"human", "Coauthored-by: Codex", "Coauthored-by: Kimi Lee <kimi@example.org>"},
		{"badge", "[![Made with Cursor](badge.svg)](url)", "![Made with Cursor support](badge.svg)"},
		{"inline badge", "Status ![Generated with Codex](img)", "Status [Generated with Codex](img)"},
		{"img element", `<img alt="Made with Cursor">`, `<imgx alt="Made with Cursor">`},
		{"title", `<img src="x" alt="Made with Cursor">`, `<img title="alt='Made with Cursor'" alt="other">`},
		{"attribute", `<IMG ALT="Made with Cursor" src="x">`, `<img data-alt="Made with Cursor" alt="Status">`},
		{"entities", `<img alt="Made&nbsp;with Cursor">`, `<img alt="Made with Cursor docs">`},
		{"image", "<img src='x' alt='Generated with Claude Code'>", "<img title='Generated with Claude Code' alt='status'>"},
		{"narrow", "Generated\u202fwith Codex", "Generated\u202fwith Codex support"},
		{"em space", "Generated\u2003with Claude Code", "Generated\u2003with a script"},
		{"wide", "Made\u3000with Cursor", "Made\u3000with Cursor extensions"},
		{"format", "Gener\u200bated with Co\u2060dex", "Generated with Codexter"},
		{"fold", "cO-AuThOrEd-By :\tClaude\n Code", "Co-authored-by: Claude\n Smith"},
		{"source", "Generated-by: Codex", "Source: https://openai.com/license"},
		{"digits", "Co-authored-by: GPT4", "Co-authored-by: GPT4 Research"},
		{"version", "Assisted-by: Claude3", "Assisted-by: Claude3rd"},
		{"html", "<p align='center'>Generated with Claude Code</p>", "<p>Use files generated with Claude Code</p>"},
		{"generated", "Generated by Codex", "Generated by Codex for tests"},
		{"built", "Built with Cursor", "Built with Cursor support"},
		{"trailing", "Assisted-by:\tGemini CLI", "Assisted-by: Gemini CLI\n\nMore text."},
		{"sender", "Produced-by: <noreply@anthropic.com>", "Produced-by: <noreply@anthropic.com.example>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkCommitAndPRAttribution(t, "fix: parse credits", checklist, tc.credit, true)
			checkCommitAndPRAttribution(t, "fix: parse credits", checklist, tc.allowed, false)
		})
	}
}
