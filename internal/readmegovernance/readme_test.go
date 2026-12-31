package readmegovernance

import (
	"errors"
	"math"
	"regexp"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// documentationItem is the documentation gate's paragraph in the rendered block.
const documentationItem = "Run `make docs-lint` to check the documentation.\n"

// linkReferenceDefinition matches a line MD013 exempts even in strict mode.
var linkReferenceDefinition = regexp.MustCompile(`^\[[^\]]+\]: \S+$`)

// strictOverlongLines returns every line of the managed block in md longer than MD013's
// default 80 columns, link reference definitions aside: what MD013 reports with strict: true.
func strictOverlongLines(md string) []string {
	start, end := strings.Index(md, Start), strings.Index(md, End)
	if start < 0 || end < start {
		return []string{"no managed block"}
	}
	var long []string
	for _, line := range strings.Split(md[start:end+len(End)], "\n") {
		if len(line) > testsupport.MarkdownLineLimit && !linkReferenceDefinition.MatchString(line) {
			long = append(long, line)
		}
	}
	return long
}

// longestIdentityState is the widest rendering GitHub's limits allow: a 39-character owner,
// a 100-character repository name, the largest debt count, and the documentation gate on.
func longestIdentityState() State {
	return State{
		BaselineKnown: true, LegacyDebtCount: math.MaxInt, DocumentationEnabled: true,
		RepositoryOwner: strings.Repeat("o", 39), RepositoryName: strings.Repeat("r", 100),
	}
}

// Positive: every rendering passes markdownlint's default rules as MarkdownFindings replays
// them, and MD013's strict mode as well: only link reference definitions, which MD013 always
// exempts, pass 80 columns.
func TestRenderedBlockPassesMD013Positive(t *testing.T) {
	for name, state := range map[string]State{
		"pending baseline":  {},
		"one infraction":    {BaselineKnown: true, LegacyDebtCount: 1},
		"documentation":     {BaselineKnown: true, DocumentationEnabled: true, RepositoryOwner: "acme", RepositoryName: "widgets"},
		"longest identity":  longestIdentityState(),
		"custom HISS badge": {BaselineKnown: true},
	} {
		input := "# Widgets\n\nHuman text.\n"
		if name == "custom HISS badge" {
			input = "# Widgets\n\n[![HISS policy](https://img.shields.io/badge/Custom-HISS-blue)](policy.md)\n"
		}
		out, _, err := Reconcile(input, state)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if findings := testsupport.MarkdownFindings(out); len(findings) != 0 {
			t.Fatalf("%s: rendered README fails markdownlint defaults: %v\n%s", name, findings, out)
		}
		if long := strictOverlongLines(out); len(long) != 0 {
			t.Fatalf("%s: lines past 80 columns under strict MD013: %q", name, long)
		}
		// MD004 takes the list marker style from a document's first list; a list in the block
		// would set it for every list the README keeps below.
		block := out[strings.Index(out, Start):strings.Index(out, End)]
		if item := listItem.FindString(block); item != "" {
			t.Fatalf("%s: the block opens a list with %q", name, item)
		}
	}
}

// listItem matches the first line of a Markdown list item.
var listItem = regexp.MustCompile(`(?m)^\s*(?:[-*+]|[0-9]+[.)]) .*$`)

// Negative: the block this renderer replaced, a table beside inline badges, fails MD013 at
// its defaults (the 142-column prose line and the table rows) and under strict mode (the
// inline badge), so the check above is not vacuous.
func TestRenderedBlockPassesMD013Negative(t *testing.T) {
	previous := "# Widgets\n\n" + Start + "\n" +
		"[![Documentation Governance](https://github.com/acme/widgets/actions/workflows/praetor-docs.yml/badge.svg)](https://github.com/acme/widgets/actions/workflows/praetor-docs.yml)\n\n" +
		"Praetor manages this repository's declared governance policy. This managed block records adoption state; it is not a verification certificate.\n\n" +
		"| Gate | Command | Contract |\n| :--- | :--- | :--- |\n" +
		"| **Documentation** | `make docs-lint` | Enforces locked Markdown style and private scratch-link policy |\n" + End + "\n"
	if findings := strings.Join(testsupport.MarkdownFindings(previous), "\n"); strings.Count(findings, "MD013") != 2 {
		t.Fatalf("the previous block's prose line and table row must fail MD013:\n%s", findings)
	}
	if long := strictOverlongLines(previous); len(long) != 3 {
		t.Fatalf("strict MD013 must report the badge, prose and row lines: %q", long)
	}
}

// Boundary: the longest identity renders its URLs only into reference definitions, and one
// character past GitHub's owner or repository limit is refused before rendering.
func TestRenderedBlockPassesMD013Boundary(t *testing.T) {
	state := longestIdentityState()
	out, _, err := Reconcile("# Widgets\n", state)
	if err != nil {
		t.Fatal(err)
	}
	url := "https://github.com/" + state.RepositoryOwner + "/" + state.RepositoryName + "/actions/workflows/praetor-docs.yml"
	for _, want := range []string{"[praetor-docs-runs]: " + url + "\n", "\n9223372036854775807 recorded infractions; audit forbids growth.\n"} {
		if !strings.Contains(out, want) {
			t.Fatalf("longest identity rendering lacks %q:\n%s", want, out)
		}
	}
	if strings.Count(out, url) != 2 {
		t.Fatalf("the workflow URL appears outside its two reference definitions:\n%s", out)
	}
	for _, over := range []State{
		{DocumentationEnabled: true, RepositoryOwner: strings.Repeat("o", 40), RepositoryName: "r"},
		{DocumentationEnabled: true, RepositoryOwner: "o", RepositoryName: strings.Repeat("r", 101)},
	} {
		if _, _, err := Reconcile("# Widgets\n", over); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("identity past GitHub's limits rendered: %v", err)
		}
	}
}

// TestReconcilePositiveRendersTruthfulRecordedDebt checks the count and contributor guidance.
func TestReconcilePositiveRendersTruthfulRecordedDebt(t *testing.T) {
	out, changed, err := Reconcile("# Demo\n\nHuman text.\n", State{BaselineKnown: true, LegacyDebtCount: 2})
	if err != nil || !changed {
		t.Fatalf("reconcile: changed=%v err=%v", changed, err)
	}
	for _, want := range []string{Start, End, "2%20baselined", "2 recorded infractions", "Human text.", "`make verify-all`"} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered README missing %q:\n%s", want, out)
		}
	}
	for _, unwanted := range []string{"Compliant", "conforms", "certificate", "verification cascade", "praetor-docs-", "docs-lint"} {
		if strings.Contains(out, unwanted) {
			t.Fatalf("unexpected %q in the documentation-disabled footer:\n%s", unwanted, out)
		}
	}
	again, changed, err := Reconcile(out, State{BaselineKnown: true, LegacyDebtCount: 2})
	if err != nil || changed || again != out {
		t.Fatalf("reconcile is not idempotent: changed=%v err=%v\n%s", changed, err, again)
	}
}

func TestReconcilePositiveRendersDocumentationGateContract(t *testing.T) {
	state := State{
		BaselineKnown:        true,
		DocumentationEnabled: true,
		RepositoryOwner:      "acme",
		RepositoryName:       "widgets",
	}
	out, changed, err := Reconcile("# Demo\n\nHuman text.\n", state)
	if err != nil || !changed {
		t.Fatalf("reconcile documentation contract: changed=%v err=%v", changed, err)
	}
	for _, want := range []string{
		"[![Documentation Governance][praetor-docs-badge]][praetor-docs-runs]\n",
		"[praetor-docs-badge]: https://github.com/acme/widgets/actions/workflows/praetor-docs.yml/badge.svg\n",
		"[praetor-docs-runs]: https://github.com/acme/widgets/actions/workflows/praetor-docs.yml\n",
		documentationItem,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered README missing %q:\n%s", want, out)
		}
	}
	again, changed, err := Reconcile(out, state)
	if err != nil || changed || again != out {
		t.Fatalf("documentation reconciliation is not idempotent: changed=%v err=%v\n%s", changed, err, again)
	}
}

func TestReconcileNegativeRejectsInvalidAndMalformedInputs(t *testing.T) {
	if _, _, err := Reconcile("# Demo\n", State{LegacyDebtCount: -1}); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("negative count: %v", err)
	}
	for _, identity := range [][2]string{
		{"", "widgets"}, {"acme", ""}, {"acme/evil", "widgets"}, {"acme", `widgets\evil`},
		{"acme", "widgets\rmalformed"}, {"acme", "widgets\nmalformed"}, {"acme", "widgets]evil"},
		{"acme", "widgets(evil"},
	} {
		state := State{
			DocumentationEnabled: true, RepositoryOwner: identity[0], RepositoryName: identity[1],
		}
		if _, _, err := Reconcile("# Demo\n", state); !errors.Is(err, ErrInvalidState) {
			t.Fatalf("invalid documentation identity %q/%q: %v", identity[0], identity[1], err)
		}
	}
	malformed := "# Demo\n\n" + Start + "\nunterminated\n"
	if _, _, err := Reconcile(malformed, State{}); err == nil || !strings.Contains(err.Error(), "README governance markers") {
		t.Fatalf("malformed markers: %v", err)
	}
}

const legacyHISS16Badge = "[![HISS-16 Compliant](https://img.shields.io/badge/Standards-HISS--16%20Compliant-brightgreen)](AGENTS.md)"

// TestReconcileExposedBadges checks the first output, including the exact surviving examples.
func TestReconcileExposedBadges(t *testing.T) {
	const badge = legacyHISS16Badge + "\n"
	const example = "    `example\n" + badge + "    end`\n"
	const literal = "Show `example\n" + badge + "end` here.  \n"
	const indentedClosing = "Show `example\n" + badge + "    end` here.  \n"
	for _, tc := range []struct{ name, input, want string }{
		{"indented opener", badge + example, "    `example\n\n    end`\n"},
		{"continued prose", badge + "    `start\ntext\n" + badge + "    end`\n", "    `start\ntext\n\n    end`\n"},
		{"inline example", badge + literal, literal},
		{"protected break", badge + indentedClosing, indentedClosing},
		{"new pairing", badge + "    `code\n" + literal, "    `code\n" + literal},
		{"list continuation", "- Item\n" + badge + example, "- Item\n\n" + example},
		{"chain", badge + strings.Repeat(example, 32) + literal,
			strings.Repeat("    `example\n\n    end`\n", 32) + literal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, changed, err := Reconcile(tc.input, State{})
			if err != nil || !changed || StripBlock(got) != tc.want || !strings.Contains(got, hissBadgeImage) {
				t.Fatalf("migration = %q, changed=%v err=%v", got, changed, err)
			}
			if err := Verify(got, State{}); err != nil {
				t.Fatalf("first reconciliation did not verify: %v", err)
			}
		})
	}
}

// TestReconcileLegacyBadgeBeforeCustom checks the block boundary left by migration.
func TestReconcileLegacyBadgeBeforeCustom(t *testing.T) {
	const custom = "[![HISS policy](https://img.shields.io/badge/Custom-HISS-blue)](policy.md)  \n"
	for _, tc := range []struct {
		indent  string
		managed bool
	}{
		{"   ", false},
		{"    ", true},
		{"\t", true},
	} {
		input := "Intro.  \n" + legacyHISS16Badge + "\n" + tc.indent + custom
		got, changed, err := Reconcile(input, State{})
		if err != nil || !changed || StripBlock(got) != "Intro.  \n\n"+tc.indent+custom {
			t.Fatalf("migration for %q: got %q, changed=%v err=%v", tc.indent, got, changed, err)
		}
		if strings.Contains(got, hissBadgeImage) != tc.managed {
			t.Fatalf("managed badge for %q: got %q", tc.indent, got)
		}
		if err := Verify(got, State{}); err != nil {
			t.Fatal(err)
		}
	}
}

// TestReconcileLegacyBadgeBeforeBlock keeps one separator and the original code indentation.
func TestReconcileLegacyBadgeBeforeBlock(t *testing.T) {
	for _, tc := range []struct{ padding, separator, code string }{
		{"", "\n\n", "    demo\n"},
		{" \t", "\n\n\n", "\tdemo\n"},
	} {
		input := "# Demo\n" + legacyHISS16Badge + tc.padding + "\n" + previousBlock + tc.separator + tc.code
		got, changed, err := Reconcile(input, State{})
		if err != nil || !changed || !strings.HasPrefix(got, "# Demo\n\n"+tc.code+"\n"+Start+"\n") {
			t.Fatalf("legacy migration changed the example: got %q, changed=%v err=%v", got, changed, err)
		}
		if err := Verify(got, State{}); err != nil {
			t.Fatal(err)
		}
	}
}

// TestReconcileMarkdownJoin checks Markdown boundaries and verifies the first reconciliation.
func TestReconcileMarkdownJoin(t *testing.T) {
	heading, body, _ := strings.Cut(strings.TrimLeft(legacyGovernanceHISS16, "\n"), "\n\n")
	interrupted := heading + "\n\n" + legacyHISS16Badge + "\n\n" + body
	splitProse := strings.Replace(legacyGovernanceHISS16, "\nand modernized", "\n"+legacyHISS16Badge+"\nand modernized", 1)
	for _, tc := range []struct{ name, input, want string }{
		{"indented code", "Intro.\n" + previousBlock + "\n    example\n", "Intro.\n\n    example\n"},
		{"paragraphs", "Intro.  \n" + previousBlock + "\nNext line.\n", "Intro.  \n\nNext line.\n"},
		{"legacy badge", "# Demo\n\n" + legacyHISS16Badge + "\n\nHuman text.\n", "# Demo\n\nHuman text.\n"},
		{"badge inside legacy section", "# Demo\n\n" + interrupted + "\nHuman text.\n", "# Demo\n\nHuman text.\n"},
		{"badge between legacy prose lines", "# Demo" + splitProse + "\nHuman text.\n", "# Demo\n\nHuman text.\n"},
		{"padded join", "Intro.  \n \t\n" + previousBlock + "\n\t\n\texample\n", "Intro.  \n\n\texample\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, changed, err := Reconcile(tc.input, State{})
			if err != nil || !changed || !strings.HasPrefix(got, tc.want+"\n"+Start+"\n") {
				t.Fatalf("join = %q, changed=%v err=%v", got, changed, err)
			}
			if findings := testsupport.MarkdownFindings(got); len(findings) != 0 {
				t.Fatalf("reconciled Markdown: %v", findings)
			}
			if err := Verify(got, State{}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestReconcileNestedLegacySections checks that removing inner sections exposes
// exact outer sections in the same pass, while edited and fenced text survives.
func TestReconcileNestedLegacySections(t *testing.T) {
	inner := strings.Trim(legacyGovernanceCurrent, "\n")
	nested := strings.Replace(legacyGovernanceHISS16, "\n\nThis repository", "\n"+inner+"\nThis repository", 1)
	deeper := strings.Replace(nested, "\n\n| Gate", "\n"+inner+"\n| Gate", 1)
	withBadge := strings.Replace(nested, "\nand modernized", "\n"+legacyHISS16Badge+"\nand modernized", 1)
	edited := strings.Replace(nested, "HISS-16", "local policy", 1)
	wantEdited := strings.Replace(legacyGovernanceHISS16, "HISS-16", "local policy", 1)
	for _, tc := range []struct{ name, input, want string }{
		{"nested", nested, "\n"},
		{"three levels", deeper, "\n"},
		{"badge inside nested prose", withBadge, "\n"},
		{"edited outer", edited, wantEdited},
		{"fenced example", "\n\n~~~md" + nested + "~~~\n", "\n\n~~~md" + nested + "~~~\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _, err := Reconcile("# Demo"+tc.input+"\n    example\n", State{})
			want := "# Demo" + tc.want + "\n    example\n\n" + Start + "\n"
			if err != nil || !strings.HasPrefix(got, want) {
				t.Fatalf("reconciled %q, want prefix %q, err=%v", got, want, err)
			}
			if err := Verify(got, State{}); err != nil {
				t.Fatalf("first reconciliation did not verify: %v", err)
			}
		})
	}
}

// TestReconcilePreservesEditedLegacyProse keeps a near match even when a standalone
// generated badge separates the two prose lines.
func TestReconcilePreservesEditedLegacyProse(t *testing.T) {
	edited := strings.Replace(legacyGovernanceHISS16, "and modernized", "and locally adapted", 1)
	input := "# Demo" + strings.Replace(edited, "\nand locally", "\n"+legacyHISS16Badge+"\nand locally", 1)
	want := "# Demo" + strings.Replace(edited, "\nand locally", "\n\nand locally", 1)
	got, _, err := Reconcile(input, State{})
	if err != nil || !strings.HasPrefix(got, want+"\n"+Start+"\n") {
		t.Fatalf("edited section changed: %q, err=%v", got, err)
	}
}

// TestReconcilePreservesUserLinksAndImages protects inline content and fenced badge examples.
func TestReconcilePreservesUserLinksAndImages(t *testing.T) {
	for _, line := range []string{
		"[HISS-16 Compliant](AGENTS.md)",
		"![HISS-16 Compliant](https://img.shields.io/badge/Standards-HISS--16%20Compliant-brightgreen)",
		legacyHISS16Badge + " [Guide](guide.md)",
		legacyHISS16Badge + " ![Diagram](diagram.png)",
		"~~~markdown\n" + legacyHISS16Badge + "\n~~~",
	} {
		input := "# Demo\n\n" + line + "\n"
		got, _, err := Reconcile(input, State{})
		if err != nil || !strings.HasPrefix(got, input+"\n"+Start+"\n") {
			t.Fatalf("user content %q changed: %q, err=%v", line, got, err)
		}
	}
}

// TestReconcileBoundaryPreservesCustomBadgeAndMigratesLegacyOutput keeps a linked user badge through adoption.
func TestReconcileBoundaryPreservesCustomBadgeAndMigratesLegacyOutput(t *testing.T) {
	custom := "[![HISS policy](https://img.shields.io/badge/Custom-HISS-blue)](policy.md)"
	input := custom + "\n" + legacyHISS16Badge + legacyGovernanceHISS16 + "\nHuman tail.\n"
	state := State{
		BaselineKnown:        true,
		DocumentationEnabled: true,
		RepositoryOwner:      "acme",
		RepositoryName:       "widgets",
	}
	out, _, err := Reconcile(input, state)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(out, custom) != 1 || strings.Contains(out, legacyHISS16Badge) || strings.Contains(out, "standardsctl audit") {
		t.Fatalf("legacy migration changed custom content or retained generated output:\n%s", out)
	}
	if strings.Contains(out, "Standards-HISS%20Adopted") {
		t.Fatalf("custom HISS badge was duplicated by a managed badge:\n%s", out)
	}
	if strings.Count(out, "[![Documentation Governance]") != 1 {
		t.Fatalf("documentation badge was absent or duplicated with a custom HISS badge:\n%s", out)
	}
	if err := Verify(out, state); err != nil {
		t.Fatalf("verified reconciled output: %v", err)
	}
}

// TestReconcileBoundaryMigratesEveryShippedFalseComplianceBadge checks all shipped legacy badges.
func TestReconcileBoundaryMigratesEveryShippedFalseComplianceBadge(t *testing.T) {
	cases := map[string]string{
		"hiss-16": legacyHISS16Badge + legacyGovernanceHISS16,
		"current": "[![HISS Compliant](https://img.shields.io/badge/Standards-HISS%20Compliant-brightgreen)](AGENTS.md)" + legacyGovernanceCurrent,
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			out, _, err := Reconcile("# Demo\n\n"+input+"\nHuman tail.\n", State{BaselineKnown: true})
			if err != nil {
				t.Fatal(err)
			}
			for _, stale := range []string{"Compliant", "This repository conforms", "standardsctl audit"} {
				if strings.Contains(out, stale) {
					t.Fatalf("legacy %s output retained %q:\n%s", name, stale, out)
				}
			}
			if !strings.Contains(out, "HISS%20Adopted-blue") || !strings.Contains(out, "Human tail.") {
				t.Fatalf("legacy %s output was not migrated safely:\n%s", name, out)
			}
		})
	}
}

func TestVerifyBoundaryDistinguishesMissingAndStale(t *testing.T) {
	if err := Verify("# Demo\n", State{}); !errors.Is(err, ErrMissing) {
		t.Fatalf("missing block: %v", err)
	}
	out, _, err := Reconcile("# Demo\n", State{BaselineKnown: true})
	if err != nil {
		t.Fatal(err)
	}
	stale := strings.Replace(out, "0 recorded infractions", "9 recorded infractions", 1)
	if err := Verify(stale, State{BaselineKnown: true}); !errors.Is(err, ErrStale) {
		t.Fatalf("stale block: %v", err)
	}
}

func TestVerifyNegativeRejectsMissingOrStaleDocumentationContract(t *testing.T) {
	state := State{
		BaselineKnown:        true,
		DocumentationEnabled: true,
		RepositoryOwner:      "acme",
		RepositoryName:       "widgets",
	}
	out, _, err := Reconcile("# Demo\n", state)
	if err != nil {
		t.Fatal(err)
	}
	for name, stale := range map[string]string{
		"missing badge": strings.Replace(out,
			"[![Documentation Governance][praetor-docs-badge]][praetor-docs-runs]\n", "", 1),
		"stale badge": strings.Replace(out, "github.com/acme/widgets/", "github.com/acme/old-widgets/", 1),
		"missing row": strings.Replace(out, documentationItem, "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if err := Verify(stale, state); !errors.Is(err, ErrStale) {
				t.Fatalf("verify stale documentation contract: error=%v, want %v", err, ErrStale)
			}
		})
	}
}

func TestReconcilePositiveAcceptsSynchronizedCRLF(t *testing.T) {
	state := State{
		BaselineKnown:        true,
		LegacyDebtCount:      2,
		DocumentationEnabled: true,
		RepositoryOwner:      "acme",
		RepositoryName:       "widgets",
	}
	lf, _, err := Reconcile("# Demo\n\nHuman text.\n", state)
	if err != nil {
		t.Fatal(err)
	}
	crlf := strings.ReplaceAll(lf, "\n", "\r\n")
	if err := Verify(crlf, state); err != nil {
		t.Fatalf("verify synchronized CRLF README: %v", err)
	}
	again, changed, err := Reconcile(crlf, state)
	if err != nil || changed || again != crlf {
		t.Fatalf("reconcile synchronized CRLF README: changed=%v err=%v\n%q", changed, err, again)
	}
}

func TestReconcileNegativeRepairsStaleCRLFWithoutMixingEndings(t *testing.T) {
	state := State{
		BaselineKnown:        true,
		DocumentationEnabled: true,
		RepositoryOwner:      "acme",
		RepositoryName:       "widgets",
	}
	lf, _, err := Reconcile("# Demo\n\nHuman text.\n", state)
	if err != nil {
		t.Fatal(err)
	}
	crlf := strings.ReplaceAll(lf, "\n", "\r\n")
	stale := strings.Replace(crlf, "0 recorded infractions", "9 recorded infractions", 1)
	if err := Verify(stale, state); !errors.Is(err, ErrStale) {
		t.Fatalf("verify stale CRLF README: error=%v, want %v", err, ErrStale)
	}
	repaired, changed, err := Reconcile(stale, state)
	if err != nil || !changed {
		t.Fatalf("repair stale CRLF README: changed=%v err=%v", changed, err)
	}
	assertOnlyCRLF(t, repaired)
	if !strings.Contains(repaired, "Human text.\r\n") {
		t.Fatalf("repair did not preserve human content: %q", repaired)
	}
}

func TestReconcileBoundaryInsertsBlockIntoCRLFWithoutTerminalNewline(t *testing.T) {
	input := "# Demo\r\n\r\nHuman text."
	state := State{DocumentationEnabled: true, RepositoryOwner: "acme", RepositoryName: "widgets"}
	out, changed, err := Reconcile(input, state)
	if err != nil || !changed {
		t.Fatalf("insert into CRLF README: changed=%v err=%v", changed, err)
	}
	assertOnlyCRLF(t, out)
	if !strings.Contains(out, "Human text.\r\n") {
		t.Fatalf("insert did not preserve human content: %q", out)
	}
	if err := Verify(out, state); err != nil {
		t.Fatalf("verify reconciled CRLF README: %v", err)
	}
}

func TestReconcileRejectsInconsistentLineEndings(t *testing.T) {
	state := State{DocumentationEnabled: true, RepositoryOwner: "acme", RepositoryName: "widgets"}
	for name, input := range map[string]string{
		"mixed":   "# Demo\r\n\nHuman text.\n",
		"lone CR": "# Demo\rHuman text.",
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := Reconcile(input, state); err == nil {
				t.Fatal("inconsistent README line endings accepted")
			}
		})
	}
}

func assertOnlyCRLF(t *testing.T, content string) {
	t.Helper()
	if strings.Count(content, "\n") != strings.Count(content, "\r\n") {
		t.Fatalf("README contains mixed line endings: %q", content)
	}
}

// TestReconcilePlacesOneFooter checks exact placement and stability across old and new layouts.
func TestReconcilePlacesOneFooter(t *testing.T) {
	const heading = "# Demo\n\n"
	const body = "Intro.  \nNext line.\n\n\n## Usage\n\n    demo\n\n<!-- Keep this notice. -->\n"
	state := State{BaselineKnown: true, RangeIgnore: true}
	footer, _, err := Reconcile("", state)
	if err != nil || !strings.HasPrefix(footer, Start+"\n") || !strings.HasSuffix(footer, End+"\n") {
		t.Fatalf("standalone footer = %q, err = %v", footer, err)
	}
	want := heading + body + "\n" + footer
	for name, input := range map[string]string{
		"first adoption": heading + body,
		"before title":   previousBlock + "\n\n" + heading + body,
		"after title":    heading + previousBlock + "\n\n" + body,
		"middle":         heading + strings.Replace(body, "## Usage\n\n", "## Usage\n"+previousBlock+"\n", 1),
		"stale footer":   heading + body + "\n" + previousBlock,
		"current footer": want,
	} {
		t.Run(name, func(t *testing.T) {
			got, changed, err := Reconcile(input, state)
			if err != nil || changed != (input != want) || got != want {
				t.Fatalf("changed=%v err=%v\ngot  %q\nwant %q", changed, err, got, want)
			}
			if err := Verify(got, state); err != nil {
				t.Fatalf("verify footer: %v", err)
			}
		})
	}
}

// TestVerifyMisplacedBlock checks that placement alone makes a current block stale.
func TestVerifyMisplacedBlock(t *testing.T) {
	state := State{BaselineKnown: true}
	footer, _, err := Reconcile("", state)
	if err != nil {
		t.Fatal(err)
	}
	const badge = "[![HISS policy](https://img.shields.io/badge/Custom-HISS-blue)](policy.md)"
	const tail = "Intro.\n\n" + badge + "\n"
	input := "# Demo\n\n" + footer + "\nIntro.\n"
	if err := Verify(input, state); !errors.Is(err, ErrStale) {
		t.Fatalf("misplaced current block: %v", err)
	}
	crlf := strings.ReplaceAll(input+"\n"+badge+"\n", "\n", "\r\n")
	got, changed, err := Reconcile(crlf, state)
	if err != nil || !changed {
		t.Fatalf("move block: changed=%v err=%v", changed, err)
	}
	assertOnlyCRLF(t, got)
	wantPrefix := strings.ReplaceAll("# Demo\n\n"+tail+"\n"+Start+"\n", "\n", "\r\n")
	if !strings.HasPrefix(got, wantPrefix) || !strings.HasSuffix(got, End+"\r\n") || strings.Contains(got, hissBadgeRef) {
		t.Fatalf("relocation lost the custom badge or duplicated it: %q", got)
	}
	if err := Verify(got, state); err != nil {
		t.Fatalf("verify relocated CRLF block: %v", err)
	}
}

// TestReconcileRejectsBadMarkers checks both entry points before any content can move.
func TestReconcileRejectsBadMarkers(t *testing.T) {
	for _, input := range []string{Start, End, End + "\n" + Start, previousBlock + "\n" + previousBlock} {
		got, changed, err := Reconcile(input, State{})
		if err == nil || changed || got != "" || !strings.Contains(err.Error(), "README governance markers") {
			t.Fatalf("bad markers yielded %q, changed=%v err=%v", got, changed, err)
		}
		if err := Verify(input, State{}); err == nil || !strings.Contains(err.Error(), "README governance markers") {
			t.Fatalf("verify bad markers: %v", err)
		}
	}
}

// TestReconcileIndentedFences keeps literal delimiters intact when moving an existing footer.
func TestReconcileIndentedFences(t *testing.T) {
	for _, literal := range []string{"    ~~~", "\t~~~", "  \t```", "    ```go"} {
		body := "# Demo\n\n" + literal + "\n"
		got, changed, err := Reconcile(previousBlock+"\n\n"+body, State{})
		if err != nil || !changed || !strings.HasPrefix(got, body+"\n"+Start+"\n") || StripBlock(got) != body {
			t.Fatalf("literal %q: output=%q changed=%v err=%v", literal, got, changed, err)
		}
		if err := Verify(got, State{}); err != nil {
			t.Fatal(err)
		}
		if _, managed, err := RecordedState(got, "", ""); err != nil || !managed {
			t.Fatalf("literal %q: managed=%v err=%v", literal, managed, err)
		}
	}
}

// TestReconcileListExamples verifies the original bytes survive adoption and footer removal.
func TestReconcileListExamples(t *testing.T) {
	const example = "  " + Start + "\n  Keep this example.\n  " + End + "\n"
	for _, body := range []string{
		"- Example\n\n    ~~~markdown\n" + example + "    ~~~\n",
		"- Outer\n  - Inner\n\n      ```md\n    " + Start + "\n    Keep this.\n    " + End + "\n      ```\n",
		"- Example\n\n      " + Start + "\n      Keep this.\n      " + End + "\n",
		"    " + Start + "\n    Top-level example.\n    " + End + "\n",
		"- Example\n\n    ~~~md\n  " + legacyHISS16Badge + "\n    ~~~\n",
	} {
		got, changed, err := Reconcile(body, State{})
		if err != nil || !changed || StripBlock(got) != body || !strings.Contains(got, hissBadgeRef) {
			t.Fatalf("adopting %q: got %q, changed=%v err=%v", body, got, changed, err)
		}
		if err := Verify(got, State{}); err != nil {
			t.Fatal(err)
		}
	}
}

// TestReconcilePreformattedExamples keeps literal markers separate from a real footer.
func TestReconcilePreformattedExamples(t *testing.T) {
	const markers = Start + "\nKeep this example.\n" + End + "\n"
	for _, body := range []string{
		"<pre>\n~~~markdown\n" + markers + "~~~\n</pre>\n",
		"<PRE class=\"sample\">\nπ  \n\n" + markers + legacyHISS16Badge + "\n</PRE>\n",
		"<div>\n<pre>\n~~~markdown\n" + markers + "~~~\n</pre>\n</div>\n",
		"<div><PRE title='a > b'>\nπ  \n\n" + markers + legacyHISS16Badge + "\n</PRE></div>\n",
		"<div><pre>\n<!-- sample\n\n</pre> -->\n" + markers + "</pre></div>\n",
	} {
		for _, input := range []string{body, body + previousBlock + "\n"} {
			got, changed, err := Reconcile(input, State{})
			if err != nil || !changed || StripBlock(got) != body {
				t.Fatalf("adopting %q: got %q, changed=%v err=%v", input, got, changed, err)
			}
			if err := Verify(got, State{}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestReconcileMixedPre keeps complete source lines while counting only visible custom badges.
func TestReconcileMixedPre(t *testing.T) {
	const custom = "[![HISS policy](https://img.shields.io/badge/Custom-HISS-blue)](policy.md)"
	multiline := strings.Replace(custom, "HISS policy", "HISS\npolicy", 1)
	for _, tc := range []struct {
		body    string
		managed bool
	}{
		{multiline, false},
		{multiline + " <pre>demo</pre>", false},
		{"<pre>" + multiline + "</pre>", true},
		{"Example <pre>" + multiline + "</pre> tail", true},
		{"~~~md\n" + multiline + "\n~~~", true},
		{"`" + multiline + "`", true},
		{"<pre>" + custom + "</pre>", true},
		{"<pre>demo</pre>" + custom, false},
		{"<div>" + custom + "<pre>demo</pre></div>", false},
		{"<div>" + multiline + "<pre>demo</pre></div>", false},
		{"<div><!-- " + multiline + " --></div>", true},
		{"Literal \\<!-- delimiter.\n\n" + multiline, false},
		{"Literal \\\\<!-- delimiter.\n\n" + multiline + "\n-->", true},
		{"<div>\\<!-- " + multiline + " --></div>", true},
		{"> <div>\\<!-- " + custom + " --></div>", true},
		{"- <div>\\<!-- " + custom + " --></div>", true},
		{"<div><pre>" + multiline + "</pre></div>", true},
		{"<div><pre>\n\n" + legacyHISS16Badge + "\n</pre>" + custom + "</div>", false},
		{"<pre>demo</pre>" + legacyHISS16Badge, false},
		{"<pre>demo</pre>" + Start + "\nKeep this.\n<pre>demo</pre>" + End, true},
		{"<pre><!-- </pre> -->\n" + legacyHISS16Badge + "\n</pre> tail", true},
	} {
		body := tc.body + "  \n"
		got, changed, err := Reconcile(body, State{})
		if err != nil || !changed || StripBlock(got) != body || strings.Contains(got, hissBadgeImage) != tc.managed {
			t.Fatalf("adopting %q: got %q, changed=%v err=%v", body, got, changed, err)
		}
		if err := Verify(got, State{}); err != nil {
			t.Fatal(err)
		}
	}
}

// TestReconcileFooterDiscovery preserves quoted markers and rejects a footer that
// the next reconciliation could not find outside a literal block or within the line budget.
func TestReconcileFooterDiscovery(t *testing.T) {
	const example = "# Demo\n\n~~~markdown\n" + Start + "\n" + End + "\n~~~\n"
	got, _, err := Reconcile(previousBlock+"\n\n"+example, State{})
	if err != nil || !strings.HasPrefix(got, example+"\n"+Start+"\n") || !strings.HasSuffix(got, End+"\n") {
		t.Fatalf("quoted markers changed: %q, err=%v", got, err)
	}
	for _, tc := range []struct {
		input string
		want  error
	}{
		{previousBlock + "\n\n~~~markdown\n", ErrMissing},
		{previousBlock + "\n\n<pre>\n", ErrMissing},
		{previousBlock + "\n\n<div><pre>\n", ErrMissing},
		{previousBlock + "\n\n# Demo\n\n   ~~~\n", ErrMissing},
		{previousBlock + "\n\n   ```go\n", ErrMissing},
		{previousBlock + "\n\n~~~\n    ~~~\n", ErrMissing},
		{previousBlock + "\n\n```\n\t```\n", ErrMissing},
		{strings.Repeat("line\n", util.MaxMarkedBlockLines-1), util.ErrMarkedBlockBudget},
	} {
		if out, changed, err := Reconcile(tc.input, State{}); !errors.Is(err, tc.want) || changed || out != "" {
			t.Fatalf("undiscoverable footer: changed=%v err=%v, want %v", changed, err, tc.want)
		}
	}
}

func TestReconcileInsertsBlockAtEndAndStripBlockRemovesMidFileBlock(t *testing.T) {
	input := "# Demo\n\nIntro.\n\n## Get started\n\nRun it.\n\n## Contribute\n\nPRs welcome.\n"
	out, changed, err := Reconcile(input, State{BaselineKnown: true})
	if err != nil || !changed {
		t.Fatalf("Reconcile: changed=%v err=%v", changed, err)
	}
	if strings.Index(out, Start) < strings.Index(out, "## Contribute") {
		t.Fatalf("expected governance block after last section, got:\n%s", out)
	}
	midFile := "# Demo\n\n" + Start + "\nold\n" + End + "\n\n## Get started\n\nRun it.\n"
	stripped := StripBlock(midFile)
	if stripped != "# Demo\n\n## Get started\n\nRun it.\n" {
		t.Fatalf("StripBlock mid-file mismatch:\ngot:  %q\nwant: %q", stripped, "# Demo\n\n## Get started\n\nRun it.\n")
	}
	if got := StripBlock(Start + "\nold\n" + End + "\n\n## Tail\n"); got != "## Tail\n" {
		t.Fatalf("StripBlock head-empty mismatch: got %q", got)
	}
	if got := StripBlock("# Head\n\n" + Start + "\nold\n" + End + "\n"); got != "# Head\n" {
		t.Fatalf("StripBlock tail-empty mismatch: got %q", got)
	}
	if got := StripBlock(Start + "\nold\n" + End + "\n"); got != "" {
		t.Fatalf("StripBlock both-empty mismatch: got %q, want empty", got)
	}
	relocated, _, err := Reconcile(stripped, State{BaselineKnown: true})
	if err != nil {
		t.Fatalf("Reconcile after StripBlock: %v", err)
	}
	if strings.Index(relocated, Start) < strings.Index(relocated, "## Get started") {
		t.Fatalf("expected governance block moved to end after StripBlock+Reconcile, got:\n%s", relocated)
	}
}
