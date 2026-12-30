package adopt

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/agentcontext"
	"github.com/cordanaLLM/praetor/internal/clientid"
)

// authoredRules is a CLAUDE.md a person wrote, the case #1073 found replaced and dropped.
const authoredRules = "# Project rules for Claude\n\n- Always run make test before committing.\n- Never touch the vendored/ directory.\n"

// foldSession returns a session over a fresh directory holding files, for the fold step alone.
func foldSession(t *testing.T, dryRun bool, files map[string]string) *adoptSession {
	t.Helper()
	repo := t.TempDir()
	for rel, content := range files {
		mustWrite(t, filepath.Join(repo, filepath.FromSlash(rel)), content)
	}
	return &adoptSession{repoPath: repo, report: &AdoptReport{}, opts: AdoptOptions{Path: repo, DryRun: dryRun}}
}

// fold runs the fold step for the Claude and Gemini vendor files with prior as the projections
// of AGENTS.md the run found and no rendered harness, and returns AGENTS.md as the harness step
// will write it.
func fold(t *testing.T, s *adoptSession, prior priorVendorProjections) string {
	t.Helper()
	return foldWith(t, s, prior, "")
}

// foldWith is fold with harness as the harness the run renders.
func foldWith(t *testing.T, s *adoptSession, prior priorVendorProjections, harness string) string {
	t.Helper()
	if err := foldAuthoredVendorContext(t.Context(), s, []string{string(clientid.Claude), string(clientid.Gemini)}, prior, harness); err != nil {
		t.Fatalf("fold: %v", err)
	}
	data, _, err := s.agentsSource(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Positive: an authored CLAUDE.md with no AGENTS.md becomes AGENTS.md under its fold notice; with
// a hand-written AGENTS.md it is appended below it, which stays as written. The fold step writes
// nothing itself: the harness step writes it (resolveAgentsContent), and warnFolded warns then.
func TestFoldAuthoredVendorContext_Positive_KeepsAuthoredText(t *testing.T) {
	s := foldSession(t, false, map[string]string{vendorContextFile: authoredRules})
	got := fold(t, s, priorVendorProjections{})
	want := "<!-- Folded by praetorctl adopt from CLAUDE.md: text that file held and AGENTS.md lacked. -->\n\n" + authoredRules
	if got != want || fileExists(filepath.Join(s.repoPath, agentsFile)) || len(s.report.Warnings) != 0 {
		t.Fatalf("AGENTS.md = %q, want %q held for the harness step, unwritten and unwarned", got, want)
	}
	if s.warnFolded(); !hasWarningContaining(s.report, "CLAUDE.md held text AGENTS.md lacked") {
		t.Fatalf("fold not warned: %v", s.report.Warnings)
	}

	own := "# Team instructions\n\nUse the staging cluster for load tests.\n"
	s = foldSession(t, false, map[string]string{agentsFile: own, vendorContextFile: authoredRules})
	if got := fold(t, s, priorVendorProjections{}); !strings.HasPrefix(got, own+"\n<!-- Folded") || !strings.HasSuffix(got, authoredRules) {
		t.Fatalf("AGENTS.md = %q, want its own text first and the folded rules after", got)
	}
}

// Negative: nothing is folded, and AGENTS.md is not written, for a vendor file that is the
// projection of AGENTS.md the run found, an authored one whose every line AGENTS.md already
// holds, none at all, or a projection of an earlier AGENTS.md whose extra lines are the harness
// this run renders (a renamed harness title, a freshly spliced register block).
func TestFoldAuthoredVendorContext_Negative_FoldsNothingAGENTSHolds(t *testing.T) {
	const harness = "# acme/renamed Agent Operating Harness\n\n- Register row the manifest renders.\n"
	stale := "<!-- Compiled automatically by praetorctl compile-context from AGENTS.md. DO NOT EDIT DIRECTLY. -->\n\n" + harness + "x\n"
	for name, files := range map[string]map[string]string{
		"prior projection":   {agentsFile: "x\n", vendorContextFile: "projection\n"},
		"copy of AGENTS":     {agentsFile: "# Shared\n\n" + authoredRules, vendorContextFile: authoredRules},
		"no vendor file":     {agentsFile: "x\n"},
		"harness lines only": {agentsFile: "x\n", vendorContextFile: stale},
	} {
		t.Run(name, func(t *testing.T) {
			s := foldSession(t, false, files)
			prior := priorVendorProjections{}
			prior.record(vendorContextFile, "projection\n", agentsFile)
			if got := foldWith(t, s, prior, harness); got != files[agentsFile] || s.fold != nil || len(s.report.Warnings) != 0 {
				t.Fatalf("AGENTS.md = %q, fold %v, warnings %v; want it unchanged and no warning", got, s.fold, s.report.Warnings)
			}
		})
	}
}

// Boundary: a dry run plans the folded AGENTS.md and writes nothing; an edited projection folds
// only its added line, not its compile-context frame or the lines AGENTS.md holds; a CRLF
// AGENTS.md keeps CRLF; two vendor files holding the same text fold it once.
func TestFoldAuthoredVendorContext_Boundary_DryRunProjectionsAndEndings(t *testing.T) {
	s := foldSession(t, true, map[string]string{vendorContextFile: authoredRules})
	if got := fold(t, s, priorVendorProjections{}); !strings.HasSuffix(got, authoredRules) || fileExists(filepath.Join(s.repoPath, agentsFile)) {
		t.Fatalf("dry run planned %q and wrote AGENTS.md: %v", got, fileExists(filepath.Join(s.repoPath, agentsFile)))
	}

	agents := "# Harness\n\n- Rule one.\n"
	projection := "<!-- markdownlint-disable MD013 -->\n<!-- Compiled automatically by praetorctl compile-context from AGENTS.md. DO NOT EDIT DIRECTLY. -->\n\n" +
		agents + "- Local note an operator added.\n"
	s = foldSession(t, false, map[string]string{agentsFile: agents, vendorContextFile: projection})
	if got := fold(t, s, priorVendorProjections{}); !strings.HasSuffix(got, "-->\n\n- Local note an operator added.\n") || strings.Count(got, "Rule one") != 1 {
		t.Fatalf("edited projection folded %q, want only its added line", got)
	}

	s = foldSession(t, false, map[string]string{agentsFile: "# Own\r\n", vendorContextFile: authoredRules})
	if got := fold(t, s, priorVendorProjections{}); strings.Count(got, "\r\n") != strings.Count(got, "\n") {
		t.Fatalf("CRLF AGENTS.md came back with mixed endings: %q", got)
	}

	s = foldSession(t, false, map[string]string{vendorContextFile: authoredRules, ".gemini/GEMINI.md": authoredRules})
	if got := fold(t, s, priorVendorProjections{}); strings.Count(got, "Always run make test") != 1 {
		t.Fatalf("the same text from two vendor files was folded twice: %q", got)
	}

	// The Cursor rule frontmatter is compile-context's frame, not text a person added.
	const cursor = ".cursor/rules/hiss-invariants.mdc"
	edited := agentcontext.ProjectionFrame(cursor) + agents + "- Cursor note.\n"
	if got := vendorOnlyText(cursor, edited, agents, ""); got != "- Cursor note." {
		t.Fatalf("edited Cursor projection folded %q, want only its added line", got)
	}
}

// TestFoldAuthoredVendorContext_ProjectionHeaders_3D verifies fold-back of user edits on both
// old (MD013 only) and new (MD013 MD041) projection headers, and no fold on unedited projections.
func TestFoldAuthoredVendorContext_ProjectionHeaders_3D(t *testing.T) {
	const agents = "# Harness\n\n- Rule one.\n"
	headers := map[string]func(string) string{
		"old-md013-only": agentcontext.PriorProjectionFrame,
		"new-md013-041":  agentcontext.ProjectionFrame,
	}
	for name, frameFor := range headers {
		t.Run(name, func(t *testing.T) {
			assertFoldForProjectionFrame(t, agents, frameFor)
		})
	}
}

// assertFoldForProjectionFrame checks edited and unedited projections built with frameFor.
func assertFoldForProjectionFrame(t *testing.T, agents string, frameFor func(string) string) {
	t.Helper()
	const note = "- Adopter note kept across recompile."
	editedClaude := frameFor(vendorContextFile) + note + "\n"
	s := foldSession(t, false, map[string]string{agentsFile: agents, vendorContextFile: editedClaude})
	got := fold(t, s, priorVendorProjections{})
	if !strings.HasSuffix(got, "-->\n\n"+note+"\n") || strings.Contains(got, "@AGENTS.md") || strings.Contains(got, "markdownlint-disable") {
		t.Fatalf("folded AGENTS.md = %q, want only %q", got, note)
	}

	const cursor = ".cursor/rules/hiss-invariants.mdc"
	editedCursor := frameFor(cursor) + note + "\n"
	if only := vendorOnlyText(cursor, editedCursor, agents, ""); only != note {
		t.Fatalf("Cursor vendorOnlyText = %q, want %q", only, note)
	}

	unedited := foldSession(t, false, map[string]string{
		agentsFile:          agents,
		vendorContextFile:   frameFor(vendorContextFile),
		".gemini/GEMINI.md": frameFor(".gemini/GEMINI.md"),
	})
	if same := fold(t, unedited, priorVendorProjections{}); same != agents || unedited.fold != nil {
		t.Fatalf("unedited frame folded %q (fold=%v)", same, unedited.fold)
	}
}

// TestVendorOnlyText_AuthoredLinksStay: the links of a file a person wrote are not touched.
func TestVendorOnlyText_AuthoredLinksStay(t *testing.T) {
	const authored = "# Mine\n\n- [Guide](../docs/guide.md)"
	if got := vendorOnlyText(".gemini/GEMINI.md", authored, "# Harness\n", ""); got != authored {
		t.Fatalf("folded %q, want the file as it stands", got)
	}
}

// TestFoldAuthoredVendorContext_ProjectionLinks (Order: engine-adopt-windsurf-cap-vmafx-20261229): compile-context prefixes the relative
// links of a projection in a subdirectory. The full projections of an earlier engine, which match no recorded one, hold no text that
// AGENTS.md lacks, and a line someone added comes back once, with the link AGENTS.md needs.
func TestFoldAuthoredVendorContext_ProjectionLinks(t *testing.T) {
	const cursor, gemini = ".cursor/rules/hiss-invariants.mdc", ".gemini/GEMINI.md"
	agents := "# Harness\n\n- [Guide](docs/guide.md) and `[code](docs/code.md)`.\n- [Site](https://example.invalid/a), [part](#part).\n\n[ref]: docs/ref.md\n"
	projection := func(path, up, added string) string {
		return agentcontext.ProjectionFrame(path) + "\n" + strings.NewReplacer("[Guide](docs/", "[Guide]("+up+"docs/", "[ref]: docs/", "[ref]: "+up+"docs/").Replace(agents) + added
	}
	for name, tc := range map[string]struct{ cursorLine, geminiLine, want string }{
		"nothing added":       {"", "", ""},
		"one line, two files": {"- [Mine](../../docs/mine.md)\n", "- [Mine](../docs/mine.md)\n", "- [Mine](docs/mine.md)\n"},
		"one text, two links": {"- [Mine](../../../docs/mine.md)\n", "- [Mine](../docs/mine.md)\n", "- [Mine](../docs/mine.md)\n\n" + fmt.Sprintf(foldNoticeFormat, gemini) + "\n\n- [Mine](docs/mine.md)\n"},
		"other directory":     {"", "- [Up](../../other/x.md)\n", "- [Up](../other/x.md)\n"},
		"repository root":     {"", "- [Root](../)\n", "- [Root](./)\n"},
		"links as they stand": {"- [Guide](docs/guide.md) and `[code](docs/code.md)`.\n", "[ref]: docs/ref.md\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			s := foldSession(t, false, map[string]string{agentsFile: agents, cursor: projection(cursor, "../../", tc.cursorLine), gemini: projection(gemini, "../", tc.geminiLine)})
			if err := foldAuthoredVendorContext(t.Context(), s, []string{"cursor", string(clientid.Gemini)}, priorVendorProjections{}, ""); err != nil {
				t.Fatal(err)
			}
			got, _, err := s.agentsSource(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			rest, kept := strings.CutPrefix(string(got), agents)
			if _, added, _ := strings.Cut(rest, "-->\n\n"); !kept || added != tc.want || strings.Count(rest, "<!-- Folded") > 1+strings.Count(tc.want, "<!-- Folded") {
				t.Fatalf("AGENTS.md got %q, want %q", rest, tc.want)
			}
		})
	}
}
