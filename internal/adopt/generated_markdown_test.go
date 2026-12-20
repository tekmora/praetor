package adopt

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/agentcontext"
	"github.com/cordanaLLM/praetor/internal/compiler"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
	markdownassets "github.com/cordanaLLM/praetor/tools/markdownlint"
	"go.yaml.in/yaml/v3"
)

// Positive: every governance document adoption scaffolds passes markdownlint's default
// rules without disabling any of them.
func TestScaffoldedGovernanceDocumentsPassDefaultMarkdownlint(t *testing.T) {
	documents := map[string]string{
		contributingFile: buildContributingGuide("acme-widgets"),
		prTemplateFile:   buildPullRequestTemplate(),
		securityFile:     buildSecurityPolicy(),
		adrIndexFile:     buildADRIndex(),
		adrTemplateFile:  buildADRTemplate(),
	}
	for name, doc := range documents {
		if findings := testsupport.MarkdownFindings(doc); len(findings) != 0 {
			t.Errorf("%s breaks markdownlint defaults: %v\n%s", name, findings, doc)
		}
		if strings.Contains(doc, "markdownlint-disable") {
			t.Errorf("%s disables a lint rule it should satisfy", name)
		}
	}
}

// Positive: the personas adoption writes pass markdownlint's default rules; their front
// matter is skipped as markdownlint skips it, so the heading and fence rules and the line
// limit apply to the persona body.
func TestGeneratedPersonasPassDefaultMarkdownlint(t *testing.T) {
	personas := generatedPersonas()
	if len(personas) == 0 {
		t.Fatal("adoption generates no personas; the lint below would prove nothing")
	}
	for i := 0; i < len(personas) && i < maxTranspileTargets; i++ {
		doc := string(personas[i].content)
		if findings := testsupport.MarkdownFindings(doc); len(findings) != 0 {
			t.Errorf("%s breaks markdownlint defaults: %v\n%s", personas[i].rel, findings, doc)
		}
		if strings.Contains(doc, "markdownlint-disable") {
			t.Errorf("%s disables a lint rule it should satisfy", personas[i].rel)
		}
	}
}

// skillLintRules are the markdownlint rules the register skills shipped before #70 broke in a
// repository that lints every Markdown file with the default rules, per skill, at its last
// text before the fix.
var skillLintRules = map[string]struct {
	prior string
	rules []string
}{
	"social-text": {"ship-1099.SKILL.md.prior", []string{"MD013"}},
	"caveman":     {"ship-850.SKILL.md.prior", []string{"MD013", "MD058"}},
	"adhd-format": {"ship-850.SKILL.md.prior", []string{"MD013", "MD022", "MD032"}},
}

// Positive: the register skills adoption installs, in .agents/skills and in the copy Claude
// Code reads, pass markdownlint's default rules without disabling any of them, so an adopter
// whose Markdown gate covers the whole tree stays green after adoption (#70). The audit holds
// each client copy to its source byte for byte, so an adopter cannot fix a finding there.
func TestAdopt_Positive_InstalledSkillsPassDefaultMarkdownlint(t *testing.T) {
	repoPath := newTestRepo(t, "register-skills-markdownlint")
	adoptWithSource(t, repoPath, newAdoptLockSource(t), false)
	bundle := config.RegisterSkillBundle()
	if len(bundle) != len(skillLintRules) {
		t.Fatalf("the bundle holds %d skills, skillLintRules %d", len(bundle), len(skillLintRules))
	}
	for _, dir := range []string{compiler.CanonicalSkillsRel, ".claude/skills"} {
		for _, name := range bundle {
			rel := compiler.SkillEntryRel(dir, name)
			doc := repoText(t, repoPath, rel)
			if findings := testsupport.MarkdownFindings(doc); len(findings) != 0 {
				t.Errorf("%s breaks markdownlint defaults: %v", rel, findings)
			}
			if strings.Contains(doc, "markdownlint-disable") {
				t.Errorf("%s disables a lint rule it should satisfy", rel)
			}
		}
	}
}

// Negative (rule 13): the same check refuses each skill's last text before the fix, naming
// every rule that text broke under markdownlint-cli2 with the default rules, so the clean
// result above is not a check that finds nothing.
func TestInstalledSkillLintRefusesThePriorTexts(t *testing.T) {
	for name, want := range skillLintRules {
		prior := mustRead(t, filepath.Join(priorSkillFixtures, name, want.prior))
		findings := strings.Join(testsupport.MarkdownFindings(prior), "\n")
		for _, rule := range want.rules {
			if !strings.Contains(findings, rule) {
				t.Errorf("%s/%s: findings do not report %s:\n%s", name, want.prior, rule, findings)
			}
		}
	}
}

// Boundary: one blank line taken away around a heading, a quoted list or a table of an
// installed skill is reported under the rule that asks for it, so the check sees each of the
// three structures the skills hold, not only a long line.
func TestInstalledSkillLintSeesEachStructure(t *testing.T) {
	cases := []struct{ skill, glued, rule string }{
		{"adhd-format", "\n\n> ### ", "MD022"},
		{"adhd-format", ":\n>\n> - ", "MD032"},
		{"caveman", " |\n\n2. ", "MD058"},
	}
	for _, tc := range cases {
		// A CRLF checkout (core.autocrlf=true on Windows) holds the same text.
		doc := strings.ReplaceAll(sourceSkillText(t, tc.skill), "\r\n", "\n")
		if strings.Count(doc, tc.glued) != 1 {
			t.Fatalf("%s holds %q %d times, want once", tc.skill, tc.glued, strings.Count(doc, tc.glued))
		}
		planted := strings.Replace(doc, tc.glued, glue(tc.glued), 1)
		for ending, text := range map[string]string{"LF": planted, "CRLF": strings.ReplaceAll(planted, "\n", "\r\n")} {
			findings := testsupport.MarkdownFindings(text)
			if !slices.ContainsFunc(findings, func(finding string) bool { return strings.Contains(finding, tc.rule) }) {
				t.Errorf("%s (%s) without the blank line in %q: findings %v do not report %s", tc.skill, ending, tc.glued, findings, tc.rule)
			}
		}
	}
}

// glue returns separator without its blank line: the first empty line, or the first line
// holding only a quote marker.
func glue(separator string) string {
	for _, blank := range []string{"\n>\n", "\n\n"} {
		if strings.Contains(separator, blank) {
			return strings.Replace(separator, blank, "\n", 1)
		}
	}
	return separator
}

// adoptionHarness renders the harness for a fixture repository.
func adoptionHarness(t *testing.T) string {
	t.Helper()
	harness, err := buildAgentHarness(adoptedFacts("", "fixture", "framework", &VerificationPlan{Status: verificationDeclared, Build: [][]string{{"make", "build"}}, Test: [][]string{{"make", "test"}}}))
	if err != nil {
		t.Fatal(err)
	}
	return harness
}

// Positive and negative: the harness passes with its own scoped MD013 disable, and that
// disable ends at the harness, so a long line in the repository's own instructions is
// still reported while the repository's H1 is not (MD025 is disabled for the tail only).
func TestHarnessLintScopeEndsAtTheRepositoryInstructions(t *testing.T) {
	harness := adoptionHarness(t)
	if findings := testsupport.MarkdownFindings(harness); len(findings) != 0 {
		t.Fatalf("harness breaks markdownlint defaults: %v", findings)
	}
	if strings.Contains(harness, "MD013 MD025") {
		t.Fatal("harness still disables MD013 and MD025 together from its first line")
	}
	tail := "# Repository Rules\n\n" + strings.Repeat("repository prose ", 8) + "\n"
	merged := harness + harnessSeparator + "\n" + tail
	findings := testsupport.MarkdownFindings(merged)
	if len(findings) != 1 || !strings.Contains(findings[0], "MD013") {
		t.Fatalf("merged AGENTS.md findings = %v, want exactly the tail's long line", findings)
	}
}

// Regression (engine-compile-context-md013-restore-20261026): under a repository markdownlint
// configuration where MD013 is disabled, the rendered harness and tail instructions produce no
// MD013 finding after the harness boundary. On base (before the restore fix), the inline enable
// pragma turned MD013 back on, flagging tail lines over the limit.
func TestHarnessLintScope_PreservesRepoMD013Disabled(t *testing.T) {
	harness := adoptionHarness(t)
	tail := "# Repository Rules\n\n" + strings.Repeat("repository prose ", 8) + "\n"
	merged := harness + harnessSeparator + "\n" + tail
	findings := testsupport.MarkdownFindingsWith(merged, "MD013")
	if len(findings) != 0 {
		t.Fatalf("merged AGENTS.md with MD013 off reported findings: %v", findings)
	}
}

// Planted negative: verifies that an inline markdownlint-enable MD013 at harness scope end
// overrides repository-level MD013: false, proving the checker detects the failure mode.
func TestHarnessLintScope_PlantedEnableFailsUnderRepoMD013Disabled(t *testing.T) {
	tail := "# Repository Rules\n\n" + strings.Repeat("repository prose ", 8) + "\n"

	// Inline enable overrides repo config -> finding reported (planted failure proof).
	enableHarness := "# Title\n\n<!-- markdownlint-disable MD013 -->\nshort\n<!-- markdownlint-enable MD013 -->\n<!-- markdownlint-disable MD025 -->\n"
	enableMerged := enableHarness + harnessSeparator + "\n" + tail
	enableFindings := testsupport.MarkdownFindingsWith(enableMerged, "MD013")
	if len(enableFindings) == 0 || !strings.Contains(strings.Join(enableFindings, "\n"), "MD013") {
		t.Fatalf("expected planted inline enable to report MD013 finding, got: %v", enableFindings)
	}

	// Restore pragma respects repo config -> no finding.
	restoreHarness := "<!-- markdownlint-capture -->\n<!-- markdownlint-disable MD013 -->\n# Title\n\nshort\n<!-- markdownlint-restore -->\n<!-- markdownlint-disable MD025 -->\n"
	restoreMerged := restoreHarness + harnessSeparator + "\n" + tail
	restoreFindings := testsupport.MarkdownFindingsWith(restoreMerged, "MD013")
	if len(restoreFindings) != 0 {
		t.Fatalf("expected restore form to produce no findings under MD013 off, got: %v", restoreFindings)
	}
}

// Boundary: the scope comments sit inside the harness boundary, so splitting a merged file
// at the end marker leaves them with the harness and a force refresh cannot copy them into
// the preserved tail.
func TestHarnessLintScopeStaysInsideTheHarnessBoundary(t *testing.T) {
	harness := adoptionHarness(t)
	end := strings.Index(harness, harnessEndMarker)
	scope := strings.Index(harness, harnessLintScopeEnd)
	if scope < 0 || end < 0 || scope > end {
		t.Fatalf("lint scope end at %d, harness end marker at %d", scope, end)
	}
	_, tail, ok := splitHarnessTail(harness + harnessSeparator + "\n# Repository Rules\n")
	if !ok || strings.Contains(tail, "markdownlint") {
		t.Fatalf("tail after split = %q, %v", tail, ok)
	}
}

const maxProjectionLintLines = 2048

// applyMD041Pragma updates MD041 disable state from a single-line HTML markdownlint comment.
func applyMD041Pragma(trimmed string, disabled bool) bool {
	inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(trimmed, "<!--"), "-->"))
	fields := strings.Fields(inner)
	if len(fields) == 0 {
		return disabled
	}
	if fields[0] != "markdownlint-disable" && fields[0] != "markdownlint-enable" {
		return disabled
	}
	if len(fields) == 1 || slices.Contains(fields[1:], "MD041") {
		return fields[0] == "markdownlint-disable"
	}
	return disabled
}

// md041Finding checks markdownlint MD041 (first-line-heading) after optional YAML front matter.
func md041Finding(md string, allowPreamble bool) string {
	lines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(md, "\r\n", "\n"), "\n"), "\n")
	start, _ := util.FrontMatterEnd(lines, maxProjectionLintLines)
	disabled := false
	for i := start; i < len(lines) && i < maxProjectionLintLines; i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "<!--") && strings.HasSuffix(trimmed, "-->") {
			disabled = applyMD041Pragma(trimmed, disabled)
			continue
		}
		if strings.HasPrefix(trimmed, "# ") || disabled {
			return ""
		}
		if allowPreamble && !strings.HasPrefix(trimmed, "#") {
			continue
		}
		return fmt.Sprintf("line %d: MD041 first line in a file should be a top-level heading (%q)", i+1, trimmed)
	}
	return ""
}

// projectionMarkdownFindings combines testsupport.MarkdownFindings with MD041 under allowPreamble.
func projectionMarkdownFindings(md string, allowPreamble bool) []string {
	findings := testsupport.MarkdownFindings(md)
	if f := md041Finding(md, allowPreamble); f != "" {
		findings = append(findings, f)
	}
	return findings
}

// pinnedRepoMarkdownlintConfig verifies tools/markdownlint/markdownlint-cli2.yaml enables defaults and MD041.
func pinnedRepoMarkdownlintConfig(t *testing.T, defaultMD041 bool) string {
	t.Helper()
	raw, err := markdownassets.Read("markdownlint-cli2.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode markdownlint-cli2.yaml: %v", err)
	}
	cfg, ok := doc["config"].(map[string]any)
	if !ok || cfg["default"] != true || cfg["MD041"] == false || cfg["MD041"] == nil {
		t.Fatalf("pinned markdownlint-cli2.yaml must keep default: true and MD041 enabled: %v", doc)
	}
	if defaultMD041 {
		cfg["MD041"] = true
	}
	out, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return "---\n" + string(out)
}

// canonicalWithClientSections returns a canonical AGENTS.md with a section for each vendor target.
func canonicalWithClientSections() string {
	var b strings.Builder
	b.WriteString("# Fixture Harness\n\n- Shared instruction.\n")
	for _, target := range agentcontext.AllVendorTargets() {
		b.WriteString("\n## " + target.Section + "\n\n- Client instruction.\n")
	}
	return b.String()
}

// priorMD013OnlyProjection rewrites a compiled projection's disable line to the pre-MD041 form.
func priorMD013OnlyProjection(content string) string {
	return strings.Replace(content, "<!-- markdownlint-disable MD013 MD041 -->", "<!-- markdownlint-disable MD013 -->", 1)
}

// Positive, negative and boundary: every compile-context projection passes markdownlint defaults
// (MD041 enabled, allow_preamble false) and the pinned repo config (allow_preamble true), while
// the prior MD013-only header fails MD041 on pointer projections.
func TestCompileContextProjectionsPassDefaultMarkdownlint_3D(t *testing.T) {
	pinnedRepoMarkdownlintConfig(t, true)
	sources := map[string]string{
		"bare":            "# Fixture Harness\n\n- Shared instruction.\n",
		"sections":        canonicalWithClientSections(),
		"adopted-harness": adoptionHarness(t),
	}
	for label, src := range sources {
		res, err := agentcontext.NewTranspiler().CompileContent(src)
		if err != nil {
			t.Fatalf("%s compile: %v", label, err)
		}
		for _, f := range res.Files {
			for _, allowPreamble := range []bool{false, true} {
				if findings := projectionMarkdownFindings(f.Content, allowPreamble); len(findings) != 0 {
					t.Errorf("%s %s (allowPreamble=%v) breaks markdownlint: %v\n%s", label, f.RelativePath, allowPreamble, findings, f.Content)
				}
			}
		}
	}
	assertPriorHeaderFailsMD041(t)
}

// assertPriorHeaderFailsMD041 verifies the planted prior MD013-only header fails MD041.
func assertPriorHeaderFailsMD041(t *testing.T) {
	t.Helper()
	bare, err := agentcontext.NewTranspiler().CompileContent("# Fixture Harness\n\n- Shared instruction.\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range bare.Files {
		if f.RelativePath != "CLAUDE.md" && f.RelativePath != ".gemini/GEMINI.md" {
			continue
		}
		findings := strings.Join(projectionMarkdownFindings(priorMD013OnlyProjection(f.Content), false), "\n")
		if !strings.Contains(findings, "MD041") {
			t.Errorf("prior MD013-only %s did not fail default MD041: %s", f.RelativePath, findings)
		}
	}
	withSections, err := agentcontext.NewTranspiler().CompileContent(canonicalWithClientSections())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range withSections.Files {
		if f.RelativePath == ".github/copilot-instructions.md" {
			continue
		}
		findings := strings.Join(projectionMarkdownFindings(priorMD013OnlyProjection(f.Content), true), "\n")
		if !strings.Contains(findings, "MD041") {
			t.Errorf("prior MD013-only %s with client section did not fail repo MD041: %s", f.RelativePath, findings)
		}
	}
}

// runPinnedMarkdownlintCLI runs markdownlint-cli2 in dir with cfgText against literals.
func runPinnedMarkdownlintCLI(t *testing.T, bin, cfgText string, files map[string]string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	mustWrite(t, cfgPath, cfgText)
	args := []string{"--no-globs", "--config", cfgPath}
	rels := make([]string, 0, len(files))
	for rel := range files {
		rels = append(rels, rel)
	}
	slices.Sort(rels)
	for i := 0; i < len(rels) && i < maxTranspileTargets; i++ {
		mustWrite(t, filepath.Join(dir, filepath.FromSlash(rels[i])), files[rels[i]])
		args = append(args, ":"+rels[i])
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	return util.RunCommand(ctx, dir, bin, args...)
}

// assertCompiledProjectionsPassMarkdownlintCLI compiles src and runs bin against each config.
func assertCompiledProjectionsPassMarkdownlintCLI(t *testing.T, bin, src string, cfgs []string) {
	t.Helper()
	res, err := agentcontext.NewTranspiler().CompileContent(src)
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string]string, len(res.Files))
	for _, f := range res.Files {
		files[f.RelativePath] = f.Content
	}
	for _, cfg := range cfgs {
		if out, lintErr := runPinnedMarkdownlintCLI(t, bin, cfg, files); lintErr != nil {
			t.Errorf("markdownlint-cli2 rejected compiled projections: %v\n%s", lintErr, out)
		}
	}
}

// TestCompileContextProjectionsPassPinnedMarkdownlintCLI runs markdownlint-cli2 with the
// repository's pinned markdownlint-cli2.yaml (both default MD041 and allow_preamble) on
// compiled projections, and verifies the planted prior MD013-only projections fail MD041.
func TestCompileContextProjectionsPassPinnedMarkdownlintCLI(t *testing.T) {
	bin, err := exec.LookPath("markdownlint-cli2")
	if err != nil {
		t.Skip("markdownlint-cli2 unavailable; deterministic Go MD041 checks ran in TestCompileContextProjectionsPassDefaultMarkdownlint_3D")
	}
	defaultCfg := pinnedRepoMarkdownlintConfig(t, true)
	cfgs := []string{defaultCfg, pinnedRepoMarkdownlintConfig(t, false)}
	for _, src := range []string{"# Fixture Harness\n\n- Shared instruction.\n", canonicalWithClientSections(), adoptionHarness(t)} {
		assertCompiledProjectionsPassMarkdownlintCLI(t, bin, src, cfgs)
	}
	bare, err := agentcontext.NewTranspiler().CompileContent("# Fixture Harness\n\n- Shared instruction.\n")
	if err != nil {
		t.Fatal(err)
	}
	planted := map[string]string{}
	for _, f := range bare.Files {
		if f.RelativePath == "CLAUDE.md" || f.RelativePath == ".gemini/GEMINI.md" {
			planted[f.RelativePath] = priorMD013OnlyProjection(f.Content)
		}
	}
	if out, lintErr := runPinnedMarkdownlintCLI(t, bin, defaultCfg, planted); lintErr == nil || !strings.Contains(out+"\n"+lintErr.Error(), "MD041") {
		t.Fatalf("planted prior MD013-only projections must fail markdownlint-cli2 MD041: err=%v\n%s", lintErr, out)
	}
}
