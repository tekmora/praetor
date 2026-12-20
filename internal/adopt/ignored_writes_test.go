package adopt

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// ignoreTestRepo is a work tree whose .gitignore holds rules, for the ignored-write checks.
// It skips without git: the check asks git, and a host without it cannot answer (HISS-21).
func ignoreTestRepo(t *testing.T, rules string) string {
	t.Helper()
	requireGit(t)
	root := t.TempDir()
	initTestGit(t, root)
	mustWrite(t, filepath.Join(root, ".gitignore"), rules)
	return root
}

// recordedStep records one step of s's report that created paths, as executeAdoptSteps does,
// and writes each path below s.repoPath unless s is a dry run, as the step would have.
func recordedStep(t *testing.T, s *adoptSession, name string, paths ...string) {
	t.Helper()
	from := s.report.mark()
	for _, rel := range paths {
		if !s.opts.DryRun {
			mustWrite(t, filepath.Join(s.repoPath, filepath.FromSlash(rel)), "fixture\n")
		}
		s.report.recordCreated(rel, "fixture")
	}
	s.report.recordStep(name, StepCompleted, from)
}

// TestIgnoredPaths_Positive_NamesTheRuleAndTheNegation: a file under an ignored directory
// names the directory's rule and the directory-only negation of the shallowest ignored parent
// (!/.config/ for .config), and a file a rule matches itself names its own negation.
func TestIgnoredPaths_Positive_NamesTheRuleAndTheNegation(t *testing.T) {
	root := ignoreTestRepo(t, "dist/\n*.log\n.config\n")
	rels := []string{"tools/figures/dist/loader.js", "logs/run.log", ".config/labels.yaml", "README.md"}
	got, err := IgnoredPaths(t.Context(), root, rels)
	if err != nil {
		t.Fatal(err)
	}
	want := []IgnoredPath{
		{Path: "tools/figures/dist/loader.js", Rule: ".gitignore:1 (dist/)", Negation: "!/tools/figures/dist/"},
		{Path: "logs/run.log", Rule: ".gitignore:2 (*.log)", Negation: "!/logs/run.log"},
		{Path: ".config/labels.yaml", Rule: ".gitignore:3 (.config)", Negation: "!/.config/"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ignored = %+v, want %+v", got, want)
	}
}

// TestIgnoredPaths_Negative_TrackedReincludedAndUnmatchedFilesAreCommittable: a tracked file
// is committed whatever its rules say, a negation re-includes a directory, and a file no rule
// matches is committable; none is reported.
func TestIgnoredPaths_Negative_TrackedReincludedAndUnmatchedFilesAreCommittable(t *testing.T) {
	root := ignoreTestRepo(t, "dist/\n!/tools/figures/dist/\n*.log\n")
	mustWrite(t, filepath.Join(root, "kept.log"), "x\n")
	if _, err := util.RunGit(t.Context(), root, "add", "-f", "kept.log"); err != nil {
		t.Fatalf("git add: %v", err)
	}
	got, err := IgnoredPaths(t.Context(), root, []string{"kept.log", "tools/figures/dist/loader.js", "src/main.go"})
	if err != nil || len(got) != 0 {
		t.Fatalf("committable files reported ignored: %+v, %v", got, err)
	}
}

// TestIgnoredPaths_Boundary_EmptyCRLFAndUnanswerable: no files asks git nothing, a CRLF
// .gitignore with a blank line names the real rule (git reads that line as an empty pattern,
// which a directory probe would otherwise match), and a directory outside any work tree is an
// error rather than "nothing ignored".
func TestIgnoredPaths_Boundary_EmptyCRLFAndUnanswerable(t *testing.T) {
	requireGit(t)
	if got, err := IgnoredPaths(t.Context(), t.TempDir(), nil); got != nil || err != nil {
		t.Fatalf("empty query = %+v, %v", got, err)
	}
	root := ignoreTestRepo(t, "dist/\r\n\r\ncoverage/\r\n")
	got, err := IgnoredPaths(t.Context(), root, []string{"tools/figures/dist/loader.js"})
	if err != nil || len(got) != 1 || got[0].Negation != "!/tools/figures/dist/" {
		t.Fatalf("CRLF blank line decided the negation: %+v, %v", got, err)
	}
	if _, err := IgnoredPaths(t.Context(), t.TempDir(), []string{"x"}); err == nil {
		t.Fatal("a directory outside any work tree answered as if git had checked it")
	}
}

// TestReportIgnoredWrites_Positive_FindingsLandOnTheWritingStep: an ignored file is an error
// on the step that wrote it, which then counts as failed, and an ignored editor file is a
// warning on the editors step, so the IDE pillar no longer shows a success mark.
func TestReportIgnoredWrites_Positive_FindingsLandOnTheWritingStep(t *testing.T) {
	root := ignoreTestRepo(t, ".idea/\ndist/\n")
	s := &adoptSession{repoPath: root, report: &AdoptReport{}}
	recordedStep(t, s, editorsStep, ".idea/workspace.xml")
	recordedStep(t, s, "documentation-gate", "tools/figures/dist/loader.js", "docs/index.md")
	reportIgnoredWrites(t.Context(), s)
	editors, docs := s.report.Steps[0], s.report.Steps[1]
	if len(editors.Warnings) != 1 || !strings.HasPrefix(editors.Warnings[0], ".idea/workspace.xml: ignored by .gitignore:1 (.idea/)") ||
		editors.Status != StepCompleted {
		t.Fatalf("editor finding = %+v", editors)
	}
	if len(docs.Errors) != 1 || !strings.Contains(docs.Errors[0], "Add !/tools/figures/dist/ after that rule") || docs.Status != StepFailed {
		t.Fatalf("documentation finding = %+v", docs)
	}
	if len(s.report.Errors) != 1 || len(s.report.Warnings) != 1 {
		t.Fatalf("run findings: errors %q, warnings %q", s.report.Errors, s.report.Warnings)
	}
	for _, pillar := range s.report.Pillars() {
		if pillar.Step == editorsStep && pillar.Status != PillarWarned {
			t.Fatalf("IDE pillar = %s, want warned", pillar.Status)
		}
	}
}

// TestReportIgnoredWrites_Negative_PrivateHookRemovedAndSkippedPathsAreNotChecked: the
// private ledger the managed block ignores by design, an installed Git hook, a path outside
// the work tree, a removed file and a skipped surface are never reported, and a repository
// whose rules leave every written file alone gets no finding.
func TestReportIgnoredWrites_Negative_PrivateHookRemovedAndSkippedPathsAreNotChecked(t *testing.T) {
	root := ignoreTestRepo(t, "*\n")
	s := &adoptSession{repoPath: root, report: &AdoptReport{}}
	from := s.report.mark()
	for _, rel := range []string{".workingdir/STATE.md", ".workingdir2/notes.md", ".git/hooks/pre-commit", "../outside.txt", filepath.Join(root, "abs.txt")} {
		s.report.recordCreated(rel, "fixture")
	}
	s.report.recordReconciledAs("dist/old.js", actionRemove, "fixture")
	s.report.recordNotApplicable("flavor", "fixture")
	s.report.recordStep("working-dir-and-flavor", StepCompleted, from)
	reportIgnoredWrites(t.Context(), s)
	if len(s.report.Errors) != 0 || len(s.report.Warnings) != 0 {
		t.Fatalf("excluded paths reported: errors %q, warnings %q", s.report.Errors, s.report.Warnings)
	}
	clean := ignoreTestRepo(t, "build/\n")
	s = &adoptSession{repoPath: clean, report: &AdoptReport{}}
	recordedStep(t, s, "labels", ".config/labels.yaml", "lefthook.yml")
	reportIgnoredWrites(t.Context(), s)
	if len(s.report.Errors) != 0 || len(s.report.Warnings) != 0 {
		t.Fatalf("unrelated rules reported: errors %q, warnings %q", s.report.Errors, s.report.Warnings)
	}
}

// TestReportIgnoredWrites_Boundary_PlannedNegationAndUnownedFindings: a dry run that planned
// !.config/ leaves out the files only .config hides, and still reports a file another rule
// hides; a finding about a path no step recorded lands on the run alone.
func TestReportIgnoredWrites_Boundary_PlannedNegationAndUnownedFindings(t *testing.T) {
	root := ignoreTestRepo(t, ".config\ndist/\n")
	s := &adoptSession{repoPath: root, opts: AdoptOptions{DryRun: true}, report: &AdoptReport{DryRun: true}, configNegationAdded: true}
	recordedStep(t, s, "labels", ".config/labels.yaml", "tools/figures/dist/loader.js")
	reportIgnoredWrites(t.Context(), s)
	if len(s.report.Errors) != 1 || !strings.HasPrefix(s.report.Errors[0], "tools/figures/dist/loader.js: ") {
		t.Fatalf("planned negation findings = %q", s.report.Errors)
	}
	unowned := &adoptSession{repoPath: root, report: &AdoptReport{}}
	mustWrite(t, filepath.Join(root, ".config", "labels.yaml"), "fixture\n")
	unowned.report.recordCreated(".config/labels.yaml", "fixture")
	reportIgnoredWrites(t.Context(), unowned)
	if len(unowned.report.Errors) != 1 || len(unowned.report.Steps) != 0 {
		t.Fatalf("unowned finding = %q on %+v", unowned.report.Errors, unowned.report.Steps)
	}
}

// TestKconfigConfigRule_ClassifiesTheRuleThatHidesConfig: a rule that also ignores a file
// named .config (bare, anchored, dotfile glob) is Kconfig-style; a directory-only rule the
// repository chose, a directory already re-included, an unrelated rule and an unanswerable git
// are not.
func TestKconfigConfigRule_ClassifiesTheRuleThatHidesConfig(t *testing.T) {
	for _, tc := range []struct {
		rules, rule string
		kconfig     bool
	}{
		{".config\n", ".gitignore:1 (.config)", true},
		{"/.config\n", ".gitignore:1 (/.config)", true},
		{".*\n!.gitignore\n", ".gitignore:1 (.*)", true},
		{".config/\n", "", false},
		{".config\n.config.old\n!.config/\n", "", false},
		{".config\n!/.config/\n", "", false},
		{"dist/\n", "", false},
	} {
		root := ignoreTestRepo(t, tc.rules)
		rule, kconfig := kconfigConfigRule(t.Context(), root)
		if kconfig != tc.kconfig || (kconfig && rule.Rule() != tc.rule) {
			t.Fatalf("%q: kconfig=%v rule=%q, want %v %q", tc.rules, kconfig, rule.Rule(), tc.kconfig, tc.rule)
		}
	}
	if _, kconfig := kconfigConfigRule(t.Context(), t.TempDir()); kconfig {
		t.Fatal("a directory outside any work tree was classified")
	}
}

// TestMergeGitIgnoreRules_ConfigNegationIsAddedKeptAndAudited: the negation joins the block on
// request, a later merge that does not ask keeps it, a merge that never asked has none, and
// audit accepts exactly the two canonical blocks.
func TestMergeGitIgnoreRules_ConfigNegationIsAddedKeptAndAudited(t *testing.T) {
	root := t.TempDir()
	negated, err := mergeGitIgnoreRules(".config\n", false, false, true)
	if err != nil || !strings.Contains(negated, "\n"+configDirNegation+"\n"+gitIgnoreManagedEnd) || !HasManagedGitIgnoreTail(t.Context(), root, negated) {
		t.Fatalf("negated merge = %q, %v", negated, err)
	}
	kept, err := mergeGitIgnore(negated)
	if err != nil || kept != negated {
		t.Fatalf("a merge that did not probe dropped the negation: %q, %v", kept, err)
	}
	plain, err := mergeGitIgnore("dist/\n" + configDirNegation + "\n")
	if err != nil || !strings.HasSuffix(plain, ManagedGitIgnoreBlock()) || !strings.HasPrefix(plain, "dist/\n"+configDirNegation+"\n") {
		t.Fatalf("an operator's own negation moved into the block: %q, %v", plain, err)
	}
	for _, text := range []string{"dist/\n", strings.Replace(negated, configDirNegation, "!docs/", 1)} {
		if HasManagedGitIgnoreTail(t.Context(), root, text) {
			t.Fatalf("audit accepted a non-canonical tail: %q", text)
		}
	}
}

// TestPreflightConfigRoot_NamesTheKconfigCollision: a regular .config file at the root stops
// adoption with the collision named; an absent entry, a directory and any other kind of entry
// are left to the writers.
func TestPreflightConfigRoot_NamesTheKconfigCollision(t *testing.T) {
	root := t.TempDir()
	if err := preflightConfigRoot(root); err != nil {
		t.Fatalf("absent .config refused: %v", err)
	}
	mustWrite(t, filepath.Join(root, configDir), "CONFIG_X=y\n")
	err := preflightConfigRoot(root)
	if err == nil || !strings.Contains(err.Error(), ".config at the repository root is a file") ||
		!strings.Contains(err.Error(), "one name cannot be both") {
		t.Fatalf("root .config file = %v", err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, configDir), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := preflightConfigRoot(dir); err != nil {
		t.Fatalf(".config directory refused: %v", err)
	}
	link := t.TempDir()
	if err := os.Symlink(filepath.Join(dir, configDir), filepath.Join(link, configDir)); err != nil {
		t.Skipf("symlinks unavailable on this host: %v", err)
	}
	if err := preflightConfigRoot(link); err != nil {
		t.Fatalf("symlinked .config refused by the preflight instead of the writers: %v", err)
	}
}

// configFiles lists every file below root's .config directory, slash-separated and relative.
func configFiles(t *testing.T, root string) []string {
	t.Helper()
	files := make([]string, 0)
	err := filepath.WalkDir(filepath.Join(root, configDir), func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, relErr := filepath.Rel(root, path)
		files = append(files, filepath.ToSlash(rel))
		return relErr
	})
	if err != nil || len(files) == 0 {
		t.Fatalf("walk %s: %v (%d files)", configDir, err, len(files))
	}
	return files
}

// configErrors returns the report errors about a file below .config.
func configErrors(report *AdoptReport) []string {
	found := make([]string, 0)
	for _, text := range report.Errors {
		if strings.HasPrefix(text, configDir+"/") {
			found = append(found, text)
		}
	}
	return found
}

// TestAdopt_Positive_KconfigRuleGetsTheDirectoryNegation is the kernel-tree shape end to end:
// under a bare .config rule the git-ignore step re-includes .config/ and says so, every file
// adoption wrote there is committable, a re-run keeps the rule, and a Kconfig .config file
// stays ignored at the root and at any depth.
func TestAdopt_Positive_KconfigRuleGetsTheDirectoryNegation(t *testing.T) {
	repo := newTestRepo(t, "kconfig-negation")
	mustWrite(t, filepath.Join(repo, ".gitignore"), ".config\n")
	report, err := Adopt(t.Context(), goldenAdoptOptions(t, repo))
	if err != nil || len(configErrors(report)) != 0 {
		t.Fatalf("adopt: %v, .config errors %q", err, configErrors(report))
	}
	if detail := findActionDetail(report.ActionDetails, gitIgnoreFile); !strings.Contains(detail, "with !/.config/, because .gitignore:1 (.config) ignores it") {
		t.Fatalf(".gitignore detail does not name the negation: %q", detail)
	}
	ignored, err := IgnoredPaths(t.Context(), repo, configFiles(t, repo))
	if err != nil || len(ignored) != 0 || len(reincludedWarnings(report)) != 0 {
		t.Fatalf("files under .config stay ignored: %+v, %v; re-inclusion warnings %q", ignored, err, reincludedWarnings(report))
	}
	written := mustRead(t, filepath.Join(repo, ".gitignore"))
	if _, err := Adopt(t.Context(), goldenAdoptOptions(t, repo)); err != nil || mustRead(t, filepath.Join(repo, ".gitignore")) != written {
		t.Fatalf("a re-run changed .gitignore: %v", err)
	}
	kernel := t.TempDir()
	initTestGit(t, kernel)
	mustWrite(t, filepath.Join(kernel, ".gitignore"), written)
	probes := []string{".config", "build/linux/.config", "output/.config", "vendor/tool/.config/local.json"}
	if got, err := util.GitIgnoredPaths(t.Context(), kernel, probes, true); err != nil || !slices.Equal(got, probes) {
		t.Fatalf("a Kconfig .config file was un-ignored: %q, %v", got, err)
	}
}

// TestAdopt_Negative_DeclinedGitIgnoreProposesTheNegation: with git-ignore declined adoption
// leaves .gitignore alone, so every file under .config is an error naming the rule and
// proposing !/.config/; a repository without such a rule gets no ignore finding at all.
func TestAdopt_Negative_DeclinedGitIgnoreProposesTheNegation(t *testing.T) {
	repo := newTestRepo(t, "kconfig-declined")
	mustWrite(t, filepath.Join(repo, ".gitignore"), ".config\n")
	mustWrite(t, filepath.Join(repo, manifestFile), "version: 1\nadoption:\n  decline: [git-ignore]\n")
	report, err := Adopt(t.Context(), goldenAdoptOptions(t, repo))
	if err != nil {
		t.Fatal(err)
	}
	found := configErrors(report)
	if len(found) != len(configFiles(t, repo)) || mustRead(t, filepath.Join(repo, ".gitignore")) != ".config\n" {
		t.Fatalf("want one error per file under .config and an untouched .gitignore, got %q", found)
	}
	for _, text := range found {
		if !strings.Contains(text, "ignored by .gitignore:1 (.config)") || !strings.Contains(text, "Add !/.config/ after that rule") {
			t.Fatalf("finding does not name the rule and the negation: %q", text)
		}
	}
	clean := newTestRepo(t, "no-ignore-rule")
	report, err = Adopt(t.Context(), goldenAdoptOptions(t, clean))
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range append(report.Errors, report.Warnings...) {
		if strings.Contains(text, "ignored by ") || strings.Contains(text, "not checked against .gitignore") {
			t.Fatalf("a repository without an ignore rule got a finding: %q", text)
		}
	}
}

// TestAdopt_Boundary_DryRunAndRootConfigFile: a dry run plans the negation without writing it
// and reports no .config file it would re-include; a .config file at the root stops adoption
// before any write with the collision named.
func TestAdopt_Boundary_DryRunAndRootConfigFile(t *testing.T) {
	repo := newTestRepo(t, "kconfig-dry-run")
	mustWrite(t, filepath.Join(repo, ".gitignore"), ".config\n")
	opts := goldenAdoptOptions(t, repo)
	opts.DryRun = true
	report, err := Adopt(t.Context(), opts)
	if err != nil || len(configErrors(report)) != 0 || mustRead(t, filepath.Join(repo, ".gitignore")) != ".config\n" {
		t.Fatalf("dry run: %v, .config errors %q", err, configErrors(report))
	}
	if detail := findActionDetail(report.ActionDetails, gitIgnoreFile); !strings.Contains(detail, configDirNegation) {
		t.Fatalf("dry run does not plan the negation: %q", detail)
	}
	collision := newTestRepo(t, "kconfig-root-file")
	mustWrite(t, filepath.Join(collision, configDir), "CONFIG_X=y\n")
	if _, err := Adopt(t.Context(), goldenAdoptOptions(t, collision)); err == nil || !strings.Contains(err.Error(), "one name cannot be both") {
		t.Fatalf("root .config file = %v", err)
	}
	if _, err := os.Stat(filepath.Join(collision, manifestFile)); !os.IsNotExist(err) {
		t.Fatalf("adoption wrote before refusing the collision: %v", err)
	}
}

// TestReportIgnoredWrites_Boundary_OnlyFilesOnDiskOrPlannedAreChecked: a real run checks a
// recorded file only when it is on disk, so an entry whose file no step wrote (a surface
// recorded as not applicable) is no finding; a dry run checks a planned creation not on disk
// yet, and skips a verified entry whose file is absent.
func TestReportIgnoredWrites_Boundary_OnlyFilesOnDiskOrPlannedAreChecked(t *testing.T) {
	root := ignoreTestRepo(t, "*.gen\n")
	s := &adoptSession{repoPath: root, report: &AdoptReport{}}
	from := s.report.mark()
	s.report.recordReconciled("absent.gen", "not applicable")
	s.report.recordCreated("gone.gen", "fixture")
	mustWrite(t, filepath.Join(root, "kept.gen"), "x\n")
	s.report.recordReconciled("kept.gen", "verified")
	s.report.recordStep("formatter-ignore", StepCompleted, from)
	reportIgnoredWrites(t.Context(), s)
	if len(s.report.Errors) != 1 || !strings.HasPrefix(s.report.Errors[0], "kept.gen: ") {
		t.Fatalf("real run findings = %q, want kept.gen alone", s.report.Errors)
	}
	dry := &adoptSession{repoPath: root, opts: AdoptOptions{DryRun: true}, report: &AdoptReport{DryRun: true}}
	from = dry.report.mark()
	dry.report.recordReconciled("absent.gen", "not applicable")
	dry.report.recordCreated("planned.gen", "fixture")
	dry.report.recordStep("formatter-ignore", StepCompleted, from)
	reportIgnoredWrites(t.Context(), dry)
	if len(dry.report.Errors) != 1 || !strings.HasPrefix(dry.report.Errors[0], "planned.gen: ") {
		t.Fatalf("dry run findings = %q, want planned.gen alone", dry.report.Errors)
	}
}

// TestAdopt_Negative_UnwrittenPrettierIgnoreIsNotReported: without a Prettier configuration
// the formatter-ignore step writes no .prettierignore and records it as not applicable, so a
// rule that ignores that name is no finding, in a real run or a dry run.
func TestAdopt_Negative_UnwrittenPrettierIgnoreIsNotReported(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		repo := newTestRepo(t, "no-prettier")
		mustWrite(t, filepath.Join(repo, ".gitignore"), ".*\n!/.gitignore\n")
		opts := goldenAdoptOptions(t, repo)
		opts.DryRun = dryRun
		report, err := Adopt(t.Context(), opts)
		if err != nil {
			t.Fatalf("dry run %v: %v", dryRun, err)
		}
		for _, text := range append(report.Errors, report.Warnings...) {
			if strings.HasPrefix(text, prettierIgnoreFile+":") {
				t.Fatalf("dry run %v: a file adoption did not write was reported: %q", dryRun, text)
			}
		}
		if _, err := os.Lstat(filepath.Join(repo, prettierIgnoreFile)); !os.IsNotExist(err) {
			t.Fatalf("dry run %v: %s was written: %v", dryRun, prettierIgnoreFile, err)
		}
	}
}

// reincludedWarnings returns the report warnings about files the .config negation re-includes.
func reincludedWarnings(report *AdoptReport) []string {
	found := make([]string, 0)
	for _, text := range report.Warnings {
		if strings.Contains(text, "adoption does not write") {
			found = append(found, text)
		}
	}
	return found
}

// TestAdopt_Boundary_NegationNamesTheForeignFilesItReincludes: an ignored file below .config/
// that adoption does not write is re-included by the negation too, so the git-ignore step
// warns and names it; a file another rule still ignores, a tracked file and every file
// adoption wrote are not named, and a dry run names the file before anything is written.
func TestAdopt_Boundary_NegationNamesTheForeignFilesItReincludes(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		repo := newTestRepo(t, "kconfig-foreign")
		mustWrite(t, filepath.Join(repo, ".gitignore"), ".config\n*.log\n")
		mustWrite(t, filepath.Join(repo, filepath.FromSlash(neutralForeignConfigRel)), "setting: x\n")
		mustWrite(t, filepath.Join(repo, ".config", "tool", "run.log"), "x\n")
		mustWrite(t, filepath.Join(repo, ".config", "tracked.yml"), "x\n")
		if _, err := util.RunGit(t.Context(), repo, "add", "-f", ".config/tracked.yml"); err != nil {
			t.Fatalf("git add: %v", err)
		}
		opts := goldenAdoptOptions(t, repo)
		opts.DryRun = dryRun
		report, err := Adopt(t.Context(), opts)
		if err != nil {
			t.Fatalf("dry run %v: %v", dryRun, err)
		}
		found := reincludedWarnings(report)
		if len(found) != 1 || !strings.Contains(found[0], neutralForeignConfigRel) || strings.Contains(found[0], "tracked.yml") ||
			strings.Contains(found[0], "labels.yaml") || (!dryRun && strings.Contains(found[0], "run.log")) {
			t.Fatalf("dry run %v: re-inclusion warnings = %q", dryRun, found)
		}
		for _, step := range report.Steps {
			if step.Name == "git-ignore" && !slices.Equal(step.Warnings, found) {
				t.Fatalf("dry run %v: git-ignore step warnings = %q, want %q", dryRun, step.Warnings, found)
			}
		}
	}
}

// TestReportReincludedConfigFiles_Negative_NoNegationOrNoAnswer: a run that did not add the
// negation asks nothing and warns nothing, even with ignored files below .config/; a run that
// did, where git cannot list the directory, states the skipped check instead of a clean result.
func TestReportReincludedConfigFiles_Negative_NoNegationOrNoAnswer(t *testing.T) {
	root := ignoreTestRepo(t, ".config\n")
	mustWrite(t, filepath.Join(root, filepath.FromSlash(neutralForeignConfigRel)), "setting: x\n")
	s := &adoptSession{repoPath: root, report: &AdoptReport{}}
	reportReincludedConfigFiles(t.Context(), s, writtenPaths{action: map[string]int{}})
	if len(s.report.Warnings) != 0 {
		t.Fatalf("a run without the negation warned: %q", s.report.Warnings)
	}
	unanswered := &adoptSession{repoPath: t.TempDir(), report: &AdoptReport{}, configNegationAdded: true}
	reportReincludedConfigFiles(t.Context(), unanswered, writtenPaths{action: map[string]int{}})
	if len(unanswered.report.Warnings) != 1 || !strings.HasPrefix(unanswered.report.Warnings[0], "files below .config/ not checked for re-inclusion by !/.config/") {
		t.Fatalf("an unanswerable listing = %q", unanswered.report.Warnings)
	}
}

// TestReincludedProblem_Boundary_NamesTheFirstFilesAndCountsTheRest: a warning names at most
// maxReincludedNamed files and counts the rest; at exactly the bound none is counted, and a
// dry run's warning says another rule may still ignore some.
func TestReincludedProblem_Boundary_NamesTheFirstFilesAndCountsTheRest(t *testing.T) {
	files := make([]string, 0, maxReincludedNamed+1)
	for i := 0; i <= maxReincludedNamed; i++ {
		files = append(files, fmt.Sprintf(".config/f%02d", i))
	}
	over := reincludedProblem(files, false)
	last := fmt.Sprintf(".config/f%02d", maxReincludedNamed)
	if !strings.HasPrefix(over, fmt.Sprintf("!/.config/ re-includes %d file(s)", len(files))) ||
		!strings.Contains(over, " and 1 more.") || strings.Contains(over, last) || !strings.Contains(over, "(for example /.config/f00)") {
		t.Fatalf("over the bound = %q", over)
	}
	exact := reincludedProblem(files[:maxReincludedNamed], true)
	if strings.Contains(exact, " more.") || !strings.Contains(exact, "would re-include, unless another rule still ignores them,") {
		t.Fatalf("at the bound, dry run = %q", exact)
	}
}

// neutralForeignConfigRel is a neutral foreign file under .config/ for filesystem re-inclusion
// fixtures, keeping tests away from gh CLI credential directory paths.
const neutralForeignConfigRel = ".config/local-tool/settings.yml"

// ghHostCredentialPathText is checked strictly as pure path text in memory, never opened or created.
const ghHostCredentialPathText = ".config/gh/hosts.yml"

// TestReincludedConfigPathText_HostCredentialPathStillFlagged verifies gh CLI host credential
// path detection purely on path text without opening any file: managedIgnoreRules keeps its
// default exclusions unchanged, committablePath reports the path committable, and
// reincludedProblem flags it with the anchored ignore remedy in real and dry runs.
func TestReincludedConfigPathText_HostCredentialPathStillFlagged(t *testing.T) {
	clean, committable := committablePath(ghHostCredentialPathText)
	if !committable || clean != ghHostCredentialPathText || privateByDesign(ghHostCredentialPathText) {
		t.Fatalf("committablePath(%q) = (%q, %v), private=%v", ghHostCredentialPathText, clean, committable, privateByDesign(ghHostCredentialPathText))
	}
	if !privateByDesign(".workingdir/STATE.md") || !privateByDesign(".agents/mcp_config.json") {
		t.Fatal("default managedIgnoreRules exclusions changed")
	}
	for _, dryRun := range []bool{false, true} {
		warning := reincludedProblem([]string{ghHostCredentialPathText}, dryRun)
		if !strings.Contains(warning, ghHostCredentialPathText) || !strings.Contains(warning, "(for example /"+ghHostCredentialPathText+")") {
			t.Fatalf("dry run %v: warning %q did not flag %q", dryRun, warning, ghHostCredentialPathText)
		}
	}
}

// maxAdoptTestFiles bounds the Go test files scanned in internal/adopt (HISS-02).
const maxAdoptTestFiles = 1024

// fsCallNames are the filesystem and OS-path constructors no adopt test may aim at a gh CLI
// configuration path; pure slash-path string checks (committablePath, reincludedProblem) stay out.
var fsCallNames = map[string]bool{
	"filepath.Join": true, "filepath.FromSlash": true,
	"mustWrite": true, "mustRead": true, "fileExists": true,
	"os.Open": true, "os.OpenFile": true, "os.Create": true,
	"os.ReadFile": true, "os.WriteFile": true, "os.Stat": true, "os.Lstat": true,
	"os.Mkdir": true, "os.MkdirAll": true, "os.Remove": true, "os.RemoveAll": true,
}

// astCallName returns the callee identifier or package-qualified name for a call expression.
func astCallName(expr ast.Expr) string {
	switch fn := expr.(type) {
	case *ast.Ident:
		return fn.Name
	case *ast.SelectorExpr:
		if pkg, ok := fn.X.(*ast.Ident); ok {
			return pkg.Name + "." + fn.Sel.Name
		}
	}
	return ""
}

// litString unquotes a string literal AST expression and reports whether decoding succeeded.
func litString(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	text, err := strconv.Unquote(lit.Value)
	return text, err == nil
}

// fileStringConsts collects string constant and variable initializer bindings in a parsed file.
func fileStringConsts(file *ast.File) map[string]string {
	consts := map[string]string{"configDir": configDir}
	ast.Inspect(file, func(node ast.Node) bool {
		spec, ok := node.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i := 0; i < len(spec.Names) && i < len(spec.Values); i++ {
			if text, ok := litString(spec.Values[i]); ok {
				consts[spec.Names[i].Name] = text
			}
		}
		return true
	})
	return consts
}

// argString resolves a call argument to its string value from a literal or known file binding.
func argString(expr ast.Expr, consts map[string]string) (string, bool) {
	if text, ok := litString(expr); ok {
		return text, true
	}
	if ident, ok := expr.(*ast.Ident); ok {
		text, found := consts[ident.Name]
		return text, found
	}
	return "", false
}

// callPathSegments splits bounded string call arguments into normalized slash-separated segments.
func callPathSegments(args []ast.Expr, consts map[string]string) []string {
	var segments []string
	for i := 0; i < len(args) && i < maxIgnoredPathDepth; i++ {
		text, ok := argString(args[i], consts)
		if !ok {
			segments = append(segments, "")
			continue
		}
		parts := strings.Split(strings.ReplaceAll(text, `\`, "/"), "/")
		for j := 0; j < len(parts) && j < maxIgnoredPathDepth; j++ {
			if parts[j] != "" && parts[j] != "." {
				segments = append(segments, parts[j])
			}
		}
	}
	return segments
}

// hasGHConfigSegments reports whether adjacent path segments match the gh CLI config directory.
func hasGHConfigSegments(segments []string) bool {
	ghParts := strings.Split(ghHostCredentialPathText, "/")
	for i := 0; i+1 < len(segments) && i < maxIgnoredPathDepth; i++ {
		if (segments[i] == ghParts[0] && segments[i+1] == ghParts[1]) ||
			(segments[i] == ghParts[1] && segments[i+1] == ghParts[2]) {
			return true
		}
	}
	return false
}

// ghConfigFilesystemFindings scans a Go test source for filesystem calls targeting gh CLI config paths.
func ghConfigFilesystemFindings(t *testing.T, path string, src []byte) []string {
	t.Helper()
	files := token.NewFileSet()
	parsed, err := parser.ParseFile(files, path, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	consts := fileStringConsts(parsed)
	var findings []string
	ast.Inspect(parsed, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := astCallName(call.Fun)
		if fsCallNames[name] && hasGHConfigSegments(callPathSegments(call.Args, consts)) {
			findings = append(findings, files.Position(call.Pos()).String()+": "+name)
		}
		return true
	})
	return findings
}

// TestAdoptTestsNeverOpenGHConfigPath ensures no test in internal/adopt constructs or opens a
// filesystem path inside the gh CLI user configuration directory, while proving planted violations
// fail and pure path-text checks remain allowed.
func TestAdoptTestsNeverOpenGHConfigPath(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read internal/adopt: %v", err)
	}
	checked := 0
	var findings []string
	for i := 0; i < len(entries) && i < maxAdoptTestFiles; i++ {
		name := entries[i].Name()
		if !entries[i].Type().IsRegular() || !strings.HasSuffix(name, "_test.go") {
			continue
		}
		checked++
		findings = append(findings, ghConfigFilesystemFindings(t, name, []byte(mustRead(t, name)))...)
	}
	if checked == 0 || len(findings) != 0 {
		t.Fatalf("checked %d test files; gh CLI config filesystem paths:\n%s", checked, strings.Join(findings, "\n"))
	}
	assertPlantedGHConfigFindings(t)
}

// assertPlantedGHConfigFindings proves planted gh config path violations fail while neutral
// fixtures and pure path-text checks pass without findings.
func assertPlantedGHConfigFindings(t *testing.T) {
	t.Helper()
	parts := strings.Split(ghHostCredentialPathText, "/")
	cases := []struct {
		body string
		want int
	}{
		{fmt.Sprintf("mustWrite(t, filepath.Join(repo, %q, %q, %q), %q)", parts[0], parts[1], parts[2], "x"), 1},
		{fmt.Sprintf("mustWrite(t, filepath.Join(root, configDir, %q, %q), %q)", parts[1], "config.yml", "x"), 1},
		{fmt.Sprintf("_, _ = os.Open(filepath.Join(dir, %q, %q))", parts[1], parts[2]), 1},
		{fmt.Sprintf("const p = %q; _ = filepath.FromSlash(p)", ghHostCredentialPathText), 1},
		{fmt.Sprintf("mustWrite(t, filepath.Join(repo, filepath.FromSlash(%q)), %q)", neutralForeignConfigRel, "setting: x\n"), 0},
		{fmt.Sprintf("const p = %q; _ = reincludedProblem([]string{p}, false)", ghHostCredentialPathText), 0},
	}
	for _, tc := range cases {
		src := []byte("package adopt\nimport (\"os\"; \"path/filepath\")\nfunc f() { " + tc.body + " }\n")
		if got := ghConfigFilesystemFindings(t, "planted_test.go", src); len(got) != tc.want {
			t.Fatalf("%s: got %d findings (%v), want %d", tc.body, len(got), got, tc.want)
		}
	}
}
