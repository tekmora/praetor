package adopt

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path"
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

// TestReincludedProblem_FormatsSuppliedGHPath checks the path classification and
// the anchored remedy for a one-item list supplied directly to the formatter.
// The fixture exercises neither Git discovery nor filesystem access.
func TestReincludedProblem_FormatsSuppliedGHPath(t *testing.T) {
	clean, committable := committablePath(ghHostCredentialPathText)
	if !committable || clean != ghHostCredentialPathText || privateByDesign(ghHostCredentialPathText) {
		t.Fatalf("committablePath(%q) = (%q, %v), private=%v", ghHostCredentialPathText, clean, committable, privateByDesign(ghHostCredentialPathText))
	}
	if !privateByDesign(".workingdir/STATE.md") || !privateByDesign(".agents/mcp_config.json") {
		t.Fatal("expected both control paths to be private by design")
	}
	for _, dryRun := range []bool{false, true} {
		warning := reincludedProblem([]string{ghHostCredentialPathText}, dryRun)
		if !strings.Contains(warning, ghHostCredentialPathText) || !strings.Contains(warning, "(for example /"+ghHostCredentialPathText+")") {
			t.Fatalf("dry run %v: warning %q did not name %q with its remedy", dryRun, warning, ghHostCredentialPathText)
		}
	}
}

// maxAdoptScanEntries bounds all entries examined in internal/adopt, including non-test files.
const maxAdoptScanEntries = 1024

// fsPathArgs lists independent fixed path positions.
var fsPathArgs = map[string][]int{
	"filepath.FromSlash": {0}, "filepath.Walk": {0}, "filepath.WalkDir": {0}, "filepath.Glob": {0},
	"mustWrite": {1}, "mustRead": {1}, "fileExists": {0},
	"os.Open": {0}, "os.OpenFile": {0}, "os.Create": {0},
	"os.ReadFile": {0}, "os.WriteFile": {0}, "os.Stat": {0}, "os.Lstat": {0},
	"os.Mkdir": {0}, "os.MkdirAll": {0}, "os.Remove": {0}, "os.RemoveAll": {0},
	"os.ReadDir": {0}, "os.Rename": {0, 1}, "os.Symlink": {0, 1},
	"os.Chmod": {0}, "os.Readlink": {0}, "os.Chtimes": {0}, "os.OpenRoot": {0},
}

// fsPathTail starts the independent path candidates, including the working directory.
var fsPathTail = map[string]int{"recordedStep": 3, "stageAdoptPaths": 1, "util.RunGit": 1}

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

// pathBindings associates initializers and range sources with Go declaration identities.
type pathBindings struct {
	info    types.Info
	initial map[types.Object]ast.Expr
	ranges  map[types.Object]ast.Expr
}

// testPathBindings resolves each package together so siblings share constants and local
// shadows stay local. We omit imports and production sources, so only partial type
// information is expected. Continue past unresolved names to visit every function body.
func testPathBindings(t *testing.T, fset *token.FileSet, files []*ast.File) pathBindings {
	t.Helper()
	b := pathBindings{info: types.Info{
		Types: make(map[ast.Expr]types.TypeAndValue),
		Defs:  make(map[*ast.Ident]types.Object),
		Uses:  make(map[*ast.Ident]types.Object),
	}, initial: make(map[types.Object]ast.Expr), ranges: make(map[types.Object]ast.Expr)}
	cfg := types.Config{Error: func(error) {}}
	if _, err := cfg.Check(files[0].Name.Name, fset, files, &b.info); err != nil {
		t.Logf("test-only path scan uses partial type information: %v", err)
	}
	for _, file := range files {
		for node := range ast.Preorder(file) {
			b.recordDeclaration(node)
		}
	}
	return b
}

// recordDeclaration indexes only new bindings, including the new names in a mixed :=.
func (b pathBindings) recordDeclaration(node ast.Node) {
	switch d := node.(type) {
	case *ast.RangeStmt:
		if id, ok := d.Value.(*ast.Ident); ok && b.info.Defs[id] != nil {
			b.ranges[b.info.Defs[id]] = d.X
		}
	case *ast.ValueSpec:
		for i, name := range d.Names {
			b.recordInitial(name, d.Values, i)
		}
	case *ast.AssignStmt:
		if d.Tok != token.DEFINE {
			return
		}
		for i, lhs := range d.Lhs {
			if name, ok := lhs.(*ast.Ident); ok {
				b.recordInitial(name, d.Rhs, i)
			}
		}
	}
}

// recordInitial saves a matching initializer for later string or table lookup.
func (b pathBindings) recordInitial(name *ast.Ident, values []ast.Expr, i int) {
	obj := b.info.Defs[name]
	if obj == nil || i >= len(values) {
		return
	}
	b.initial[obj] = ast.Unparen(values[i])
}

// constantString returns literal text and any string expression Go could fold.
func (b pathBindings) constantString(expr ast.Expr) (string, bool) {
	if value := b.info.Types[expr].Value; value != nil && value.Kind() == constant.String {
		return constant.StringVal(value), true
	}
	return litString(ast.Unparen(expr))
}

// initialExpr follows a direct declaration, including a named table literal.
func (b pathBindings) initialExpr(expr ast.Expr) ast.Expr {
	expr = ast.Unparen(expr)
	if id, ok := expr.(*ast.Ident); ok {
		if init := b.initial[b.info.Uses[id]]; init != nil {
			return init
		}
	}
	return expr
}

// tableField selects one keyed or positional field from a literal struct row.
func (b pathBindings) tableField(row ast.Expr, field string) ast.Expr {
	lit, ok := row.(*ast.CompositeLit)
	if !ok || b.info.TypeOf(lit) == nil {
		return nil
	}
	st, ok := b.info.TypeOf(lit).Underlying().(*types.Struct)
	if !ok {
		return nil
	}
	for i, value := range lit.Elts {
		if pair, keyed := value.(*ast.KeyValueExpr); keyed {
			if key, ok := pair.Key.(*ast.Ident); ok && key.Name == field {
				return pair.Value
			}
		} else if i < st.NumFields() && st.Field(i).Name() == field {
			return value
		}
	}
	return nil
}

// pathScan evaluates one row at a time so fields from different rows never combine.
type pathScan struct {
	pathBindings
	row, rows int
}

// operand substitutes a range value or field from the current literal table row.
func (s *pathScan) operand(expr ast.Expr) ast.Expr {
	expr = s.initialExpr(expr)
	base, field := expr, ""
	if sel, ok := expr.(*ast.SelectorExpr); ok {
		base, field = ast.Unparen(sel.X), sel.Sel.Name
	}
	id, ok := base.(*ast.Ident)
	if !ok {
		return expr
	}
	table, ok := s.initialExpr(s.ranges[s.info.Uses[id]]).(*ast.CompositeLit)
	if !ok || s.row >= len(table.Elts) {
		return expr
	}
	s.rows = max(s.rows, len(table.Elts))
	value := table.Elts[s.row]
	if pair, keyed := value.(*ast.KeyValueExpr); keyed {
		value = pair.Value
	}
	if field != "" {
		value = s.tableField(value, field)
	}
	return s.initialExpr(value)
}

// argString resolves direct path text, including the production configDir constant.
func (b pathBindings) argString(expr ast.Expr) (string, bool) {
	if id, ok := expr.(*ast.Ident); ok && id.Name == "configDir" && b.info.Uses[id] == nil {
		return configDir, true
	}
	return b.constantString(expr)
}

// isPathJoin identifies the constructors whose arguments contribute path components.
func isPathJoin(name string) bool {
	return name == "filepath.Join" || name == "path.Join"
}

// pathFrame resumes an enclosing join or concatenation after a nested expression.
type pathFrame struct {
	args []ast.Expr
	next int
	sep  string
}

// pathChildren distinguishes component separators from string concatenation.
func pathChildren(expr ast.Expr) (pathFrame, bool) {
	switch e := expr.(type) {
	case *ast.CallExpr:
		if isPathJoin(astCallName(e.Fun)) {
			return pathFrame{args: e.Args, sep: "/"}, true
		}
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			return pathFrame{args: []ast.Expr{e.X, e.Y}}, true
		}
	}
	return pathFrame{}, false
}

// flattenPath expands nested joins in source order. A placeholder on each side
// of an unknown keeps a partial component in a concatenation from matching.
func (s *pathScan) flattenPath(args []ast.Expr) ([]string, error) {
	stack := []pathFrame{{args: args, sep: "/"}}
	var runs []string
	var run strings.Builder
	for step := 0; step < maxPathSteps; step++ {
		top := &stack[len(stack)-1]
		if top.next == len(top.args) {
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return append(runs, run.String()), nil
			}
			continue
		}
		if top.next > 0 {
			run.WriteString(top.sep)
		}
		expr := s.operand(top.args[top.next])
		top.next++
		if text, ok := s.argString(expr); ok {
			run.WriteString(strings.ReplaceAll(text, "\\", "/"))
		} else if child, ok := pathChildren(expr); ok {
			if len(stack) > maxPathDepth {
				return nil, fmt.Errorf("path nesting exceeds %d", maxPathDepth)
			}
			stack = append(stack, child)
		} else {
			run.WriteByte('?')
			runs = append(runs, run.String())
			run.Reset()
			run.WriteByte('?')
		}
	}
	return nil, fmt.Errorf("path expansion exceeds %d steps", maxPathSteps)
}

// hasGHConfigPath matches complete path components after lexical parent resolution.
func hasGHConfigPath(run string) bool {
	clean := "/" + path.Clean(run) + "/"
	return strings.Contains(clean, "/.config/gh/") || strings.Contains(clean, "/gh/hosts.yml/")
}

// matchesJoin checks each consecutive run of known components independently.
func (b pathBindings) matchesJoin(args []ast.Expr) (bool, error) {
	s := pathScan{pathBindings: b, rows: 1}
	for ; s.row < s.rows; s.row++ {
		runs, err := s.flattenPath(args)
		if err != nil {
			return false, err
		}
		if slices.ContainsFunc(runs, hasGHConfigPath) {
			return true, nil
		}
	}
	return false, nil
}

// isPathArgument recognizes a fixed position or a variadic path candidate.
func isPathArgument(name string, i int) bool {
	start, tail := fsPathTail[name]
	return (tail && i >= start) || slices.Contains(fsPathArgs[name], i)
}

// matchesPath scans independent arguments separately. A direct join already has
// its own call site in fileFindings, so its caller must not report it twice.
func (b pathBindings) matchesPath(name string, args []ast.Expr) (bool, error) {
	if isPathJoin(name) {
		return b.matchesJoin(args)
	}
	if name == "writeStub" && len(args) >= 3 {
		return b.matchesJoin(args[1:3])
	}
	for i, arg := range args {
		if !isPathArgument(name, i) {
			continue
		}
		if call, ok := ast.Unparen(arg).(*ast.CallExpr); ok && isPathJoin(astCallName(call.Fun)) {
			continue
		}
		if found, err := b.matchesJoin(args[i : i+1]); found || err != nil {
			return found, err
		}
	}
	return false, nil
}

// ghTestFindings parses test sources by package and reports each matching call site.
func ghTestFindings(t *testing.T, sources map[string]string) []string {
	t.Helper()
	fset := token.NewFileSet()
	packages := make(map[string][]*ast.File)
	for name, src := range sources {
		file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		packages[file.Name.Name] = append(packages[file.Name.Name], file)
	}
	var findings []string
	for _, files := range packages {
		b := testPathBindings(t, fset, files)
		for _, file := range files {
			findings = append(findings, b.fileFindings(fset, file)...)
		}
	}
	slices.Sort(findings)
	return findings
}

// fileFindings examines nested constructors as well as direct filesystem calls.
func (b pathBindings) fileFindings(fset *token.FileSet, file *ast.File) []string {
	var findings []string
	for node := range ast.Preorder(file) {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			continue
		}
		name := astCallName(call.Fun)
		if found, err := b.matchesPath(name, call.Args); err != nil {
			findings = append(findings, fmt.Sprintf("%s: %s: %v", fset.Position(call.Pos()), name, err))
		} else if found {
			findings = append(findings, fset.Position(call.Pos()).String()+": "+name)
		}
	}
	return findings
}

// adoptTestFileNames selects regular Go test sources from the package directory.
func adoptTestFileNames(entries []os.DirEntry) ([]string, error) {
	if len(entries) > maxAdoptScanEntries {
		return nil, fmt.Errorf("internal/adopt has %d directory entries, scan limit is %d", len(entries), maxAdoptScanEntries)
	}
	var names []string
	for i := 0; i < len(entries) && i < maxAdoptScanEntries; i++ {
		name := entries[i].Name()
		if entries[i].Type().IsRegular() && strings.HasSuffix(name, "_test.go") {
			names = append(names, name)
		}
	}
	return names, nil
}

// TestAdoptTestFileNamesEntryLimit rejects a partial scan even when the last entry is a test.
func TestAdoptTestFileNamesEntryLimit(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "a.txt"), "")
	mustWrite(t, filepath.Join(dir, "z_test.go"), "")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	padding := slices.Repeat(entries[:1], maxAdoptScanEntries-1)
	if names, err := adoptTestFileNames(append(padding, entries[1])); err != nil || !slices.Equal(names, []string{"z_test.go"}) {
		t.Fatalf("at limit: names %q, err %v", names, err)
	}
	if _, err := adoptTestFileNames(append(padding, entries...)); err == nil {
		t.Fatal("accepted a partial scan that omitted z_test.go")
	}
}

// TestAdoptTestGHConfigPathLiterals is a source heuristic over regular *_test.go files.
// It looks for .config/gh or gh/hosts.yml in path arguments, including contiguous
// known parts of nested filepath.Join, path.Join and + expressions. It follows
// constants, direct var and := initializers and range values from literal tables
// (including struct fields). Every util.RunGit argument after the context is a
// candidate. Aliased imports, unlisted calls, reassignments, combinations across
// different tables and runtime construction such as fmt.Sprintf can escape it.
func TestAdoptTestGHConfigPathLiterals(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read internal/adopt: %v", err)
	}
	names, err := adoptTestFileNames(entries)
	if err != nil {
		t.Fatal(err)
	}
	sources := make(map[string]string, len(names))
	for _, name := range names {
		sources[name] = mustRead(t, name)
	}
	if findings := ghTestFindings(t, sources); len(names) == 0 || len(findings) != 0 {
		t.Fatalf("checked %d test files; gh CLI config filesystem paths:\n%s", len(names), strings.Join(findings, "\n"))
	}
}

// TestGHConfigSiblingConstant resolves the declaration in a separate test source.
func TestGHConfigSiblingConstant(t *testing.T) {
	got := ghTestFindings(t, map[string]string{
		"constant_test.go": "package adopt\nconst ghPath = " + strconv.Quote(ghHostCredentialPathText),
		"read_test.go":     "package adopt\nfunc f() { mustRead(t, ghPath) }",
	})
	if len(got) != 1 || !strings.HasPrefix(got[0], "read_test.go:2:") || !strings.HasSuffix(got[0], ": mustRead") {
		t.Fatalf("want only the sibling read, got %v", got)
	}
}

// TestGHConfigPathArguments scans planted Go syntax without executing the calls.
func TestGHConfigPathArguments(t *testing.T) {
	gh := strconv.Quote(ghHostCredentialPathText)
	checkPathCases(t, []pathCase{
		{"join", `mustWrite(t, filepath.Join(repo, ".config", "gh", "hosts.yml"), "x")`, 1},
		{"configDir", `mustWrite(t, filepath.Join(root, configDir, "gh", "config.yml"), "x")`, 1},
		{"hosts", `os.Open(filepath.Join(dir, "gh", "hosts.yml"))`, 1},
		{"constant", "const p = " + gh + "; _ = filepath.FromSlash(p)", 1},
		{"neutral", fmt.Sprintf("mustWrite(t, filepath.Join(repo, filepath.FromSlash(%q)), \"x\")", neutralForeignConfigRel), 0},
		{"pureConstant", "const p = " + gh + "; _ = reincludedProblem([]string{p}, false)", 0},
		{"readDir", `os.ReadDir(".config/gh")`, 1},
		{"walk", `filepath.Walk(".config/gh", nil)`, 1},
		{"walkDir", `filepath.WalkDir(".config/gh", nil)`, 1},
		{"glob", `filepath.Glob(".config/gh/*")`, 1},
		{"renameSource", `os.Rename(".config/gh", "neutral")`, 1},
		{"renameDestination", `os.Rename("neutral", ".config/gh")`, 1},
		{"symlinkTarget", `os.Symlink(".config/gh", "neutral")`, 1},
		{"symlinkName", `os.Symlink("neutral", ".config/gh")`, 1},
		{"separatePaths", `os.Rename(".config", "gh")`, 0},
		{"short", "p := " + gh + `; mustWrite(t, p, "x")`, 1},
		{"pureShort", "p := " + gh + "; committablePath(p)", 0},
		{"functions", "const p = " + gh + `; os.Open(p) }; func g() { var p = "neutral"; os.Open(p)`, 1},
		{"block", "var p = " + gh + `; { const p = "neutral"; os.Open(p) }; os.Open(p)`, 1},
		{"shadow", "const p = " + gh + `; { p := "neutral"; os.Open(p) }`, 0},
		{"parent", `os.Stat(".config/tool/../gh")`, 1},
		{"joinedParent", `filepath.Join(".config", "tool", "..", "gh")`, 1},
		{"cleanAway", `filepath.Join(".config", "gh", "..", "local")`, 0},
		{"content", `mustWrite(t, "neutral", ` + gh + ")", 0},
		{"unknownSegment", `filepath.Join(".config", unknown, "gh")`, 0},
	})
}

// pathCase describes a planted call and its expected number of findings.
type pathCase struct {
	name, body string
	want       int
}

// checkPathCases parses the snippets as source without executing them.
func checkPathCases(t *testing.T, cases []pathCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := "package adopt\nimport (\"os\"; \"path/filepath\")\nfunc f() { " + tc.body + " }\n"
			if got := ghTestFindings(t, map[string]string{"planted_test.go": src}); len(got) != tc.want {
				t.Fatalf("got %d findings (%v), want %d", len(got), got, tc.want)
			}
		})
	}
}

// Limit expression depth and total expansion work per path and table row.
const (
	maxPathDepth = 32
	maxPathSteps = 4096
)

// TestGHConfigNestedPaths exercises join boundaries, concatenation and the scan limit.
func TestGHConfigNestedPaths(t *testing.T) {
	nested := strings.Repeat("filepath.Join(", maxPathDepth) + `home, ".config"` + strings.Repeat(")", maxPathDepth)
	checkPathCases(t, []pathCase{
		{"nestedHosts", `os.ReadFile(filepath.Join(filepath.Join(home, ".config"), "gh", "hosts.yml"))`, 1},
		{"nestedConfig", `os.ReadFile(filepath.Join(filepath.Join(home, ".config"), "gh", "config.yml"))`, 1},
		{"nestedUnknown", `filepath.Join(".config", filepath.Join(unknown, "gh"), "config.yml")`, 0},
		{"nestedParent", `filepath.Join(".config", path.Join("tool", "..", "gh"))`, 1},
		{"nestedCleanAway", `filepath.Join(filepath.Join(home, ".config"), "gh", "..", "local")`, 0},
		{"atDepth", `filepath.Join(` + nested + `, "gh")`, 1},
		{"neutralAtDepth", `filepath.Join(` + nested + `, "other")`, 0},
		{"overDepth", `filepath.Join(filepath.Join(` + nested + `), "other")`, 1},
		{"concatSuffix", `os.ReadFile(dir + "/.config/gh/hosts.yml")`, 1},
		{"concatConfigDir", `os.Open(configDir + "/gh")`, 1},
		{"concatInitializer", `p := configDir + "/gh"; os.Stat(p)`, 1},
		{"concatUnknown", `os.Open(".config/" + unknown + "/gh")`, 0},
		{"concatPartial", `os.Open(dir + ".config/gh")`, 0},
		{"concatShadow", `configDir := "local"; os.Open(configDir + "/gh")`, 0},
	})
}

// TestGHConfigTablePaths keeps fields from separate rows and unrelated bindings apart.
func TestGHConfigTablePaths(t *testing.T) {
	checkPathCases(t, []pathCase{
		{"rangeLiteral", `for _, p := range []string{"other", ".config/gh"} { os.Open(p) }`, 1},
		{"rangeNamed", `paths := []string{"other", ".config/gh"}; for _, p := range paths { os.Open(p) }`, 1},
		{"rangeShadow", `for _, p := range []string{".config/gh"} { p := "local"; os.Open(p) }`, 0},
		{"rangeField", `cases := []struct{ label, file string }{{file:".config/gh"}}; for _, tc := range cases { os.Stat(tc.file) }`, 1},
		{"rangePositional", `for _, tc := range []struct{ dir, file string }{{".config","gh"}} { path.Join(tc.dir, tc.file) }`, 1},
		{"rangeSeparateRows", `for _, tc := range []struct{ dir, file string }{{".config","local"}, {"other","gh"}} { filepath.Join(tc.dir, tc.file) }`, 0},
		{"rangeLabel", `for _, tc := range []struct{ label, file string }{{".config/gh","local"}} { os.Stat(tc.file) }`, 0},
	})
}

// TestGHConfigPathHelpers checks path positions independently of labels and file contents.
func TestGHConfigPathHelpers(t *testing.T) {
	checkPathCases(t, []pathCase{
		{"pathJoin", `path.Join(home, ".config", "gh")`, 1},
		{"chmod", `os.Chmod(".config/gh", 0600)`, 1},
		{"readlink", `os.Readlink(".config/gh")`, 1},
		{"chtimes", `os.Chtimes(".config/gh", a, b)`, 1},
		{"openRoot", `os.OpenRoot(".config/gh")`, 1},
		{"recorded", `recordedStep(t, s, "name", "local", ".config/gh")`, 1},
		{"recordedLabel", `recordedStep(t, s, ".config/gh", "local")`, 0},
		{"stub", `writeStub(t, root, ".config/gh", "")`, 1},
		{"stubParts", `writeStub(t, ".config", "gh", "")`, 1},
		{"stubBody", `writeStub(t, root, "local", ".config/gh")`, 0},
		{"stage", `stageAdoptPaths(t, root, "local", ".config/gh")`, 1},
		{"stageSeparate", `stageAdoptPaths(t, root, ".config", "gh")`, 0},
		{"gitDir", `util.RunGit(ctx, ".config/gh", "status")`, 1},
		{"gitPath", `util.RunGit(ctx, root, "add", "--", ".config/gh")`, 1},
		{"gitSeparate", `util.RunGit(ctx, root, "add", ".config", "gh")`, 0},
	})
}
