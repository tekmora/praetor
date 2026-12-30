// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package gating

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// declaredVerifyRepo is a committed Python root (pyproject.toml, no go.mod, no Cargo.lock) whose
// Makefile declares verify-all with recipe; an empty recipe commits no Makefile.
func declaredVerifyRepo(t *testing.T, recipe string) string {
	t.Helper()
	dir := committedAdmitRepo(t, "pyproject.toml")
	if recipe != "" {
		writeFile(t, filepath.Join(dir, "Makefile"), ".PHONY: verify-all\nverify-all:\n\t"+recipe+"\n")
		treeGit(t, dir, "add", "--", "Makefile")
		treeGit(t, dir, "commit", "-q", "-m", "declare verify-all")
	}
	return dir
}

// recipeStatus matches GNU Make's failed-recipe line in any locale and version: "[Makefile:3:
// verify-all] Error 1" from Make 4, "[verify-all] Error 1" from the Make 3.81 macOS ships.
var recipeStatus = regexp.MustCompile(`\[(?:Makefile:\d+: )?verify-all\] \S+ 1\b`)

// requireMake skips where the stage's make is not on PATH (HISS-21): the acceptance runs below
// run the real command.
func requireMake(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("make"); err != nil {
		t.Skipf("make is not on PATH, so the declared verify-all cannot run here: %v", err)
	}
}

// stageNamed returns the stage the run recorded under name.
func stageNamed(t *testing.T, rep *PipelineReport, name string) StageResult {
	t.Helper()
	for _, s := range rep.Stages {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no %q stage in %+v", name, rep.Stages)
	return StageResult{}
}

// Negative (#1218 acceptance 1): a declared verify-all that fails refuses the push under
// --admit-unsupported, and the reason names the command and its exit code. GNU Make exits 2 when
// a recipe fails and reports the recipe's own status ("Error 1"), so both are named. Make
// translates the word "Error" (German hosts print "Fehler 1"), so the recipe status is matched
// without it: the target in brackets, then the status.
func TestRunGatedPipeline_Negative_DeclaredVerifyFailureRefuses(t *testing.T) {
	requireMake(t)
	rep := gatedRun(t, declaredVerifyRepo(t, "@exit 1"), RunOptions{AdmitUnsupported: true})
	got := rep.Stages[len(rep.Stages)-1]
	if rep.Status != StatusRejected || got.Name != stageDeclaredVerify || got.Status != StageFailed {
		t.Fatalf("status %s, last stage %s %s; want rejected at the declared verification: %+v", rep.Status, got.Name, got.Status, rep.Stages)
	}
	if !strings.Contains(got.Message, "make verify-all exited 2") {
		t.Errorf("reason %q does not name %q", got.Message, "make verify-all exited 2")
	}
	if !recipeStatus.MatchString(got.Message) {
		t.Errorf("reason %q does not name the recipe status (%s)", got.Message, recipeStatus)
	}
}

// Positive (#1218 acceptance 2): a declared verify-all that exits 0 is listed as run and passed,
// not as not applicable, the push is admitted, and the receipt stage says it ran but signs nothing.
func TestRunGatedPipeline_Positive_DeclaredVerifyPassAdmits(t *testing.T) {
	requireMake(t)
	rep := gatedRun(t, declaredVerifyRepo(t, "@exit 0"), RunOptions{AdmitUnsupported: true})
	got := stageNamed(t, rep, stageDeclaredVerify)
	if rep.Status != StatusAdmitted || got.Status != StagePassed || got.Message != "make verify-all exited 0" {
		t.Fatalf("status %s, stage %s %q; want admitted with the stage passed", rep.Status, got.Status, got.Message)
	}
	if receipt := receiptOf(t, rep); receipt.Status != StageNotApplicable || !strings.Contains(receipt.Message, "make verify-all ran and passed, but signs no receipt") {
		t.Fatalf("receipt stage %s %q; want not applicable, naming the passed run", receipt.Status, receipt.Message)
	}
}

// Boundary (#1218 acceptance 3): without a declared command the run is admitted as before, the
// stage is not applicable and says why, and the receipt stage names the unsupported language.
func TestRunGatedPipeline_Boundary_NoDeclaredVerifyKeepsTodaysAdmission(t *testing.T) {
	rep := gatedRun(t, declaredVerifyRepo(t, ""), RunOptions{AdmitUnsupported: true})
	got := stageNamed(t, rep, stageDeclaredVerify)
	if rep.Status != StatusAdmitted || !rep.AdmittedUnverified || got.Status != StageNotApplicable ||
		!strings.Contains(got.Message, "no verification command declared") {
		t.Fatalf("status %s, stage %s %q; want admitted with the stage not applicable", rep.Status, got.Status, got.Message)
	}
	receipt := receiptOf(t, rep)
	if !strings.Contains(receipt.Message, "python (pyproject.toml)") || strings.Contains(receipt.Message, "ran and passed") {
		t.Fatalf("receipt reason %q; want today's reason naming python", receipt.Message)
	}
}

// Boundary: the command runs in an isolated worktree of HEAD, so what it writes never reaches
// the working tree, and the run stays admitted on a clean tree.
func TestRunGatedPipeline_Boundary_DeclaredVerifyLeavesTheTreeAlone(t *testing.T) {
	requireMake(t)
	dir := declaredVerifyRepo(t, "@echo built> built.txt")
	rep := gatedRun(t, dir, RunOptions{AdmitUnsupported: true})
	if rep.Status != StatusAdmitted || stageNamed(t, rep, stageDeclaredVerify).Status != StagePassed {
		t.Fatalf("status %s; want admitted with the stage passed: %+v", rep.Status, rep.Stages)
	}
	if _, err := os.Stat(filepath.Join(dir, "built.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the command wrote into the working tree: %v", err)
	}
}

// requireDeclared are the options of a hook that has no other job for the repository's own verification.
var requireDeclared = RunOptions{AdmitUnsupported: true, RequireDeclaredVerify: true}

// assertDeclaredRequired runs dir with requireDeclared and checks that the last stage refuses it with want in its reason.
func assertDeclaredRequired(t *testing.T, dir, stage, want string, opts RunOptions) {
	t.Helper()
	rep := gatedRun(t, dir, opts)
	got := rep.Stages[len(rep.Stages)-1]
	if rep.Status != StatusRejected || got.Name != stage || got.Status != StageFailed || !strings.Contains(got.Message, want) {
		t.Fatalf("status %s, last stage %s %s %q; want rejected at %s with %q", rep.Status, got.Name, got.Status, got.Message, stage, want)
	}
}

// Under RequireDeclaredVerify a run is admitted when verify-all ran and passed, and in no other case.
func TestRunGatedPipeline_RequireDeclaredVerify(t *testing.T) {
	requireMake(t)
	t.Run("passed", func(t *testing.T) {
		if rep := gatedRun(t, declaredVerifyRepo(t, "@exit 0"), requireDeclared); rep.Status != StatusAdmitted || stageNamed(t, rep, stageDeclaredVerify).Status != StagePassed {
			t.Fatalf("status %s: %+v", rep.Status, rep.Stages)
		}
	})
	t.Run("failed", func(t *testing.T) {
		assertDeclaredRequired(t, declaredVerifyRepo(t, "@exit 1"), stageDeclaredVerify, "make verify-all exited 2", requireDeclared)
	})
	for _, name := range []string{"MAKEFLAGS", "GNUMAKEFLAGS"} { // i drops the failure, n runs no recipe
		for _, flags := range []string{"i", "n", "-j2 -i"} {
			t.Run("failed under "+name+"="+flags, func(t *testing.T) {
				t.Setenv(name, flags)
				assertDeclaredRequired(t, declaredVerifyRepo(t, "@exit 1"), stageDeclaredVerify, "make verify-all exited 2", requireDeclared)
			})
		}
	}
	t.Run("missing", func(t *testing.T) {
		assertDeclaredRequired(t, declaredVerifyRepo(t, ""), stageDeclaredVerify, "it did not run: no verification command declared", requireDeclared)
	})
	t.Run("dry run", func(t *testing.T) {
		opts := requireDeclared
		opts.DryRun = true
		assertDeclaredRequired(t, declaredVerifyRepo(t, "@exit 0"), stageDeclaredVerify, "it did not run: dry run", opts)
	})
	t.Run("inside verify-all", func(t *testing.T) {
		t.Setenv(DeclaredVerifyGuardEnv, "1")
		assertDeclaredRequired(t, declaredVerifyRepo(t, "@exit 0"), stageDeclaredVerify, "it did not run: running inside", requireDeclared)
	})
	t.Run("HEAD moved", func(t *testing.T) {
		dir := declaredVerifyRepo(t, "")
		move := "@git -C '" + filepath.ToSlash(dir) + "' -c user.name=t -c user.email=t@example.org -c commit.gpgsign=false commit -q --allow-empty -m moved"
		writeFile(t, filepath.Join(dir, "Makefile"), "verify-all:\n\t"+move+"\n")
		treeGit(t, dir, "add", "Makefile")
		treeGit(t, dir, "commit", "-q", "-m", "a check during which HEAD moves")
		assertDeclaredRequired(t, dir, stageReceipt, "HEAD", requireDeclared)
	})
}

// Of the flags for make only the number of jobs is handed on.
func TestDeclaredVerifyEnvironment(t *testing.T) {
	for flags, want := range map[string]string{
		"": "", "-j4": "-j4", " -j12 -i": "-j12", "n": "", "ij4": "", "-j": "", " --jobserver-auth=fifo:/x -j8": "-j8", "-- X=-j4": "",
	} {
		if got := declaredVerifyEnvironment(flags); !slices.Equal(got, []string{DeclaredVerifyGuardEnv + "=1", "MAKEFLAGS=" + want, "MFLAGS=", "GNUMAKEFLAGS=", "MAKEFILES="}) {
			t.Errorf("%q: %q, want the jobs %q alone", flags, got, want)
		}
	}
}

// Without make, and where a toolchain stage verifies the repository instead, the declared command did not run either.
func TestRunDeclaredVerifyStage_Negative_RequiredButIdle(t *testing.T) {
	for name, tc := range map[string]struct {
		markers []string
		want    string
	}{
		"no make":   {[]string{"pyproject.toml"}, "make is not on PATH"},
		"toolchain": {[]string{"Cargo.lock"}, "the toolchain stages verify this repository"},
	} {
		cfg := declaredStageConfig(t, "verify-all:\n\t@exit 0\n", tc.markers...)
		cfg.lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
		var idle *stageSkip
		if _, err := runDeclaredVerifyStage(t.Context(), cfg); !errors.As(err, &idle) {
			t.Errorf("%s: not required: %v, want a stage that ran nothing", name, err)
		}
		cfg.requireDeclaredVerify = true
		if _, err := runDeclaredVerifyStage(t.Context(), cfg); err == nil || errors.As(err, &idle) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: required: %v, want a failure with %q", name, err, tc.want)
		}
	}
}

// declaredStageConfig is a stage configuration over a directory holding markers and, when
// makefile is set, a Makefile with that body. It is not a repository: it reaches only the checks
// before the worktree.
func declaredStageConfig(t *testing.T, makefile string, markers ...string) *stageConfig {
	t.Helper()
	dir := admitRepo(t, markers...)
	if makefile != "" {
		writeFile(t, filepath.Join(dir, "Makefile"), makefile)
	}
	cfg, _ := newTestConfig(t, dir, false)
	cfg.lookPath = func(string) (string, error) { return "make", nil }
	return cfg
}

const verifyAllMakefile = "verify-all:\n\t@exit 0\n"

func TestRunDeclaredVerifyStage_RunsNothingWhereItDoesNotApply(t *testing.T) {
	cases := []struct {
		name   string
		cfg    func(t *testing.T) *stageConfig
		status StageStatus
		reason string
	}{
		{"go.mod at the root", func(t *testing.T) *stageConfig {
			return declaredStageConfig(t, verifyAllMakefile, "go.mod")
		}, StageNotApplicable, "toolchain stages verify this repository"},
		{"Cargo.lock at the root", func(t *testing.T) *stageConfig {
			return declaredStageConfig(t, verifyAllMakefile, CargoLockFile)
		}, StageNotApplicable, "toolchain stages verify this repository"},
		{"no makefile", func(t *testing.T) *stageConfig {
			return declaredStageConfig(t, "", "pyproject.toml")
		}, StageNotApplicable, "no verification command declared"},
		{"makefile without the target", func(t *testing.T) *stageConfig {
			return declaredStageConfig(t, "test:\n\t@exit 0\n", "pyproject.toml")
		}, StageNotApplicable, "no verification command declared"},
		{"dry run", func(t *testing.T) *stageConfig {
			cfg := declaredStageConfig(t, verifyAllMakefile, "pyproject.toml")
			cfg.dryRun = true
			return cfg
		}, StageSkipped, "dry run: make verify-all not run"},
		{"make missing", func(t *testing.T) *stageConfig {
			cfg := declaredStageConfig(t, verifyAllMakefile, "pyproject.toml")
			cfg.lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
			return cfg
		}, StageSkipped, "make is not on PATH"},
		{"inside a declared verification", func(t *testing.T) *stageConfig {
			t.Setenv(DeclaredVerifyGuardEnv, "1")
			return declaredStageConfig(t, verifyAllMakefile, "pyproject.toml")
		}, StageNotApplicable, "not run again"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg(t)
			if err := executeStage(t.Context(), stage{stageDeclaredVerify, runDeclaredVerifyStage}, cfg); err != nil {
				t.Fatalf("a stage that runs nothing stopped the pipeline: %v", err)
			}
			got := cfg.rep.Stages[len(cfg.rep.Stages)-1]
			if got.Status != tc.status || !strings.Contains(got.Message, tc.reason) || cfg.declaredVerified {
				t.Fatalf("stage %s %q (verified %v); want %s naming %q", got.Status, got.Message, cfg.declaredVerified, tc.status, tc.reason)
			}
		})
	}
}

// TestDeclaresVerifyTargetReadsTheMakefileMakeReads checks lookup order, size and literal declarations.
func TestDeclaresVerifyTargetReadsTheMakefileMakeReads(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"Makefile declares it", map[string]string{"Makefile": verifyAllMakefile}, true},
		{"lower-case makefile declares it", map[string]string{"makefile": verifyAllMakefile}, true},
		{"GNUmakefile is read first", map[string]string{"GNUmakefile": "test:\n", "Makefile": verifyAllMakefile}, false},
		{"target only in a comment", map[string]string{"Makefile": "# verify-all:\ntest:\n"}, false},
		{"empty expansion before sibling", map[string]string{"Makefile": "EMPTY :=\ndoc\\$(EMPTY) verify-all: ; @true\n"}, false},
		{"no makefile", map[string]string{}, false},
		{"oversized makefile", map[string]string{"Makefile": verifyAllMakefile + strings.Repeat("#\n", maxMakefileBytes/2)}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range tc.files {
				writeFile(t, filepath.Join(dir, name), body)
			}
			if got := declaresVerifyTarget(dir); got != tc.want {
				t.Fatalf("declaresVerifyTarget = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestDeclaresVerifyTargetBackslashes checks both the stage decision and each exact target name.
func TestDeclaresVerifyTargetBackslashes(t *testing.T) {
	candidates := [...]string{"doc", `doc\`, `doc\\`, "notes", "doc notes", `doc\ notes`}
	for count, want := range [...][]string{
		{"doc", "notes"},
		{"doc notes"},
		{`doc\`, "notes"},
		{`doc\ notes`},
		{`doc\\`, "notes"},
	} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			dir := t.TempDir()
			file := "doc" + strings.Repeat(`\`, count) + " notes verify-all: ; @true\n"
			writeFile(t, filepath.Join(dir, "Makefile"), file)
			if !declaresVerifyTarget(dir) {
				t.Error("declared verification lost the literal verify-all sibling")
			}
			if util.MakefileMayDefineTarget(file, "absent") {
				t.Error("a fully resolved target list left an absent target unresolved")
			}
			for _, name := range candidates {
				if got := util.MakefileHasTarget(file, name); got != slices.Contains(want, name) {
					t.Errorf("MakefileHasTarget(%q) = %v, want targets %q", name, got, want)
				}
			}
		})
	}
}

type exitCodeError struct{ code int }

func (e exitCodeError) Error() string { return "exit status" }
func (e exitCodeError) ExitCode() int { return e.code }

// TestDeclaredVerifyFailureNamesTheOutcome: the reason names the command and how it ended, within its bound.
func TestDeclaredVerifyFailureNamesTheOutcome(t *testing.T) {
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	long := strings.Repeat("x", 3*maxDeclaredVerifyDiagnostic) + "last line"
	cases := []struct {
		name   string
		ctx    context.Context
		origin string
		err    error
		want   []string
	}{
		{"exit code", context.Background(), "default", exitCodeError{3}, []string{"declared verification make verify-all exited 3"}},
		{"bound fired default", expired, "default", exitCodeError{1}, []string{"make verify-all did not finish within 2m0s (default)"}},
		{"bound fired environment", expired, "environment", exitCodeError{1}, []string{"make verify-all did not finish within 2m0s (environment)"}},
		{"bound fired standards", expired, ".standards.yaml", exitCodeError{1}, []string{"make verify-all did not finish within 2m0s (.standards.yaml)"}},
		{"no exit code", context.Background(), "default", errors.New("exec: no such file"), []string{"make verify-all failed to run", "no such file"}},
		{"long output keeps its end", context.Background(), "default", errors.New(long), []string{"...", "last line"}},
	}
	for _, tc := range cases {
		got := declaredVerifyFailure(tc.ctx, 2*time.Minute, tc.origin, "", tc.err).Error()
		for _, want := range tc.want {
			if !strings.Contains(got, want) {
				t.Errorf("%s: %q does not name %q", tc.name, got, want)
			}
		}
		if len(got) > maxDeclaredVerifyDiagnostic+200 {
			t.Errorf("%s: reason of %d bytes is not bounded", tc.name, len(got))
		}
	}
}

// Positive (HISS-15): a node-only repository (package.json and one lockfile) names
// "package.json with one lockfile" and names neither go.mod nor Cargo.lock.
func TestDeclaredVerifyNotApplicable_Positive_NodeOnlyNamesMarker(t *testing.T) {
	cfg := declaredStageConfig(t, verifyAllMakefile, "package.json", "package-lock.json")
	reason, err := declaredVerifyNotApplicable(t.Context(), cfg)
	if err != nil {
		t.Fatalf("declaredVerifyNotApplicable failed: %v", err)
	}
	want := "a tracked package.json with one lockfile is present: the toolchain stages verify this repository"
	if reason != want {
		t.Fatalf("reason = %q, want %q", reason, want)
	}
	if strings.Contains(reason, "go.mod") || strings.Contains(reason, "Cargo.lock") {
		t.Fatalf("reason %q must not mention go.mod or Cargo.lock", reason)
	}
}

// Positive (HISS-15): a go.mod-only repository names go.mod only in its reason.
func TestDeclaredVerifyNotApplicable_Positive_GoModOnlyNamesMarker(t *testing.T) {
	cfg := declaredStageConfig(t, verifyAllMakefile, "go.mod")
	reason, err := declaredVerifyNotApplicable(t.Context(), cfg)
	if err != nil {
		t.Fatalf("declaredVerifyNotApplicable failed: %v", err)
	}
	want := "a tracked go.mod is present: the toolchain stages verify this repository"
	if reason != want {
		t.Fatalf("reason = %q, want %q", reason, want)
	}
	if strings.Contains(reason, "Cargo.lock") || strings.Contains(reason, "package.json") {
		t.Fatalf("reason %q must name go.mod only", reason)
	}
}

// Positive (HISS-15): a repository with go.mod and Cargo.lock names both markers in fixed order.
func TestDeclaredVerifyNotApplicable_Positive_GoModAndCargoLockNamesBothInOrder(t *testing.T) {
	cfg := declaredStageConfig(t, verifyAllMakefile, "go.mod", CargoLockFile)
	reason, err := declaredVerifyNotApplicable(t.Context(), cfg)
	if err != nil {
		t.Fatalf("declaredVerifyNotApplicable failed: %v", err)
	}
	want := "a tracked go.mod and Cargo.lock is present: the toolchain stages verify this repository"
	if reason != want {
		t.Fatalf("reason = %q, want %q", reason, want)
	}
}

// Boundary (HISS-15): package.json with two lockfiles and no other marker does not match
// a toolchain marker; declared verification applies unchanged.
func TestDeclaredVerifyNotApplicable_Boundary_TwoNodeLockfilesStageApplies(t *testing.T) {
	cfg := declaredStageConfig(t, verifyAllMakefile, "package.json", "package-lock.json", "yarn.lock")
	reason, err := declaredVerifyNotApplicable(t.Context(), cfg)
	if err != nil {
		t.Fatalf("declaredVerifyNotApplicable failed: %v", err)
	}
	if reason != "" {
		t.Fatalf("reason = %q, want empty string (stage applies)", reason)
	}
}

// Negative (HISS-15): declaredVerifyNotApplicable propagates ErrModuleDiscoveryMissing when no module discovery is configured.
func TestDeclaredVerifyNotApplicable_Negative_MissingDiscoveryContext(t *testing.T) {
	cfg := &stageConfig{repoDir: t.TempDir()}
	_, err := declaredVerifyNotApplicable(t.Context(), cfg)
	if !errors.Is(err, ErrModuleDiscoveryMissing) {
		t.Fatalf("declaredVerifyNotApplicable error = %v, want %v", err, ErrModuleDiscoveryMissing)
	}
}

// Positive (HISS-15): toolchainMarkers returns markers in fixed order: go.mod, Cargo.lock,
// package.json with one lockfile.
func TestToolchainMarkers_Positive_FixedOrder(t *testing.T) {
	cfg := declaredStageConfig(t, "", "go.mod", CargoLockFile, "package.json", "package-lock.json")
	got, err := toolchainMarkers(t.Context(), cfg)
	if err != nil {
		t.Fatalf("toolchainMarkers failed: %v", err)
	}
	want := []string{"go.mod", "Cargo.lock", "package.json with one lockfile"}
	if !slices.Equal(got, want) {
		t.Fatalf("toolchainMarkers = %v, want %v", got, want)
	}
}

// Positive (HISS-15): a failing verify-all that names its failed case on standard output is quoted with it.
func TestRunGatedPipeline_Negative_DeclaredVerifyFailureQuotesStdout(t *testing.T) {
	requireMake(t)
	// As below another make, such as make verify-all in CI: it would add a line for each directory it enters and leaves.
	t.Setenv("MAKELEVEL", "1")
	t.Setenv("MAKEFLAGS", "w")
	rep := gatedRun(t, declaredVerifyRepo(t, "@echo 'Failed selftests: planted_case'; exit 1"), RunOptions{AdmitUnsupported: true})
	got := rep.Stages[len(rep.Stages)-1]
	if got.Name != stageDeclaredVerify || got.Status != StageFailed {
		t.Fatalf("last stage %s %s, want the declared verification failed: %+v", got.Name, got.Status, rep.Stages)
	}
	if !strings.Contains(got.Message, "stdout:\nFailed selftests: planted_case\nexit status 2\nstderr:\n") {
		t.Errorf("reason %q does not quote standard output under its label", got.Message)
	}
	if !recipeStatus.MatchString(got.Message) {
		t.Errorf("reason %q does not name the recipe status (%s)", got.Message, recipeStatus)
	}
}

// 3D (HISS-15): each stream keeps its own end of maxDeclaredVerifyDiagnostic bytes, the exit status stands before the
// standard error under its label, and the whole quote stays within maxDeclaredVerifyReason.
func TestDeclaredVerifyDiagnosticQuotesBothStreams(t *testing.T) {
	long := func(last string) string { return strings.Repeat("x", 3*maxDeclaredVerifyDiagnostic) + last }
	end := func(text string) string {
		if len(text) <= maxDeclaredVerifyDiagnostic {
			return text
		}
		return tailMark + text[len(text)-maxDeclaredVerifyDiagnostic:]
	}
	trailed := "Failed selftests: planted_case\n" + strings.Repeat("t", 1800)
	for _, tc := range []struct{ name, stdout, stderr string }{
		{"both long", long("out end"), long("err end")},
		{"long output, name before a trailer on stderr", long("out end"), trailed},
		{"output over half the bound, long stderr", strings.Repeat("o", 1200), long(trailed)},
		{"short output", "out end", long("err end")},
		{"short error", long("out end"), "err end"},
	} {
		got := declaredVerifyDiagnostic(tc.stdout, util.CommandDiagnostic(errors.New("exit status 2"), []byte(tc.stderr)))
		want := "stdout:\n" + end(tc.stdout) + "\nexit status 2\nstderr:\n" + end(tc.stderr)
		if got != want {
			t.Errorf("%s: quote of %d bytes, want %d: it does not hold both ends in full", tc.name, len(got), len(want))
		}
		if len(got) > maxDeclaredVerifyReason {
			t.Errorf("%s: quote of %d bytes passes the bound of the whole reason", tc.name, len(got))
		}
	}
}

// Boundary (HISS-15): an error without standard error gets no label for one, and without standard output the reason
// quotes the error alone, unlabelled.
func TestDeclaredVerifyDiagnosticOfOneStream(t *testing.T) {
	bare := errors.New("exit status 2")
	if got := declaredVerifyDiagnostic("out end", bare); got != "stdout:\nout end\nexit status 2" {
		t.Errorf("without standard error: %q", got)
	}
	got := declaredVerifyDiagnostic("", util.CommandDiagnostic(bare, []byte("err end")))
	if got != "exit status 2: err end" {
		t.Errorf("without standard output: %q", got)
	}
}

// A run cut by its bound keeps the standard output it wrote: the reason quotes it.
func TestDeclaredVerifyFailureAtTheBoundKeepsStdout(t *testing.T) {
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	err := util.CommandDiagnostic(errors.New("signal: killed"), []byte("err end"))
	got := declaredVerifyFailure(expired, 2*time.Minute, "default", "Failed selftests: planted_case", err).Error()
	for _, want := range []string{"did not finish within 2m0s (default)", "stdout:\nFailed selftests: planted_case\n", "err end"} {
		if !strings.Contains(got, want) {
			t.Errorf("reason %q does not hold %q", got, want)
		}
	}
}

// A stream past the capture cap: the reason names the cap and ends with the last line that was captured.
func TestDeclaredVerifyDiagnosticNamesTheCaptureCap(t *testing.T) {
	over := errors.Join(errors.New("signal: killed"), &util.OutputLimitError{Limit: util.MaxCommandOutputBytes})
	err := util.CommandDiagnostic(over, []byte(strings.Repeat("filler\n", util.MaxErrorBodyBytes)+"last captured line"))
	for _, stdout := range []string{"", strings.Repeat("o", 3*maxDeclaredVerifyDiagnostic)} {
		got := declaredVerifyDiagnostic(stdout, err)
		if !strings.HasPrefix(got, "command output exceeds 16777216 bytes per stream, so what followed was not captured") {
			t.Errorf("reason does not name the cap first: %q", got[:80])
		}
		if !strings.HasSuffix(got, "\nlast captured line") {
			t.Errorf("reason does not end with the last captured line: %q", got[len(got)-80:])
		}
		if len(got) > maxDeclaredVerifyReason {
			t.Errorf("quote of %d bytes is not bounded", len(got))
		}
	}
}

// Boundary (HISS-15): the cut of a tail never splits a rune.
func TestTailCutsBetweenRunes(t *testing.T) {
	if got := tail("xx€abcde", 6); got != tailMark+"abcde" {
		t.Errorf("tail split a rune: %q", got)
	}
}
