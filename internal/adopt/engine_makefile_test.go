// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// Positive: an own Makefile with the main-era appended block and the docs block:
// after adopt, `make praetor-engine-path` resolves to the pinned launcher path.
// A rerun changes nothing and warns nothing (#906).
func TestEngineMakefile_Positive_OwnMakefileMainEraAppendedBlockResolvesToPinnedLauncher(t *testing.T) {
	root, wantPath, makePath := setupPinnedEngineRepo(t, "engine-mk-own-makefile")
	plan, err := resolveVerificationPlan(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}

	writeMainEraAppendedMakefile(t, root, plan)

	opts := AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)}
	report1, err := Adopt(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}

	verifyMakePraetorEnginePath(t, makePath, root, wantPath)

	report2, err := makefileAdoptOrStep(t, opts, false)
	if err != nil {
		t.Fatal(err)
	}
	assertNoMakefileWarningsOnRerun(t, report1, report2)
}

// makeToolNames are the tools a Makefile under test runs besides the stubs of its test: make,
// the echo its recipes name, which make executes from PATH without a shell, and the engine
// launcher's tools (hookToolNames), which engine.mk runs through $(shell sh ...).
var makeToolNames = append([]string{"make", "echo"}, hookToolNames...)

// newMakeTestRepo is newTestRepo for a test that runs make, and returns make's path. It links
// makeToolNames into a directory from the PATH the test starts with, before hermeticPath narrows
// PATH to the stubs and git's directory, and appends that directory behind them. git's directory
// need not hold make, sh or echo: in Praetor's devcontainer it is /usr/local/bin, which holds
// none of them, so make tests there skipped as if make were absent, and a test that looked make
// up before the narrowing failed on "make: echo: No such file or directory".
func newMakeTestRepo(t *testing.T, name string) (string, string) {
	t.Helper()
	if os.PathSeparator == '\\' {
		t.Skip("POSIX shell stubs required")
	}
	toolbox := linkTools(t, makeToolNames...)
	root := newTestRepo(t, name)
	t.Setenv("PATH", os.Getenv("PATH")+string(os.PathListSeparator)+toolbox)
	return root, filepath.Join(toolbox, "make")
}

// setupPinnedEngineRepo is newMakeTestRepo with a Cargo project whose workflow pins the engine,
// and that pin's engine cached as a stub. It returns the root, the stub's path and make's path.
func setupPinnedEngineRepo(t *testing.T, name string) (string, string, string) {
	t.Helper()
	// These fixtures exercise launcher routing with a source bundle lacking Git history.
	// A release pin stays fixed during adoption; SHA advancement has real-history fixtures.
	const pin = "v1.2.3"
	root, makePath := newMakeTestRepo(t, name)
	mustWrite(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = 'fixture'\nversion = '0.1.0'\n")
	mustWrite(t, filepath.Join(root, ".github", "workflows", "gate.yml"), "env:\n  PRAETOR_REF: "+pin+"\n")

	cacheDir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cacheDir)
	pinDir := filepath.Join(cacheDir, "praetor", "engine", pin)
	if err := os.MkdirAll(pinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeStub(t, pinDir, "standardsctl", "echo \"pinned-standardsctl $*\"\n")
	return root, filepath.Join(pinDir, "standardsctl"), makePath
}

func writeMainEraAppendedMakefile(t *testing.T, root string, plan *VerificationPlan) {
	t.Helper()
	ownMakefile := "all: build\nbuild:\n\t@cargo build\ntest:\n\t@cargo test\n"
	appended, err := appendVerificationTargets(ownMakefile, plan)
	if err != nil {
		t.Fatal(err)
	}
	withDocs, err := mergeDocumentationMakefile(appended, false)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(root, "Makefile"), withDocs)
}

func verifyMakePraetorEnginePath(t *testing.T, makePath, root, wantPath string) {
	t.Helper()
	out, err := util.RunCommand(t.Context(), root, makePath, "--no-print-directory", "praetor-engine-path")
	if err != nil {
		t.Fatalf("make praetor-engine-path failed: %v, output: %q", err, out)
	}
	if strings.TrimSpace(out) != wantPath {
		t.Fatalf("praetor-engine-path = %q, want %q", strings.TrimSpace(out), wantPath)
	}
}

func assertNoMakefileWarningsOnRerun(t *testing.T, report1, report2 *AdoptReport) {
	t.Helper()
	for _, w := range report2.Warnings {
		if isMakefileWarning(w) {
			t.Fatalf("rerun emitted unexpected Makefile warning: %s", w)
		}
	}
	entry2 := findLastAction(report2.ActionDetails, makefileName)
	if entry2 == nil || entry2.Action == actionAppend || entry2.Action == actionReplace {
		t.Fatalf("run 2 reported action %v, want reconcile or no-op", entry2)
	}
	if report2.Verification.Status != report1.Verification.Status {
		t.Fatalf("verification status changed on rerun: %v -> %v", report1.Verification.Status, report2.Verification.Status)
	}
}

// Positive: a greenfield Makefile includes engine.mk (#906).
func TestEngineMakefile_Positive_GreenfieldMakefileIncludesEngineMk(t *testing.T) {
	root := newTestRepo(t, "engine-mk-greenfield")
	mustWrite(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = 'fixture'\nversion = '0.1.0'\n")

	report, err := Adopt(t.Context(), AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)})
	if err != nil {
		t.Fatal(err)
	}
	assertNoIssues(t, report)

	makefile := mustRead(t, filepath.Join(root, "Makefile"))
	if !strings.Contains(makefile, "-include .config/praetor/engine.mk") {
		t.Fatalf("greenfield Makefile does not include engine.mk:\n%s", makefile)
	}
	engineMk := mustRead(t, filepath.Join(root, filepath.FromSlash(".config/praetor/engine.mk")))
	if !strings.Contains(engineMk, "PRAETORCTL ?=") || !strings.Contains(engineMk, "praetor-engine-path:") {
		t.Fatalf(".config/praetor/engine.mk is missing expected targets:\n%s", engineMk)
	}
}

// Positive: an explicit := override is kept and reported (#906).
func TestEngineMakefile_Positive_ExplicitAssignmentOverrideKeptAndReported(t *testing.T) {
	root, makePath := newMakeTestRepo(t, "engine-mk-override")
	mustWrite(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = 'fixture'\nversion = '0.1.0'\n")
	ownMakefile := "# Project Makefile\nPRAETORCTL := /custom/bin/my-praetor\nall: build\nbuild:\n\t@cargo build\ntest:\n\t@cargo test\n"
	mustWrite(t, filepath.Join(root, "Makefile"), ownMakefile)

	report, err := Adopt(t.Context(), AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)})
	if err != nil {
		t.Fatal(err)
	}
	got := mustRead(t, filepath.Join(root, "Makefile"))
	if !strings.Contains(got, "PRAETORCTL := /custom/bin/my-praetor") {
		t.Fatalf("explicit := override was not kept:\n%s", got)
	}
	if !slices.ContainsFunc(report.Warnings, func(w string) bool {
		return strings.Contains(w, "Makefile line 2") && strings.Contains(w, "PRAETORCTL := /custom/bin/my-praetor") && strings.Contains(w, "overrides PRAETORCTL")
	}) {
		t.Fatalf("expected warning naming line 2 override, got: %v", report.Warnings)
	}

	out, err := util.RunCommand(t.Context(), root, makePath, "--no-print-directory", "praetor-engine-path")
	if err != nil {
		t.Fatalf("make praetor-engine-path failed: %v, output: %q", err, out)
	}
	if strings.TrimSpace(out) != "/custom/bin/my-praetor" {
		t.Fatalf("praetor-engine-path = %q, want /custom/bin/my-praetor", strings.TrimSpace(out))
	}
}

// Boundary: a hand-edited engine.mk is kept (#906).
func TestEngineMakefile_Boundary_HandEditedEngineMkKept(t *testing.T) {
	root := newTestRepo(t, "engine-mk-hand-edited")
	mustWrite(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = 'fixture'\nversion = '0.1.0'\n")

	// First adopt creates engine.mk
	opts := AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)}
	if _, err := Adopt(t.Context(), opts); err != nil {
		t.Fatal(err)
	}

	engineMkPath := filepath.Join(root, filepath.FromSlash(".config/praetor/engine.mk"))
	customEngineMk := "# Hand-edited custom engine.mk\nPRAETORCTL ?= custom-praetor\n\n.PHONY: praetor-engine-path\npraetor-engine-path:\n\t@echo $(PRAETORCTL)\n"
	mustWrite(t, engineMkPath, customEngineMk)

	// Second adopt (with Force: true to prove it is kept like other un-locked scaffolds)
	opts.Force = true
	report, err := Adopt(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := mustRead(t, engineMkPath); got != customEngineMk {
		t.Fatalf("hand-edited engine.mk was overwritten:\n%s", got)
	}
	if !slices.ContainsFunc(report.Warnings, func(w string) bool {
		return strings.Contains(w, ".config/praetor/engine.mk")
	}) {
		t.Fatalf("expected warning that engine.mk was preserved, got: %v", report.Warnings)
	}
}

// Boundary: the placeholder case behaves as on main (#594).
func TestEngineMakefile_Boundary_PlaceholderCaseBehavesAsOnMain(t *testing.T) {
	root := newTestRepo(t, "engine-mk-placeholder")
	ownMakefile := "all: build\nbuild:\n\t@cargo build\ntest:\n\t@cargo test\n"
	placeholderPlan := &VerificationPlan{Status: verificationUnavailable}
	appended, err := appendVerificationTargets(ownMakefile, placeholderPlan)
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(root, "Makefile"), appended)
	mustWrite(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = 'fixture'\nversion = '0.1.0'\n")

	report, err := Adopt(t.Context(), AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)})
	if err != nil {
		t.Fatal(err)
	}
	if report.Verification.Status != verificationUnavailable {
		t.Fatalf("status = %v, want %v", report.Verification.Status, verificationUnavailable)
	}
	wantReason := "The Makefile still holds the failing placeholder recipe adoption writes; replace it with the project's build and test commands."
	if !slices.Contains(report.Verification.Reasons, wantReason) {
		t.Fatalf("expected reasons to contain %q, got: %v", wantReason, report.Verification.Reasons)
	}
}

// Boundary: CRLF checkout of current lefthook.yml without engine.sh is idempotent and emits zero warnings (MINOR 3, MINOR 8).
func TestEngineMakefile_Boundary_CRLFCheckoutRerunIdempotent(t *testing.T) {
	root := newTestRepo(t, "engine-mk-crlf-rerun")
	mustWrite(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = 'fixture'\nversion = '0.1.0'\n")
	ownMakefile := "all: build\nbuild:\n\t@cargo build\ntest:\n\t@cargo test\n"
	mustWrite(t, filepath.Join(root, "Makefile"), ownMakefile)

	// Write current lefthook.yml in CRLF format
	currentLefthook := buildLefthookYAML()
	crlfLefthook := strings.ReplaceAll(currentLefthook, "\n", "\r\n")
	mustWrite(t, filepath.Join(root, "lefthook.yml"), crlfLefthook)

	opts := AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)}
	// Run 1: initial adopt
	report1, err := Adopt(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range report1.Warnings {
		if isMakefileWarning(w) {
			t.Fatalf("run 1 emitted unexpected Makefile warning: %s", w)
		}
	}

	// Run 2: re-run must be completely idempotent and warn nothing about Makefile
	report2, err := Adopt(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range report2.Warnings {
		if isMakefileWarning(w) {
			t.Fatalf("run 2 emitted unexpected Makefile warning: %s", w)
		}
	}
}

// The digest set records the current engine.mk (HISS-20), so a later change still refreshes it.
func TestPriorEngineMakefileDigests_Boundary_CurrentTextRecorded(t *testing.T) {
	digest, _, err := util.CanonicalTextDigest([]byte(engineMakefileContent))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("engineMakefileContent digest: %s", digest)
	if _, ok := priorEngineMakefileDigests[digest]; !ok {
		t.Fatalf("the current engine.mk (%s) is not recorded in priorEngineMakefileDigests", digest)
	}
}

func isMakefileWarning(w string) bool {
	return strings.HasPrefix(w, "Makefile") || strings.Contains(w, "verification block") || strings.Contains(w, "overrides PRAETORCTL")
}

func findLastAction(details []ActionDetail, path string) *ActionDetail {
	var found *ActionDetail
	for i := range details {
		if details[i].Path == path {
			found = &details[i]
		}
	}
	return found
}

// Negative: when git-hooks is declined, engine.mk is neither created nor included,
// and make compile-context runs the PATH stub without failing (MAJOR 1).
func TestEngineMakefile_Negative_DeclinedGitHooksRunsStubFromPath(t *testing.T) {
	root, makePath := newMakeTestRepo(t, "declined-hooks-stub")
	mustWrite(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = 'fixture'\nversion = '0.1.0'\n")
	mustWrite(t, filepath.Join(root, ".standards.yaml"), "version: 1\nadoption:\n  decline:\n    - git-hooks\n")

	stubDir := t.TempDir()
	writeStub(t, stubDir, "praetorctl", "echo \"path-praetorctl $*\"\n")
	t.Setenv("PATH", stubDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	report, err := Adopt(t.Context(), AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)})
	if err != nil {
		t.Fatal(err)
	}
	assertNoIssues(t, report)

	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(engineMakefile))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("engine.mk was installed when git-hooks was declined: %v", err)
	}
	makefile := mustRead(t, filepath.Join(root, "Makefile"))
	if strings.Contains(makefile, engineMakefileIncludeLine) {
		t.Fatalf("Makefile included engine.mk when git-hooks was declined:\n%s", makefile)
	}

	out, err := util.RunCommand(t.Context(), root, makePath, "--no-print-directory", "compile-context")
	if err != nil {
		t.Fatalf("make compile-context failed: %v, output: %q", err, out)
	}
	if !strings.Contains(out, "path-praetorctl compile-context") {
		t.Fatalf("expected PATH stub output, got: %q", out)
	}
}

// Negative: a Makefile with inconsistent line endings is refused rather than silently rewritten (MINOR 3).
func TestEngineMakefile_Negative_InconsistentLineEndingsRefused(t *testing.T) {
	root := newTestRepo(t, "inconsistent-endings")
	mustWrite(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = 'fixture'\nversion = '0.1.0'\n")
	mixedMakefile := "# head\r\nall: build\nbuild:\n\t@cargo build\r\n"
	mustWrite(t, filepath.Join(root, "Makefile"), mixedMakefile)

	_, err := Adopt(t.Context(), AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)})
	if err == nil || !strings.Contains(err.Error(), "makefile line endings are inconsistent") {
		t.Fatalf("expected inconsistent line endings error, got: %v", err)
	}
}

// Positive: assignment shapes ?=, !=, +=, and define PRAETORCTL are detected and reported (MINOR 4).
func TestEngineMakefile_Positive_AllAssignmentOverrideShapesDetectedAndReported(t *testing.T) {
	tests := []struct {
		name       string
		line       string
		wantSubstr string
	}{
		{
			name:       "conditional",
			line:       "PRAETORCTL ?= /opt/team/praetorctl",
			wantSubstr: "defines PRAETORCTL with ?=; shadowed by .config/praetor/engine.mk",
		},
		{
			name:       "shell assignment",
			line:       "PRAETORCTL != which praetorctl",
			wantSubstr: "overrides PRAETORCTL; adopter override is respected",
		},
		{
			name:       "append",
			line:       "PRAETORCTL += --flag",
			wantSubstr: "overrides PRAETORCTL; adopter override is respected",
		},
		{
			name:       "define block",
			line:       "define PRAETORCTL",
			wantSubstr: "overrides PRAETORCTL; adopter override is respected",
		},
		{
			name:       "override prefix",
			line:       "override PRAETORCTL := /opt/team/praetorctl",
			wantSubstr: "overrides PRAETORCTL; adopter override is respected",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := newTestRepo(t, "override-"+tc.name)
			mustWrite(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = 'fixture'\nversion = '0.1.0'\n")
			mustWrite(t, filepath.Join(root, ".standards.yaml"), "version: 1\nfacets: []\n")
			content := "# Project Makefile\n" + tc.line + "\nall: build\nbuild:\n\t@cargo build\ntest:\n\t@cargo test\n"
			if tc.name == "define block" {
				content = "# Project Makefile\ndefine PRAETORCTL\n/opt/team/praetorctl\nendef\nall: build\nbuild:\n\t@cargo build\ntest:\n\t@cargo test\n"
			}
			mustWrite(t, filepath.Join(root, "Makefile"), content)

			opts := AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)}
			report, err := makefileAdoptOrStep(t, opts, true)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(report.Warnings, func(w string) bool {
				return strings.Contains(w, tc.wantSubstr)
			}) {
				t.Fatalf("expected warning containing %q, got: %v", tc.wantSubstr, report.Warnings)
			}
		})
	}
}

// Only dry runs may print an unresolved engine. The n in --no-print-directory
// must not count as a short flag when make runs a recipe for real.
func TestEngineMakefile_Resolution(t *testing.T) {
	root, makePath := newMakeTestRepo(t, "engine-resolution")
	ctx, err := util.WithCommandEnvironment(t.Context(), []string{"PATH=" + filepath.Dir(makePath)})
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(root, engineMakefile), engineMakefileContent)
	mustWrite(t, filepath.Join(root, "Makefile"), "include "+engineMakefile+"\nshow:\n\t@echo engine=$(PRAETORCTL)\n")

	const (
		missing  = "exit 1\n"
		resolved = "echo /pinned/praetorctl\n"
		failure  = "praetor hooks: engine launcher failed to resolve praetorctl"
	)
	for _, tc := range []struct {
		name, launcher string
		args           []string
		want           string
	}{
		{"missing/dry", missing, []string{"-n"}, "echo engine=praetorctl"},
		{"missing/combined", missing, []string{"-kn"}, "echo engine=praetorctl"},
		{"missing/real", missing, nil, failure},
		{"resolved/dry", resolved, []string{"-n"}, "echo engine=/pinned/praetorctl"},
		{"resolved/real", resolved, nil, "engine=/pinned/praetorctl"},
		{"override/dry", resolved, []string{"-n", "PRAETORCTL=/custom/ctl"}, "echo engine=/custom/ctl"},
		{"override/real", resolved, []string{"PRAETORCTL=/custom/ctl"}, "engine=/custom/ctl"},
		{"empty/dry", missing, []string{"-n", "PRAETORCTL="}, "echo engine="},
		{"empty/real", missing, []string{"PRAETORCTL="}, "engine="},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mustWrite(t, filepath.Join(root, engineLauncherFile), tc.launcher)
			args := append([]string{"--no-print-directory", "show"}, tc.args...)
			out, err := util.RunCommand(ctx, root, makePath, args...)
			if tc.want == failure {
				if err == nil || !strings.Contains(err.Error(), failure) {
					t.Fatalf("make %v: want launcher failure, got %q, %v", args, out, err)
				}
				return
			}
			if err != nil || out != tc.want {
				t.Fatalf("make %v: want %q, got %q, %v", args, tc.want, out, err)
			}
		})
	}
}

// Negative: a non-pin PRAETOR_REF fails closed with exit code 2 and refuses (MINOR 5). The
// launcher's own refusal must reach the output: make exits 2 on any failure of engine.mk,
// a missing sh included, so the exit status alone does not show the launcher refused the pin.
func TestEngineMakefile_Negative_NonPinRefFailsClosed(t *testing.T) {
	root, makePath := newMakeTestRepo(t, "non-pin-ref-fails")
	mustWrite(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = 'fixture'\nversion = '0.1.0'\n")
	mustWrite(t, filepath.Join(root, ".github", "workflows", "gate.yml"), "env:\n  PRAETOR_REF: main\n")

	report, err := Adopt(t.Context(), AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)})
	if err != nil {
		t.Fatal(err)
	}
	assertNoIssues(t, report)

	out, err := util.RunCommand(t.Context(), root, makePath, "--no-print-directory", "praetor-engine-path")
	if err == nil {
		t.Fatalf("make praetor-engine-path succeeded unexpectedly: output: %q", out)
	}
	for _, want := range []string{"exit status 2", "praetor hooks: PRAETOR_REF='main' in .github/workflows/gate.yml is no usable pin",
		"praetor hooks: engine launcher failed to resolve praetorctl"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("make praetor-engine-path failure does not say %q: %v", want, err)
		}
	}
}

// Boundary: a make test finds make, sh and echo when git's directory holds none of them, as
// /usr/local/bin does in Praetor's devcontainer. Narrowed to the stubs and git's directory
// alone, PATH there made make tests skip as if make were absent, and fail on a missing echo.
func TestNewMakeTestRepo_Boundary_GitDirectoryWithoutMakeTools(t *testing.T) {
	gitDir := t.TempDir()
	if err := os.Symlink(requireGit(t), filepath.Join(gitDir, "git")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", gitDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	root, makePath := newMakeTestRepo(t, "git-dir-without-make-tools")
	for _, name := range []string{"make", "sh", "echo"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Fatalf("%s is not on the PATH a make test runs with (%s): %v", name, os.Getenv("PATH"), err)
		}
	}
	// engine.mk's shape: make runs a command without shell syntax from PATH, without a shell.
	mustWrite(t, filepath.Join(root, "probe.sh"), "echo SH-RAN\n")
	mustWrite(t, filepath.Join(root, "Makefile"), "all:\n\t@echo MAKE-TOOLS-RAN $(shell sh probe.sh)\n")
	out, err := util.RunCommand(t.Context(), root, makePath, "--no-print-directory")
	if err != nil || strings.TrimSpace(out) != "MAKE-TOOLS-RAN SH-RAN" {
		t.Fatalf("make with the narrowed PATH: %v, output: %q", err, out)
	}
}

// Boundary: if .config/lefthook/engine.sh is later removed, make falls back to PATH (MAJOR 1).
func TestEngineMakefile_Boundary_LauncherRemovedFallsBackToPath(t *testing.T) {
	root, wantPath, makePath := setupPinnedEngineRepo(t, "launcher-removed")
	report, err := Adopt(t.Context(), AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)})
	if err != nil {
		t.Fatal(err)
	}
	assertNoIssues(t, report)

	verifyMakePraetorEnginePath(t, makePath, root, wantPath)

	// Remove launcher script
	if err := os.Remove(filepath.Join(root, filepath.FromSlash(engineLauncherFile))); err != nil {
		t.Fatal(err)
	}

	stubDir := t.TempDir()
	writeStub(t, stubDir, "praetorctl", "echo \"path-praetorctl $*\"\n")
	t.Setenv("PATH", stubDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	out, err := util.RunCommand(t.Context(), root, makePath, "--no-print-directory", "praetor-engine-path")
	if err != nil {
		t.Fatalf("make praetor-engine-path failed after launcher removal: %v, output: %q", err, out)
	}
	if strings.TrimSpace(out) != filepath.Join(stubDir, "praetorctl") {
		t.Fatalf("praetor-engine-path = %q, want %q", strings.TrimSpace(out), filepath.Join(stubDir, "praetorctl"))
	}
}

// Positive: a generated Makefile runs its first real target when make runs with no goal (#906).
func TestEngineMakefile_Positive_GeneratedMakefileRunsFirstTargetWithoutGoal(t *testing.T) {
	root, _, makePath := setupPinnedEngineRepo(t, "default-goal-generated")
	stubs := t.TempDir()
	writeStub(t, stubs, "cargo", "echo GENERATED-CARGO-BUILD-RAN\n")
	t.Setenv("PATH", stubs+string(os.PathListSeparator)+os.Getenv("PATH"))

	report, err := Adopt(t.Context(), AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)})
	if err != nil {
		t.Fatal(err)
	}
	assertNoIssues(t, report)

	out, err := util.RunCommand(t.Context(), root, makePath, "--no-print-directory")
	if err != nil {
		t.Fatalf("plain make failed: %v, output: %q", err, out)
	}
	if !strings.Contains(out, "GENERATED-CARGO-BUILD-RAN") {
		t.Fatalf("plain make did not run first real target; got output: %q", out)
	}
}

// Positive: an adopter Makefile with all: build runs the build when make runs with no goal (#906).
func TestEngineMakefile_Positive_AdopterMakefileRunsBuildWithoutGoal(t *testing.T) {
	root, _, makePath := setupPinnedEngineRepo(t, "default-goal-adopter")
	ownMakefile := "# Project\nall: build\nbuild:\n\t@echo OWN-BUILD-RAN\n"
	mustWrite(t, filepath.Join(root, "Makefile"), ownMakefile)

	report, err := Adopt(t.Context(), AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)})
	if err != nil {
		t.Fatal(err)
	}
	assertNoIssues(t, report)

	out, err := util.RunCommand(t.Context(), root, makePath, "--no-print-directory")
	if err != nil {
		t.Fatalf("plain make failed: %v, output: %q", err, out)
	}
	if !strings.Contains(out, "OWN-BUILD-RAN") {
		t.Fatalf("plain make did not run build target; got output: %q", out)
	}
}

// Positive: make praetor-engine-path prints the launcher path (#906).
func TestEngineMakefile_Positive_ExplicitPraetorEnginePathPrintsLauncherPath(t *testing.T) {
	root, wantPath, makePath := setupPinnedEngineRepo(t, "default-goal-explicit")
	ownMakefile := "# Project\nall: build\nbuild:\n\t@echo OWN-BUILD-RAN\n"
	mustWrite(t, filepath.Join(root, "Makefile"), ownMakefile)

	report, err := Adopt(t.Context(), AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)})
	if err != nil {
		t.Fatal(err)
	}
	assertNoIssues(t, report)

	out, err := util.RunCommand(t.Context(), root, makePath, "--no-print-directory", "praetor-engine-path")
	if err != nil {
		t.Fatalf("make praetor-engine-path failed: %v, output: %q", err, out)
	}
	if strings.TrimSpace(out) != wantPath {
		t.Fatalf("praetor-engine-path = %q, want %q", strings.TrimSpace(out), wantPath)
	}
}

// Positive: a repository with a custom lefthook.yml and a declared PRAETOR_REF installs both
// the engine launcher and engine.mk; lefthook.yml is byte-identical, the launcher resolves
// the pinned engine, and the report names the launcher prefix (#1172).
func TestEngineMakefile_Positive_KeptCustomLefthookInstallsLauncherAndEngineMk(t *testing.T) {
	root, wantPath, makePath := setupPinnedEngineRepo(t, "kept-custom-lefthook-pinned")
	customLefthook := "pre-commit:\n  commands:\n    custom:\n      run: echo custom\n"
	mustWrite(t, filepath.Join(root, "lefthook.yml"), customLefthook)

	report, err := Adopt(t.Context(), AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)})
	if err != nil {
		t.Fatal(err)
	}
	assertNoIssues(t, report)

	launcherPath := filepath.Join(root, filepath.FromSlash(engineLauncherFile))
	if _, err := os.Stat(launcherPath); err != nil {
		t.Fatalf("engine launcher was not installed: %v", err)
	}
	engineMkPath := filepath.Join(root, filepath.FromSlash(engineMakefile))
	if _, err := os.Stat(engineMkPath); err != nil {
		t.Fatalf("engine.mk was not installed: %v", err)
	}
	makefile := mustRead(t, filepath.Join(root, "Makefile"))
	if !strings.Contains(makefile, engineMakefileIncludeLine) {
		t.Fatalf("Makefile does not include engine.mk:\n%s", makefile)
	}
	if got := mustRead(t, filepath.Join(root, "lefthook.yml")); got != customLefthook {
		t.Fatalf("custom lefthook.yml was modified:\n%s", got)
	}

	verifyMakePraetorEnginePath(t, makePath, root, wantPath)

	hooksDir := filepath.Join(root, ".git", "hooks")
	if fileExists(filepath.Join(hooksDir, preCommitHook)) {
		t.Fatal("pre-commit hook was written beside kept lefthook.yml")
	}
	entries, err := os.ReadDir(hooksDir)
	if err == nil {
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".sample") {
				t.Fatalf("unexpected hook file written to hooks directory: %s", e.Name())
			}
		}
	}
	for _, d := range report.ActionDetails {
		if strings.HasPrefix(filepath.ToSlash(d.Path), ".git/hooks") || strings.Contains(d.Details, "Git hooks") {
			t.Fatalf("unexpected hook activation entry in report: %+v", d)
		}
	}

	out, err := util.RunCommand(t.Context(), root, "sh", engineLauncherFile, "--print-path")
	if err != nil {
		t.Fatalf("launcher --print-path failed: %v, output: %q", err, out)
	}
	if strings.TrimSpace(out) != wantPath {
		t.Fatalf("launcher --print-path = %q, want %q", strings.TrimSpace(out), wantPath)
	}

	wantPrefix := "sh " + engineLauncherFile + " <args>"
	if !strings.Contains(lefthookDetails(report), wantPrefix) {
		t.Fatalf("expected lefthook details to name launcher prefix %q, got: %s", wantPrefix, lefthookDetails(report))
	}
	for _, w := range report.Warnings {
		if strings.Contains(w, wantPrefix) && !strings.Contains(w, lefthookFile+":") {
			t.Fatalf("unexpected standalone launcher prefix warning: %s", w)
		}
	}
}

// Positive: a repository with a custom lefthook.yml whose job already runs the engine launcher
// installs the launcher and engine.mk, and the report omits the launcher-prefix hint (#1172).
func TestEngineMakefile_Positive_KeptCustomLefthookCallingLauncherOmitsPrefixHint(t *testing.T) {
	root, wantPath, makePath := setupPinnedEngineRepo(t, "kept-custom-lefthook-already-calls-launcher")
	customLefthook := "pre-commit:\n  commands:\n    audit:\n      run: sh " + engineLauncherFile + " audit\n"
	mustWrite(t, filepath.Join(root, "lefthook.yml"), customLefthook)

	report, err := Adopt(t.Context(), AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)})
	if err != nil {
		t.Fatal(err)
	}
	assertNoIssues(t, report)

	launcherPath := filepath.Join(root, filepath.FromSlash(engineLauncherFile))
	if _, err := os.Stat(launcherPath); err != nil {
		t.Fatalf("engine launcher was not installed: %v", err)
	}
	engineMkPath := filepath.Join(root, filepath.FromSlash(engineMakefile))
	if _, err := os.Stat(engineMkPath); err != nil {
		t.Fatalf("engine.mk was not installed: %v", err)
	}
	if got := mustRead(t, filepath.Join(root, "lefthook.yml")); got != customLefthook {
		t.Fatalf("custom lefthook.yml was modified:\n%s", got)
	}

	verifyMakePraetorEnginePath(t, makePath, root, wantPath)

	wantPrefix := "sh " + engineLauncherFile + " <args>"
	if strings.Contains(lefthookDetails(report), wantPrefix) {
		t.Fatalf("expected report to omit launcher-prefix hint %q when lefthook.yml already runs it, got: %s",
			wantPrefix, lefthookDetails(report))
	}
	for _, w := range report.Warnings {
		if strings.Contains(w, wantPrefix) {
			t.Fatalf("unexpected launcher-prefix warning %q in report: %s", wantPrefix, w)
		}
	}
}

// Boundary: a repository with a custom lefthook.yml that mentions the launcher only in a comment
// still receives the launcher-prefix hint (#1172).
func TestEngineMakefile_Boundary_KeptCustomLefthookCommentOnlyMentionGetsPrefixHint(t *testing.T) {
	root, wantPath, makePath := setupPinnedEngineRepo(t, "kept-custom-lefthook-comment-mention")
	commentMentionLefthook := "# Note: " + engineLauncherFile + " is not called by jobs below\n" +
		"pre-commit:\n  commands:\n    custom:\n      run: echo custom\n"
	mustWrite(t, filepath.Join(root, "lefthook.yml"), commentMentionLefthook)

	report, err := Adopt(t.Context(), AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)})
	if err != nil {
		t.Fatal(err)
	}
	assertNoIssues(t, report)

	launcherPath := filepath.Join(root, filepath.FromSlash(engineLauncherFile))
	if _, err := os.Stat(launcherPath); err != nil {
		t.Fatalf("engine launcher was not installed: %v", err)
	}
	if got := mustRead(t, filepath.Join(root, "lefthook.yml")); got != commentMentionLefthook {
		t.Fatalf("custom lefthook.yml was modified:\n%s", got)
	}

	verifyMakePraetorEnginePath(t, makePath, root, wantPath)

	wantPrefix := "sh " + engineLauncherFile + " <args>"
	if !strings.Contains(lefthookDetails(report), wantPrefix) {
		t.Fatalf("expected report to name launcher prefix %q when mentioned only in comment; note=%q",
			wantPrefix, lefthookDetails(report))
	}
	for _, w := range report.Warnings {
		if strings.Contains(w, wantPrefix) && !strings.Contains(w, lefthookFile+":") {
			t.Fatalf("unexpected standalone launcher prefix warning: %s", w)
		}
	}
}

// Negative: a repository with a custom lefthook.yml and declared PRAETOR_REF with git-hooks
// declined gets neither the launcher nor engine.mk (#1172).
func TestEngineMakefile_Negative_KeptCustomLefthookWithDeclinedGitHooksGetsNeitherFile(t *testing.T) {
	root, makePath := newMakeTestRepo(t, "kept-custom-lefthook-declined")
	mustWrite(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = 'fixture'\nversion = '0.1.0'\n")
	mustWrite(t, filepath.Join(root, ".github", "workflows", "gate.yml"), "env:\n  PRAETOR_REF: "+enginePin+"\n")
	mustWrite(t, filepath.Join(root, ".standards.yaml"), "version: 1\nadoption:\n  decline:\n    - git-hooks\n")
	customLefthook := "pre-commit:\n  commands:\n    custom:\n      run: echo custom\n"
	mustWrite(t, filepath.Join(root, "lefthook.yml"), customLefthook)

	stubDir := t.TempDir()
	writeStub(t, stubDir, "praetorctl", "echo \"path-praetorctl $*\"\n")
	t.Setenv("PATH", stubDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	report, err := Adopt(t.Context(), AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)})
	if err != nil {
		t.Fatal(err)
	}
	assertNoIssues(t, report)

	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(engineLauncherFile))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("engine launcher was installed when git-hooks was declined: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(engineMakefile))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("engine.mk was installed when git-hooks was declined: %v", err)
	}
	makefile := mustRead(t, filepath.Join(root, "Makefile"))
	if strings.Contains(makefile, engineMakefileIncludeLine) {
		t.Fatalf("Makefile included engine.mk when git-hooks was declined:\n%s", makefile)
	}
	if got := mustRead(t, filepath.Join(root, "lefthook.yml")); got != customLefthook {
		t.Fatalf("custom lefthook.yml was modified:\n%s", got)
	}

	out, err := util.RunCommand(t.Context(), root, makePath, "--no-print-directory", "compile-context")
	if err != nil {
		t.Fatalf("make compile-context failed: %v, output: %q", err, out)
	}
	if !strings.Contains(out, "path-praetorctl compile-context") {
		t.Fatalf("expected PATH stub output, got: %q", out)
	}
}

// Boundary: a repository with a custom lefthook.yml and a hand-edited engine launcher keeps
// the edited launcher with a warning (#1172).
func TestEngineMakefile_Boundary_KeptCustomLefthookKeepsEditedLauncherWithWarning(t *testing.T) {
	root := newTestRepo(t, "kept-custom-lefthook-edited-launcher")
	mustWrite(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = 'fixture'\nversion = '0.1.0'\n")
	mustWrite(t, filepath.Join(root, "lefthook.yml"), "pre-commit:\n  commands:\n    custom:\n      run: echo custom\n")
	launcherPath := filepath.Join(root, filepath.FromSlash(engineLauncherFile))
	editedLauncher := "#!/bin/sh\n# Hand-edited launcher\necho custom-launcher\n"
	mustWrite(t, launcherPath, editedLauncher)

	opts := AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t), Force: true}
	report, err := Adopt(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}

	if got := mustRead(t, launcherPath); got != editedLauncher {
		t.Fatalf("hand-edited launcher was overwritten:\n%s", got)
	}
	if !slices.ContainsFunc(report.Warnings, func(w string) bool {
		return strings.Contains(w, engineLauncherFile) && strings.Contains(w, "kept")
	}) {
		t.Fatalf("expected warning that launcher was kept, got: %v", report.Warnings)
	}
}

// Positive: the PRAETORCTL ?= override warning is emitted when engine.mk is installed or planned,
// and absent when engine.mk is neither installed nor planned (#1172).
func TestEngineMakefile_Positive_OverrideWarningPresentWithEngineMkAbsentWithout(t *testing.T) {
	t.Run("with engine.mk", func(t *testing.T) {
		root := newTestRepo(t, "override-with-engine-mk")
		mustWrite(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = 'fixture'\nversion = '0.1.0'\n")
		ownMakefile := "# Project Makefile\nPRAETORCTL ?= /custom/bin/my-praetor\nall: build\nbuild:\n\t@cargo build\ntest:\n\t@cargo test\n"
		mustWrite(t, filepath.Join(root, "Makefile"), ownMakefile)

		report, err := Adopt(t.Context(), AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)})
		if err != nil {
			t.Fatal(err)
		}
		wantWarning := "defines PRAETORCTL with ?=; shadowed by .config/praetor/engine.mk"
		if !slices.ContainsFunc(report.Warnings, func(w string) bool {
			return strings.Contains(w, wantWarning)
		}) {
			t.Fatalf("expected warning %q, got: %v", wantWarning, report.Warnings)
		}
	})

	t.Run("without engine.mk", func(t *testing.T) {
		root := newTestRepo(t, "override-without-engine-mk")
		mustWrite(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = 'fixture'\nversion = '0.1.0'\n")
		mustWrite(t, filepath.Join(root, ".standards.yaml"), "version: 1\nadoption:\n  decline:\n    - git-hooks\n")
		ownMakefile := "# Project Makefile\nPRAETORCTL ?= /custom/bin/my-praetor\nall: build\nbuild:\n\t@cargo build\ntest:\n\t@cargo test\n"
		mustWrite(t, filepath.Join(root, "Makefile"), ownMakefile)

		report, err := Adopt(t.Context(), AdoptOptions{Path: root, Profile: "framework", LockSourceRoot: newAdoptLockSource(t)})
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range report.Warnings {
			if strings.Contains(w, "PRAETORCTL") || strings.Contains(w, "engine.mk") {
				t.Fatalf("unexpected override warning when engine.mk was not installed: %s", w)
			}
		}
	})
}
