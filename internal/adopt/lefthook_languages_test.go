package adopt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/flavor"
	"github.com/cordanaLLM/praetor/internal/hisscatalog"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

const (
	goModMarker   = "module example.com/widget\n\ngo 1.27\n"
	cargoTOMLBody = "[package]\nname = \"widget\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"
)

var (
	goLanguageJobs   = []string{"pre-commit/commands/gofmt", "pre-commit/commands/govet", "pre-push/commands/security"}
	rustLanguageJobs = []string{"pre-commit/commands/clippy", "pre-commit/commands/rustfmt"}
)

func adoptedLefthookLanguages(languages hisscatalog.Language) hisscatalog.Language {
	if languages&hisscatalog.LanguageRust != 0 {
		return lefthookJobLanguages
	}
	return hisscatalog.LanguageGo
}

// adoptMarkedRepo adopts a fresh repository holding markers, with lefthook (when not empty)
// written before adoption, and returns the repository and the report.
func adoptMarkedRepo(t *testing.T, name string, markers map[string]string, lefthook string) (string, *AdoptReport) {
	t.Helper()
	return adoptMarkedRepoOrStep(t, name, markers, lefthook, true)
}

// adoptMarkedRepoOrStep creates a test repository with markers and runs git-hooks adoption or step reconciliation.
func adoptMarkedRepoOrStep(t *testing.T, name string, markers map[string]string, lefthook string, whole bool) (string, *AdoptReport) {
	t.Helper()
	repoPath := newTestRepo(t, name)
	for rel, body := range markers {
		mustWrite(t, filepath.Join(repoPath, filepath.FromSlash(rel)), body)
	}
	if lefthook != "" {
		mustWrite(t, filepath.Join(repoPath, lefthookFile), lefthook)
	}
	rep, err := adoptOrStep(t, AdoptOptions{LockSourceRoot: newAdoptLockSource(t), Path: repoPath}, whole, reconcileGitHooks)
	if err != nil {
		t.Fatalf("Adopt: %v", err)
	}
	assertNoIssues(t, rep)
	return repoPath, rep
}

// writtenLefthookJobs names the jobs of the lefthook.yml adoption left in repoPath.
func writtenLefthookJobs(t *testing.T, repoPath string) map[string]bool {
	t.Helper()
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(mustRead(t, filepath.Join(repoPath, lefthookFile))), &parsed); err != nil {
		t.Fatalf("lefthook.yml does not parse: %v", err)
	}
	return lefthookJobs(parsed)
}

// assertJobs fails unless jobs holds every name of present and none of absent.
func assertJobs(t *testing.T, label string, jobs map[string]bool, present, absent []string) {
	t.Helper()
	for _, job := range present {
		if !jobs[job] {
			t.Errorf("%s: lefthook.yml lacks %s", label, job)
		}
	}
	for _, job := range absent {
		if jobs[job] {
			t.Errorf("%s: lefthook.yml carries %s", label, job)
		}
	}
}

// Positive: Cargo jobs follow the verification plan, while Go jobs are always scaffolded so a
// module added after adoption is covered without another adoption run. Each rendering is
// Praetor's and is activated.
func TestAdopt_Positive_LefthookJobsFollowDetectedLanguages(t *testing.T) {
	cases := []struct {
		name            string
		markers         map[string]string
		header          string
		present, absent []string
	}{
		{"cargo-only", map[string]string{"Cargo.toml": cargoTOMLBody}, "(Go, Rust & HISS Governance)", append(append([]string{}, goLanguageJobs...), rustLanguageJobs...), nil},
		{"go-only", map[string]string{"go.mod": goModMarker}, "(Go & HISS Governance)", goLanguageJobs, rustLanguageJobs},
		{"mixed", map[string]string{"go.mod": goModMarker, "Cargo.toml": cargoTOMLBody}, "(Go, Rust & HISS Governance)",
			append(append([]string{}, goLanguageJobs...), rustLanguageJobs...), nil},
		{"cargo-nested-go", map[string]string{"Cargo.toml": cargoTOMLBody, "tooling/go.mod": goModMarker}, "(Go, Rust & HISS Governance)",
			append(append([]string{}, goLanguageJobs...), rustLanguageJobs...), nil},
	}
	for _, tc := range cases {
		repoPath, rep := adoptMarkedRepo(t, tc.name, tc.markers, "")
		present := append(append([]string{}, tc.present...), "pre-commit/commands/merge-check", "pre-commit/commands/hiss-audit", "pre-push/commands/secrets", "pre-push/commands/docstrings", "pre-push/commands/gate", "pre-push/commands/merge-check")
		absent := append(append([]string{}, tc.absent...), "pre-merge-commit/commands/merge-check")
		assertJobs(t, tc.name, writtenLefthookJobs(t, repoPath), present, absent)
		written := mustRead(t, filepath.Join(repoPath, lefthookFile))
		if !strings.HasPrefix(written, "# Lefthook Configuration "+tc.header+"\n") {
			t.Errorf("%s: the header does not name the languages: %q", tc.name, strings.SplitN(written, "\n", 2)[0])
		}
		if !hasAction(rep, lefthookFile, actionCreate) || !fileExists(filepath.Join(repoPath, ".git", "hooks", preCommitHook)) {
			t.Errorf("%s: the rendering was not created and activated: %+v", tc.name, rep.ActionDetails)
		}
	}
}

// rustSystemsLefthookSetting is rust-systems' lefthook.yml setting.
func rustSystemsLefthookSetting(t *testing.T) flavor.SettingItem {
	t.Helper()
	rust, err := flavor.Get("rust-systems")
	if err != nil {
		t.Fatal(err)
	}
	for _, setting := range rust.RequiredSettings() {
		if setting.Path == lefthookFile {
			return setting
		}
	}
	t.Fatal("rust-systems declares no lefthook.yml setting")
	return flavor.SettingItem{}
}

// Negative (#568): the Go-only renderings earlier releases wrote into every repository are
// earlier Praetor output, so a plain run migrates them to the rendering for the repository's
// languages, a reconcile with no backup, and a Cargo repository's lefthook.yml then satisfies
// the setting rust-systems describes as clippy and rustfmt enforcement, which the Go-only text
// did not.
func TestAdopt_Negative_GoEveryRepositoryRenderingMigratesToCargoJobs(t *testing.T) {
	fixtures := readPriorLefthookFixtures(t)
	setting := rustSystemsLefthookSetting(t)
	for _, name := range []string{"go-every-repository.lefthook.yml", "go-every-repository-checkpoint.lefthook.yml"} {
		if setting.Validator(fixtures[name]) {
			t.Fatalf("%s: the Go-only rendering already satisfies rust-systems", name)
		}
		repoPath, rep := adoptMarkedRepo(t, "go-every-repository", map[string]string{"Cargo.toml": cargoTOMLBody}, string(fixtures[name]))
		if got := mustRead(t, filepath.Join(repoPath, lefthookFile)); got != buildLefthookYAMLFor(lefthookShape{languages: lefthookJobLanguages}, false) {
			t.Fatalf("%s: not migrated to the Cargo rendering:\n%s", name, got)
		}
		if !hasAction(rep, lefthookFile, actionReconcile) || hasAction(rep, lefthookFile, actionReplace) {
			t.Errorf("%s: want a reconcile and no replace: %+v", name, rep.ActionDetails)
		}
		if !flavor.SettingSatisfied(repoPath, setting) {
			t.Errorf("%s: the migrated lefthook.yml does not satisfy rust-systems", name)
		}
	}
}

// Boundary: a repository with no detected language keeps every language's jobs, and a repository
// whose only detected language has no Go/Rust jobs still receives Go jobs for later modules.
func TestAdopt_Boundary_LefthookJobsForUnknownAndJoblessLanguages(t *testing.T) {
	every := append(append([]string{"pre-push/commands/secrets", "pre-push/commands/docstrings"}, goLanguageJobs...), rustLanguageJobs...)
	repoPath, _ := adoptMarkedRepo(t, "no-marker", nil, "")
	assertJobs(t, "no marker", writtenLefthookJobs(t, repoPath), every, nil)
	repoPath, rep := adoptMarkedRepo(t, "python-only", map[string]string{"pytest.ini": "[pytest]\n"}, "")
	assertJobs(t, "python only", writtenLefthookJobs(t, repoPath), append([]string{"pre-commit/commands/context-check", "pre-push/commands/secrets", "pre-push/commands/docstrings", "pre-push/commands/audit"}, goLanguageJobs...), rustLanguageJobs)
	if got := mustRead(t, filepath.Join(repoPath, lefthookFile)); !strings.HasPrefix(got, "# Lefthook Configuration (Go & HISS Governance)\n") {
		t.Errorf("python only: the header names a language: %q", strings.SplitN(got, "\n", 2)[0])
	}
	if !hasAction(rep, lefthookFile, actionCreate) {
		t.Errorf("python only: lefthook.yml not created: %+v", rep.ActionDetails)
	}
}

// Positive (Order: engine-dropped-hunk-gate-20261027): adopted lefthook configuration carries
// the merge-check pre-commit and pre-push jobs across all shapes without a dead pre-merge-commit job.
func TestAdopt_Positive_RenderedLefthookCarriesMergeCheckJob(t *testing.T) {
	for _, languages := range lefthookLanguageSets {
		for _, checkpoint := range []bool{false, true} {
			rendering := buildLefthookYAMLFor(lefthookShape{languages: languages}, checkpoint)
			assertRenderedMergeCheckJobs(t, rendering)
		}
	}
	verifyMergeCheckPreCommitExecution(t)
	verifyMergeCheckPrePushExecution(t)
}

// assertRenderedMergeCheckJobs verifies staged pre-commit and range pre-push merge-check jobs and absence of pre-merge-commit.
func assertRenderedMergeCheckJobs(t *testing.T, rendering string) {
	t.Helper()
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(rendering), &parsed); err != nil {
		t.Fatalf("decode: %v", err)
	}
	jobs := lefthookJobs(parsed)
	wantStaged := lefthookGovernedCommand("merge-check --staged --stage-fixed")
	if !jobs["pre-commit/commands/merge-check"] {
		t.Fatal("lefthook rendering lacks pre-commit/commands/merge-check")
	}
	preCommitEntry := decodedJob(t, parsed, "pre-commit", "merge-check")
	if got := yamlString(preCommitEntry["run"]); got != wantStaged {
		t.Fatalf("pre-commit merge-check run=%q, want %q", got, wantStaged)
	}
	if prio, ok := preCommitEntry["priority"].(int); !ok || prio != 2 {
		t.Fatalf("pre-commit merge-check priority=%v, want 2", preCommitEntry["priority"])
	}
	if jobs["pre-merge-commit/commands/merge-check"] || parsed["pre-merge-commit"] != nil {
		t.Fatal("lefthook rendering must not claim pre-merge-commit merge-check coverage")
	}
	if !jobs["pre-push/commands/merge-check"] {
		t.Fatal("lefthook rendering lacks pre-push/commands/merge-check")
	}
	mc := decodedJob(t, parsed, "pre-push", "merge-check")
	if mc["use_stdin"] != true || !strings.Contains(yamlString(mc["run"]), "--range=") {
		t.Fatalf("merge-check use_stdin=%v run=%v, want use_stdin=true and --range=", mc["use_stdin"], mc["run"])
	}
}

// yamlString converts an untyped YAML value to string or returns an empty string.
func yamlString(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}

// verifyMergeCheckPreCommitExecution tests the rendered pre-commit merge-check job on the host platform.
func verifyMergeCheckPreCommitExecution(t *testing.T) {
	t.Helper()
	verifyMergeCheckPreCommitExecutionOn(t, os.PathSeparator == '\\')
}

// assertLauncherPreCommitRun runs runLine against f and asserts exit status and required substrings.
func assertLauncherPreCommitRun(t *testing.T, f *engineFixture, label, runLine string, wantCode int, wantSubs ...string) {
	t.Helper()
	out, code := f.runLine(runLine)
	if code != wantCode {
		t.Fatalf("%s: exit %d, want %d (output=%q)", label, code, wantCode, out)
	}
	for _, want := range wantSubs {
		if !strings.Contains(out, want) {
			t.Fatalf("%s: output %q lacks %q", label, out, want)
		}
	}
}

// verifyMergeCheckPreCommitExecutionOn executes the rendered pre-commit merge-check job through
// engineLauncherScript against both an older pinned engine and a current pinned engine, or skips on Windows.
func verifyMergeCheckPreCommitExecutionOn(t *testing.T, isWindows bool) {
	t.Helper()
	if isWindows {
		t.Skip("merge-check pre-commit launcher test uses POSIX shell stubs; unsupported on Windows (HISS-21)")
	}
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(buildLefthookYAMLFor(lefthookShape{languages: hisscatalog.LanguageGo}, false)), &parsed); err != nil {
		t.Fatalf("decode: %v", err)
	}
	runLine := yamlString(decodedJob(t, parsed, "pre-commit", "merge-check")["run"])

	f := newEngineFixture(t)
	headOID := initLauncherGitRepo(t, f.work)
	mustWrite(t, filepath.Join(f.work, filepath.FromSlash(engineLauncherFile)), engineLauncherScript)
	f.declare("standards-gate.yml", "env:\n  PRAETOR_REF: "+enginePin+"\n")
	dir := f.cached(enginePin)
	mergeHead := filepath.Join(f.work, ".git", "MERGE_HEAD")

	writeStub(t, dir, "standardsctl", oldEraBEngineBody)
	assertLauncherPreCommitRun(t, f, "old engine without MERGE_HEAD", runLine, 0)
	mustWrite(t, mergeHead, headOID+"\n")
	assertLauncherPreCommitRun(t, f, "old engine with MERGE_HEAD", runLine, 1, "PRAETOR_REF="+enginePin, "merge-check --staged")

	writeStub(t, dir, "standardsctl", newStagedEngine)
	assertLauncherPreCommitRun(t, f, "new engine with MERGE_HEAD", runLine, 0, "new-engine merge-check --staged --stage-fixed")
	if err := os.Remove(mergeHead); err != nil {
		t.Fatal(err)
	}
	assertLauncherPreCommitRun(t, f, "new engine without MERGE_HEAD", runLine, 0, "new-engine merge-check --staged --stage-fixed")
}

// verifyMergeCheckPrePushExecution tests the pre-push runner on the host platform.
func verifyMergeCheckPrePushExecution(t *testing.T) {
	t.Helper()
	verifyMergeCheckPrePushExecutionOn(t, os.PathSeparator == '\\')
}

// verifyMergeCheckPrePushExecutionOn exercises the pre-push shell script runner or skips on Windows.
func verifyMergeCheckPrePushExecutionOn(t *testing.T, isWindows bool) {
	t.Helper()
	if isWindows {
		t.Skip("merge-check pre-push runner executes POSIX shell scripts; unsupported on Windows (HISS-21)")
	}
	dir := t.TempDir()
	enginePath := filepath.Join(dir, engineLauncherFile)
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a directory needs the owner search bit to hold entries
	if err := os.MkdirAll(filepath.Dir(enginePath), 0o700); err != nil {
		t.Fatal(err)
	}
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a stub run through PATH needs the owner execute bit
	if err := os.WriteFile(enginePath, []byte("#!/bin/sh\necho \"called:$*\"\nexit \"${STUB_EXIT:-0}\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	oid1 := strings.Repeat("1", 40)
	oid2 := strings.Repeat("2", 40)
	zero := strings.Repeat("0", 40)
	runner := "printf '%s' \"$1\" | { " + mergeCheckPrePushCommand() + "; } 2>&1"

	out, err := util.RunCommand(t.Context(), dir, "sh", "-c", runner, "sh", "refs/heads/other "+oid1+" refs/heads/main "+oid2+"\n")
	if err != nil || !strings.Contains(out, "called:merge-check --range="+oid2+".."+oid1) {
		t.Fatalf("positive pushed range: err=%v out=%q", err, out)
	}

	t.Setenv("STUB_EXIT", "1")
	if _, failErr := util.RunCommand(t.Context(), dir, "sh", "-c", runner, "sh", "refs/heads/other "+oid1+" refs/heads/main "+oid2+"\n"); failErr == nil {
		t.Fatalf("negative failing merge-check: expected non-nil error")
	}
	t.Setenv("STUB_EXIT", "0")

	verifyMergeCheckPrePushBoundaries(t, dir, runner, oid1, oid2, zero)
}

// verifyMergeCheckPrePushBoundaries validates boundary conditions for pre-push stdin inputs.
func verifyMergeCheckPrePushBoundaries(t *testing.T, dir, runner, oid1, oid2, zero string) {
	t.Helper()
	for name, stdin := range map[string]string{
		"empty":      "",
		"new branch": "refs/heads/new " + oid1 + " refs/heads/new " + zero + "\n",
		"delete ref": "refs/heads/old " + zero + " refs/heads/old " + oid2 + "\n",
	} {
		skipOut, skipErr := util.RunCommand(t.Context(), dir, "sh", "-c", runner, "sh", stdin)
		if skipErr != nil || !strings.Contains(skipOut, "no pushed commit range on stdin, skipping merge-check") {
			t.Fatalf("boundary %s: err=%v out=%q", name, skipErr, skipOut)
		}
	}

	var atBound strings.Builder
	for i := 0; i < maxPrePushRefs; i++ {
		atBound.WriteString("refs/heads/new " + oid1 + " refs/heads/new " + zero + "\n")
	}
	if boundOut, boundErr := util.RunCommand(t.Context(), dir, "sh", "-c", runner, "sh", atBound.String()); boundErr != nil || !strings.Contains(boundOut, "no pushed commit range on stdin, skipping merge-check") {
		t.Fatalf("boundary pushed refs at limit: err=%v out=%q", boundErr, boundOut)
	}

	var overBound strings.Builder
	for i := 0; i <= maxPrePushRefs; i++ {
		overBound.WriteString("refs/heads/new " + oid1 + " refs/heads/new " + zero + "\n")
	}
	if overOut, overErr := util.RunCommand(t.Context(), dir, "sh", "-c", runner, "sh", overBound.String()); overErr == nil || !strings.Contains(overOut, "pushed refs exceed limit") {
		t.Fatalf("negative pushed refs exceeding limit: err=%v out=%q", overErr, overOut)
	}
}

// recordedWindowsSkip reports whether fn invokes t.Skip when run with isWindows=true.
func recordedWindowsSkip(t *testing.T, fn func(*testing.T, bool)) bool {
	t.Helper()
	skipped := false
	t.Run("windows-skip", func(t *testing.T) {
		defer func() { skipped = t.Skipped() }()
		fn(t, true)
	})
	return skipped
}

// Positive, negative and boundary: verifyMergeCheckPreCommitExecutionOn executes on POSIX, skips
// on Windows with a stated reason (HISS-21), and recordedWindowsSkip rejects a silent return.
func TestLefthookMergeCheckPreCommitExecution_WindowsSkipsWithReason(t *testing.T) {
	if !recordedWindowsSkip(t, verifyMergeCheckPreCommitExecutionOn) {
		t.Fatalf("expected verifyMergeCheckPreCommitExecutionOn(t, true) to skip (HISS-21), got silent return")
	}
	if recordedWindowsSkip(t, func(*testing.T, bool) {}) {
		t.Fatalf("expected silent no-op without t.Skip to report skipped=false")
	}
}

// Positive, negative and boundary: verifyMergeCheckPrePushExecutionOn executes on POSIX and skips
// on Windows with a stated reason (HISS-21).
func TestVerifyMergeCheckPrePushExecution_WindowsSkipsWithReason(t *testing.T) {
	if !recordedWindowsSkip(t, verifyMergeCheckPrePushExecutionOn) {
		t.Fatalf("expected verifyMergeCheckPrePushExecutionOn(t, true) to skip (HISS-21), got silent return")
	}
}
