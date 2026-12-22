// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package secretscan_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/secretscan"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/tools/secrets"
	"github.com/cordanaLLM/praetor/tools/secrets/rules"
	"go.yaml.in/yaml/v3"
)

var testDay = time.Date(2026, time.October, 18, 0, 0, 0, 0, time.UTC)

func writeManifest(t *testing.T, dir string, exceptions []config.Exception) {
	t.Helper()
	manifest := config.Manifest{
		Version:    1,
		Exceptions: exceptions,
	}
	data, err := yaml.Marshal(&manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".standards.yaml"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func defaultOptions(dir string) secretscan.Options {
	return secretscan.Options{
		Dir:     dir,
		Scanner: []string{"gitleaks"},
		Run:     util.RunCommand,
		Now:     func() time.Time { return testDay },
	}
}

// assertLogOptsMissesFinding verifies that replacing gitleaks --log-opts with logOpts misses the planted finding.
func assertLogOptsMissesFinding(t *testing.T, dir, logOpts, label string) {
	t.Helper()
	opts := defaultOptions(dir)
	var usedArgs []string
	opts.Run = func(ctx context.Context, d, name string, args ...string) (string, error) {
		filtered := make([]string, 0, len(args))
		for _, a := range args {
			if strings.HasPrefix(a, "--log-opts=") {
				words := strings.Fields(a)
				filtered = append(filtered, "--log-opts="+logOpts+" "+words[len(words)-2]+" --")
			} else {
				filtered = append(filtered, a)
			}
		}
		usedArgs = filtered
		return util.RunCommand(ctx, d, name, filtered...)
	}
	report, err := secretscan.Check(t.Context(), opts)
	if err != nil {
		t.Fatalf("scan with %s failed: %v", label, err)
	}
	if report.Failed() || len(report.Blocking) != 0 {
		t.Fatalf("expected scan with %s to pass, got: %d findings with args %v", label, len(report.Blocking), usedArgs)
	}
}

// checkPlantedMergeWithoutM proves that omitting -m from --log-opts misses the planted merge-commit secret.
func checkPlantedMergeWithoutM(t *testing.T, dir string) {
	t.Helper()
	assertLogOptsMissesFinding(t, dir, "--full-history --all", "log-opts without -m")
}

func checkPlantedMergeWithM(t *testing.T, dir, mergeHash string) {
	t.Helper()
	report, err := secretscan.Check(t.Context(), defaultOptions(dir))
	if err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	if !report.Failed() {
		t.Fatal("expected secretscan.Check to fail on merge commit leak")
	}
	if len(report.Blocking) == 0 {
		t.Fatal("expected blocking findings for merge commit leak")
	}
	for _, finding := range report.Blocking {
		if finding.Commit != mergeHash {
			t.Errorf("finding commit = %q, want merge commit %q", finding.Commit, mergeHash)
		}
		if finding.File != "creds.py" {
			t.Errorf("finding file = %q, want creds.py", finding.File)
		}
	}
}

func TestCheck_PlantedMergeOnly_PositiveAndNegative(t *testing.T) {
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("gitleaks not installed on PATH")
	}
	dir, mergeHash := secrets.BuildMergeLeakRepo(t)
	checkPlantedMergeWithoutM(t, dir)
	checkPlantedMergeWithM(t, dir, mergeHash)
}

func checkOrdinaryLeak(t *testing.T, exceptions []config.Exception) *secretscan.Report {
	t.Helper()
	dir, _ := secrets.BuildOrdinaryLeakRepo(t)
	if exceptions != nil {
		writeManifest(t, dir, exceptions)
	}
	report, err := secretscan.Check(t.Context(), defaultOptions(dir))
	if err != nil {
		t.Fatalf("scan error: %v", err)
	}
	return report
}

func testExceptionsLifecycle_Unexcused(t *testing.T) {
	report := checkOrdinaryLeak(t, nil)
	if !report.Failed() || len(report.Blocking) != 1 {
		t.Fatalf("expected 1 blocking finding, got %d", len(report.Blocking))
	}
}

func testExceptionsLifecycle_Unexpired(t *testing.T) {
	report := checkOrdinaryLeak(t, []config.Exception{
		{
			Rule:    config.ExceptionRuleSecrets,
			Path:    "creds.py",
			Tool:    "generic-api-key",
			Expires: "2026-11-01",
			Reason:  "temporary test waiver",
		},
	})
	if report.Failed() {
		t.Fatalf("expected pass with unexpired exception, got failed: %s", report.Summary())
	}
	if len(report.Allowed) != 1 || len(report.Blocking) != 0 {
		t.Fatalf("expected 1 allowed and 0 blocking, got allowed=%d, blocking=%d", len(report.Allowed), len(report.Blocking))
	}
}

func testExceptionsLifecycle_Expired(t *testing.T) {
	report := checkOrdinaryLeak(t, []config.Exception{
		{
			Rule:    config.ExceptionRuleSecrets,
			Path:    "creds.py",
			Tool:    "generic-api-key",
			Expires: "2026-10-01",
			Reason:  "expired waiver",
		},
	})
	if !report.Failed() || len(report.Blocking) != 1 {
		t.Fatalf("expected expired exception to refuse finding, got blocking=%d", len(report.Blocking))
	}
}

func testExceptionsLifecycle_Unused(t *testing.T) {
	report := checkOrdinaryLeak(t, []config.Exception{
		{
			Rule:    config.ExceptionRuleSecrets,
			Path:    "other.py",
			Tool:    "generic-api-key",
			Expires: "2026-11-01",
			Reason:  "waiver for other file",
		},
	})
	if !report.Failed() {
		t.Fatal("expected failure on unused exception")
	}
	if len(report.Unused) != 1 {
		t.Fatalf("expected 1 unused exception, got %d", len(report.Unused))
	}
}

func TestCheck_ExceptionsLifecycle_3D(t *testing.T) {
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("gitleaks not installed on PATH")
	}

	t.Run("unexcused token is refused", testExceptionsLifecycle_Unexcused)
	t.Run("unexpired exception excuses token", testExceptionsLifecycle_Unexpired)
	t.Run("expired exception excuses nothing", testExceptionsLifecycle_Expired)
	t.Run("unused exception fails", testExceptionsLifecycle_Unused)
}

func TestCheck_CleanRepo_Passes(t *testing.T) {
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("gitleaks not installed on PATH")
	}
	dir := secrets.BuildCleanRepo(t)

	report, err := secretscan.Check(t.Context(), defaultOptions(dir))
	if err != nil {
		t.Fatalf("clean scan error: %v", err)
	}
	if report.Failed() {
		t.Fatalf("clean repo failed: %s", report.Summary())
	}
	want := "zero secret findings in history; no baselined entries (baseline file absent)"
	if report.Summary() != want {
		t.Errorf("summary = %q, want %q", report.Summary(), want)
	}
}

func TestCheck_ErrorHandling(t *testing.T) {
	var nilCtx context.Context
	if _, err := secretscan.Check(nilCtx, secretscan.Options{}); err == nil {
		t.Error("expected error on nil context")
	}
	ctx := t.Context()
	if _, err := secretscan.Check(ctx, secretscan.Options{}); err == nil {
		t.Error("expected error on empty options")
	}
	runnerErr := fmt.Errorf("runner failed")
	mockRunner := func(ctx context.Context, dir, name string, args ...string) (string, error) {
		return "stderr output", runnerErr
	}
	_, err := secretscan.Check(ctx, secretscan.Options{
		Dir: t.TempDir(),
		Run: mockRunner,
	})
	if err == nil {
		t.Error("expected error when runner fails")
	}
}

func testForeignRemoteExcluded(t *testing.T, dir string) {
	t.Helper()
	report, err := secretscan.Check(t.Context(), defaultOptions(dir))
	if err != nil {
		t.Fatalf("scan error: %v", err)
	}
	if report.Failed() || len(report.Blocking) != 0 {
		t.Fatalf("expected foreign remote refs to be excluded, got %d blocking findings: %v",
			len(report.Blocking), report.Blocking)
	}
}

// assertSingleBlockingCommit verifies that secretscan.Check fails with exactly one blocking finding at leakHash.
func assertSingleBlockingCommit(t *testing.T, dir, leakHash, scopeLabel string) {
	t.Helper()
	report, err := secretscan.Check(t.Context(), defaultOptions(dir))
	if err != nil {
		t.Fatalf("scan error: %v", err)
	}
	if !report.Failed() || len(report.Blocking) != 1 {
		t.Fatalf("expected 1 blocking finding for secret reachable from %s, got %d", scopeLabel, len(report.Blocking))
	}
	if report.Blocking[0].Commit != leakHash {
		t.Errorf("commit = %q, want %q", report.Blocking[0].Commit, leakHash)
	}
}

// testRefIncluded proves that moving a leak commit from delRef to addRef keeps the commit in scan scope.
func testRefIncluded(t *testing.T, dir, addRef, delRef, leakHash, scopeLabel string) {
	t.Helper()
	secrets.UpdateRef(t, dir, addRef, leakHash)
	secrets.DeleteRef(t, dir, delRef)
	assertSingleBlockingCommit(t, dir, leakHash, scopeLabel)
}

// TestSecretScan_RefScoping_3D proves that Check excludes foreign remote refs while scanning origin, local, tag, and detached HEAD refs.
func TestSecretScan_RefScoping_3D(t *testing.T) {
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("gitleaks not installed on PATH")
	}
	dir, leakHash := secrets.BuildForeignRemoteLeakRepo(t)

	t.Run("foreign remote refs excluded", func(t *testing.T) {
		testForeignRemoteExcluded(t, dir)
	})
	t.Run("origin remote ref included", func(t *testing.T) {
		testRefIncluded(t, dir, "refs/remotes/origin/feature", "refs/remotes/upstream/leak", leakHash, "refs/remotes/origin/feature")
	})
	t.Run("local branch included", func(t *testing.T) {
		testRefIncluded(t, dir, "refs/heads/feature", "refs/remotes/origin/feature", leakHash, "local branch")
	})
	t.Run("tag included", func(t *testing.T) {
		testRefIncluded(t, dir, "refs/tags/v1.0.0", "refs/heads/feature", leakHash, "tag")
	})
	t.Run("detached HEAD included", func(t *testing.T) {
		runGitInTest(t, dir, "checkout", "--quiet", "--detach", leakHash)
		secrets.DeleteRef(t, dir, "refs/tags/v1.0.0")
		assertSingleBlockingCommit(t, dir, leakHash, "detached HEAD")
	})
}

// stubReportRunner exercises Git's real log and adds only a witnessed control to a fixture report.
func stubReportRunner(reportJSON string, exitErr error) secretscan.Runner {
	return func(ctx context.Context, dir, _ string, args ...string) (string, error) {
		report := reportJSON
		if strings.HasPrefix(report, "[") && strings.HasSuffix(report, "]") {
			commit, err := stubControl(ctx, dir, args)
			if err != nil {
				return "", err
			}
			return writeStubReport(report, commit, args, exitErr)
		}
		return writeStubReport(report, "", args, exitErr)
	}
}

// writeStubReport preserves malformed inputs for the report parser tests.
func writeStubReport(report, commit string, args []string, exitErr error) (string, error) {
	if strings.HasPrefix(report, "[") && strings.HasSuffix(report, "]") {
		control := fmt.Sprintf(`{"File":%q,"RuleID":"generic-api-key","Commit":%q,"StartLine":1}`, rules.CanaryFile, commit)
		if report == "[]" {
			report = "[" + control + "]"
		} else {
			report = "[" + control + "," + report[1:]
		}
	}
	for i, a := range args {
		if a == "--report-path" && i+1 < len(args) {
			if err := os.WriteFile(args[i+1], []byte(report), 0o600); err != nil {
				return "", err
			}
			return "", exitErr
		}
	}
	return "", fmt.Errorf("report argument missing")
}

// stubControl checks that the synthetic input actually reached this scanner.
func stubControl(ctx context.Context, dir string, args []string) (string, error) {
	for _, arg := range args {
		if flags, ok := strings.CutPrefix(arg, "--log-opts="); ok {
			words := strings.Fields(flags)
			log, err := util.RunGit(ctx, dir, append([]string{"log", "-p", "-U0"}, words...)...)
			if err != nil {
				return "", fmt.Errorf("git log failed: %w", err)
			}
			if len(words) < 2 || !strings.Contains(log, strings.TrimSpace(rules.CanaryLine())) {
				return "", fmt.Errorf("canary absent from git log")
			}
			return words[len(words)-2], nil
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, rules.CanaryFile))
	if err != nil {
		return "", fmt.Errorf("missing file control: %w", err)
	}
	if string(data) != rules.CanaryLine() {
		return "", fmt.Errorf("wrong file control")
	}
	return "", nil
}

func TestCheck_Baseline_3D(t *testing.T) {
	t.Run("new finding not in baseline fails", testBaselineNewFindingFails)
	t.Run("baselined finding passes and counts in summary", testBaselineMatchedFindingPasses)
	t.Run("stale baseline entry reports stale without failing", testBaselineStaleEntryPasses)
}

// testBaselineNewFindingFails checks that a stale allowance cannot excuse a new fingerprint.
func testBaselineNewFindingFails(t *testing.T) {
	dir := secrets.BuildCleanRepo(t)
	base := &baseline.Baseline{
		Version: 1,
		Infractions: []baseline.Infraction{
			{RuleID: "HISS-12", FilePath: "creds.py", LineNumber: 1, Message: "generic-api-key", Fingerprint: "synth-fp-old"},
		},
	}
	if err := baseline.SaveBaseline(filepath.Join(dir, secretscan.BaselineFile), base); err != nil {
		t.Fatal(err)
	}
	reportJSON := `[{"RuleID":"generic-api-key","File":"creds.py","StartLine":2,"Commit":"aaaa","Fingerprint":"synth-fp-new"}]`
	report, err := secretscan.Check(t.Context(), secretscan.Options{
		Dir: dir,
		Run: stubReportRunner(reportJSON, secrets.ScannerExit(1)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Failed() || len(report.Blocking) != 1 || len(report.StaleBaseline) != 1 {
		t.Fatalf("report = %+v; want 1 blocking, 1 stale", report)
	}
}

// testBaselineMatchedFindingPasses checks that a matched finding passes and counts toward the baselined total.
func testBaselineMatchedFindingPasses(t *testing.T) {
	dir := secrets.BuildCleanRepo(t)
	base := &baseline.Baseline{
		Version: 1,
		Infractions: []baseline.Infraction{
			{RuleID: "HISS-12", FilePath: "creds.py", LineNumber: 1, Message: "generic-api-key", Fingerprint: "synth-fp-1"},
		},
	}
	if err := baseline.SaveBaseline(filepath.Join(dir, secretscan.BaselineFile), base); err != nil {
		t.Fatal(err)
	}
	reportJSON := `[{"RuleID":"generic-api-key","File":"creds.py","StartLine":1,"Commit":"aaaa","Fingerprint":"synth-fp-1"}]`
	report, err := secretscan.Check(t.Context(), secretscan.Options{
		Dir: dir,
		Run: stubReportRunner(reportJSON, secrets.ScannerExit(1)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Failed() || len(report.Baselined) != 1 || len(report.Allowed) != 1 {
		t.Fatalf("report = %+v; want pass with 1 baselined finding", report)
	}
	if got := report.Summary(); got != "zero blocking secret findings (1 baselined)" {
		t.Fatalf("summary = %q, want 'zero blocking secret findings (1 baselined)'", got)
	}
}

// testBaselineStaleEntryPasses checks that an unused allowance is reported without failing the scan.
func testBaselineStaleEntryPasses(t *testing.T) {
	dir := secrets.BuildCleanRepo(t)
	base := &baseline.Baseline{
		Version: 1,
		Infractions: []baseline.Infraction{
			{RuleID: "HISS-12", FilePath: "creds.py", LineNumber: 1, Message: "generic-api-key", Fingerprint: "synth-fp-stale"},
		},
	}
	if err := baseline.SaveBaseline(filepath.Join(dir, secretscan.BaselineFile), base); err != nil {
		t.Fatal(err)
	}
	report, err := secretscan.Check(t.Context(), secretscan.Options{
		Dir: dir,
		Run: stubReportRunner("[]", nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Failed() || len(report.StaleBaseline) != 1 {
		t.Fatalf("report = %+v; want pass with 1 stale baseline entry", report)
	}
	if got := report.Summary(); got != "zero secret findings in history; 1 stale baselined entry(ies)" {
		t.Fatalf("summary = %q, want stale baselined count", got)
	}
}

// TestRecordBaseline_3D checks the reason requirement for increases, preservation of other rules and omission of secret text.
func TestRecordBaseline_3D(t *testing.T) {
	dir := secrets.BuildCleanRepo(t)
	initial := &baseline.Baseline{
		Version: 1,
		Infractions: []baseline.Infraction{
			{RuleID: "HISS-04", FilePath: "main.go", LineNumber: 10, Message: "complexity", Fingerprint: "main.go:HISS-04:fn:f#1"},
		},
	}
	baselinePath := filepath.Join(dir, secretscan.BaselineFile)
	if err := baseline.SaveBaseline(baselinePath, initial); err != nil {
		t.Fatal(err)
	}
	oneFinding := `[{"RuleID":"generic-api-key","File":"creds.py","StartLine":4,"Commit":"aaaa","Secret":"SYNTH-DO-NOT-WRITE","Match":"KEY=SYNTH-DO-NOT-WRITE","Fingerprint":"synth-fp-1"}]`
	if _, err := secretscan.RecordBaseline(t.Context(), secretscan.RecordOptions{
		Options: secretscan.Options{Dir: dir, Run: stubReportRunner(oneFinding, secrets.ScannerExit(1))},
	}); err == nil {
		t.Fatal("expected count increase without --reason to be refused")
	}
	res, err := secretscan.RecordBaseline(t.Context(), secretscan.RecordOptions{
		Options: secretscan.Options{Dir: dir, Run: stubReportRunner(oneFinding, secrets.ScannerExit(1))},
		Reason:  "adoption baseline",
	})
	if err != nil {
		t.Fatalf("RecordBaseline with reason failed: %v", err)
	}
	if res.Recorded != 1 || res.Next.Count() != 2 {
		t.Fatalf("recorded = %d, total = %d; want 1 and 2", res.Recorded, res.Next.Count())
	}
	raw, err := os.ReadFile(baselinePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "SYNTH-DO-NOT-WRITE") {
		t.Fatalf("secret text leaked into baseline file:\n%s", string(raw))
	}
	twoFindings := `[{"RuleID":"generic-api-key","File":"creds.py","StartLine":4,"Commit":"aaaa","Fingerprint":"synth-fp-1"},{"RuleID":"aws-access-token","File":"b.py","StartLine":8,"Commit":"bbbb","Fingerprint":"synth-fp-2"}]`
	if _, err := secretscan.RecordBaseline(t.Context(), secretscan.RecordOptions{
		Options: secretscan.Options{Dir: dir, Run: stubReportRunner(twoFindings, secrets.ScannerExit(1))},
	}); err == nil {
		t.Fatal("expected second record with more findings and no reason to be refused")
	}
}

// Order engine-hiss-unenforced-checks-20261027: secretscan owns HISS-12 baseline entries.
// Recording with zero findings removes stale HISS-12 entries, and recording with findings
// writes the current set only, while preserving entries of other rules (HISS-04).
func TestRecordBaseline_StaleHISS12RemovedAndCurrentWritten(t *testing.T) {
	t.Run("zero findings removes stale", testRecordBaselineZeroFindingsRemovesStale)
	t.Run("findings writes current set only", testRecordBaselineFindingsWritesCurrentOnly)
}

// seedReachableStaleBaseline records a stale allowance for a commit in the scan alongside HISS-04 debt.
func seedReachableStaleBaseline(t *testing.T) (string, string) {
	t.Helper()
	dir := secrets.BuildCleanRepo(t)
	stale := runGitInTest(t, dir, "rev-parse", "HEAD") + ":README.md:generic-api-key:2"
	initial := &baseline.Baseline{
		Version:          1,
		Repository:       "acme/widgets",
		TotalInfractions: 2,
		Infractions: []baseline.Infraction{
			{RuleID: "HISS-04", FilePath: "main.go", LineNumber: 10, Message: "complexity", Fingerprint: "main.go:HISS-04:fn:f#1"},
			{RuleID: secretscan.BaselineRuleID, FilePath: "README.md", LineNumber: 2, Message: "generic-api-key", Fingerprint: stale},
		},
	}
	baselinePath := filepath.Join(dir, secretscan.BaselineFile)
	if err := baseline.SaveBaseline(baselinePath, initial); err != nil {
		t.Fatal(err)
	}

	return dir, stale
}

// testRecordBaselineZeroFindingsRemovesStale proves a re-record with no findings drops the stale secret entry and keeps unrelated rules.
func testRecordBaselineZeroFindingsRemovesStale(t *testing.T) {
	dir, _ := seedReachableStaleBaseline(t)
	res, err := secretscan.RecordBaseline(t.Context(), secretscan.RecordOptions{
		Options: secretscan.Options{Dir: dir, Run: stubReportRunner("[]", nil)},
	})
	if err != nil {
		t.Fatalf("RecordBaseline with zero findings failed: %v", err)
	}
	if res.Recorded != 0 || res.Next.Count() != 1 {
		t.Fatalf("expected recorded 0 and total 1 (HISS-04 kept), got recorded %d total %d", res.Recorded, res.Next.Count())
	}
	if len(res.Next.Infractions) != 1 || res.Next.Infractions[0].RuleID != "HISS-04" {
		t.Fatalf("expected only HISS-04 entry, got: %+v", res.Next.Infractions)
	}
}

// testRecordBaselineFindingsWritesCurrentOnly proves a re-record keeps only the findings the current scan reports.
func testRecordBaselineFindingsWritesCurrentOnly(t *testing.T) {
	dir, stale := seedReachableStaleBaseline(t)
	currentFinding := `[{"RuleID":"generic-api-key","File":"creds.py","StartLine":4,"Commit":"aaaa","Fingerprint":"synth-fp-current"}]`
	res, err := secretscan.RecordBaseline(t.Context(), secretscan.RecordOptions{
		Options: secretscan.Options{Dir: dir, Run: func(ctx context.Context, dir, name string, args ...string) (string, error) {
			if args[0] == "dir" {
				return stubReportRunner("[]", nil)(ctx, dir, name, args...)
			}
			return stubReportRunner(currentFinding, secrets.ScannerExit(1))(ctx, dir, name, args...)
		}},
		Reason: "record current secret finding",
	})
	if err != nil {
		t.Fatalf("RecordBaseline with current finding failed: %v", err)
	}
	if res.Recorded != 1 || res.Next.Count() != 2 {
		t.Fatalf("expected recorded 1 and total 2, got recorded %d total %d", res.Recorded, res.Next.Count())
	}
	for _, inf := range res.Next.Infractions {
		if inf.Fingerprint == stale {
			t.Fatalf("stale HISS-12 entry should not be present: %+v", res.Next.Infractions)
		}
	}
}

func TestResolveScanner_PlainBinary_3D(t *testing.T) {
	t.Run("returns lookpath for plain binary", func(t *testing.T) {
		dir := t.TempDir()
		plain := testsupport.BuildFakeGitleaks(t, dir)
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

		got, err := secretscan.ResolveScanner(t.Context())
		if err != nil {
			t.Fatalf("ResolveScanner failed: %v", err)
		}
		if got != plain {
			t.Fatalf("ResolveScanner = %q, want %q", got, plain)
		}
	})
	t.Run("fails when gitleaks missing on PATH", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		if _, err := secretscan.ResolveScanner(t.Context()); err == nil {
			t.Fatal("expected error when gitleaks is not on PATH")
		}
	})
	t.Run("fails on nil context", func(t *testing.T) {
		var nilCtx context.Context
		if _, err := secretscan.ResolveScanner(nilCtx); err == nil {
			t.Fatal("expected error on nil context")
		}
	})
}

func TestResolveScanner_MiseShim_Success(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires privileges on windows")
	}
	normalHome := t.TempDir()
	realDir := t.TempDir()
	realGitleaks := testsupport.BuildFakeGitleaks(t, realDir)
	shimDir := t.TempDir()
	miseBin := testsupport.BuildFakeMise(t, shimDir, normalHome, realGitleaks)
	if err := os.Symlink(miseBin, filepath.Join(shimDir, "gitleaks")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", normalHome)
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	got, err := secretscan.ResolveScanner(t.Context())
	if err != nil {
		t.Fatalf("ResolveScanner failed: %v", err)
	}
	if got != realGitleaks {
		t.Fatalf("ResolveScanner = %q, want %q", got, realGitleaks)
	}
}

type miseFailureCase struct {
	name       string
	miseSource string
	setup      func(t *testing.T, dir, miseBin string)
	want       string
}

// printSiblingFakeMise makes the fake mise print <its own directory>/other/gitleaks, which setup
// prepares per case; each case names the detail only its own validation branch reports.
const printSiblingFakeMise = "package main\nimport (\"fmt\"; \"os\"; \"path/filepath\")\nfunc main() { fmt.Println(filepath.Join(filepath.Dir(os.Args[0]), \"other\", \"gitleaks\")) }\n"

var miseFailureCases = []miseFailureCase{
	{
		name:       "non-zero exit",
		miseSource: "package main\nimport (\"fmt\"; \"os\")\nfunc main() { fmt.Fprintln(os.Stderr, \"failed\"); os.Exit(1) }\n",
		want:       "exit status 1",
	},
	{
		name:       "two lines",
		miseSource: "package main\nimport \"fmt\"\nfunc main() { fmt.Println(\"/path/to/gitleaks\\nextra line\") }\n",
		want:       "expected exactly one line, got 2 lines",
	},
	{
		name:       "relative path",
		miseSource: "package main\nimport \"fmt\"\nfunc main() { fmt.Println(\"bin/gitleaks\") }\n",
		want:       "is not absolute",
	},
	{
		name:       "base not gitleaks",
		miseSource: "package main\nimport \"fmt\"\nfunc main() { fmt.Println(\"/usr/bin/python\") }\n",
		want:       "base name is \"python\"",
	},
	{
		name:       "missing file",
		miseSource: "package main\nimport \"fmt\"\nfunc main() { fmt.Println(\"/tmp/nonexistent-praetor-test/gitleaks\") }\n",
		want:       "no such file or directory",
	},
	{
		name:       "directory, not a regular file",
		miseSource: printSiblingFakeMise,
		setup: func(t *testing.T, dir, _ string) {
			mkdirAll(t, filepath.Join(dir, "other", "gitleaks"))
		},
		want: "is not a regular file",
	},
	{
		name:       "not executable",
		miseSource: printSiblingFakeMise,
		setup: func(t *testing.T, dir, _ string) {
			mkdirAll(t, filepath.Join(dir, "other"))
			if err := os.WriteFile(filepath.Join(dir, "other", "gitleaks"), []byte("data"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		want: "is not executable",
	},
	{
		name:       "another mise shim",
		miseSource: printSiblingFakeMise,
		setup: func(t *testing.T, dir, miseBin string) {
			mkdirAll(t, filepath.Join(dir, "other"))
			if err := os.Symlink(miseBin, filepath.Join(dir, "other", "gitleaks")); err != nil {
				t.Fatal(err)
			}
		},
		want: "is also a mise shim",
	},
}

func TestResolveScanner_MiseShim_Failures(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires privileges on windows")
	}
	for _, tc := range miseFailureCases {
		t.Run(tc.name, func(t *testing.T) {
			verifyMiseShimFailure(t, tc.miseSource, tc.setup, tc.want)
		})
	}
}

func mkdirAll(t *testing.T, dir string) {
	t.Helper()
	if err := util.MkdirSecure(dir, util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
}

func verifyMiseShimFailure(t *testing.T, miseSource string, setup func(t *testing.T, dir, miseBin string), want string) {
	t.Helper()
	dir := t.TempDir()
	miseBin := testsupport.BuildExecutable(t, dir, "mise", miseSource)
	shim := filepath.Join(dir, "gitleaks")
	if err := os.Symlink(miseBin, shim); err != nil {
		t.Fatal(err)
	}
	if setup != nil {
		setup(t, dir, miseBin)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	_, err := secretscan.ResolveScanner(t.Context())
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), "is a mise shim; resolving its executable with \"mise which gitleaks\" failed") || !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %q, want the mise shim failure naming %q", err.Error(), want)
	}
}

// TestResolveScanner_PlantedMiseUntrustedProof verifies scanner resolution under an isolated home.
func TestResolveScanner_PlantedMiseUntrustedProof(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires privileges on windows")
	}
	normalHome := t.TempDir()
	isolatedHome := t.TempDir()
	realDir := t.TempDir()
	realGitleaks := secrets.BuildHistoryScanner(t, realDir, "[]")
	shimDir := t.TempDir()
	miseBin := testsupport.BuildFakeMise(t, shimDir, normalHome, realGitleaks)
	if err := os.Symlink(miseBin, filepath.Join(shimDir, "gitleaks")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", normalHome)
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	cleanRepo := secrets.BuildCleanRepo(t)
	isolatedCtx, err := util.WithCommandEnvironment(t.Context(), []string{
		"HOME=" + isolatedHome,
		"PATH=/usr/bin:/bin",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Old behaviour (Scanner unset): gitleaks shim fails under isolated HOME
	oldOpts := secretscan.Options{
		Dir: cleanRepo,
		Run: util.RunCommand,
	}
	_, oldErr := secretscan.Check(isolatedCtx, oldOpts)
	if oldErr == nil {
		t.Fatal("expected old behaviour to fail with untrusted config error")
	}
	if !strings.Contains(oldErr.Error(), "are not trusted") {
		t.Fatalf("oldErr = %q, want untrusted error", oldErr.Error())
	}

	// 2. Fixed behaviour: ResolveScanner resolves to real binary bypassing shim
	resolved, err := secretscan.ResolveScanner(isolatedCtx)
	if err != nil {
		t.Fatalf("ResolveScanner failed: %v", err)
	}
	if resolved != realGitleaks {
		t.Fatalf("resolved = %q, want real binary %q", resolved, realGitleaks)
	}
	newOpts := secretscan.Options{
		Dir:     cleanRepo,
		Scanner: []string{resolved},
		Run:     util.RunCommand,
	}
	report, err := secretscan.Check(isolatedCtx, newOpts)
	if err != nil {
		t.Fatalf("Check with resolved scanner failed: %v", err)
	}
	if report.Failed() || len(report.Blocking) != 0 {
		t.Fatalf("expected 0 blocking findings, got: %s", report.Summary())
	}
}

// TestUnexcusedSecretInfractions compares unexcused findings with recorded debt.
func TestUnexcusedSecretInfractions(t *testing.T) {
	dir := secrets.BuildCleanRepo(t)
	writeManifest(t, dir, []config.Exception{
		{
			Rule:        config.ExceptionRuleSecrets,
			Path:        "excused.py",
			Tool:        "generic-api-key",
			Fingerprint: "fp-excused",
			Category:    "A",
			Expires:     "2026-12-31",
			Reason:      "test fixture exception",
		},
	})
	reportJSON := `[
		{"RuleID":"generic-api-key","File":"blocking.py","StartLine":10,"Fingerprint":"fp-blocking"},
		{"RuleID":"generic-api-key","File":"excused.py","StartLine":20,"Fingerprint":"fp-excused"}
	]`
	fakeGitleaks := secrets.BuildHistoryScanner(t, dir, reportJSON)
	opts := secretscan.Options{
		Dir:     dir,
		Scanner: []string{fakeGitleaks},
		Run:     util.RunCommand,
		Now:     func() time.Time { return testDay },
	}

	got, err := secretscan.UnexcusedSecretInfractions(t.Context(), opts)
	if err != nil {
		t.Fatalf("UnexcusedSecretInfractions failed: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 unexcused infraction, got %d: %+v", len(got), got)
	}
	want := baseline.Infraction{
		RuleID:      secretscan.BaselineRuleID,
		FilePath:    "blocking.py",
		LineNumber:  10,
		Message:     "generic-api-key",
		Fingerprint: "fp-blocking",
	}
	if got[0] != want {
		t.Fatalf("got infraction %+v, want %+v", got[0], want)
	}

	recRes, err := secretscan.RecordBaseline(t.Context(), secretscan.RecordOptions{
		Options: opts,
		Reason:  "adoption baseline",
	})
	if err != nil {
		t.Fatalf("RecordBaseline failed: %v", err)
	}
	if recRes.Recorded != len(got) || recRes.Next.Count() != len(got) {
		t.Fatalf("RecordBaseline recorded %d total %d, want %d", recRes.Recorded, recRes.Next.Count(), len(got))
	}
	if len(recRes.Next.Infractions) != 1 || recRes.Next.Infractions[0] != want {
		t.Fatalf("RecordBaseline wrote %+v, want %+v", recRes.Next.Infractions, got)
	}
}

func TestResolveScanner_MiseShim_InferredHome(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires privileges on windows")
	}
	realHome := t.TempDir()
	isolatedHome := t.TempDir()
	realDir := t.TempDir()
	realGitleaks := testsupport.BuildFakeGitleaks(t, realDir)
	shimDir := filepath.Join(realHome, ".local", "bin")
	mkdirAll(t, shimDir)
	miseDataDir := filepath.Join(realHome, ".local", "share", "mise")
	mkdirAll(t, miseDataDir)

	miseSource := fmt.Sprintf(`package main
import (
	"fmt"
	"os"
)
func main() {
	if len(os.Args) >= 3 && os.Args[1] == "which" && os.Args[2] == "gitleaks" {
		if os.Getenv("HOME") != %q {
			fmt.Fprintln(os.Stderr, "mise ERROR gitleaks is not a mise bin")
			os.Exit(1)
		}
		fmt.Println(%q)
		return
	}
	os.Exit(2)
}
`, realHome, realGitleaks)
	miseBin := testsupport.BuildExecutable(t, shimDir, "mise", miseSource)
	if err := os.Symlink(miseBin, filepath.Join(shimDir, "gitleaks")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", isolatedHome)
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	got, err := secretscan.ResolveScanner(t.Context())
	if err != nil {
		t.Fatalf("ResolveScanner failed: %v", err)
	}
	if got != realGitleaks {
		t.Fatalf("ResolveScanner = %q, want %q", got, realGitleaks)
	}
}

// TestResolveScanner_MiseShim_AmbientHomeWins: when mise answers under the ambient environment,
// the home inferred from the shim's location is never applied (it is a retry for a moved HOME).
func TestResolveScanner_MiseShim_AmbientHomeWins(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires privileges on windows")
	}
	shimHome := t.TempDir()
	ambientHome := t.TempDir()
	ambientGitleaks := testsupport.BuildFakeGitleaks(t, t.TempDir())
	inferredGitleaks := testsupport.BuildFakeGitleaks(t, t.TempDir())
	shimDir := filepath.Join(shimHome, ".local", "bin")
	mkdirAll(t, shimDir)
	mkdirAll(t, filepath.Join(shimHome, ".local", "share", "mise"))

	miseSource := fmt.Sprintf(`package main
import (
	"fmt"
	"os"
)
func main() {
	if len(os.Args) >= 3 && os.Args[1] == "which" && os.Args[2] == "gitleaks" {
		if os.Getenv("HOME") == %q {
			fmt.Println(%q)
			return
		}
		fmt.Println(%q)
		return
	}
	os.Exit(2)
}
`, ambientHome, ambientGitleaks, inferredGitleaks)
	miseBin := testsupport.BuildExecutable(t, shimDir, "mise", miseSource)
	if err := os.Symlink(miseBin, filepath.Join(shimDir, "gitleaks")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", ambientHome)
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	got, err := secretscan.ResolveScanner(t.Context())
	if err != nil {
		t.Fatalf("ResolveScanner failed: %v", err)
	}
	if got != ambientGitleaks {
		t.Fatalf("ResolveScanner = %q, want the ambient answer %q (not the inferred-home answer %q)", got, ambientGitleaks, inferredGitleaks)
	}
}

// runGitInTest runs a git command in dir via util.RunGit and fails the test if it exits non-zero.
func runGitInTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := util.RunGit(t.Context(), dir, args...)
	if err != nil {
		t.Fatalf("git %v failed: %v: %s", args, err, out)
	}
	return strings.TrimSpace(out)
}

// testDetachedHeadMergeCommitFound proves that Check detects a merge-commit secret reachable only from detached HEAD.
func testDetachedHeadMergeCommitFound(t *testing.T) {
	dir, mergeHash := secrets.BuildMergeLeakRepo(t)
	initHash := runGitInTest(t, dir, "rev-list", "--max-parents=0", "HEAD")
	runGitInTest(t, dir, "checkout", "--quiet", "--detach", "HEAD")
	secrets.UpdateRef(t, dir, "refs/heads/main", initHash)
	secrets.DeleteRef(t, dir, "refs/heads/side")
	testPlantedWithoutHeadMissesDetachedCommit(t, dir)
	checkPlantedMergeWithM(t, dir, mergeHash)
}

// testSecondRemoteRefExcluded proves that secrets reachable only from a non-origin remote ref (refs/remotes/other/x) are excluded.
func testSecondRemoteRefExcluded(t *testing.T) {
	dir, leakHash := secrets.BuildForeignRemoteLeakRepo(t)
	mainHash := runGitInTest(t, dir, "rev-parse", "refs/heads/main")
	secrets.UpdateRef(t, dir, "refs/remotes/origin/main", mainHash)
	secrets.UpdateRef(t, dir, "refs/remotes/other/x", leakHash)
	secrets.DeleteRef(t, dir, "refs/remotes/upstream/leak")
	testForeignRemoteExcluded(t, dir)
}

// testDetachedHeadFoundWhileSecondRemoteExcluded proves that Check flags a detached HEAD leak while ignoring a non-origin remote leak.
func testDetachedHeadFoundWhileSecondRemoteExcluded(t *testing.T) {
	dir, otherLeak := secrets.BuildForeignRemoteLeakRepo(t)
	secrets.UpdateRef(t, dir, "refs/remotes/other/x", otherLeak)
	secrets.DeleteRef(t, dir, "refs/remotes/upstream/leak")
	runGitInTest(t, dir, "checkout", "--quiet", "--detach", "main")
	planted := fmt.Sprintf("api_key = %q\n", secrets.PlantedSecret())
	if err := os.WriteFile(filepath.Join(dir, "head_secret.py"), []byte(planted), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitInTest(t, dir, "add", "head_secret.py")
	runGitInTest(t, dir, "commit", "--quiet", "-m", "detached HEAD leak")
	headLeak := runGitInTest(t, dir, "rev-parse", "HEAD")
	assertSingleBlockingCommit(t, dir, headLeak, "detached HEAD beside refs/remotes/other/x")
}

// testDetachedHeadBaselineBehaviour checks that switching back to main cannot erase detached debt.
func testDetachedHeadBaselineBehaviour(t *testing.T) {
	dir, leakHash := secrets.BuildDetachedHeadLeakRepo(t)
	opts := defaultOptions(dir)
	res, err := secretscan.RecordBaseline(t.Context(), secretscan.RecordOptions{
		Options: opts,
		Reason:  "detached HEAD adoption baseline",
	})
	if err != nil {
		t.Fatalf("RecordBaseline failed: %v", err)
	}
	if res.Recorded != 1 {
		t.Fatalf("Recorded = %d, want 1", res.Recorded)
	}
	runGitInTest(t, dir, "checkout", "--quiet", "main")
	// The object still exists, but no scanned ref reaches it.
	runGitInTest(t, dir, "cat-file", "-e", leakHash)
	_, err = secretscan.RecordBaseline(t.Context(), secretscan.RecordOptions{Options: opts})
	if err == nil || !strings.Contains(err.Error(), leakHash) {
		t.Errorf("re-record from main: got %v, want refusal naming %s", err, leakHash)
	}
	runGitInTest(t, dir, "checkout", "--quiet", "--detach", leakHash)
	report, err := secretscan.Check(t.Context(), opts)
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if report.Failed() || len(report.Baselined) != 1 {
		t.Fatalf("report = %+v, want pass with 1 baselined finding", report)
	}
}

const preHeadLogOpts = "--full-history --branches --tags --remotes=origin -m"

// testPlantedWithoutHeadMissesDetachedCommit proves that omitting HEAD from --log-opts misses a detached HEAD commit.
func testPlantedWithoutHeadMissesDetachedCommit(t *testing.T, dir string) {
	t.Helper()
	assertLogOptsMissesFinding(t, dir, preHeadLogOpts, "log-opts without HEAD")
}

// TestSecretScan_DetachedHeadAndRemoteRefs_3D covers detached and unborn HEAD, foreign refs and baseline re-records.
func TestSecretScan_DetachedHeadAndRemoteRefs_3D(t *testing.T) {
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("gitleaks not installed on PATH")
	}
	t.Run("detached HEAD commit found and red without HEAD", func(t *testing.T) {
		dir, leakHash := secrets.BuildDetachedHeadLeakRepo(t)
		testPlantedWithoutHeadMissesDetachedCommit(t, dir)
		assertSingleBlockingCommit(t, dir, leakHash, "detached HEAD")
	})
	t.Run("detached HEAD merge commit found", testDetachedHeadMergeCommitFound)
	t.Run("second remote ref refs/remotes/other/x not found", testSecondRemoteRefExcluded)
	t.Run("detached HEAD found while second remote ref excluded", testDetachedHeadFoundWhileSecondRemoteExcluded)
	t.Run("unborn orphan HEAD keeps branch scan working", func(t *testing.T) {
		dir, leakHash := secrets.BuildOrdinaryLeakRepo(t)
		runGitInTest(t, dir, "symbolic-ref", "HEAD", "refs/heads/unborn")
		assertSingleBlockingCommit(t, dir, leakHash, "refs/heads/main with unborn HEAD")
	})
	t.Run("worktree file named HEAD does not block detached HEAD scan", func(t *testing.T) {
		dir, leakHash := secrets.BuildDetachedHeadLeakRepo(t)
		if err := os.WriteFile(filepath.Join(dir, "HEAD"), []byte("note\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		assertSingleBlockingCommit(t, dir, leakHash, "detached HEAD with file named HEAD")
	})
	t.Run("re-record from main protects detached HEAD allowance", testDetachedHeadBaselineBehaviour)
}
