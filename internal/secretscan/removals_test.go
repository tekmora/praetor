// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package secretscan_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/secretscan"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/tools/secrets"
	"github.com/cordanaLLM/praetor/tools/secrets/rules"
)

// seedAllowances writes one HISS-12 baseline entry per fingerprint in input order.
func seedAllowances(t *testing.T, dir string, fingerprints ...string) {
	t.Helper()
	base := &baseline.Baseline{Version: 1}
	for i, fp := range fingerprints {
		base.Infractions = append(base.Infractions, baseline.Infraction{
			RuleID: secretscan.BaselineRuleID, FilePath: "creds.py", LineNumber: i + 1, Message: "generic-api-key", Fingerprint: fp,
		})
	}
	if err := baseline.SaveBaseline(filepath.Join(dir, secretscan.BaselineFile), base); err != nil {
		t.Fatal(err)
	}
}

// assertRecordRefused checks the refusal message and verifies that the baseline bytes are unchanged.
func assertRecordRefused(t *testing.T, opts secretscan.RecordOptions, want ...string) {
	t.Helper()
	path := filepath.Join(opts.Dir, secretscan.BaselineFile)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	res, err := secretscan.RecordBaseline(t.Context(), opts)
	if err == nil || res != nil {
		t.Fatalf("expected refusal, got %+v, %v", res, err)
	}
	for _, part := range want {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("error %q lacks %q", err, part)
		}
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil || !bytes.Equal(before, after) {
		t.Fatalf("baseline changed on refusal: %v", readErr)
	}
}

// TestRecordBaseline_Guards protects existing allowances against scan errors, unreadable baselines and foreign-only refs.
func TestRecordBaseline_Guards(t *testing.T) {
	t.Run("scan error", func(t *testing.T) {
		dir, _ := seedReachableStaleBaseline(t)
		opts := defaultOptions(dir)
		opts.Run = stubReportRunner("[]", errors.New("scanner interrupted"))
		assertRecordRefused(t, secretscan.RecordOptions{Options: opts}, "scanner interrupted")
	})
	t.Run("unreadable baseline", func(t *testing.T) {
		dir := secrets.BuildCleanRepo(t)
		if err := os.WriteFile(filepath.Join(dir, secretscan.BaselineFile), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		opts := defaultOptions(dir)
		opts.Run = func(context.Context, string, string, ...string) (string, error) {
			t.Fatal("scanner invoked after baseline load failed")
			return "", nil
		}
		assertRecordRefused(t, secretscan.RecordOptions{Options: opts}, "load baseline")
	})
	t.Run("foreign ref only", func(t *testing.T) {
		dir, commit := secrets.BuildForeignRemoteLeakRepo(t)
		fp := commit + ":creds.py:generic-api-key:1"
		seedAllowances(t, dir, fp)
		opts := defaultOptions(dir)
		opts.Run = blobRuleStub
		assertRecordRefused(t, secretscan.RecordOptions{Options: opts}, fp, "still matches")
	})
}

// TestRecordBaseline_IncompleteHistory checks that missing blobs and scanner diagnostics prevent a clean verdict.
func TestRecordBaseline_IncompleteHistory(t *testing.T) {
	for _, tc := range []struct {
		name     string
		blobless bool
	}{{"missing middle blob", false}, {"offline blobless clone", true}} {
		t.Run(tc.name, func(t *testing.T) {
			dir, commit := secrets.BuildIncompleteHistory(t, tc.blobless)
			seedAllowances(t, dir, commit+":creds.py:generic-api-key:1")
			opts := defaultOptions(dir)
			opts.Run = stubReportRunner("[]", nil)
			assertScanRefused(t, opts, "git rev-list")
		})
	}
	t.Run("zero exit with stderr", func(t *testing.T) {
		dir, _ := seedReachableStaleBaseline(t)
		secrets.InstallPartialScanner(t)
		assertScanRefused(t, defaultOptions(dir), "stderr is not empty")
	})
}

// assertScanRefused checks that both scanning and recording reject an incomplete result.
func assertScanRefused(t *testing.T, opts secretscan.Options, want string) {
	t.Helper()
	if report, err := secretscan.Check(t.Context(), opts); err == nil || report != nil || !strings.Contains(err.Error(), want) {
		t.Errorf("Check returned report=%t, error=%v, want refusal naming %q", report != nil, err, want)
	}
	assertRecordRefused(t, secretscan.RecordOptions{Options: opts}, want)
}

// TestRecordBaseline_UnverifiableRemedy checks that missing commit IDs require correction before retirement.
func TestRecordBaseline_UnverifiableRemedy(t *testing.T) {
	for _, fp := range []string{"", "opaque"} {
		dir := secrets.BuildCleanRepo(t)
		seedAllowances(t, dir, fp)
		opts := defaultOptions(dir)
		opts.Run = stubReportRunner("[]", nil)
		assertRecordRefused(t, secretscan.RecordOptions{Options: opts}, "without a commit ID", "--prune", "--reason")
	}
}

// TestRecordBaseline_Prune checks that a reasoned prune removes only the selected unreachable allowance.
func TestRecordBaseline_Prune(t *testing.T) {
	dir, commit := secrets.BuildForeignRemoteLeakRepo(t)
	fp := commit + ":creds.py:generic-api-key:1"
	reachable := runGitInTest(t, dir, "rev-parse", "HEAD") + ":old:generic-api-key:1"
	seedAllowances(t, dir, fp, "opaque", "", reachable)
	opts := secretscan.RecordOptions{Options: defaultOptions(dir), Prune: fp, Reason: "  "}
	opts.Run = stubReportRunner("[]", nil)
	assertRecordRefused(t, opts, "--reason")
	opts.Reason = "reviewed squash merge"
	for _, bad := range []string{"unknown", reachable} {
		opts.Prune = bad
		assertRecordRefused(t, opts, "--prune", bad)
	}
	for _, key := range []string{fp, "opaque", "creds.py:3:HISS-12"} {
		opts.Prune = key
		assertRecordRefused(t, opts, "--prune", key)
	}
	secrets.DeleteRef(t, dir, "refs/remotes/upstream/leak")
	opts.Prune = fp
	result, err := secretscan.RecordBaseline(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	got, err := baseline.LoadBaseline(result.Path)
	if err != nil || len(got.Infractions) != 3 || got.Infractions[0].LineNumber != 2 || got.Infractions[2].Fingerprint != reachable {
		t.Fatalf("unrelated allowances changed: %v", err)
	}
}

// TestRecordBaseline_PruneRefusals rejects ambiguous keys, current findings and incomplete history.
func TestRecordBaseline_PruneRefusals(t *testing.T) {
	dir := secrets.BuildCleanRepo(t)
	same := strings.Repeat("a", 40) + ":creds.py:generic-api-key:1"
	seedAllowances(t, dir, same, same, "live")
	opts := secretscan.RecordOptions{Options: defaultOptions(dir), Prune: same, Reason: "reviewed"}
	opts.Run = stubReportRunner(`[{"Fingerprint":"live","File":"creds.py","RuleID":"generic-api-key"}]`, nil)
	assertRecordRefused(t, opts, "ambiguous")
	opts.Prune = "live"
	assertRecordRefused(t, opts, "--prune", "live")
	opts.Dir, _ = secrets.BuildIncompleteHistory(t, false)
	seedAllowances(t, opts.Dir, "opaque")
	opts.Prune = "opaque"
	assertRecordRefused(t, opts, "git rev-list")
}

// TestRecordBaseline_InterruptedWithPartialReport rejects partial findings from an interrupted scanner.
func TestRecordBaseline_InterruptedWithPartialReport(t *testing.T) {
	dir, _ := seedReachableStaleBaseline(t)
	opts := defaultOptions(dir)
	opts.Run = stubReportRunner(`[{"File":"partial.py","Fingerprint":"partial","RuleID":"generic-api-key"}]`, errors.New("scanner interrupted"))
	assertScanRefused(t, opts, "scanner interrupted")
}

// TestRecordBaseline_IncompleteReport rejects empty, null and oversized reports before they can replace the baseline.
func TestRecordBaseline_IncompleteReport(t *testing.T) {
	for name, report := range map[string]string{"empty": "", "null": "null", "truncated by judge": "[" + strings.Repeat("{},", rules.MaxJudgedFindings) + "{}]"} {
		t.Run(name, func(t *testing.T) {
			dir, _ := seedReachableStaleBaseline(t)
			opts := defaultOptions(dir)
			opts.Run = stubReportRunner(report, nil)
			assertScanRefused(t, opts, "gitleaks report")
		})
	}
}

// TestRecordBaseline_CorruptBlob keeps all object names present but breaks git log -p.
func TestRecordBaseline_CorruptBlob(t *testing.T) {
	dir, commit := secrets.BuildMergeLeakRepo(t)
	seedAllowances(t, dir, commit+":creds.py:generic-api-key:1")
	oid := runGitInTest(t, dir, "rev-parse", commit+":creds.py")
	path := filepath.Join(dir, ".git", "objects", oid[:2], oid[2:])
	if err := os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := defaultOptions(dir)
	opts.Run = stubReportRunner("[]", nil)
	assertScanRefused(t, opts, "git log failed")
}

// TestRecordBaseline_RevListLimit plants a reachable ID before overflow. A partial list proves nothing.
func TestRecordBaseline_RevListLimit(t *testing.T) {
	dir, stale := seedReachableStaleBaseline(t)
	commit, _, _ := strings.Cut(stale, ":")
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	testsupport.BuildExecutable(t, bin, "git", fmt.Sprintf(`package main
import ("fmt"; "os"; "os/exec"; "slices"; "strings")
func main(){
	if !slices.Contains(os.Args,"rev-list") || slices.Contains(os.Args,"--objects") {
 c:=exec.Command(%q,os.Args[1:]...);c.Stdin=os.Stdin;c.Stdout=os.Stdout;c.Stderr=os.Stderr
 if c.Run()!=nil{os.Exit(2)};return
 }
	fmt.Println(%q)
	fmt.Print(strings.Repeat("x",%d))
}`, git, commit, util.MaxCommandOutputBytes))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	opts := defaultOptions(dir)
	opts.Run = stubReportRunner("[]", nil)
	assertRecordRefused(t, secretscan.RecordOptions{Options: opts}, "git rev-list", "16 MiB", "exceeds")
}
