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
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/secretscan"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/tools/secrets"
)

// TestHistoryIsolation runs the actual log even when only a scanner stub is available.
func TestHistoryIsolation(t *testing.T) {
	for _, mode := range []string{"stub", "real"} {
		for _, attack := range []string{"color", "attributes", "replace", "detached"} {
			t.Run(mode+"/"+attack, func(t *testing.T) {
				checkIsolation(t, mode, attack)
			})
		}
	}
}

// checkIsolation exercises one interference source and verifies both operations.
func checkIsolation(t *testing.T, mode, attack string) {
	t.Helper()
	dir, commit := secrets.BuildDetachedHeadLeakRepo(t)
	switch attack {
	case "color":
		runGitInTest(t, dir, "config", "color.ui", "always")
	case "attributes":
		if err := os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("*.py binary\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	case "replace":
		runGitInTest(t, dir, "replace", commit, "main")
	}
	opts := defaultOptions(dir)
	if mode == "stub" {
		opts.Run = historyStub(commit)
	} else if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("gitleaks unavailable")
	}
	seedAllowances(t, dir, commit+":creds.py:generic-api-key:1")
	report, err := secretscan.Check(t.Context(), opts)
	if err != nil || len(report.Baselined) != 1 {
		t.Errorf("Check missed detached finding: %v", err)
	}
	result, err := secretscan.RecordBaseline(t.Context(), secretscan.RecordOptions{Options: opts})
	if err != nil || result.Recorded != 1 {
		t.Errorf("record lost detached finding: %v", err)
	}
}

// historyStub recognizes the planted line only in an uncolored patch from the requested walk.
func historyStub(commit string) secretscan.Runner {
	return func(ctx context.Context, dir, _ string, args ...string) (string, error) {
		report := "[]"
		var control string
		for _, arg := range args {
			if flags, ok := strings.CutPrefix(arg, "--log-opts="); ok {
				words := strings.Fields(flags)
				control = words[len(words)-2]
				log, err := util.RunGit(ctx, dir, append([]string{"log", "-p", "-U0"}, strings.Fields(flags)...)...)
				if err != nil {
					return "", err
				}
				if strings.Contains(log, secrets.PlantedSecret()) && strings.Contains(log, "\n+api_key =") && strings.Contains(log, "commit "+commit) {
					report = fmt.Sprintf(`[{"Commit":%q,"File":"creds.py","RuleID":"generic-api-key","StartLine":1,"Fingerprint":%q}]`, commit, commit+":creds.py:generic-api-key:1")
				}
			}
		}
		return writeStubReport(report, control, args, nil)
	}
}

// blindRunner reads the entire log but reports no findings, even for the control.
func blindRunner(ctx context.Context, dir, _ string, args ...string) (string, error) {
	if _, err := stubControl(ctx, dir, args); err != nil {
		return "", err
	}
	for i, a := range args {
		if a == "--report-path" {
			return "", os.WriteFile(args[i+1], []byte("[]"), 0o600)
		}
	}
	return "", fmt.Errorf("report argument missing")
}

// TestBlindHistory rejects a syntactically valid empty report and a silent log death.
func TestBlindHistory(t *testing.T) {
	dir, commit := secrets.BuildOrdinaryLeakRepo(t)
	seedAllowances(t, dir, commit+":creds.py:generic-api-key:1")
	t.Run("canary", func(t *testing.T) {
		opts := defaultOptions(dir)
		opts.Run = blindRunner
		assertScanRefused(t, opts, "canary")
		opts.Dir = secrets.BuildCleanRepo(t)
		if r, err := secretscan.Check(t.Context(), opts); r != nil || err == nil || !strings.Contains(err.Error(), "canary") {
			t.Fatalf("blind scan of clean repository: %v", err)
		}
	})
	t.Run("silent kill", func(t *testing.T) {
		seedAllowances(t, dir, commit+":creds.py:generic-api-key:1")
		if _, err := exec.LookPath("gitleaks"); err != nil {
			t.Skip("gitleaks unavailable")
		}
		git, err := exec.LookPath("git")
		if err != nil {
			t.Fatal(err)
		}
		bin := t.TempDir()
		testsupport.BuildExecutable(t, bin, "git", fmt.Sprintf(`package main
import ("os";"os/exec";"slices")
func main(){
 if slices.Contains(os.Args,"log") {p,_:=os.FindProcess(os.Getpid()); _=p.Kill();os.Exit(2)}
 c:=exec.Command(%q,os.Args[1:]...);c.Stdin=os.Stdin;c.Stdout=os.Stdout;c.Stderr=os.Stderr
 if c.Run()!=nil {os.Exit(c.ProcessState.ExitCode())}
}`, git))
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		assertScanRefused(t, defaultOptions(dir), "canary")
	})
}

// TestHistoryMissingTips distinguishes missing objects from an unborn symbolic HEAD.
func TestHistoryMissingTips(t *testing.T) {
	for _, ref := range []string{"refs/heads/side", "HEAD", "refs/remotes/origin/lost", "refs/tags/lost"} {
		t.Run(ref, func(t *testing.T) {
			dir, commit := secrets.BuildDetachedHeadLeakRepo(t)
			if ref != "HEAD" {
				runGitInTest(t, dir, "checkout", "--quiet", "main")
				secrets.UpdateRef(t, dir, ref, commit)
			}
			path := filepath.Join(dir, ".git", "objects", commit[:2], commit[2:])
			if err := os.Rename(path, path+".missing"); err != nil {
				t.Fatal(err)
			}
			seedAllowances(t, dir, commit+":creds.py:generic-api-key:1")
			opts := defaultOptions(dir)
			opts.Run = stubReportRunner("[]", nil)
			assertScanRefused(t, opts, "git rev-list")
		})
	}
}

// TestHistoryShallow refuses a clean tip over a hidden planted finding for all three operations.
func TestHistoryShallow(t *testing.T) {
	source, commit := secrets.BuildMergeLeakRepo(t)
	dir := t.TempDir()
	runGitInTest(t, source, "clone", "--no-local", "--depth=1", source, dir)
	key := commit + ":creds.py:generic-api-key:1"
	seedAllowances(t, dir, key)
	opts := defaultOptions(dir)
	opts.Run = stubReportRunner("[]", nil)
	assertScanRefused(t, opts, "shallow")
	assertRecordRefused(t, secretscan.RecordOptions{Options: opts, Prune: key, Reason: "reviewed"}, "shallow")
}

// TestCheckUnreadableBaseline refuses both a parse failure and a filesystem read failure.
func TestCheckUnreadableBaseline(t *testing.T) {
	for _, kind := range []string{"malformed", "directory"} {
		t.Run(kind, func(t *testing.T) {
			dir := secrets.BuildCleanRepo(t)
			path := filepath.Join(dir, secretscan.BaselineFile)
			var err error
			if kind == "directory" {
				err = util.MkdirSecure(path, util.SecureDirPerm)
			} else {
				err = os.WriteFile(path, []byte("{"), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			opts := defaultOptions(dir)
			opts.Run = stubReportRunner("[]", nil)
			if r, err := secretscan.Check(t.Context(), opts); r != nil || err == nil || !strings.Contains(err.Error(), "load baseline") {
				t.Fatalf("expected baseline error, got %v", err)
			}
		})
	}
}

// blobRuleStub omits a history finding but reports it when given the original file.
func blobRuleStub(ctx context.Context, dir, name string, args ...string) (string, error) {
	report := "[]"
	if args[0] == "dir" {
		data, err := os.ReadFile(filepath.Join(dir, "creds.py"))
		if err != nil {
			return "", err
		}
		if strings.Contains(string(data), secrets.PlantedSecret()) {
			report = `[{"File":"creds.py","RuleID":"generic-api-key","StartLine":1}]`
		}
	}
	return stubReportRunner(report, nil)(ctx, dir, name, args...)
}

// TestRemovalProof refuses a canary-bearing partial report, even with a rationale.
func TestRemovalProof(t *testing.T) {
	dir, commit := secrets.BuildOrdinaryLeakRepo(t)
	key := commit + ":creds.py:generic-api-key:1"
	seedAllowances(t, dir, key)
	opts := secretscan.RecordOptions{Options: defaultOptions(dir), Reason: "reviewed"}
	opts.Run = blobRuleStub
	assertScanRefused(t, opts.Options, "still matches")
	assertRecordRefused(t, opts, key, "still matches")
	opts.Prune = key
	assertRecordRefused(t, opts, "--prune", key)
}

// TestHistoryUnborn checks a fresh checkout, including a worktree path named HEAD.
func TestHistoryUnborn(t *testing.T) {
	dir := secrets.BuildCleanRepo(t)
	runGitInTest(t, dir, "symbolic-ref", "HEAD", "refs/heads/unborn")
	secrets.DeleteRef(t, dir, "refs/heads/main")
	if err := os.WriteFile(filepath.Join(dir, "HEAD"), []byte("file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := defaultOptions(dir)
	opts.Run = stubReportRunner("[]", nil)
	report, err := secretscan.Check(t.Context(), opts)
	if err != nil || report.Total != 0 {
		t.Fatalf("unborn checkout: %v", err)
	}
}

// TestRemovalProofReal checks the actual file scanner on matching and clean historical bytes.
func TestRemovalProofReal(t *testing.T) {
	if _, err := exec.LookPath("gitleaks"); err != nil {
		t.Skip("gitleaks unavailable")
	}
	dir, commit := secrets.BuildOrdinaryLeakRepo(t)
	key := commit + ":creds.py:generic-api-key:1"
	seedAllowances(t, dir, key)
	opts := secretscan.RecordOptions{Options: defaultOptions(dir)}
	opts.Run = func(ctx context.Context, dir, name string, args ...string) (string, error) {
		if args[0] == "git" {
			return stubReportRunner("[]", nil)(ctx, dir, name, args...)
		}
		return util.RunCommand(ctx, dir, name, args...)
	}
	assertRecordRefused(t, opts, key, "still matches")
	opts.Dir, _ = seedReachableStaleBaseline(t)
	result, err := secretscan.RecordBaseline(t.Context(), opts)
	if err != nil || result.Recorded != 0 {
		t.Fatalf("clean blob proof: %v", err)
	}
}

// TestHistoryExitProof rejects a plausible control report without Git's own exit event.
func TestHistoryExitProof(t *testing.T) {
	dir := secrets.BuildCleanRepo(t)
	seedAllowances(t, dir)
	opts := defaultOptions(dir)
	opts.Run = func(_ context.Context, _, _ string, args ...string) (string, error) {
		for _, arg := range args {
			if flags, ok := strings.CutPrefix(arg, "--log-opts="); ok {
				words := strings.Fields(flags)
				return writeStubReport("[]", words[len(words)-2], args, nil)
			}
		}
		return "", fmt.Errorf("log options missing")
	}
	assertScanRefused(t, opts, "git log completion trace")
}

// TestBlobProofMissingPath keeps an allowance when the recorded blob cannot be read.
func TestBlobProofMissingPath(t *testing.T) {
	dir := secrets.BuildCleanRepo(t)
	key := runGitInTest(t, dir, "rev-parse", "HEAD") + ":creds.py:generic-api-key:1"
	seedAllowances(t, dir, key)
	opts := defaultOptions(dir)
	opts.Run = stubReportRunner("[]", nil)
	assertScanRefused(t, opts, "git cat-file blob")
}

// TestRemovalProofDuplicate ensures one reported fingerprint cannot consume two baseline rows.
func TestRemovalProofDuplicate(t *testing.T) {
	dir, commit := secrets.BuildOrdinaryLeakRepo(t)
	key := commit + ":creds.py:generic-api-key:1"
	seedAllowances(t, dir, key, key)
	opts := secretscan.RecordOptions{Options: defaultOptions(dir)}
	opts.Run = historyStub(commit)
	assertRecordRefused(t, opts, key, "inconsistent")
}
