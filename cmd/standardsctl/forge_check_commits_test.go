// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/buildid"
)

// captureForgeCommandOutput runs a forge subcommand and captures stdout, stderr and exit status.
func captureForgeCommandOutput(t *testing.T, args []string) (string, string, int) {
	t.Helper()
	var stderr bytes.Buffer
	stdout, err := captureStdout(t, func() error {
		return dispatchCommand("forge", args)
	})
	if err == nil {
		return stdout, "", 0
	}
	code := commandExitCode(&stderr, err)
	return stdout, stderr.String(), code
}

// assertLocationOnlyAttribution checks that stdout and stderr carry the rule and location and omit every forbidden substring.
func assertLocationOnlyAttribution(t *testing.T, stdout, stderr, wantLocation string, forbidden []string) {
	t.Helper()
	for _, stream := range []struct{ name, text string }{{"stdout", stdout}, {"stderr", stderr}} {
		if !strings.Contains(stream.text, "no tool attribution (fleet rule)") ||
			!strings.Contains(stream.text, wantLocation) ||
			!strings.Contains(stream.text, "fix: drop or reword the producer line") {
			t.Fatalf("%s missing rule, location %q, or fix hint:\n%s", stream.name, wantLocation, stream.text)
		}
		lower := strings.ToLower(stream.text)
		for i := 0; i < len(forbidden) && i < 64; i++ {
			if strings.Contains(lower, strings.ToLower(forbidden[i])) {
				t.Fatalf("%s leaked refused attribution token %q:\n%s", stream.name, forbidden[i], stream.text)
			}
		}
	}
}

// TestForgeCheckCommits_PlantedOffendingCommit verifies check-commits reports short SHA and line without echoing refused text.
func TestForgeCheckCommits_PlantedOffendingCommit(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "file.txt", "base\n")
	env := initGitFixture(t, dir)
	writeFixtureFile(t, dir, "file.txt", "change\n")
	gitCommitAll(t, dir, env, "feat: add feature\n\nGenerated with Claude Code")
	offendingSHA, err := runFixtureGit(t, dir, env, "rev-parse", "HEAD")
	if err != nil {
		t.Fatalf("rev-parse: %v", err)
	}
	shortSHA := buildid.Short(strings.TrimSpace(offendingSHA))

	stdout, stderr, code := captureForgeCommandOutput(t, []string{"check-commits", "--repo=" + dir, "--base=HEAD~1", "--head=HEAD"})
	if code == 0 {
		t.Fatal("expected check-commits to fail on offending commit, but succeeded")
	}
	if !strings.Contains(stdout, shortSHA) || !strings.Contains(stderr, shortSHA) {
		t.Fatalf("expected stdout and stderr to name short SHA %s:\nstdout=%s\nstderr=%s", shortSHA, stdout, stderr)
	}
	assertLocationOnlyAttribution(t, stdout, stderr, "commit message line 3", []string{"Generated", "Claude", "Code"})
}

// TestForgeCheckMessage_PlantedOffendingMessage verifies check-message reports line and rule without echoing refused text.
func TestForgeCheckMessage_PlantedOffendingMessage(t *testing.T) {
	dir := t.TempDir()
	msgFile := filepath.Join(dir, "COMMIT_EDITMSG")
	content := "feat: add feature\n\nCo-authored-by: GitHub Copilot\n"
	if err := os.WriteFile(msgFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, code := captureForgeCommandOutput(t, []string{"check-message", "--repo=" + dir, msgFile})
	if code == 0 {
		t.Fatal("expected check-message to fail on attribution trailer, but succeeded")
	}
	assertLocationOnlyAttribution(t, stdout, stderr, "commit message line 3", []string{"Co-authored-by", "GitHub", "Copilot"})
}

// TestForgeValidatePR_AttributionRefusalOmitsSubmittedLine verifies validate-pr names the PR body line without echoing refused text.
func TestForgeValidatePR_AttributionRefusalOmitsSubmittedLine(t *testing.T) {
	dir := t.TempDir()
	initGitFixture(t, dir)
	manifestPath, prPath := writeSignedPRFixture(t, dir)
	baseBytes, err := os.ReadFile(prPath)
	if err != nil {
		t.Fatal(err)
	}
	base := strings.TrimRight(string(baseBytes), "\n")
	baseLines := strings.Count(base, "\n") + 1

	for _, tc := range []struct {
		name      string
		suffix    string
		lineDelta int
		forbidden []string
	}{
		{"trailer", "Co-authored-by: Claude <noreply@anthropic.com>", 1, []string{"Co-authored-by", "Claude", "anthropic"}},
		{"folded trailer", "Intro\n\nAssisted-by: GitHub\n Copilot", 3, []string{"Intro", "GitHub", "Copilot"}},
		{"footer", "Generated with Copilot", 1, []string{"Generated", "Copilot"}},
		{"link", "🤖 Generated with [Claude Code](https://example.org/ticketZ9)", 1, []string{"Generated", "Claude", "ticketZ9"}},
		{"badge", "Context note.\n![Made with Cursor](private.svg)", 2, []string{"Context", "private.svg", "Cursor"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bodyFile := writeFixtureFile(t, dir, "pr-"+tc.name+".md", base+"\n\n"+tc.suffix+"\n")
			stdout, stderr, code := captureForgeCommandOutput(t, []string{
				"validate-pr", "--repo=" + dir, "--config=" + manifestPath, "--head-sha=" + prFixtureHeadSHA, bodyFile,
			})
			if code == 0 {
				t.Fatal("expected validate-pr to refuse attribution line")
			}
			wantLoc := fmt.Sprintf("pull request body line %d", baseLines+1+tc.lineDelta)
			assertLocationOnlyAttribution(t, stdout, stderr, wantLoc, tc.forbidden)
		})
	}
}

// TestForgeCheckMessageAndCommits_AttributionFormsOmitSubmittedLine covers footers, folded trailers and non-conventional subjects.
func TestForgeCheckMessageAndCommits_AttributionFormsOmitSubmittedLine(t *testing.T) {
	for _, tc := range []struct {
		name      string
		message   string
		wantLine  int
		forbidden []string
	}{
		{"conventional subject credit", "fix: Generated with [Codex](SubjectMarker)", 1, []string{"Generated", "Codex", "SubjectMarker"}},
		{"untyped subject credit", "Generated with [Codex](UntypedMarker)", 1, []string{"Generated", "Codex", "UntypedMarker"}},
		{"folded trailer", "feat: add gate\n\nCo-authored-by: PairHelper\n <noreply@anthropic.com>", 3, []string{"Co-authored-by", "PairHelper", "anthropic"}},
		{"trailing key", "fix: keep parser\n\nContext line.\n\nAssisted-by: Gemini", 5, []string{"Context", "Assisted-by", "Gemini"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertCommitAttributionNoEcho(t, tc.message, tc.wantLine, tc.forbidden)
		})
	}
}

// assertCommitAttributionNoEcho runs both check-message and check-commits on message and checks zero echo.
func assertCommitAttributionNoEcho(t *testing.T, message string, wantLine int, forbidden []string) {
	t.Helper()
	dir := t.TempDir()
	writeFixtureFile(t, dir, "file.txt", "base\n")
	env := initGitFixture(t, dir)
	msgFile := writeFixtureFile(t, dir, "COMMIT_EDITMSG", message+"\n")
	wantLoc := fmt.Sprintf("commit message line %d", wantLine)

	stdout, stderr, code := captureForgeCommandOutput(t, []string{"check-message", "--repo=" + dir, msgFile})
	if code == 0 {
		t.Fatal("expected check-message refusal")
	}
	assertLocationOnlyAttribution(t, stdout, stderr, wantLoc, forbidden)

	writeFixtureFile(t, dir, "file.txt", "next\n")
	gitCommitAll(t, dir, env, message)
	shaOut, err := runFixtureGit(t, dir, env, "rev-parse", "HEAD")
	if err != nil {
		t.Fatalf("rev-parse: %v", err)
	}
	shortSHA := buildid.Short(strings.TrimSpace(shaOut))
	stdout, stderr, code = captureForgeCommandOutput(t, []string{"check-commits", "--repo=" + dir, "--base=HEAD~1", "--head=HEAD"})
	if code == 0 || !strings.Contains(stdout, shortSHA) || !strings.Contains(stderr, shortSHA) {
		t.Fatalf("expected check-commits refusal naming %s: code=%d\nstdout=%s\nstderr=%s", shortSHA, code, stdout, stderr)
	}
	assertLocationOnlyAttribution(t, stdout, stderr, wantLoc, forbidden)
}

func TestForgeCheckCommits_ExcludedCommitPassesAndUnexcludedFails(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "file.txt", "base\n")
	env := initGitFixture(t, dir)
	writeFixtureFile(t, dir, "file.txt", "bad\n")
	gitCommitAll(t, dir, env, "feat: bad commit\n\nGenerated with Claude Code")
	badSHA, err := runFixtureGit(t, dir, env, "rev-parse", "HEAD")
	if err != nil {
		t.Fatalf("rev-parse: %v", err)
	}
	badSHA = strings.TrimSpace(badSHA)
	writeFixtureFile(t, dir, "file.txt", "good\n")
	gitCommitAll(t, dir, env, "fix: good commit\n\nvalid body text")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err = runForgeCheckCommits(ctx, []string{"--repo=" + dir, "--base=HEAD~2", "--head=HEAD"})
	if err == nil {
		t.Fatal("expected failure without exclude, but succeeded")
	}

	err = runForgeCheckCommits(ctx, []string{"--repo=" + dir, "--base=HEAD~2", "--head=HEAD", "--exclude=" + badSHA})
	if err != nil {
		t.Fatalf("expected pass with exclude, got %v", err)
	}
}

func TestForgeCheckCommits_SecondParentMergePassesWithFirstParentAndFailsWithout(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "file.txt", "base\n")
	env := initGitFixture(t, dir)
	baseSHA, err := runFixtureGit(t, dir, env, "rev-parse", "HEAD")
	if err != nil {
		t.Fatalf("rev-parse: %v", err)
	}
	baseSHA = strings.TrimSpace(baseSHA)

	if _, err := runFixtureGit(t, dir, env, "checkout", "-b", "second-parent"); err != nil {
		t.Fatalf("checkout: %v", err)
	}
	writeFixtureFile(t, dir, "file2.txt", "second parent\n")
	gitCommitAll(t, dir, env, "feat: bad message on second parent\n\nGenerated with Claude Code")

	if _, err := runFixtureGit(t, dir, env, "checkout", "main"); err != nil {
		t.Fatalf("checkout: %v", err)
	}
	if _, err := runFixtureGit(t, dir, env, "merge", "--no-ff", "-m", "Merge branch 'second-parent' into main", "second-parent"); err != nil {
		t.Fatalf("merge: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err = runForgeCheckCommits(ctx, []string{"--repo=" + dir, "--base=" + baseSHA, "--head=HEAD"})
	if err == nil {
		t.Fatal("expected failure without --first-parent, but succeeded")
	}

	err = runForgeCheckCommits(ctx, []string{"--repo=" + dir, "--base=" + baseSHA, "--head=HEAD", "--first-parent"})
	if err != nil {
		t.Fatalf("expected pass with --first-parent, got %v", err)
	}
}

func TestForgeCheckCommits_InvalidExcludeRefused(t *testing.T) {
	dir := t.TempDir()
	initGitFixture(t, dir)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	err := runForgeCheckCommits(ctx, []string{
		"--repo=" + dir, "--base=HEAD~1", "--head=HEAD", "--exclude=HEAD;rm -rf /",
	})
	if err == nil {
		t.Fatal("expected invalid exclude revision to be refused")
	}
	if !strings.Contains(err.Error(), "invalid git revision") {
		t.Fatalf("expected error mentioning invalid git revision, got %v", err)
	}
}

func TestForgeCheckCommits_BoundaryMaxAnalyzedCommitsRefuses(t *testing.T) {
	dir := importCommitRange(t, maxAnalyzedCommits+1)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	err := runForgeCheckCommits(ctx, []string{
		"--repo=" + dir, "--base=HEAD", "--head=refs/heads/range",
	})
	if err == nil {
		t.Fatal("expected error when commit range exceeds maxAnalyzedCommits, got nil")
	}
	if !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected error mentioning exceeds maximum, got %v", err)
	}
}

// TestForgeAttribution_Complexity pins every touched attribution function to HISS-04 limits.
func TestForgeAttribution_Complexity(t *testing.T) {
	checkCommitComplexityFile(t, "forge.go", []string{"reportPRChecklist", "commitMessageFailure", "runForgeCheckMessage"})
	checkCommitComplexityFile(t, "forge_check_commits_test.go", []string{
		"captureForgeCommandOutput", "assertLocationOnlyAttribution", "TestForgeCheckCommits_PlantedOffendingCommit",
		"TestForgeCheckMessage_PlantedOffendingMessage", "TestForgeValidatePR_AttributionRefusalOmitsSubmittedLine",
		"TestForgeCheckMessageAndCommits_AttributionFormsOmitSubmittedLine", "assertCommitAttributionNoEcho",
		"TestForgeAttribution_Complexity", "TestForgeCheckCommits_MultipleAttributions", "TestForgeCheckMessage_AttributionLimit",
	})
	checkCommitComplexityFile(t, "../../internal/forge/commit_message.go", []string{
		"finalParagraphStart", "commitTrailerBlockRange", "commitBodyWidthErrors", "commitSubjectErrorFor",
		"firstNonEmptyLineNumber", "attributionDiagnostic", "attributionErrors",
		"textLinesOverBound", "attributionRefusedLines", "preserveCodePosition",
		"attributionProse", "isTrailerContinuation",
	})
	checkCommitComplexityFile(t, "../../internal/forge/attribution.go", []string{
		"normalizeCredit", "mentionsEmitter", "isToolTrailer", "creditIdentity", "markRefusedTrailers",
		"locateTrailerCredits", "previousTrailerKey", "isCreditFooter", "hasCreditBadge", "matchesCreditText",
	})
	checkCommitComplexityFile(t, "../../internal/forge/pr.go", []string{"ValidatePRChecklistWithPolicyContext", "AnalyzeCommitWithPolicy"})
	checkCommitComplexityFile(t, "../../internal/forge/commit_message_test.go", []string{
		"TestAnalyzeCommit_Negative_AttributionRefused", "assertDiagnosticVerdict", "checkCommitAndPRAttribution",
		"TestValidatePRAttribution_Boundary", "TestAnalyzeCommit_Boundary_AttributionDeduplicationOrderAndScale",
		"assertAttributionRefused", "TestCommitAndPRAttributionMarkup", "TestCommitAndPRLaneRouting",
		"TestAnalyzeCommit_AttributionOverBound", "TestCommitAndPRAttributionPrefixes", "TestValidatePRAttribution_MiddleTrailers",
		"TestCommitAndPRAttributionDisplayNames", "TestCommitAndPRAttributionClaims", "TestCommitAndPRAttributionExamples",
		"TestCommitAndPRAttributionLimit", "TestCommitAndPRLaneAttribution", "TestCommitAndPRAttribution",
		"TestCommitAndPRAttributionBoundaries", "TestAttributionGitFailure",
	})
}

// TestForgeCheckMessage_AttributionLimit checks both streams on a large refusal.
func TestForgeCheckMessage_AttributionLimit(t *testing.T) {
	dir := t.TempDir()
	body := "fix: parse input\n\n" + strings.Repeat("Generated with [Codex](PrivateMarker)\n", 10000)
	file := writeFixtureFile(t, dir, "COMMIT_EDITMSG", body)
	out, stderr, code := captureForgeCommandOutput(t, []string{"check-message", "--repo=" + dir, file})
	if code == 0 {
		t.Fatal("expected refusal")
	}
	for _, stream := range []string{out, stderr} {
		if got := strings.Count(stream, "commit message line "); got != 20 ||
			!strings.Contains(stream, "commit message line 22;") ||
			!strings.Contains(stream, "10000 offending lines in total") {
			t.Fatalf("want 20 locations and the total, got %d locations", got)
		}
	}
	assertLocationOnlyAttribution(t, out, stderr, "commit message line 3", []string{"Generated", "Codex", "PrivateMarker"})
}

// TestForgeCheckCommits_MultipleAttributions verifies all failing SHAs and zero echoed credits.
func TestForgeCheckCommits_MultipleAttributions(t *testing.T) {
	dir := t.TempDir()
	writeFixtureFile(t, dir, "file.txt", "base\n")
	env := initGitFixture(t, dir)
	var shas []string
	for _, credit := range []string{"Assisted-by: Opus", "Generated with **Codex**.", "Co-authored by GitHub Copilot."} {
		writeFixtureFile(t, dir, "file.txt", credit)
		gitCommitAll(t, dir, env, "fix: parse input\n\n"+credit)
		sha, err := runFixtureGit(t, dir, env, "rev-parse", "HEAD")
		if err != nil {
			t.Fatal(err)
		}
		shas = append(shas, buildid.Short(strings.TrimSpace(sha)))
	}
	out, stderr, code := captureForgeCommandOutput(t, []string{"check-commits", "--repo=" + dir, "--base=HEAD~3", "--head=HEAD"})
	if code == 0 || !strings.Contains(stderr, "3 of 3 commit(s) fail") {
		t.Fatalf("expected three refusals, got code %d, stderr %q", code, stderr)
	}
	for _, sha := range shas {
		if !strings.Contains(out, "[FAIL] "+sha+":") {
			t.Errorf("missing SHA %s", sha)
		}
	}
	assertLocationOnlyAttribution(t, out, stderr, "commit message line 3", []string{"Opus", "Codex", "Copilot", "Generated", "Co-authored"})
}
