// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package dedupe_test

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/cordanaLLM/praetor/internal/dedupe"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// #161: in a polyglot repository with a small Go module the scan read only the Go files and
// reported a clean pass with no word about the rest. The report now counts the source it
// could not read, per language, and marks the verdict partial.

const polyglotGoSource = "package tooling\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n"

// setPinnedJscpdStub selects the pinned fake scanner with an empty report.
func setPinnedJscpdStub(t *testing.T) {
	t.Helper()
	testsupport.UseFakeJscpd(t, "")
	t.Setenv("PRAETOR_TEST_FAKE_JSCPD_REPORT_CONTENT", `{"duplicates":[]}`)
}

// TestScanRepo_Positive_PolyglotVerdictIsPartial pins that polyglot repositories report partial coverage when foreign scanners are skipped and full passing coverage when jscpd runs.
func TestScanRepo_Positive_PolyglotVerdictIsPartial(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "tooling/add.go", polyglotGoSource)
	writeFile(t, dir, "crates/core/src/lib.rs", "pub fn add() {}\n")
	writeFile(t, dir, "crates/core/src/util.rs", "pub fn sub() {}\n")
	writeFile(t, dir, "crates/core/native/shim.c", "int shim(void) { return 0; }\n")
	writeFile(t, dir, "README.md", "# polyglot\n")

	want := map[string]int{"rust": 2, "c": 1}
	assertSkippedPolyglotReport(t, dir, want)

	setPinnedJscpdStub(t)
	scanned, err := dedupe.ScanRepoContext(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !scanned.Applicable || !scanned.Passed || scanned.Partial || len(scanned.Unscanned) != 0 {
		t.Fatalf("when jscpd scans all foreign files, verdict must be full and passing: %+v", scanned)
	}
	if !maps.Equal(scanned.ForeignScanned, want) {
		t.Fatalf("ForeignScanned = %v, want %v", scanned.ForeignScanned, want)
	}
}

// assertSkippedPolyglotReport checks that skipping jscpd keeps foreign files in Unscanned and fails closed.
func assertSkippedPolyglotReport(t *testing.T, dir string, want map[string]int) {
	t.Helper()
	t.Setenv("PRAETOR_JSCPD_BIN", "/nonexistent/jscpd")
	skipped, err := dedupe.ScanRepoContext(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !skipped.Applicable || skipped.Passed || !skipped.Partial || skipped.TotalFilesScanned != 1 {
		t.Fatalf("a Go module with skipped foreign scan must fail closed as partial: %+v", skipped)
	}
	if !maps.Equal(skipped.Unscanned, want) {
		t.Fatalf("Unscanned = %v, want %v", skipped.Unscanned, want)
	}
	if got := skipped.UnscannedLanguages(); len(got) != 2 || got[0] != "c" || got[1] != "rust" {
		t.Fatalf("UnscannedLanguages() = %v, want [c rust]", got)
	}
}

// A Go tool beside a JVM and JavaScript tree counts every foreign language in Unscanned when
// jscpd is skipped, and moves them to ForeignScanned once jscpd runs.
func TestScanRepo_Positive_JVMAndModuleSourcesMakeTheVerdictPartial(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "tooling/add.go", polyglotGoSource)
	writeFile(t, dir, "java/A.java", "class A {}\n")
	writeFile(t, dir, "java/B.kt", "class B\n")
	writeFile(t, dir, "tools/build.mjs", "export const x = 1;\n")
	writeFile(t, dir, "src/Program.cs", "class Program {}\n")

	t.Setenv("PRAETOR_JSCPD_BIN", "/nonexistent/jscpd")
	skipped, err := dedupe.ScanRepoContext(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"java": 1, "kotlin": 1, "javascript": 1, "csharp": 1}
	if !skipped.Partial || skipped.Passed || !maps.Equal(skipped.Unscanned, want) {
		t.Fatalf("skipped jscpd must leave JVM/JS/C# in Unscanned and fail closed: %+v", skipped)
	}

	setPinnedJscpdStub(t)
	scanned, err := dedupe.ScanRepoContext(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !scanned.Passed || scanned.Partial || len(scanned.Unscanned) != 0 || !maps.Equal(scanned.ForeignScanned, want) {
		t.Fatalf("scanned jscpd must move JVM/JS/C# to ForeignScanned: %+v", scanned)
	}
}

// TestScanRepo_Positive_ForeignScannedLeavesVerdictPartial pins that foreign source files scanned by jscpd produce an applicable, passing, and non-partial report.
func TestScanRepo_Positive_ForeignScannedLeavesVerdictPartial(t *testing.T) {
	if os.Getenv("PRAETOR_JSCPD_BIN") == "" {
		testsupport.UseFakeJscpd(t, "")
		t.Setenv("PRAETOR_TEST_FAKE_JSCPD_REPORT_CONTENT", `{"duplicates":[]}`)
	}
	dir := t.TempDir()
	writeFile(t, dir, "tooling/add.go", polyglotGoSource)
	writeFile(t, dir, "crates/core/native/shim.c", "int shim(void) { return 0; }\n")

	report, err := dedupe.ScanRepoContext(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Applicable || !report.Passed || report.Partial {
		t.Fatalf("expected applicable passed full verdict when jscpd read every foreign file, got: %+v", report)
	}
	if len(report.Unscanned) != 0 {
		t.Fatalf("Unscanned = %v, want empty after foreign scan read c", report.Unscanned)
	}
	if want := map[string]int{"c": 1}; !maps.Equal(report.ForeignScanned, want) {
		t.Fatalf("ForeignScanned = %v, want %v", report.ForeignScanned, want)
	}
	if report.ForeignScanner == "" {
		t.Fatalf("ForeignScanner is empty, want jscpd active")
	}
}

func TestScanRepo_Negative_GoOnlyRepositoryIsNotPartial(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "add.go", polyglotGoSource)
	writeFile(t, dir, "add_test.go", "package tooling\n")
	writeFile(t, dir, "docs/guide.md", "# guide\n")
	writeFile(t, dir, "config.yaml", "key: value\n")

	report, err := dedupe.ScanRepoContext(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Partial || len(report.Unscanned) != 0 || !report.Passed {
		t.Fatalf("a Go-only repository must get a full verdict: %+v", report)
	}
}

// Fixture corpora in any language stay out of the count, a repository without Go reports
// its languages without a verdict, and a tracked file deleted from the working tree is not
// counted.
func TestScanRepo_Boundary_UnscannedScopeFollowsTheGoScope(t *testing.T) {
	t.Setenv("PRAETOR_JSCPD_BIN", "/nonexistent/jscpd")
	dir := t.TempDir()
	writeFile(t, dir, "src/app.ts", "export const a = 1;\n")
	writeFile(t, dir, "src/view.svelte", "<p>hi</p>\n")
	writeFile(t, dir, "testdata/fixture.py", "print('fixture')\n")
	writeFile(t, dir, "node_modules/dep/index.js", "module.exports = 1;\n")

	report, err := dedupe.ScanRepoContext(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Applicable || report.Partial || report.Passed {
		t.Fatalf("a repository without Go has no verdict, partial or not: %+v", report)
	}
	if want := map[string]int{"typescript": 1, "svelte": 1}; !maps.Equal(report.Unscanned, want) {
		t.Fatalf("Unscanned = %v, want %v", report.Unscanned, want)
	}

	repo := t.TempDir()
	runGit(t, repo, "init", "-q")
	writeFile(t, repo, "add.go", polyglotGoSource)
	writeFile(t, repo, "gone.rs", "fn gone() {}\n")
	writeFile(t, repo, ".gitignore", "build/\n")
	writeFile(t, repo, "build/out.js", "var x = 1;\n")
	runGit(t, repo, "add", "add.go", "gone.rs", ".gitignore")
	if err := os.Remove(filepath.Join(repo, "gone.rs")); err != nil {
		t.Fatal(err)
	}
	report, err = dedupe.ScanRepoContext(t.Context(), repo)
	if err != nil {
		t.Fatal(err)
	}
	if report.Partial || len(report.Unscanned) != 0 {
		t.Fatalf("a deleted tracked file and an ignored build output must not be counted: %+v", report)
	}
}

// SourceLanguageCounts is the scan's inventory with Go counted too: the pre-migration epic
// names the languages no needs analyzer detects from it (#296).
func TestSourceLanguageCounts_3D(t *testing.T) {
	// Positive: Go production source and every other language, per language.
	dir := t.TempDir()
	writeFile(t, dir, "tooling/add.go", polyglotGoSource)
	writeFile(t, dir, "tooling/add_test.go", "package tooling\n")
	writeFile(t, dir, "scripts/build.sh", "#!/bin/sh\n")
	writeFile(t, dir, "scripts/release.sh", "#!/bin/sh\n")
	writeFile(t, dir, "tests/test_boot.py", "def test_boot(): pass\n")
	counts, err := dedupe.SourceLanguageCounts(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]int{"go": 1, "shell": 2, "python": 1}; !maps.Equal(counts, want) {
		t.Fatalf("SourceLanguageCounts = %v, want %v", counts, want)
	}
	// Negative: a cancelled context is an error, not an empty inventory.
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := dedupe.SourceLanguageCounts(cancelled, dir); err == nil {
		t.Fatal("a cancelled inventory returned counts")
	}
	// Boundary: a repository holding no source counts nothing, and fixtures stay out.
	empty := t.TempDir()
	writeFile(t, empty, "README.md", "# docs\n")
	writeFile(t, empty, "testdata/case.sh", "#!/bin/sh\n")
	if counts, err := dedupe.SourceLanguageCounts(t.Context(), empty); err != nil || len(counts) != 0 {
		t.Fatalf("docs-only inventory = %v, %v; want none", counts, err)
	}
}

// LanguageFileCounts renders the Not Scanned line and the epic's unanalyzed languages.
func TestLanguageFileCounts_3D(t *testing.T) {
	// Positive: sorted by language, plural counts.
	if got := dedupe.LanguageFileCounts(map[string]int{"shell": 9, "python": 11}); got != "python (11 files), shell (9 files)" {
		t.Errorf("LanguageFileCounts = %q", got)
	}
	// Negative: no counts render nothing.
	if got := dedupe.LanguageFileCounts(nil); got != "" {
		t.Errorf("LanguageFileCounts(nil) = %q, want empty", got)
	}
	// Boundary: one file is singular.
	if got := dedupe.LanguageFileCounts(map[string]int{"zig": 1}); got != "zig (1 file)" {
		t.Errorf("LanguageFileCounts(one) = %q", got)
	}
}
