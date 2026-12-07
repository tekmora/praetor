package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/dedupe"
	"github.com/cordanaLLM/praetor/internal/gomanifest"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

func TestPrintDedupeReport_ForeignExceptionMetadata(t *testing.T) {
	for _, applicable := range []bool{true, false} {
		t.Run(fmt.Sprintf("applicable_%v", applicable), func(t *testing.T) {
			var report dedupe.DedupeReport
			data := fmt.Sprintf(`{"applicable":%v,"passed":%v,"foreign_scanner":"jscpd 5.4.1",
			"foreign_excepted":[{"language":"python","hash":"fixture","loc":10,
			"locations":[{"path":"app.py","line":1},{"path":"app.py","line":30}],
			"exceptions":[{"path":"app.py","reason":"Category D: retained clones","expires":"2026-11-18"}]}]}`,
				applicable, applicable)
			if err := json.Unmarshal([]byte(data), &report); err != nil {
				t.Fatal(err)
			}
			out, err := captureStdout(t, func() error { return printDedupeReport("fixture", &report) })
			if err != nil {
				t.Fatalf("excepted foreign report verdict: %v", err)
			}
			mustContain(t, out, "Excepted Foreign Duplicate Blocks (1):", "app.py", "excepted until 2026-11-18", "Category D: retained clones")
		})
	}
}

// TestPrintDedupeReport_ExceptedForeignEndLine preserves known spans and unknown ends.
func TestPrintDedupeReport_ExceptedForeignEndLine(t *testing.T) {
	for i := 0; i < 2; i++ {
		applicable := i == 0
		t.Run(fmt.Sprintf("applicable_%v", applicable), func(t *testing.T) {
			report := &dedupe.DedupeReport{
				Applicable: applicable, Passed: applicable,
				ForeignExcepted: []dedupe.DuplicateGroup{{
					Language: "python", Hash: "fixture", LOC: 15,
					Locations: []dedupe.FileLocation{
						{Path: "a.py", Line: 7, EndLine: 11},
						{Path: "b.py", Line: 21, EndLine: 35},
						{Path: "c.py", Line: 41},
						{Path: "d.py", Line: 61, EndLine: 61},
					},
				}},
			}
			out, err := captureStdout(t, func() error { return printDedupeReport("fixture", report) })
			if err != nil {
				t.Fatalf("excepted foreign report verdict: %v", err)
			}
			mustContain(t, out, "Excepted Foreign Duplicate Blocks (1):",
				"      - a.py:7-11\n", "      - b.py:21-35\n",
				"      - c.py:41\n", "      - d.py:61\n")
		})
	}
}

// TestPrintDedupeReport_ExpiredForeignException checks that an expired foreign exception fails
// the verdict and prints its expiry annotation in the report.
func TestPrintDedupeReport_ExpiredForeignException(t *testing.T) {
	report := &dedupe.DedupeReport{
		Applicable: true, Passed: false,
		ForeignDuplicates: []dedupe.DuplicateGroup{{
			Language: "python", Hash: "fixture", LOC: 10,
			Locations: []dedupe.FileLocation{{Path: "app.py", Line: 1, Expired: "2026-10-20"}},
		}},
	}
	out, err := captureStdout(t, func() error { return printDedupeReport("fixture", report) })
	mustErrContain(t, err, "1 foreign duplicate block group(s) (python: app.py:1)")
	mustContain(t, out, "Passed:            false", "Foreign Duplicate Blocks (1):", "app.py:1", "its HISS-19 exception expired on 2026-10-20")
}

// TestPrintDedupeReport_ForeignEndLine checks spans and metadata across end boundaries.
func TestPrintDedupeReport_ForeignEndLine(t *testing.T) {
	for _, tc := range [...]struct {
		name string
		end  int
		want string
	}{
		{"span", 11, "app.py:7-11"},
		{"unknown", 0, "app.py:7"},
		{"same_line", 7, "app.py:7"},
		{"reversed", 6, "app.py:7"},
		{"negative", -1, "app.py:7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := &dedupe.DedupeReport{
				Applicable: true, Passed: true,
				ForeignDuplicates: []dedupe.DuplicateGroup{{
					Language: "python", Hash: "fixture", LOC: 5,
					Locations: []dedupe.FileLocation{
						{Path: "app.py", Line: 7, EndLine: tc.end},
						{Path: "app.py", Line: 7, EndLine: tc.end, Root: "fixture"},
						{Path: "app.py", Line: 7, EndLine: tc.end, Root: "fixture", Expired: "2026-10-20"},
					},
				}},
			}
			out, err := captureStdout(t, func() error { return printDedupeReport("fixture", report) })
			if err != nil {
				t.Fatalf("foreign findings remain reported without gating: %v", err)
			}
			mustContain(t, out, "      - "+tc.want+"\n",
				"      - "+tc.want+" (root: fixture)\n",
				"      - "+tc.want+" (root: fixture; its HISS-19 exception expired on 2026-10-20)\n")
		})
	}
}

const dedupeSprawlSource = `package sample

import "os/exec"

func CallGit() {
	_ = exec.Command("git", "status")
}
`

const dedupeCleanSource = `package sample

func Add(a, b int) int {
	sum := a + b
	return sum
}
`

// dedupeFixtureDir puts one source file into a fresh directory and returns the directory.
// The write itself is writeFixtureFile (g02_helpers_test.go), the package's one fixture
// writer; this adds only the t.TempDir() every caller here wants (HISS-19).
func dedupeFixtureDir(t *testing.T, name, source string) string {
	t.Helper()
	dir := t.TempDir()
	writeFixtureFile(t, dir, name, source)
	return dir
}

// dedupeEngineFixtureDir is dedupeFixtureDir inside a go.mod that declares the engine module.
// The sprawl rule names internal/util only in the engine; in an adopted repository one git
// helper is the allowed shape (#1228), so a single git call reports nothing there.
func dedupeEngineFixtureDir(t *testing.T, name, source string) string {
	t.Helper()
	dir := dedupeFixtureDir(t, name, source)
	writeFixtureFile(t, dir, "go.mod", "module "+gomanifest.EngineModulePath+"\n")
	return dir
}

// TestRunDedupeScan_Negative_FailureNamesTheFindings pins what the scan says when it fails.
//
// The message used to be "dedupe audit failed with score 95.0%", which reads like a
// threshold the repository missed; the verdict is the finding lists, so a single sprawl item
// fails the scan at a score of 95 and the reader needs the count, not the percentage.
func TestRunDedupeScan_Negative_FailureNamesTheFindings(t *testing.T) {
	dir := dedupeEngineFixtureDir(t, "sprawl.go", dedupeSprawlSource)

	err := runDedupeScan([]string{dir})
	if err == nil {
		t.Fatal("a repository with an unresolved sprawl finding must fail the scan")
	}
	for _, want := range []string{"1 utility sprawl finding", "0 duplicate function group"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %q, want it to name %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "failed with score") {
		t.Errorf("error = %q, want the counts rather than a threshold reading", err)
	}
}

// TestRunDedupeScan_Positive_CleanRepositoryPasses checks that the stricter verdict did not
// turn every scan into a failure.
func TestRunDedupeScan_Positive_CleanRepositoryPasses(t *testing.T) {
	dir := dedupeFixtureDir(t, "clean.go", dedupeCleanSource)

	if err := runDedupeScan([]string{dir}); err != nil {
		t.Fatalf("a clean repository must pass: %v", err)
	}
}

// TestRunDedupeScan_Boundary_NoGoSourcesIsNotAVerdict covers the applicability guard: a tree
// the detector never opened is neither a pass nor a failure, so the command returns nil
// without claiming the repository is clean.
func TestRunDedupeScan_Boundary_NoGoSourcesIsNotAVerdict(t *testing.T) {
	dir := dedupeFixtureDir(t, "README.md", "# not go\n")

	if err := runDedupeScan([]string{dir}); err != nil {
		t.Fatalf("a repository with no Go sources must not be reported as failing: %v", err)
	}
}

// cadenceFixture returns a repository whose last dedupe sweep is recorded at its first commit
// and whose second commit adds twelve lines of Go production source. The commits run under
// testsupport.HermeticGitEnv: no workstation signing configuration applies, and no detached
// maintenance process is still writing below .git when t.TempDir cleans up.
func cadenceFixture(t *testing.T) string {
	t.Helper()
	dir := dedupeFixtureDir(t, "clean.go", dedupeCleanSource)
	ctx, err := util.WithCommandEnvironment(t.Context(), testsupport.HermeticGitEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) {
		t.Helper()
		if out, err := util.RunGit(ctx, dir, args...); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	commit := []string{"commit", "-q", "-m"}
	git("init", "-q")
	git("add", "-A", ".")
	git(append(commit, "init")...)
	if err := dedupe.RecordCadence(t.Context(), dir, 20); err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, dir, "grow.go", "package sample\n"+strings.Repeat("var _ = 1\n", 11))
	git("add", "-A", ".")
	git(append(commit, "grow")...)
	return dir
}

// The cadence command used to decide on commits alone; the growth thresholds are flags, and
// the trigger it fires on is named in its output.
func TestRunDedupeCadence_Positive_GrowthTriggersTheSweep(t *testing.T) {
	dir := cadenceFixture(t)
	out, err := captureStdout(t, func() error { return runDedupeCadence([]string{"--added-lines=10", dir}) })
	if err != nil {
		t.Fatalf("cadence: %v\n%s", err, out)
	}
	for _, want := range []string{"12 Go source lines", "trigger: true", "Triggering periodic codebase deduplication audit: 12 Go source lines added"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestRunDedupeCadence_Negative_RejectsMalformedThreshold(t *testing.T) {
	if err := runDedupeCadence([]string{"--added-lines=many", t.TempDir()}); err == nil {
		t.Fatal("a non-numeric growth threshold must be refused")
	}
}

func TestRunDedupeCadence_Boundary_GrowthBelowThresholdStaysQuiet(t *testing.T) {
	dir := cadenceFixture(t)
	out, err := captureStdout(t, func() error { return runDedupeCadence([]string{"--added-lines=13", dir}) })
	if err != nil {
		t.Fatalf("cadence: %v\n%s", err, out)
	}
	if !strings.Contains(out, "trigger: false") || strings.Contains(out, "Triggering") {
		t.Fatalf("12 added lines against a 13-line threshold must not trigger a sweep:\n%s", out)
	}
}

// #161: when jscpd scans the foreign files beside a Go module, Unscanned is empty and the verdict
// is full; when jscpd is skipped, Unscanned keeps those languages and marks the verdict partial.
func TestRunDedupeScan_Positive_PolyglotVerdictSaysPartial(t *testing.T) {
	dir := dedupeFixtureDir(t, "tooling/clean.go", dedupeCleanSource)
	writeFixtureFile(t, dir, "crates/core/src/lib.rs", "pub fn add() {}\n")
	writeFixtureFile(t, dir, "crates/core/src/util.rs", "pub fn sub() {}\n")
	writeFixtureFile(t, dir, "crates/core/native/shim.c", "int shim(void) { return 0; }\n")

	t.Setenv("PRAETOR_JSCPD_BIN", "/nonexistent/jscpd")
	skippedOut, skippedErr := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	mustErrContain(t, skippedErr, "foreign clone scan skipped")
	mustContain(t, skippedOut, "Passed:            false (partial: Go sources only)",
		"Not Scanned:       c (1 file), rust (2 files)",
		"HISS-19 is not measured for these languages")

	stubPinnedJscpd(t)
	out, err := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	if err != nil {
		t.Fatalf("a clean Go module with scanned foreign files must pass: %v\n%s", err, out)
	}
	mustContain(t, out, "Passed:            true", "Foreign Scanner:   jscpd "+dedupe.JscpdVersion)
	if strings.Contains(out, "Not Scanned:") || strings.Contains(out, "partial:") {
		t.Fatalf("scanned foreign languages must not appear as Not Scanned:\n%s", out)
	}
}

func TestRunDedupeScan_Negative_GoOnlyVerdictIsNotQualified(t *testing.T) {
	dir := dedupeFixtureDir(t, "clean.go", dedupeCleanSource)
	writeFixtureFile(t, dir, "README.md", "# docs are not source\n")

	out, err := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	if err != nil {
		t.Fatalf("a clean Go-only repository must pass: %v", err)
	}
	if strings.Contains(out, "partial") || strings.Contains(out, "Not Scanned") {
		t.Fatalf("a Go-only repository must get an unqualified verdict:\n%s", out)
	}
}

// A repository without Go sources keeps Applicable false (no Go AST cleanliness score) while
// recording Passed and ForeignScanned when jscpd scans its foreign sources.
func TestRunDedupeScan_Boundary_NoGoNamesTheLanguagesAndJSONCarriesThem(t *testing.T) {
	stubPinnedJscpd(t)
	dir := dedupeFixtureDir(t, "src/app.ts", "export const a = 1;\n")
	out, err := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	if err != nil {
		t.Fatalf("a clean Go-free repository scanned by jscpd must pass: %v", err)
	}
	mustContain(t, out,
		"Not applicable: no Go sources found; Go AST cleanliness score is not measured.",
		"Passed:            true",
		"Foreign Scanner:   jscpd "+dedupe.JscpdVersion,
	)
	if strings.Contains(out, "Not Scanned:") {
		t.Fatalf("scanned TypeScript source must not appear in Not Scanned:\n%s", out)
	}

	jsonOut, err := captureStdout(t, func() error { return runDedupeScan([]string{"--json", dir}) })
	if err != nil {
		t.Fatal(err)
	}
	var report dedupe.DedupeReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("JSON report: %v\n%s", err, jsonOut)
	}
	if report.Applicable || !report.Passed || report.CleanlinessScore != 0 ||
		report.ForeignScanned["typescript"] != 1 || len(report.Unscanned) != 0 {
		t.Fatalf("Go-free JSON report must distinguish Go score eligibility from foreign verdict: %+v", report)
	}
}

// #571: `dedupe scan` took args[0] as the directory and dropped the rest, so -h failed as a
// missing directory, `--json .` scanned a directory named --json, and `. --json` ignored the
// flag. It now parses its arguments like every other subcommand.

func TestRunDedupeScan_Positive_HelpTokensPrintUsageAndSucceed(t *testing.T) {
	for _, tok := range []string{"-h", "--help", "help"} {
		out, err := captureStdout(t, func() error { return runDedupeScan([]string{tok}) })
		if err != nil && !errors.Is(err, flag.ErrHelp) {
			t.Fatalf("dedupe scan %s must be answered as help, got %v", tok, err)
		}
		mustContain(t, out, "Usage: praetorctl dedupe scan", "-json")
	}
	if err := runDedupeScan([]string{t.TempDir(), "-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("a trailing -h must be answered as help, got %v", err)
	}
}

func TestRunDedupeScan_Positive_JSONFlagAnywhereInArgv(t *testing.T) {
	dir := dedupeFixtureDir(t, "clean.go", dedupeCleanSource)
	for _, args := range [][]string{{"--json", dir}, {dir, "--json"}, {"--json", "--path", dir}} {
		out, err := captureStdout(t, func() error { return runDedupeScan(args) })
		if err != nil {
			t.Fatalf("dedupe scan %q: %v", args, err)
		}
		var report dedupe.DedupeReport
		if err := json.Unmarshal([]byte(out), &report); err != nil {
			t.Fatalf("dedupe scan %q must print JSON: %v\n%s", args, err, out)
		}
		if report.TotalFilesScanned != 1 || !report.Passed {
			t.Errorf("dedupe scan %q: report = %+v, want one clean file", args, report)
		}
	}
}

func TestRunDedupeScan_Negative_UnknownFlagAndSecondDirectoryAreRejected(t *testing.T) {
	dir := dedupeFixtureDir(t, "clean.go", dedupeCleanSource)
	if err := runDedupeScan([]string{"--bogus", dir}); err == nil || !strings.Contains(err.Error(), "-bogus") {
		t.Errorf("an unknown flag must be refused, got %v", err)
	}
	mustErrContain(t, runDedupeScan([]string{dir, dir}), "at most one directory")
}

// The JSON form keeps the text form's exit, and "--" still passes a dash-led directory.
func TestRunDedupeScan_Boundary_JSONKeepsTheVerdict(t *testing.T) {
	dir := dedupeEngineFixtureDir(t, "sprawl.go", dedupeSprawlSource)
	out, err := captureStdout(t, func() error { return runDedupeScan([]string{"--json", dir}) })
	mustErrContain(t, err, "1 utility sprawl finding")
	if !strings.Contains(out, `"sprawl_items"`) {
		t.Errorf("the failing report must still be printed as JSON:\n%s", out)
	}
	missing := "-dir-that-does-not-exist"
	if err := runDedupeScan([]string{"--", missing}); err == nil || !strings.Contains(err.Error(), missing) {
		t.Errorf(`a path after "--" must be read as the directory, got %v`, err)
	}
}

const deepCopyGeneratedClonesFixture = `package sample

type Alpha struct {
	Name  string
	Tags  []string
	Count *int
}

func (in *Alpha) DeepCopyInto(out *Alpha) {
	*out = *in
	if in.Tags != nil {
		in, out := &in.Tags, &out.Tags
		*out = make([]string, len(*in))
		copy(*out, *in)
	}
	if in.Count != nil {
		in, out := &in.Count, &out.Count
		*out = new(int)
		**out = **in
	}
}

type Beta struct {
	Name  string
	Tags  []string
	Count *int
}

func (in *Beta) DeepCopyInto(out *Beta) {
	*out = *in
	if in.Tags != nil {
		in, out := &in.Tags, &out.Tags
		*out = make([]string, len(*in))
		copy(*out, *in)
	}
	if in.Count != nil {
		in, out := &in.Count, &out.Count
		*out = new(int)
		**out = **in
	}
}
`

func TestRunDedupeScan_Positive_ExceptedDeepCopyClonesPassAndAreListedAsExcepted(t *testing.T) {
	dir := dedupeFixtureDir(t, "zz_generated.deepcopy.go", deepCopyGeneratedClonesFixture)
	expires := time.Now().AddDate(0, 0, 30).Format(config.ExceptionDateLayout)
	manifest := fmt.Sprintf(`exceptions:
  - rule: HISS-19
    path: zz_generated.deepcopy.go
    reason: generated-style DeepCopyInto clones
    category: A
    expires: %s
`, expires)
	writeFixtureFile(t, dir, config.ManifestFileName, manifest)

	out, err := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	if err != nil {
		t.Fatalf("scan with excepted clones must pass: %v", err)
	}
	mustContain(t, out,
		"Passed:            true",
		"Excepted Duplicate Function Blocks (1):",
		"zz_generated.deepcopy.go",
		fmt.Sprintf("excepted until %s by the exceptions entry (rule HISS-19, zz_generated.deepcopy.go): generated-style DeepCopyInto clones", expires),
	)
	if strings.Contains(out, "\nDuplicate Function Blocks") {
		t.Errorf("excepted clones must not be listed as unexcused duplicates:\n%s", out)
	}
}

func TestRunDedupeScan_Negative_DeepCopyClonesWithoutEntryFail(t *testing.T) {
	dir := dedupeFixtureDir(t, "zz_generated.deepcopy.go", deepCopyGeneratedClonesFixture)

	out, err := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	if err == nil {
		t.Fatal("clones without exceptions entry must fail scan")
	}
	mustContain(t, out,
		"Duplicate Function Blocks (1):",
		"zz_generated.deepcopy.go",
	)
}

func TestRunDedupeScan_Negative_ExpiredEntryFailsNamingIt(t *testing.T) {
	dir := dedupeFixtureDir(t, "zz_generated.deepcopy.go", deepCopyGeneratedClonesFixture)
	manifest := `exceptions:
  - rule: HISS-19
    path: zz_generated.deepcopy.go
    reason: generated-style DeepCopyInto clones
    expires: 2020-01-01
`
	writeFixtureFile(t, dir, config.ManifestFileName, manifest)

	out, err := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	if err == nil {
		t.Fatal("expired exceptions entry must fail scan")
	}
	mustContain(t, out,
		"Duplicate Function Blocks (1):",
		"zz_generated.deepcopy.go",
		"(its HISS-19 exception expired on 2020-01-01)",
	)
}

func TestRunDedupeScan_Negative_MissingExceptionTargetRefusedByValidation(t *testing.T) {
	dir := dedupeFixtureDir(t, "clean.go", dedupeCleanSource)
	expires := time.Now().AddDate(0, 0, 30).Format(config.ExceptionDateLayout)
	manifest := fmt.Sprintf(`exceptions:
  - rule: HISS-19
    path: nonexistent.go
    reason: missing file
    category: A
    expires: %s
`, expires)
	writeFixtureFile(t, dir, config.ManifestFileName, manifest)

	err := runDedupeScan([]string{dir})
	if err == nil {
		t.Fatal("missing file exception target must be refused by validation")
	}
	mustErrContain(t, err, "exceptions entry nonexistent.go (HISS-19): target file does not exist")
}

func TestRunDedupeScan_Negative_StaleExceptionFailsNamingIt(t *testing.T) {
	dir := dedupeFixtureDir(t, "clean.go", dedupeCleanSource)
	expires := time.Now().AddDate(0, 0, 30).Format(config.ExceptionDateLayout)
	manifest := fmt.Sprintf(`exceptions:
  - rule: HISS-19
    path: clean.go
    reason: clean file has no clones
    category: A
    expires: %s
`, expires)
	writeFixtureFile(t, dir, config.ManifestFileName, manifest)

	out, err := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	if err == nil {
		t.Fatal("stale exceptions entry must fail scan")
	}
	mustContain(t, out,
		"Passed:            false",
		"Stale Exceptions (1):",
		"- exceptions entry clean.go (HISS-19): excuses no duplicate function block; remove the entry",
	)
	mustErrContain(t, err, "1 stale exception(s)")
}

func TestRunDedupeScan_Boundary_UnknownLanguageExceptionNotChecked(t *testing.T) {
	dir := dedupeFixtureDir(t, "clean.go", dedupeCleanSource)
	writeFixtureFile(t, dir, "README.md", "# Demo\n")
	expires := time.Now().AddDate(0, 0, 30).Format(config.ExceptionDateLayout)
	manifest := fmt.Sprintf(`exceptions:
  - rule: HISS-19
    path: README.md
    reason: non-Go file
    category: A
    expires: %s
`, expires)
	writeFixtureFile(t, dir, config.ManifestFileName, manifest)

	out, err := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	if err != nil {
		t.Fatalf("unknown language exception must pass without error: %v", err)
	}
	mustContain(t, out,
		"Passed:            true",
		"Not Checked Exceptions (1):",
		"- exceptions entry README.md (HISS-19): unknown not scanned by this run; not checked",
	)
	if strings.Contains(out, "Stale Exceptions") {
		t.Errorf("unknown language exception must not be reported as stale:\n%s", out)
	}
}

func TestRunDedupeScan_Positive_AcrossFlag(t *testing.T) {
	dir1 := dedupeFixtureDir(t, "clean.go", dedupeCleanSource)
	dir2 := dedupeFixtureDir(t, "README.md", "# other root\n")

	out, err := captureStdout(t, func() error {
		return runDedupeScan([]string{"--across", dir2, "--json", dir1})
	})
	if err != nil {
		t.Fatalf("runDedupeScan with --across failed: %v", err)
	}
	var report dedupe.DedupeReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("parse JSON report: %v\n%s", err, out)
	}
	if !report.Passed {
		t.Errorf("expected clean pass, got report: %+v", report)
	}
}

func TestRunDedupeScan_Positive_GeneratedFilesSkippedArePrinted(t *testing.T) {
	dir := dedupeFixtureDir(t, "clean.go", dedupeCleanSource)
	generated := "// Code generated by oas. DO NOT EDIT.\npackage sample\n\nfunc Gen() {}\n"
	writeFixtureFile(t, dir, "gen.go", generated)

	out, err := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	if err != nil {
		t.Fatalf("scan must pass: %v", err)
	}
	mustContain(t, out,
		"Files Scanned:     1",
		"Generated Skipped: 1",
		"Passed:            true",
	)
}

// TestRunDedupeScan_Negative_UnscannedLanguageExceptionFailsOnForeignSkip verifies that
// when the foreign scanner is missing or skipped, the scan fails closed (Passed: false and
// CLI error) even if the exception is in NotCheckedExceptions.
// order engine-dedupe-jscpd-skip-fails-closed-20261027
func TestRunDedupeScan_Negative_UnscannedLanguageExceptionFailsOnForeignSkip(t *testing.T) {
	t.Setenv("PRAETOR_JSCPD_BIN", "/nonexistent/jscpd")
	dir := dedupeFixtureDir(t, "clean.go", dedupeCleanSource)
	writeFixtureFile(t, dir, "interop.c", "int f(void) { return 0; }\n")
	expires := time.Now().AddDate(0, 0, 30).Format(config.ExceptionDateLayout)
	manifest := fmt.Sprintf(`exceptions:
  - rule: HISS-19
    path: interop.c
    reason: C interop files
    category: A
    expires: %s
`, expires)
	writeFixtureFile(t, dir, config.ManifestFileName, manifest)

	out, err := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	if err == nil {
		t.Fatalf("scan with missing foreign scanner must fail closed, got nil: %s", out)
	}
	mustErrContain(t, err, "foreign clone scan skipped")
	mustContain(t, out,
		"Passed:            false",
		"Not Checked Exceptions (1):",
		"- exceptions entry interop.c (HISS-19): c not scanned by this run; not checked",
	)
	if strings.Contains(out, "Stale Exceptions") {
		t.Errorf("unscanned exception must not be reported as stale:\n%s", out)
	}
}

func TestRunDedupeScan_Negative_MixedExceptionsFailsOnStaleOnly(t *testing.T) {
	dir := dedupeFixtureDir(t, "clean.go", dedupeCleanSource)
	writeFixtureFile(t, dir, "README.md", "# docs\n")
	expires := time.Now().AddDate(0, 0, 30).Format(config.ExceptionDateLayout)
	manifest := fmt.Sprintf(`exceptions:
  - rule: HISS-19
    path: clean.go
    reason: clean file has no clones
    category: A
    expires: %s
  - rule: HISS-19
    path: README.md
    reason: doc files
    category: A
    expires: %s
`, expires, expires)
	writeFixtureFile(t, dir, config.ManifestFileName, manifest)

	out, err := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	if err == nil {
		t.Fatal("scan with stale Go exception must fail")
	}
	mustErrContain(t, err, "1 stale exception(s)")
	mustContain(t, out,
		"Stale Exceptions (1):",
		"- exceptions entry clean.go (HISS-19): excuses no duplicate function block; remove the entry",
		"Not Checked Exceptions (1):",
		"- exceptions entry README.md (HISS-19): unknown not scanned by this run; not checked",
	)
}

func TestRunDedupeScan_Boundary_NoGoWithUnscannedExceptionReturnsNil(t *testing.T) {
	dir := dedupeFixtureDir(t, "README.md", "# not go\n")
	expires := time.Now().AddDate(0, 0, 30).Format(config.ExceptionDateLayout)
	manifest := fmt.Sprintf(`exceptions:
  - rule: HISS-19
    path: README.md
    reason: non-Go file
    category: A
    expires: %s
`, expires)
	writeFixtureFile(t, dir, config.ManifestFileName, manifest)

	out, err := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	if err != nil {
		t.Fatalf("a repository with no Go sources and unscanned non-foreign exception must not fail: %v\n%s", err, out)
	}
	mustContain(t, out,
		"Not applicable: no Go sources found",
		"Not Checked Exceptions (1):",
		"- exceptions entry README.md (HISS-19): unknown not scanned by this run; not checked",
	)
	if strings.Contains(out, "Stale Exceptions") {
		t.Errorf("unscanned exception must not be reported as stale:\n%s", out)
	}
}

// stubPinnedJscpd makes the test binary the jscpd the scan runs, at the pinned version
// (testsupport.UseFakeJscpd; order engine-dedupe-jscpd-skip-fails-closed-20261027).
func stubPinnedJscpd(t *testing.T) {
	t.Helper()
	testsupport.UseFakeJscpd(t, "jscpd "+dedupe.JscpdVersion)
}

func TestRunDedupeScan_Planted_VersionMismatchFailsClosed(t *testing.T) {
	// order engine-dedupe-jscpd-skip-fails-closed-20261027
	testsupport.UseFakeJscpd(t, "jscpd 5.4.1")

	dir := dedupeFixtureDir(t, "clean.go", dedupeCleanSource)
	writeFixtureFile(t, dir, "script.py", "print('hello')\n")

	// CLI text mode must return error.
	_, textErr := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	if textErr == nil {
		t.Fatal("expected text mode to return error on foreign scan version mismatch, got nil")
	}

	// CLI --json mode must return error and report Passed=false.
	jsonOut, jsonErr := captureStdout(t, func() error { return runDedupeScan([]string{"--json", dir}) })
	if jsonErr == nil {
		t.Fatal("expected --json mode to return error on foreign scan version mismatch, got nil")
	}
	var report dedupe.DedupeReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("unmarshal json: %v\noutput: %s", err, jsonOut)
	}
	if report.Passed {
		t.Fatal("expected report.Passed=false on foreign scan version mismatch, got true")
	}
	if !strings.Contains(report.ForeignSkipped, "jscpd 5.4.1") || !strings.Contains(report.ForeignSkipped, "jscpd 5.4.2") {
		t.Fatalf("ForeignSkipped = %q, want it to name %q and %q", report.ForeignSkipped, "jscpd 5.4.1", "jscpd 5.4.2")
	}
}

func TestRunDedupeScan_Planted_MissingBinaryFailsClosed(t *testing.T) {
	// order engine-dedupe-jscpd-skip-fails-closed-20261027
	missingBin := filepath.Join(t.TempDir(), "nonexistent-jscpd-bin")
	t.Setenv("PRAETOR_JSCPD_BIN", missingBin)

	dir := dedupeFixtureDir(t, "clean.go", dedupeCleanSource)
	writeFixtureFile(t, dir, "script.py", "print('hello')\n")

	// CLI text mode must return error.
	_, textErr := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	if textErr == nil {
		t.Fatal("expected text mode to return error on missing foreign binary, got nil")
	}

	// CLI --json mode must return error and report Passed=false.
	jsonOut, jsonErr := captureStdout(t, func() error { return runDedupeScan([]string{"--json", dir}) })
	if jsonErr == nil {
		t.Fatal("expected --json mode to return error on missing foreign binary, got nil")
	}
	var report dedupe.DedupeReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("unmarshal json: %v\noutput: %s", err, jsonOut)
	}
	if report.Passed {
		t.Fatal("expected report.Passed=false on missing foreign binary, got true")
	}
	if !strings.Contains(report.ForeignSkipped, strconv.Quote(missingBin)) {
		t.Fatalf("ForeignSkipped = %q, want it to name binary path %q", report.ForeignSkipped, missingBin)
	}
}

func TestRunDedupeScan_Planted_PinnedStubPasses(t *testing.T) {
	// order engine-dedupe-jscpd-skip-fails-closed-20261027
	testsupport.UseFakeJscpd(t, "jscpd "+dedupe.JscpdVersion)

	dir := dedupeFixtureDir(t, "clean.go", dedupeCleanSource)
	writeFixtureFile(t, dir, "script.py", "print('hello')\n")

	jsonOut, err := captureStdout(t, func() error { return runDedupeScan([]string{"--json", dir}) })
	if err != nil {
		t.Fatalf("expected pinned stub to pass, got err: %v", err)
	}
	var report dedupe.DedupeReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("unmarshal json: %v\noutput: %s", err, jsonOut)
	}
	if !report.Passed {
		t.Fatalf("expected report.Passed=true with pinned stub, got false: %+v", report)
	}
	if report.ForeignScanner != "jscpd "+dedupe.JscpdVersion {
		t.Fatalf("ForeignScanner = %q, want %q", report.ForeignScanner, "jscpd "+dedupe.JscpdVersion)
	}
}

func TestRunDedupeScan_Planted_BoundaryNoForeignFilesWithWrongStubPasses(t *testing.T) {
	// order engine-dedupe-jscpd-skip-fails-closed-20261027
	testsupport.UseFakeJscpd(t, "jscpd 5.4.1")

	dir := dedupeFixtureDir(t, "clean.go", dedupeCleanSource)

	if err := runDedupeScan([]string{dir}); err != nil {
		t.Fatalf("clean repo without foreign files must pass without asking stub: %v", err)
	}
}

// TestDedupeVerdict_Negative_ForeignDuplicateBlockFails checks that an unexcused foreign clone group fails the dedupe verdict.
func TestDedupeVerdict_Negative_ForeignDuplicateBlockFails(t *testing.T) {
	report := &dedupe.DedupeReport{
		Applicable: true, Passed: false,
		ForeignDuplicates: []dedupe.DuplicateGroup{{
			Language: "rust", LOC: 10,
			Locations: []dedupe.FileLocation{
				{Path: "src/a.rs", Line: 1, EndLine: 10},
				{Path: "src/b.rs", Line: 1, EndLine: 10},
			},
		}},
	}
	err := dedupeVerdict(report)
	mustErrContain(t, err, "1 foreign duplicate block group")
	mustErrContain(t, err, "src/a.rs:1-10")
}

// TestDedupeVerdict_Positive_ForeignExceptedPasses checks that a foreign group covered by an exception leaves the verdict passing.
func TestDedupeVerdict_Positive_ForeignExceptedPasses(t *testing.T) {
	report := &dedupe.DedupeReport{
		Applicable: true, Passed: true,
		ForeignExcepted: []dedupe.DuplicateGroup{{Language: "rust", LOC: 10}},
	}
	if err := dedupeVerdict(report); err != nil {
		t.Fatalf("excepted foreign clone must pass verdict: %v", err)
	}
}

// TestRunDedupeScan_Negative_PlantedRustForeignDuplicateFails checks that the scan command fails on a planted Rust clone pair.
func TestRunDedupeScan_Negative_PlantedRustForeignDuplicateFails(t *testing.T) {
	dir := dedupeFixtureDir(t, "main.go", "package main\nfunc main() {}\n")
	writeFixtureFile(t, dir, "src/lib.rs", "fn shared_impl() {}\n")
	writeFixtureFile(t, dir, "src/util.rs", "fn shared_impl() {}\n")
	lib := filepath.Join(dir, "src", "lib.rs")
	util := filepath.Join(dir, "src", "util.rs")
	canned := fmt.Sprintf(`{"duplicates":[{"format":"rust","lines":12,"tokens":60,
		"firstFile":{"name":%q,"start":1,"end":12},
		"secondFile":{"name":%q,"start":1,"end":12}}]}`, lib, util)
	t.Setenv("PRAETOR_TEST_FAKE_JSCPD", "1")
	t.Setenv("PRAETOR_JSCPD_BIN", os.Args[0])
	t.Setenv("PRAETOR_TEST_FAKE_JSCPD_REPORT_CONTENT", canned)

	out, err := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	mustErrContain(t, err, "1 foreign duplicate block group")
	mustContain(t, out, "Foreign Duplicate Blocks (1):", "src/lib.rs", "Passed:            false")
}

// TestRunDedupeScan_Positive_PlantedRustForeignDuplicateExcepted checks that the scan command passes when both Rust files carry live fingerprint-scoped exceptions.
func TestRunDedupeScan_Positive_PlantedRustForeignDuplicateExcepted(t *testing.T) {
	dir := dedupeFixtureDir(t, "main.go", "package main\nfunc main() {}\n")
	writeFixtureFile(t, dir, "src/lib.rs", "fn shared_impl() {}\n")
	writeFixtureFile(t, dir, "src/util.rs", "fn shared_impl() {}\n")
	lib := filepath.Join(dir, "src", "lib.rs")
	util := filepath.Join(dir, "src", "util.rs")
	canned := fmt.Sprintf(`{"duplicates":[{"format":"rust","lines":12,"tokens":60,"fragment":"fn shared_impl() {}",
		"firstFile":{"name":%q,"start":1,"end":12},
		"secondFile":{"name":%q,"start":1,"end":12}}]}`, lib, util)
	t.Setenv("PRAETOR_TEST_FAKE_JSCPD", "1")
	t.Setenv("PRAETOR_JSCPD_BIN", os.Args[0])
	t.Setenv("PRAETOR_TEST_FAKE_JSCPD_REPORT_CONTENT", canned)
	unguarded, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{RepoPath: dir})
	if err != nil || len(unguarded.ForeignDuplicates) != 1 {
		t.Fatalf("unguarded rust scan: err=%v groups=%d", err, len(unguarded.ForeignDuplicates))
	}
	fp := unguarded.ForeignDuplicates[0].Hash[:12]
	expires := time.Now().AddDate(0, 0, 30).Format(config.ExceptionDateLayout)
	manifest := fmt.Sprintf(`exceptions:
  - rule: HISS-19
    path: src/lib.rs
    fingerprint: %s
    reason: "Category D: shared fixture clones"
    expires: %s
  - rule: HISS-19
    path: src/util.rs
    fingerprint: %s
    reason: "Category D: shared fixture clones"
    expires: %s
`, fp, expires, fp, expires)
	writeFixtureFile(t, dir, config.ManifestFileName, manifest)

	if err := runDedupeScan([]string{dir}); err != nil {
		t.Fatalf("excepted rust duplicate must pass: %v", err)
	}
}

// TestRunDedupeScan_Negative_GoFreeForeignDuplicateFailsTextAndJSON verifies a Rust-only clone
// fails in both text and JSON while distinguishing Go score inapplicability from foreign coverage.
func TestRunDedupeScan_Negative_GoFreeForeignDuplicateFailsTextAndJSON(t *testing.T) {
	dir := dedupeFixtureDir(t, "src/lib.rs", "fn shared_impl() {}\n")
	writeFixtureFile(t, dir, "src/util.rs", "fn shared_impl() {}\n")
	lib := filepath.Join(dir, "src", "lib.rs")
	util := filepath.Join(dir, "src", "util.rs")
	canned := fmt.Sprintf(`{"duplicates":[{"format":"rust","lines":12,"tokens":60,"fragment":"fn shared_impl() {}",
		"firstFile":{"name":%q,"start":1,"end":12},
		"secondFile":{"name":%q,"start":1,"end":12}}]}`, lib, util)
	t.Setenv("PRAETOR_TEST_FAKE_JSCPD", "1")
	t.Setenv("PRAETOR_JSCPD_BIN", os.Args[0])
	t.Setenv("PRAETOR_TEST_FAKE_JSCPD_REPORT_CONTENT", canned)

	out, textErr := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	mustErrContain(t, textErr, "1 foreign duplicate block group")
	mustContain(t, out,
		"Not applicable: no Go sources found; Go AST cleanliness score is not measured.",
		"Passed:            false",
		"Foreign Duplicate Blocks (1):",
	)
	if strings.Contains(out, "Not Scanned:") {
		t.Fatalf("scanned Rust files must not appear in Not Scanned:\n%s", out)
	}

	jsonOut, jsonErr := captureStdout(t, func() error { return runDedupeScan([]string{"--json", dir}) })
	mustErrContain(t, jsonErr, "1 foreign duplicate block group")
	var report dedupe.DedupeReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("unmarshal Go-free JSON report: %v\n%s", err, jsonOut)
	}
	if report.Applicable || report.Passed || report.CleanlinessScore != 0 ||
		report.ForeignScanned["rust"] != 2 || len(report.Unscanned) != 0 || len(report.ForeignDuplicates) != 1 {
		t.Fatalf("unexpected Go-free failing JSON report: %+v", report)
	}
}

func TestRunDedupeScan_Planted_NotApplicableWrongStubReturnsError(t *testing.T) {
	// order engine-dedupe-jscpd-skip-fails-closed-20261027
	testsupport.UseFakeJscpd(t, "jscpd 5.4.1")

	dir := dedupeFixtureDir(t, "script.py", "print('hello')\n")

	_, textErr := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	if textErr == nil {
		t.Fatal("expected not-applicable fixture with wrong stub to return error in text mode, got nil")
	}

	_, jsonErr := captureStdout(t, func() error { return runDedupeScan([]string{"--json", dir}) })
	if jsonErr == nil {
		t.Fatal("expected not-applicable fixture with wrong stub to return error in --json mode, got nil")
	}
}

// cliLiteralCloneFixtures returns a package-level literal file and a function-scoped literal file sharing one 12-line Config literal.
func cliLiteralCloneFixtures() (string, string) {
	var fields, pkgLit, fnLit strings.Builder
	fields.WriteString("type Config struct {\n")
	pkgLit.WriteString("Config{\n")
	fnLit.WriteString("Config{\n")
	for i := 1; i <= 10; i++ {
		idx := fmt.Sprintf("%02d", i)
		fields.WriteString("\tF" + idx + " string\n")
		pkgLit.WriteString("\tF" + idx + ": \"cli-" + idx + "\",\n")
		fnLit.WriteString("\t\tF" + idx + ": \"cli-" + idx + "\",\n")
	}
	fields.WriteString("}\n")
	pkgLit.WriteString("}")
	fnLit.WriteString("\t}")
	fileA := "package sample\n\n" + fields.String() + "\nvar DefaultCfg = " + pkgLit.String() + "\n"
	fileB := "package sample\n\nfunc BuildBeta(count int) Config {\n\ttotal := count * 2\n\ttotal++\n\tcfg := " +
		fnLit.String() + "\n\tif total < 0 {\n\t\tcfg.F01 = \"neg\"\n\t}\n\treturn cfg\n}\n"
	return fileA, fileB
}

// TestRunDedupeScan_LiteralClonesCLI_3D verifies CLI rendering and verdict text for unexcused, excepted, and mixed composite literal clones.
func TestRunDedupeScan_LiteralClonesCLI_3D(t *testing.T) {
	fileA, fileB := cliLiteralCloneFixtures()
	dir := dedupeFixtureDir(t, "a.go", fileA)
	writeFixtureFile(t, dir, "b.go", fileB)

	out, err := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	mustErrContain(t, err, "0 duplicate function group(s), 1 duplicate literal group(s)")
	mustContain(t, out, "Duplicate Literal Clones (1):", "      - a.go:16-27\n", "      - b.go:6-17 in BuildBeta()\n")
	if strings.Contains(out, "Duplicate Function Blocks") || strings.Contains(out, "in ()") {
		t.Fatalf("literal-only scan printed function header or empty func name:\n%s", out)
	}

	expires := time.Now().AddDate(0, 0, 30).Format(config.ExceptionDateLayout)
	manifest := fmt.Sprintf("exceptions:\n  - rule: HISS-19\n    path: a.go\n    reason: \"Category D: cli literal fixture\"\n    expires: %s\n  - rule: HISS-19\n    path: b.go\n    reason: \"Category D: cli literal fixture\"\n    expires: %s\n", expires, expires)
	writeFixtureFile(t, dir, config.ManifestFileName, manifest)
	excOut, excErr := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	if excErr != nil {
		t.Fatalf("excepted literal clones must pass: %v", excErr)
	}
	mustContain(t, excOut, "Passed:            true", "Excepted Duplicate Literal Clones (1):", "      - a.go:16-27\n", "      - b.go:6-17 in BuildBeta()\n")
	if strings.Contains(excOut, "Excepted Duplicate Function Blocks") {
		t.Fatalf("excepted literal clones printed as function blocks:\n%s", excOut)
	}

	if err := os.Remove(filepath.Join(dir, config.ManifestFileName)); err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, dir, "fn.go", deepCopyGeneratedClonesFixture)
	mixedOut, mixedErr := captureStdout(t, func() error { return runDedupeScan([]string{dir}) })
	mustErrContain(t, mixedErr, "1 duplicate function group(s), 1 duplicate literal group(s)")
	mustContain(t, mixedOut, "Duplicate Function Blocks (1):", "Duplicate Literal Clones (1):")
}
