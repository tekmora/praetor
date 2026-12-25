package dedupe_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/dedupe"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/tools/secrets"
)

func TestScanRepo_Positive_DuplicatesAndSprawl(t *testing.T) {
	tmp := t.TempDir()
	writeFile(t, tmp, "go.mod", "module github.com/cordanaLLM/praetor\n")

	file1 := `package test
import "fmt"
func ProcessDataA(x int) int {
	fmt.Println("step 1")
	fmt.Println("step 2")
	fmt.Println("step 3")
	fmt.Println("step 4")
	return x * 2
}
`
	file2 := `package test
import "fmt"
func ProcessDataB(x int) int {
	fmt.Println("step 1")
	fmt.Println("step 2")
	fmt.Println("step 3")
	fmt.Println("step 4")
	return x * 2
}
`
	sprawlFile := `package test
import "os/exec"
func CallGit() {
	_ = exec.Command("git", "status")
}
`
	if err := os.WriteFile(filepath.Join(tmp, "a.go"), []byte(file1), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "b.go"), []byte(file2), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "c.go"), []byte(sprawlFile), 0644); err != nil {
		t.Fatal(err)
	}

	report, err := dedupe.ScanRepo(tmp)
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}

	if len(report.Duplicates) != 1 {
		t.Fatalf("expected 1 duplicate group, got %d", len(report.Duplicates))
	}
	if len(report.Duplicates[0].Locations) != 2 {
		t.Fatalf("expected 2 locations in duplicate group, got %d", len(report.Duplicates[0].Locations))
	}
	if len(report.SprawlItems) != 1 {
		t.Fatalf("expected 1 sprawl item, got %d", len(report.SprawlItems))
	}
	// The advice must name both audited entry points. util.RunGit alone inherits the
	// ambient environment and the inspected repository's configuration, which reproduced
	// the defect the rule exists to prevent; util.RunGitProbe alone is read-only by
	// construction, so a clone or a commit that follows it loses its hooks at a five-second
	// cap. .golangci.yml forbidigo names the same pair for the same call, and
	// TestScanRepo_Boundary_SprawlAdviceMatchesTheLinterRule binds the two files.
	replacement := report.SprawlItems[0].Replacement
	for _, want := range []string{"util.RunGit(", "util.RunGitProbe("} {
		if !strings.Contains(replacement, want) {
			t.Errorf("sprawl replacement = %q, want it to name %s", replacement, want)
		}
	}
	if report.Passed {
		t.Fatal("expected report to fail due to duplicates and sprawl")
	}
}

// TestScanRepo_Positive_CommandContextGitIsReported is the regression for the
// exec.CommandContext arm of the sprawl rule.
//
// Measured before the fix: the rule admitted CommandContext by name and then asserted the
// literal "git" at Args[0], which for CommandContext is the context expression and never a
// BasicLit, so the arm was dead by construction and the call was never reported.
func TestScanRepo_Positive_CommandContextGitIsReported(t *testing.T) {
	tmp := t.TempDir()
	writeFile(t, tmp, "go.mod", "module github.com/cordanaLLM/praetor\n")
	source := `package test

import (
	"context"
	"os/exec"
)

func CallGit(ctx context.Context, tool string) {
	_ = exec.CommandContext(ctx, "git", "status")
	// Negative: a name that is not a literal "git", a non-git binary, and a call with no
	// name argument at all must stay unreported.
	_ = exec.CommandContext(ctx, tool, "status")
	_ = exec.CommandContext(ctx, "go", "build")
	_ = exec.Command(tool, "status")
	_ = exec.CommandContext(ctx)
}
`
	if err := os.WriteFile(filepath.Join(tmp, "ctx.go"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := dedupe.ScanRepo(tmp)
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if len(report.SprawlItems) != 1 {
		t.Fatalf("SprawlItems = %+v, want exactly the CommandContext git call", report.SprawlItems)
	}
	if pattern := report.SprawlItems[0].Pattern; !strings.Contains(pattern, "CommandContext") {
		t.Errorf("pattern = %q, want it to name the CommandContext form", pattern)
	}
	if report.Passed {
		t.Error("a repository with an unresolved sprawl finding must not pass")
	}
}

// utilCommandGitSource runs git through util's generic command entry points, next to calls
// the sprawl rule must leave alone.
const utilCommandGitSource = `package sample

import (
	"context"

	"github.com/cordanaLLM/praetor/internal/util"
)

func CallGit(ctx context.Context, dir, tool string) {
	_, _ = util.RunCommand(ctx, dir, "git", "status")
	_, _ = util.RunCommandBytes(ctx, dir, "git", 4096, "ls-files", "-z")
	// Negative: the git helpers themselves, a non-git binary, a name that is not a literal
	// "git", and calls too short to carry a name must stay unreported.
	_, _ = util.RunGit(ctx, dir, "status")
	_, _ = util.RunGitBytes(ctx, dir, 4096, "status")
	_, _ = util.RunCommand(ctx, dir, "go", "build")
	_, _ = util.RunCommandBytes(ctx, dir, tool, 4096, "status")
	_, _ = util.RunCommand(ctx, dir)
	_, _ = util.RunCommandBytes(ctx, "git")
}
`

// TestScanRepo_Positive_UtilCommandGitIsReported is the regression for the util arm of the
// sprawl rule (BUG-818).
//
// Measured before the fix: the rule matched the exec package only, so git run through
// util.RunCommand or util.RunCommandBytes was never reported, and four production call sites
// ran git outside the git helpers with a clean scan.
func TestScanRepo_Positive_UtilCommandGitIsReported(t *testing.T) {
	tmp := t.TempDir()
	writeFile(t, tmp, "go.mod", "module github.com/cordanaLLM/praetor\n")
	writeFile(t, tmp, "cmd/sample/git.go", utilCommandGitSource)

	report, err := dedupe.ScanRepo(tmp)
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	want := map[int]string{
		10: `util.RunCommand(ctx, dir, "git", ...)`,
		11: `util.RunCommandBytes(ctx, dir, "git", maxBytes, ...)`,
	}
	if len(report.SprawlItems) != len(want) {
		t.Fatalf("SprawlItems = %+v, want exactly the two util git calls", report.SprawlItems)
	}
	for _, item := range report.SprawlItems {
		if item.File != "cmd/sample/git.go" || want[item.Line] != item.Pattern {
			t.Errorf("sprawl item %+v, want one of %v in cmd/sample/git.go", item, want)
		}
		if !strings.Contains(item.Replacement, "util.RunGitBytes(") {
			t.Errorf("replacement %q does not name the bounded-output git helper", item.Replacement)
		}
	}
	if report.Passed {
		t.Error("a repository with an unresolved sprawl finding must not pass")
	}
}

// TestScanRepo_Boundary_UtilPackageIsExempt pins the edge of the util arm: the same source
// that fails under cmd/ passes inside internal/util, which implements the git helpers on top
// of these entry points.
func TestScanRepo_Boundary_UtilPackageIsExempt(t *testing.T) {
	tmp := t.TempDir()
	writeFile(t, tmp, "go.mod", "module github.com/cordanaLLM/praetor\n")
	writeFile(t, tmp, "internal/util/git.go", utilCommandGitSource)

	report, err := dedupe.ScanRepo(tmp)
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if len(report.SprawlItems) != 0 || !report.Passed {
		t.Fatalf("internal/util reported %+v (passed %v), want it exempt", report.SprawlItems, report.Passed)
	}
}

// TestScanRepo_Boundary_ManagedAssetIsExempt: the source that fails anywhere else passes as a
// managed asset family's asset, a standalone program adoption writes into a repository without
// internal/util, and fails again one directory over.
func TestScanRepo_Boundary_ManagedAssetIsExempt(t *testing.T) {
	tmp := t.TempDir()
	writeFile(t, tmp, "go.mod", "module github.com/cordanaLLM/praetor\n")
	writeFile(t, tmp, "tools/apicompat/gate/main.go", utilCommandGitSource)
	report, err := dedupe.ScanRepo(tmp)
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if len(report.SprawlItems) != 0 || !report.Passed {
		t.Fatalf("the managed gate asset reported %+v (passed %v), want it exempt", report.SprawlItems, report.Passed)
	}
	other := t.TempDir()
	writeFile(t, other, "go.mod", "module github.com/cordanaLLM/praetor\n")
	writeFile(t, other, "tools/apicompat/other/main.go", utilCommandGitSource)
	report, err = dedupe.ScanRepo(other)
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if len(report.SprawlItems) == 0 || report.Passed {
		t.Fatal("a file beside the managed asset was exempt too")
	}
}

// TestScanRepo_Boundary_SecretsGate limits direct git execution to the emitted gate files.
func TestScanRepo_Boundary_SecretsGate(t *testing.T) {
	const source = `package main
import ("context"; "os/exec")
func walk(ctx context.Context) { _ = exec.CommandContext(ctx, "git", "rev-list", "HEAD") }
`
	dir := t.TempDir()
	writeFile(t, dir, "go.mod", "module github.com/cordanaLLM/praetor\n")
	writeFile(t, dir, secrets.Directory+"/"+secrets.GateFile, source)
	report, err := dedupe.ScanRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Passed || len(report.SprawlItems) != 0 {
		t.Fatalf("emitted secrets gate reported sprawl: %+v", report.SprawlItems)
	}

	const sibling = secrets.Directory + "/gate/other.go"
	writeFile(t, dir, sibling, source)
	report, err = dedupe.ScanRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.Passed || len(report.SprawlItems) != 1 || report.SprawlItems[0].File != sibling {
		t.Fatalf("want a single git finding in %s, got %+v", sibling, report.SprawlItems)
	}
}

// TestScanRepoGitScope_Negative_HostileFsmonitorNeverRuns is the regression for the scan
// running under the scanned repository's control.
//
// Measured before the fix: a fixture repository whose local config sets core.fsmonitor to a
// shell script executed that script during ScanRepoContext and still reported Passed.
func TestScanRepoGitScope_Negative_HostileFsmonitorNeverRuns(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fsmonitor fixture is a POSIX shell script")
	}
	dir, aux := t.TempDir(), t.TempDir()
	marker := filepath.Join(aux, "fsmonitor-ran")
	hook := filepath.Join(aux, "hostile.sh")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\n: > "+marker+"\nexit 1\n"), 0o700); err != nil {
		t.Fatalf("write fsmonitor fixture: %v", err)
	}
	runGit(t, dir, "init")
	writeFile(t, dir, "tracked.go", duplicateBody)
	runGit(t, dir, "add", "tracked.go")
	runGit(t, dir, "config", "core.fsmonitor", hook)
	runGit(t, dir, "config", "core.hooksPath", filepath.Join(aux, "hooks"))

	report, err := dedupe.ScanRepoContext(t.Context(), dir)
	if err != nil {
		t.Fatalf("scan under a hostile configuration failed: %v", err)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Error("the scanned repository's fsmonitor command executed during the scan")
	}
	// Boundary: isolation must not cost the inventory. The tracked source is still there.
	if report.TotalFilesScanned != 1 {
		t.Errorf("TotalFilesScanned = %d, want the one tracked source", report.TotalFilesScanned)
	}
}

// TestScanRepo_Negative_FailsWithoutReport drives the exported ScanRepo wrapper, not only
// ScanRepoContext: a missing root or an unparsable source must yield an error and no
// report, never a clean score.
func TestScanRepo_Negative_FailsWithoutReport(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	if report, err := dedupe.ScanRepo(missing); err == nil || report != nil {
		t.Fatalf("missing root must fail: %+v, %v", report, err)
	}
	broken := t.TempDir()
	writeFile(t, broken, "source.go", "package broken\nfunc (")
	if report, err := dedupe.ScanRepo(broken); err == nil || report != nil {
		t.Fatalf("unparsable source must fail: %+v, %v", report, err)
	}
}

func TestScanRepo_Boundary_SmallFunctionsIgnored(t *testing.T) {
	tmp := t.TempDir()
	// Trivial 2-line functions should not trigger duplicate detection
	file1 := "package test\nfunc GetA() int {\n\treturn 1\n}\n"
	file2 := "package test\nfunc GetB() int {\n\treturn 1\n}\n"

	if err := os.WriteFile(filepath.Join(tmp, "a.go"), []byte(file1), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "b.go"), []byte(file2), 0644); err != nil {
		t.Fatal(err)
	}

	report, err := dedupe.ScanRepo(tmp)
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if len(report.Duplicates) != 0 {
		t.Fatalf("expected 0 duplicates for small functions, got %d", len(report.Duplicates))
	}
	if !report.Passed {
		t.Fatal("expected clean repo to pass")
	}
}

// scanSources writes each source into a fresh directory and scans it.
func scanSources(t *testing.T, sources map[string]string) *dedupe.DedupeReport {
	t.Helper()
	dir := t.TempDir()
	for name, src := range sources {
		writeFile(t, dir, name, src)
	}
	report, err := dedupe.ScanRepoContext(t.Context(), dir)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	return report
}

// Renaming the locals of a copied function used to produce a different hash, so the cheapest
// possible copy escaped the rule. Parameters, receivers, results, short declarations, range
// variables and closure parameters are all renamed before hashing.
func TestScanRepo_Positive_RenamedLocalsStillMatch(t *testing.T) {
	report := scanSources(t, map[string]string{
		"a.go": "package p\n\nfunc Sum(items []int, scale int) (total int) {\n\tfor _, item := range items {\n\t\ttotal += item * scale\n\t}\n\tdouble := func(v int) int { return v * 2 }\n\ttotal = double(total)\n\treturn total\n}\n",
		"b.go": "package p\n\ntype T struct{}\n\nfunc (t T) Add(values []int, factor int) (acc int) {\n\tfor _, value := range values {\n\t\tacc += value * factor\n\t}\n\ttwice := func(n int) int { return n * 2 }\n\tacc = twice(acc)\n\treturn acc\n}\n",
	})
	if len(report.Duplicates) != 1 || len(report.Duplicates[0].Locations) != 2 {
		t.Fatalf("copies differing only in local names must form one clone group, got %+v", report.Duplicates)
	}
	if report.Passed {
		t.Error("a clone group must fail the scan")
	}
}

// Renaming is by first use, so a body that reads a different local in the same place,
// a different field, or a different package-level name is still distinct.
func TestScanRepo_Negative_DistinctBodiesStayDistinct(t *testing.T) {
	base := "package p\n\nfunc F(x S) int {\n\ta := x.count\n\tb := x.total\n\tc := a + b\n\treturn %s\n}\n"
	for name, variant := range map[string]string{
		"other local":   strings.Replace(base, "%s", "b", 1),
		"other field":   strings.Replace(strings.Replace(base, "x.count", "x.size", 1), "%s", "a", 1),
		"package names": strings.Replace(base, "%s", "Limit", 1),
	} {
		t.Run(name, func(t *testing.T) {
			report := scanSources(t, map[string]string{"a.go": strings.Replace(base, "%s", "a", 1), "b.go": strings.Replace(variant, "func F", "func G", 1)})
			if len(report.Duplicates) != 0 {
				t.Fatalf("distinct bodies were merged into a clone group: %+v", report.Duplicates)
			}
		})
	}
}

// The size floor is unchanged: a two-statement copy stays below it even after renaming, and a
// three-statement copy at the floor is hashed.
func TestScanRepo_Boundary_CloneFloorAfterRenaming(t *testing.T) {
	two := scanSources(t, map[string]string{
		"a.go": "package p\n\nfunc A(x int) int {\n\ty := x + 1\n\treturn y\n}\n",
		"b.go": "package p\n\nfunc B(v int) int {\n\tw := v + 1\n\treturn w\n}\n",
	})
	if len(two.Duplicates) != 0 {
		t.Fatalf("a two-statement copy is below the floor, got %+v", two.Duplicates)
	}
	three := scanSources(t, map[string]string{
		"a.go": "package p\n\nfunc A(x int) int {\n\ty := x + 1\n\ty *= 2\n\treturn y\n}\n",
		"b.go": "package p\n\nfunc B(v int) int {\n\tw := v + 1\n\tw *= 2\n\treturn w\n}\n",
	})
	if len(three.Duplicates) != 1 {
		t.Fatalf("a three-statement renamed copy is at the floor and must match, got %+v", three.Duplicates)
	}
}

// Copies differing only in import aliasing must match as a single duplicate group.
func TestScanRepo_Positive_ImportAliasMatchesClone(t *testing.T) {
	fileA := `package p

import "example.com/lib/retry"

func DoRetries(x int) int {
	retry.Backoff(x)
	retry.Backoff(x + 1)
	retry.Backoff(x + 2)
	return x
}
`
	fileB := `package p

import rt "example.com/lib/retry"

func ExecuteRetries(v int) int {
	rt.Backoff(v)
	rt.Backoff(v + 1)
	rt.Backoff(v + 2)
	return v
}
`
	report := scanSources(t, map[string]string{
		"a.go": fileA,
		"b.go": fileB,
	})
	if len(report.Duplicates) != 1 || len(report.Duplicates[0].Locations) != 2 {
		t.Fatalf("expected 1 duplicate group with 2 locations, got %+v", report.Duplicates)
	}
	if report.Passed {
		t.Error("a clone group must fail the scan")
	}
}

// The same alias name bound to two different import paths must stay distinct.
func TestScanRepo_Negative_DistinctImportPathsStayDistinct(t *testing.T) {
	fileA := `package p

import rt "example.com/lib/retry"

func DoRetries(x int) int {
	rt.Backoff(x)
	rt.Backoff(x + 1)
	rt.Backoff(x + 2)
	return x
}
`
	fileB := `package p

import rt "example.com/other/retry"

func ExecuteRetries(v int) int {
	rt.Backoff(v)
	rt.Backoff(v + 1)
	rt.Backoff(v + 2)
	return v
}
`
	report := scanSources(t, map[string]string{
		"a.go": fileA,
		"b.go": fileB,
	})
	if len(report.Duplicates) != 0 {
		t.Fatalf("different import paths must not produce duplicate groups: %+v", report.Duplicates)
	}
	if !report.Passed {
		t.Errorf("clean scan without duplicates must pass, got report: %+v", report)
	}
}

// A local variable shadowing an import package name must not be rewritten as an import selector.
func TestScanRepo_Boundary_ShadowedImportPackageName(t *testing.T) {
	qualified := `package p

import "example.com/lib/retry"

func WorkA(x int) int {
	retry.Backoff(x)
	retry.Backoff(x + 1)
	retry.Backoff(x + 2)
	return x
}
`
	shadowed := `package p

import "example.com/lib/retry"

type Client struct{}

func (c Client) Backoff(int) {}

func WorkB(retry Client, x int) int {
	retry.Backoff(x)
	retry.Backoff(x + 1)
	retry.Backoff(x + 2)
	return x
}
`
	report := scanSources(t, map[string]string{
		"a.go": qualified,
		"b.go": shadowed,
	})
	if len(report.Duplicates) != 0 {
		t.Fatalf("shadowed import must not match package import: %+v", report.Duplicates)
	}
}

// Dot imports bind into the file block without a selector and remain unchanged.
func TestScanRepo_Boundary_DotImportUnchanged(t *testing.T) {
	dotA := `package p

import . "example.com/lib/retry"

func DotWorkA(x int) int {
	Backoff(x)
	Backoff(x + 1)
	Backoff(x + 2)
	return x
}
`
	dotB := `package p

import . "example.com/lib/retry"

func DotWorkB(y int) int {
	Backoff(y)
	Backoff(y + 1)
	Backoff(y + 2)
	return y
}
`
	report := scanSources(t, map[string]string{
		"a.go": dotA,
		"b.go": dotB,
	})
	if len(report.Duplicates) != 1 || len(report.Duplicates[0].Locations) != 2 {
		t.Fatalf("dot import copies must match each other, got %+v", report.Duplicates)
	}
}

func TestCadence_PositiveAndBoundary(t *testing.T) {
	tmp := t.TempDir()
	ctx := context.Background()

	// Initialize git repo
	_, err := util.RunGit(ctx, tmp, "init")
	if err != nil {
		t.Skip("git not available or init failed")
	}
	runGit(t, tmp, "config", "user.email", "test@example.com")
	runGit(t, tmp, "config", "user.name", "Praetor Test")

	// Commit 1
	writeFile(t, tmp, "README.md", "# Test\n")
	runGit(t, tmp, "add", "README.md")
	runGit(t, tmp, "commit", "-m", "init")

	// 1. Initial check: should run because never recorded
	status, err := dedupe.CheckCadence(ctx, tmp, dedupe.CadenceLimits{Commits: 5})
	if err != nil {
		t.Fatalf("check cadence failed: %v", err)
	}
	if !status.Due || status.CommitsSince != 1 {
		t.Fatalf("expected due with delta=1, got %+v", status)
	}

	// 2. Record cadence
	if err := dedupe.RecordCadence(ctx, tmp, 5); err != nil {
		t.Fatalf("record cadence failed: %v", err)
	}

	// 3. Check again immediately: delta should be 0, not due
	status, err = dedupe.CheckCadence(ctx, tmp, dedupe.CadenceLimits{Commits: 5})
	if err != nil {
		t.Fatalf("check cadence failed: %v", err)
	}
	if status.Due || status.CommitsSince != 0 || status.Reason != "" {
		t.Fatalf("expected not due with delta=0, got %+v", status)
	}
}

func TestCadence_Negative_NonGitDir(t *testing.T) {
	tmp := t.TempDir()
	ctx := context.Background()
	status, err := dedupe.CheckCadence(ctx, tmp, dedupe.CadenceLimits{Commits: 10})
	if err == nil {
		t.Fatal("expected error for non-git dir")
	}
	if status.Due || status.CommitsSince != 0 {
		t.Fatalf("expected zero status on error, got %+v", status)
	}
}

// cadenceRepo returns a repository with one recorded sweep, ready for growth to be committed.
func cadenceRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runGit(t, dir, "init")
	writeFile(t, dir, "main.go", "package main\n")
	commitAll(t, dir, "init")
	if err := dedupe.RecordCadence(t.Context(), dir, 20); err != nil {
		t.Fatalf("record cadence: %v", err)
	}
	return dir
}

func commitAll(t *testing.T, dir, message string) {
	t.Helper()
	runGit(t, dir, "add", "-A", ".")
	runGit(t, dir, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-q", "-m", message)
}

func goLines(n int) string {
	return "package p\n" + strings.Repeat("var _ = 1\n", n-1)
}

// A branch that adds a large amount of source in few commits used to leave the sweep undue,
// because the commit delta was the only input.
func TestCadence_Positive_SourceGrowthMakesSweepDue(t *testing.T) {
	dir := cadenceRepo(t)
	writeFile(t, dir, "big.go", goLines(12))
	commitAll(t, dir, "grow")

	status, err := dedupe.CheckCadence(t.Context(), dir, dedupe.CadenceLimits{Commits: 20, AddedLines: 10, AddedFiles: 50})
	if err != nil {
		t.Fatal(err)
	}
	if !status.Due || status.CommitsSince != 1 || status.AddedLines != 12 || status.AddedFiles != 1 {
		t.Fatalf("12 added lines against a 10-line threshold must make the sweep due, got %+v", status)
	}
	if !strings.Contains(status.Reason, "12 Go source lines") {
		t.Errorf("the reason must name the growth trigger, got %q", status.Reason)
	}

	writeFile(t, dir, "b.go", "package p\n")
	commitAll(t, dir, "second file")
	status, err = dedupe.CheckCadence(t.Context(), dir, dedupe.CadenceLimits{Commits: 20, AddedLines: 500, AddedFiles: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !status.Due || status.AddedFiles != 2 || !strings.Contains(status.Reason, "2 Go source files") {
		t.Fatalf("two added files against a two-file threshold must make the sweep due, got %+v", status)
	}
}

// Growth outside the clone detector's scope never makes a sweep due: tests, testdata and
// non-Go files are not what it reads.
func TestCadence_Negative_GrowthOutsideScopeIsIgnored(t *testing.T) {
	dir := cadenceRepo(t)
	writeFile(t, dir, "big_test.go", goLines(40))
	writeFile(t, dir, "testdata/fixture.go", goLines(40))
	writeFile(t, dir, "notes.md", strings.Repeat("line\n", 40))
	commitAll(t, dir, "out of scope")

	status, err := dedupe.CheckCadence(t.Context(), dir, dedupe.CadenceLimits{Commits: 20, AddedLines: 10, AddedFiles: 1})
	if err != nil {
		t.Fatal(err)
	}
	if status.Due || status.AddedLines != 0 || status.AddedFiles != 0 {
		t.Fatalf("growth outside Go production sources must not count, got %+v", status)
	}
}

// The thresholds are inclusive, one line below stays quiet, and a state file written before
// growth existed loads unchanged.
func TestCadence_Boundary_ThresholdsAndLegacyState(t *testing.T) {
	dir := cadenceRepo(t)
	writeFile(t, dir, "ten.go", goLines(10))
	commitAll(t, dir, "ten lines")

	for limit, due := range map[int]bool{10: true, 11: false} {
		status, err := dedupe.CheckCadence(t.Context(), dir, dedupe.CadenceLimits{Commits: 20, AddedLines: limit, AddedFiles: 50})
		if err != nil {
			t.Fatal(err)
		}
		if status.Due != due {
			t.Errorf("10 added lines against %d: due = %v, want %v (%+v)", limit, status.Due, due, status)
		}
	}

	head := strings.TrimSpace(gitOutput(t, dir, "rev-parse", "HEAD"))
	count := strings.TrimSpace(gitOutput(t, dir, "rev-list", "--count", "HEAD"))
	writeFile(t, dir, ".workingdir/cadence.json", `{"last_commit_sha":"`+head+`","last_commit_count":`+count+`,"last_run_at":"2026-01-01T00:00:00Z","threshold":20}`)
	status, err := dedupe.CheckCadence(t.Context(), dir, dedupe.CadenceLimits{})
	if err != nil {
		t.Fatalf("a state file in the original format must load: %v", err)
	}
	if status.Due || status.Unmeasured {
		t.Fatalf("a legacy state at HEAD is not due, got %+v", status)
	}
}

// A recorded commit that does not resolve to a commit in the repository cannot anchor a growth
// measurement, so the sweep is due rather than silently skipped. A value shaped like an option is refused as a
// revision, never parsed as a diff option.
func TestCadence_Negative_UnresolvableRecordedCommit(t *testing.T) {
	dir := cadenceRepo(t)
	for _, sha := range []string{strings.Repeat("0", 40), "--output=" + filepath.Join(dir, "leak"), ""} {
		writeFile(t, dir, ".workingdir/cadence.json", `{"last_commit_sha":"`+strings.ReplaceAll(sha, `\`, `\\`)+`","last_commit_count":1,"threshold":20}`)
		status, err := dedupe.CheckCadence(t.Context(), dir, dedupe.CadenceLimits{})
		if err != nil {
			t.Fatalf("recorded commit %q: %v", sha, err)
		}
		if !status.Due || !status.Unmeasured || !strings.Contains(status.Reason, "does not resolve to a commit in this repository") {
			t.Fatalf("recorded commit %q must make the sweep due as unmeasured, got %+v", sha, status)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "leak")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an option-shaped recorded commit reached git as an option: %v", err)
	}
}

const duplicateBody = `package sample
func example(value int) int {
	value += 1
	value *= 2
	value -= 3
	return value
}
`

func writeFile(t *testing.T, dir, path, content string) {
	t.Helper()
	full := filepath.Join(dir, path)
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	gitOutput(t, dir, args...)
}

func gitOutput(t *testing.T, dir string, args ...string) string {
	t.Helper()
	ctx, err := util.WithCommandEnvironment(t.Context(), testsupport.HermeticGitEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	output, err := util.RunGit(ctx, dir, args...)
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, output)
	}
	return output
}

func TestScanRepoGitScope(t *testing.T) {
	dir := t.TempDir()
	runGit(t, dir, "init")
	writeFile(t, dir, ".gitignore", ".claude/worktrees/\nignored/\n")
	writeFile(t, dir, "tracked.go", duplicateBody)
	writeFile(t, dir, ".claude/worktrees/clone/a.go", duplicateBody)
	writeFile(t, dir, "ignored/new.go", duplicateBody)
	runGit(t, dir, "add", ".gitignore", "tracked.go")
	report, err := dedupe.ScanRepoContext(t.Context(), dir)
	if err != nil || !report.Passed || report.TotalFilesScanned != 1 {
		t.Fatalf("ignored clone must not enter report: %+v, %v", report, err)
	}

	// A tracked source remains in scope even if an ignore rule later covers it.
	runGit(t, dir, "add", "--force", "ignored/new.go")
	writeFile(t, dir, " leading source.go", duplicateBody)
	report, err = dedupe.ScanRepoContext(t.Context(), dir)
	if err != nil || report.TotalFilesScanned != 3 || len(report.Duplicates) != 1 {
		t.Fatalf("tracked ignored and nonignored untracked sources must be scanned: %+v, %v", report, err)
	}
	locations := report.Duplicates[0].Locations
	if len(locations) != 3 || locations[0].Path != " leading source.go" {
		t.Fatalf("NUL-delimited inventory must preserve whitespace paths: %+v", locations)
	}
}

func TestScanRepoRejectsIncompleteSources(t *testing.T) {
	for _, content := range []string{"package broken\nfunc (", "package valid\n" + string(make([]byte, (1<<20)+1))} {
		dir := t.TempDir()
		writeFile(t, dir, "source.go", content)
		if report, err := dedupe.ScanRepoContext(t.Context(), dir); err == nil || report != nil {
			t.Fatalf("incomplete source must not yield clean report: %+v, %v", report, err)
		}
	}
}

func TestScanRepoContextAndRootErrors(t *testing.T) {
	dir := t.TempDir()
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := dedupe.ScanRepoContext(cancelled, dir); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	var absent context.Context
	if report, err := dedupe.ScanRepoContext(absent, dir); err == nil || report != nil {
		t.Fatalf("nil context must fail: %+v, %v", report, err)
	}
	if report, err := dedupe.ScanRepoContext(t.Context(), filepath.Join(dir, "missing")); err == nil || report != nil {
		t.Fatalf("missing root must fail: %+v, %v", report, err)
	}
	writeFile(t, dir, ".git", "gitdir: missing-metadata\n")
	if report, err := dedupe.ScanRepoContext(t.Context(), dir); err == nil || report != nil {
		t.Fatalf("corrupt Git metadata must not trigger filesystem fallback: %+v, %v", report, err)
	}
}

func TestCadenceCorruptStateFails(t *testing.T) {
	dir := t.TempDir()
	runGit(t, dir, "init")
	runGit(t, dir, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-m", "fixture")
	writeFile(t, dir, ".workingdir/cadence.json", "{")
	if _, err := dedupe.CheckCadence(t.Context(), dir, dedupe.CadenceLimits{Commits: 5}); err == nil {
		t.Fatal("corrupt cadence must not be treated as absent")
	}
}

func TestCadenceRejectsLinkedStateDirectory(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	runGit(t, dir, "init")
	runGit(t, dir, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-m", "fixture")
	if err := os.Symlink(outside, filepath.Join(dir, ".workingdir")); err != nil {
		t.Fatal(err)
	}
	if err := dedupe.RecordCadence(t.Context(), dir, 5); err == nil {
		t.Fatal("cadence write followed a symlink")
	}
	entries, err := os.ReadDir(outside)
	if err != nil || len(entries) != 0 {
		t.Fatalf("cadence write modified external directory: %v, %v", entries, err)
	}
}

// golangciConfig holds the build tags, forbidden calls and exclusions mirrored by the sprawl tests.
type golangciConfig struct {
	Run struct {
		BuildTags []string `yaml:"build-tags"`
	} `yaml:"run"`
	Linters struct {
		Exclusions struct {
			Rules []struct {
				Path    string   `yaml:"path"`
				Text    string   `yaml:"text"`
				Linters []string `yaml:"linters"`
			} `yaml:"rules"`
		} `yaml:"exclusions"`
		Settings struct {
			Forbidigo struct {
				Forbid []struct {
					Pattern string `yaml:"pattern"`
					Pkg     string `yaml:"pkg"`
					Msg     string `yaml:"msg"`
				} `yaml:"forbid"`
			} `yaml:"forbidigo"`
		} `yaml:"settings"`
	} `yaml:"linters"`
}

// auditedHelpers returns the util helper names a piece of advice recommends, read out of its
// "util.Name(" call forms. The names are derived from the advice rather than written down a
// third time, so an assertion built on them follows whatever the advice says.
func auditedHelpers(advice string) []string {
	parts := strings.Split(advice, "util.")
	names := make([]string, 0, len(parts))
	for _, part := range parts[1:] {
		if end := strings.Index(part, "("); end > 0 {
			names = append(names, part[:end])
		}
	}
	return names
}

// readGolangciConfig loads the repository lint rules for the sprawl parity checks.
func readGolangciConfig(t *testing.T) golangciConfig {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", ".golangci.yml"))
	if err != nil {
		t.Fatalf("read .golangci.yml: %v", err)
	}
	var cfg golangciConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("parse .golangci.yml: %v", err)
	}
	return cfg
}

// TestSecretsGateForbidigoMatchesAssets pins the lint tag and exact paths to the emitted inventory.
func TestSecretsGateForbidigoMatchesAssets(t *testing.T) {
	cfg := readGolangciConfig(t)
	if !slices.Contains(cfg.Run.BuildTags, secrets.BuildTag) {
		t.Errorf("golangci-lint must build the gate with tag %s", secrets.BuildTag)
	}
	paths := secrets.AssetPaths()
	for i := 0; i < len(paths) && i < secrets.MaxAssets; i++ {
		paths[i] = regexp.QuoteMeta(paths[i])
	}
	want := "^(" + strings.Join(paths, "|") + ")$"
	rules := cfg.Linters.Exclusions.Rules
	for i := 0; i < len(rules) && i < 4096; i++ {
		rule := rules[i]
		if rule.Path == want && rule.Text == `exec\.CommandContext` && slices.Equal(rule.Linters, []string{"forbidigo"}) {
			return
		}
	}
	t.Fatalf("missing forbidigo exclusion for exec.CommandContext at %s", want)
}

// forbiddenExecMessage returns the forbidigo message .golangci.yml prints for a direct
// os/exec constructor, and reports whether the rule is still there at all.
func forbiddenExecMessage(t *testing.T) (string, bool) {
	t.Helper()
	cfg := readGolangciConfig(t)
	for _, rule := range cfg.Linters.Settings.Forbidigo.Forbid {
		if strings.Contains(rule.Pkg, "os/exec") && strings.Contains(rule.Pattern, "Command") {
			return rule.Msg, true
		}
	}
	return "", false
}

// TestScanRepo_Boundary_SprawlAdviceMatchesTheLinterRule binds the two copies of one piece
// of advice so they cannot drift apart silently.
//
// The same bare git call is answered twice: internal/dedupe prints SprawlItem.Replacement
// when the sweep runs, and .golangci.yml forbidigo prints its own message when the linter
// runs. gitSprawlReplacement's comment asserted the two carry the same helper pair and
// nothing checked it, which is how the earlier contradiction (the linter naming one helper,
// the sweep naming another) got in. This reads the pair out of the scan's own advice and
// requires the linter message to name every helper in it: drop one from either file and this
// fails (HISS-20).
func TestScanRepo_Boundary_SprawlAdviceMatchesTheLinterRule(t *testing.T) {
	tmp := t.TempDir()
	writeFile(t, tmp, "go.mod", "module github.com/cordanaLLM/praetor\n")
	source := `package test

import "os/exec"

func CallGit() {
	_ = exec.Command("git", "status")
}
`
	if err := os.WriteFile(filepath.Join(tmp, "sprawl.go"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := dedupe.ScanRepo(tmp)
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if len(report.SprawlItems) != 1 {
		t.Fatalf("SprawlItems = %+v, want exactly the bare git call", report.SprawlItems)
	}

	helpers := auditedHelpers(report.SprawlItems[0].Replacement)
	// Boundary: fewer than two helpers means the advice stopped naming both audited entry
	// points, which is the defect this pair of assertions exists for -- not a reason to pass.
	if len(helpers) < 2 {
		t.Fatalf("sprawl advice %q names %v, want both audited entry points",
			report.SprawlItems[0].Replacement, helpers)
	}

	msg, ok := forbiddenExecMessage(t)
	if !ok {
		t.Fatal("no .golangci.yml forbidigo rule forbids the os/exec constructors any more")
	}
	for _, helper := range helpers {
		if !strings.Contains(msg, helper) {
			t.Errorf("the forbidigo message for exec.Command does not name util.%s: %q vs the sweep's %q",
				helper, msg, report.SprawlItems[0].Replacement)
		}
	}
}

const deepCopyGeneratedClonesSource = `package sample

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

const deepCopySingleAlphaSource = `package sample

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
`

const deepCopySingleBetaSource = `package sample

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

func writeStandardsManifest(t *testing.T, dir string, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, config.ManifestFileName), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func setupExceptedDeepCopyFixture(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	sourcePath := filepath.Join(tmp, "zz_generated.deepcopy.go")
	if err := os.WriteFile(sourcePath, []byte(deepCopyGeneratedClonesSource), 0o600); err != nil {
		t.Fatal(err)
	}

	manifest := `exceptions:
  - rule: HISS-19
    path: zz_generated.deepcopy.go
    reason: controller-gen DeepCopyInto clones
    expires: 2026-11-01
`
	writeStandardsManifest(t, tmp, manifest)
	return tmp
}

func assertDeepCopyExceptionEntry(t *testing.T, exc dedupe.ExceptionEntry) {
	t.Helper()
	if exc.Path != "zz_generated.deepcopy.go" || exc.Reason != "controller-gen DeepCopyInto clones" || exc.Expires != "2026-11-01" {
		t.Fatalf("unexpected exception entry in report: %+v", exc)
	}
}

func assertExceptedDeepCopyReport(t *testing.T, report *dedupe.DedupeReport) {
	t.Helper()
	if !report.Passed {
		t.Fatalf("expected report to pass with excepted clones, score: %.1f", report.CleanlinessScore)
	}
	if len(report.Duplicates) != 0 {
		t.Fatalf("expected 0 unexcused duplicates, got %d", len(report.Duplicates))
	}
	if len(report.Excepted) != 1 {
		t.Fatalf("expected 1 excepted duplicate group, got %d", len(report.Excepted))
	}
	if len(report.Excepted[0].Locations) != 2 {
		t.Fatalf("expected 2 locations in excepted group, got %d", len(report.Excepted[0].Locations))
	}
	if len(report.Excepted[0].Exceptions) != 1 {
		t.Fatalf("expected 1 exception entry in excepted group, got %d", len(report.Excepted[0].Exceptions))
	}
	assertDeepCopyExceptionEntry(t, report.Excepted[0].Exceptions[0])
	if report.CleanlinessScore != 100.0 {
		t.Fatalf("expected 100.0 score with excepted clones, got %.1f", report.CleanlinessScore)
	}
}

func TestScanRepo_Positive_DeepCopyIntoClonesInExceptedFilePassAndAreListedAsExcepted(t *testing.T) {
	tmp := setupExceptedDeepCopyFixture(t)

	today := time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
		RepoPath: tmp,
		Today:    today,
	})
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	assertExceptedDeepCopyReport(t, report)
}

func TestScanRepo_Negative_DeepCopyIntoClonesWithoutEntryFail(t *testing.T) {
	tmp := t.TempDir()
	sourcePath := filepath.Join(tmp, "zz_generated.deepcopy.go")
	if err := os.WriteFile(sourcePath, []byte(deepCopyGeneratedClonesSource), 0o600); err != nil {
		t.Fatal(err)
	}

	report, err := dedupe.ScanRepo(tmp)
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if report.Passed {
		t.Fatal("expected report to fail without exception entry")
	}
	if len(report.Duplicates) != 1 {
		t.Fatalf("expected 1 duplicate group, got %d", len(report.Duplicates))
	}
	if len(report.Excepted) != 0 {
		t.Fatalf("expected 0 excepted groups, got %d", len(report.Excepted))
	}
}

func TestScanRepo_Negative_ExpiredEntryFailsNamingIt(t *testing.T) {
	tmp := t.TempDir()
	sourcePath := filepath.Join(tmp, "zz_generated.deepcopy.go")
	if err := os.WriteFile(sourcePath, []byte(deepCopyGeneratedClonesSource), 0o600); err != nil {
		t.Fatal(err)
	}

	manifest := `exceptions:
  - rule: HISS-19
    path: zz_generated.deepcopy.go
    reason: controller-gen DeepCopyInto clones
    expires: 2026-09-01
`
	writeStandardsManifest(t, tmp, manifest)

	today := time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
		RepoPath: tmp,
		Today:    today,
	})
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if report.Passed {
		t.Fatal("expected report to fail when exception expired")
	}
	if len(report.Duplicates) != 1 {
		t.Fatalf("expected 1 duplicate group, got %d", len(report.Duplicates))
	}
	if len(report.Excepted) != 0 {
		t.Fatalf("expected 0 excepted groups, got %d", len(report.Excepted))
	}
	for _, loc := range report.Duplicates[0].Locations {
		if loc.Expired != "2026-09-01" {
			t.Errorf("location %s:%d expired = %q, want 2026-09-01", loc.Path, loc.Line, loc.Expired)
		}
	}
}

func TestScanRepo_Negative_GroupWithOneMemberInExceptedFileAndOneOutsideFails(t *testing.T) {
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "alpha.go"), []byte(deepCopySingleAlphaSource), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "beta.go"), []byte(deepCopySingleBetaSource), 0o600); err != nil {
		t.Fatal(err)
	}

	manifest := `exceptions:
  - rule: HISS-19
    path: alpha.go
    reason: only alpha is excepted
    expires: 2026-11-01
`
	writeStandardsManifest(t, tmp, manifest)

	today := time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
		RepoPath: tmp,
		Today:    today,
	})
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if report.Passed {
		t.Fatal("expected report to fail when one member sits outside excepted files")
	}
	if len(report.Duplicates) != 1 {
		t.Fatalf("expected 1 duplicate group, got %d", len(report.Duplicates))
	}
	if len(report.Excepted) != 0 {
		t.Fatalf("expected 0 excepted groups, got %d", len(report.Excepted))
	}
}

func TestScanRepo_Negative_EntryForMissingFileIsRefusedByValidation(t *testing.T) {
	tmp := t.TempDir()
	manifest := `exceptions:
  - rule: HISS-19
    path: nonexistent.go
    reason: missing file exception
    expires: 2026-11-01
`
	writeStandardsManifest(t, tmp, manifest)

	_, err := dedupe.ScanRepo(tmp)
	if err == nil {
		t.Fatal("expected ScanRepo to fail on missing exception target file")
	}
	want := "exceptions entry nonexistent.go (HISS-19): target file does not exist"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %q, want it to contain %q", err.Error(), want)
	}

	// Boundary: non-regular file (directory) as target is refused.
	dirTarget := "subpkg.go"
	if err := os.Mkdir(filepath.Join(tmp, dirTarget), 0o755); err != nil {
		t.Fatal(err)
	}
	dirManifest := `exceptions:
  - rule: HISS-19
    path: subpkg.go
    reason: directory target exception
    expires: 2026-11-01
`
	writeStandardsManifest(t, tmp, dirManifest)
	_, err = dedupe.ScanRepo(tmp)
	if err == nil {
		t.Fatal("expected ScanRepo to fail on directory exception target")
	}
	wantDir := "is not a regular file"
	if !strings.Contains(err.Error(), wantDir) {
		t.Fatalf("err = %q, want it to contain %q", err.Error(), wantDir)
	}
}

const cleanGoSource = `package sample

func CleanAlpha() string {
	return "alpha"
}

func CleanBeta() int {
	return 42
}
`

func TestScanRepo_Negative_StaleExceptionForCleanFileFails(t *testing.T) {
	tmp := t.TempDir()
	sourcePath := filepath.Join(tmp, "clean.go")
	if err := os.WriteFile(sourcePath, []byte(cleanGoSource), 0o600); err != nil {
		t.Fatal(err)
	}

	manifest := `exceptions:
  - rule: HISS-19
    path: clean.go
    reason: clean file has no clones
    expires: 2026-11-01
`
	writeStandardsManifest(t, tmp, manifest)

	today := time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
		RepoPath: tmp,
		Today:    today,
	})
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if report.Passed {
		t.Fatal("expected report to fail when exception excuses no duplicate function block")
	}
	if len(report.StaleExceptions) != 1 {
		t.Fatalf("expected 1 stale exception, got %d", len(report.StaleExceptions))
	}
	want := "exceptions entry clean.go (HISS-19): excuses no duplicate function block; remove the entry"
	if report.StaleExceptions[0] != want {
		t.Fatalf("stale exception = %q, want %q", report.StaleExceptions[0], want)
	}
}

func TestScanRepo_CategoryDStaleException(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "clean.go", cleanGoSource)
	writeStandardsManifest(t, root, `exceptions:
  - rule: HISS-19
    path: clean.go
    reason: "category D: generated boilerplate"
    entered: 2026-10-21
    expires: 2027-02-18
`)
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
		RepoPath: root, Today: time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("category D entry must validate before the native stale check: %v", err)
	}
	if report.Passed || len(report.StaleExceptions) != 1 {
		t.Fatalf("native stale result = passed %v, stale %v", report.Passed, report.StaleExceptions)
	}
	t.Log("category D entry validates; native scanner reports its unused exception as stale")
}

func TestScanRepo_Boundary_UnknownLanguageExceptionNotChecked(t *testing.T) {
	tmp := t.TempDir()
	sourcePath := filepath.Join(tmp, "clean.go")
	if err := os.WriteFile(sourcePath, []byte(cleanGoSource), 0o600); err != nil {
		t.Fatal(err)
	}
	readmePath := filepath.Join(tmp, "README.md")
	if err := os.WriteFile(readmePath, []byte("# Demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	manifest := `exceptions:
  - rule: HISS-19
    path: README.md
    reason: non-Go file cannot have Go clones
    expires: 2026-11-01
`
	writeStandardsManifest(t, tmp, manifest)

	today := time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
		RepoPath: tmp,
		Today:    today,
	})
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if !report.Passed {
		t.Fatal("expected report to pass when exception target has unknown unscanned language")
	}
	if len(report.StaleExceptions) != 0 {
		t.Fatalf("expected 0 stale exceptions, got %d: %v", len(report.StaleExceptions), report.StaleExceptions)
	}
	if len(report.NotCheckedExceptions) != 1 {
		t.Fatalf("expected 1 not checked exception, got %d", len(report.NotCheckedExceptions))
	}
	want := "exceptions entry README.md (HISS-19): unknown not scanned by this run; not checked"
	if report.NotCheckedExceptions[0] != want {
		t.Fatalf("not checked exception = %q, want %q", report.NotCheckedExceptions[0], want)
	}
}

func TestScanRepo_Negative_UnusedExceptionWithClonesFailsForUnusedEntry(t *testing.T) {
	tmp := t.TempDir()
	sourcePath := filepath.Join(tmp, "zz_generated.deepcopy.go")
	if err := os.WriteFile(sourcePath, []byte(deepCopyGeneratedClonesSource), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanPath := filepath.Join(tmp, "clean.go")
	if err := os.WriteFile(cleanPath, []byte(cleanGoSource), 0o600); err != nil {
		t.Fatal(err)
	}

	manifest := `exceptions:
  - rule: HISS-19
    path: zz_generated.deepcopy.go
    reason: generated clones
    expires: 2026-11-01
  - rule: HISS-19
    path: clean.go
    reason: clean file has no clones
    expires: 2026-11-01
`
	writeStandardsManifest(t, tmp, manifest)

	today := time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
		RepoPath: tmp,
		Today:    today,
	})
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if report.Passed {
		t.Fatal("expected report to fail when an unused exception entry is present")
	}
	if len(report.Excepted) != 1 {
		t.Fatalf("expected 1 excepted duplicate group, got %d", len(report.Excepted))
	}
	if len(report.StaleExceptions) != 1 {
		t.Fatalf("expected 1 stale exception, got %d", len(report.StaleExceptions))
	}
	want := "exceptions entry clean.go (HISS-19): excuses no duplicate function block; remove the entry"
	if report.StaleExceptions[0] != want {
		t.Fatalf("stale exception = %q, want %q", report.StaleExceptions[0], want)
	}
}

func TestScanRepo_Negative_SymlinkExceptionTargetIsRefused(t *testing.T) {
	tmp := t.TempDir()
	sourcePath := filepath.Join(tmp, "real.go")
	if err := os.WriteFile(sourcePath, []byte(cleanGoSource), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkPath := filepath.Join(tmp, "symlink.go")
	if err := os.Symlink(sourcePath, symlinkPath); err != nil {
		t.Skipf("symlinks not supported on this platform: %v", err)
	}

	manifest := `exceptions:
  - rule: HISS-19
    path: symlink.go
    reason: symlink target
    expires: 2026-11-01
`
	writeStandardsManifest(t, tmp, manifest)

	_, err := dedupe.ScanRepo(tmp)
	if err == nil {
		t.Fatal("expected ScanRepo to fail on symlink exception target")
	}
	want := "exceptions entry symlink.go (HISS-19): target is not a regular file"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %q, want it to contain %q", err.Error(), want)
	}
}

func TestValidateExceptions_Negative_SymlinkAndContextCancellation(t *testing.T) {
	tmp := t.TempDir()
	sourcePath := filepath.Join(tmp, "real.go")
	if err := os.WriteFile(sourcePath, []byte(cleanGoSource), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkPath := filepath.Join(tmp, "symlink.go")
	if err := os.Symlink(sourcePath, symlinkPath); err != nil {
		t.Skipf("symlinks not supported on this platform: %v", err)
	}

	entry := config.Exception{
		Rule:    config.ExceptionRuleDedupe,
		Path:    "symlink.go",
		Reason:  "symlink target exception",
		Expires: "2026-11-01",
	}
	today := time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)

	err := dedupe.ValidateExceptions(t.Context(), tmp, []config.Exception{entry}, today)
	if err == nil {
		t.Fatal("expected ValidateExceptions to fail on symlink target")
	}
	want := "exceptions entry symlink.go (HISS-19): target is not a regular file"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %q, want it to contain %q", err.Error(), want)
	}

	// Boundary: canceled context fails with context.Canceled.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err = dedupe.ValidateExceptions(ctx, tmp, []config.Exception{entry}, today)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("ValidateExceptions with canceled context: %v, want context.Canceled", err)
	}
}

func TestScanRepo_Negative_MalformedManifestWrapsLoadExceptionsError(t *testing.T) {
	tmp := t.TempDir()
	writeStandardsManifest(t, tmp, ": invalid yaml")
	_, err := dedupe.ScanRepo(tmp)
	if err == nil {
		t.Fatal("expected ScanRepo to fail on malformed manifest")
	}
	want := "load HISS-19 exceptions:"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %q, want it to contain %q", err.Error(), want)
	}
}

func TestScanRepo_Negative_MissingExceptionTargetWordingWithFilteredOutPredecessor(t *testing.T) {
	tmp := t.TempDir()
	expires := time.Now().AddDate(0, 0, 30).Format(config.ExceptionDateLayout)
	manifest := fmt.Sprintf(`exceptions:
  - rule: HISS-10
    path: .github/workflows/ci.yml
    reason: build warnings
    category: A
    expires: %s
  - rule: HISS-19
    path: gone.go
    reason: missing file
    category: A
    expires: %s
`, expires, expires)
	writeStandardsManifest(t, tmp, manifest)

	_, err := dedupe.ScanRepo(tmp)
	if err == nil {
		t.Fatal("expected ScanRepo to fail on missing exception target file")
	}
	want := "exceptions entry gone.go (HISS-19): target file does not exist"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %q, want it to contain %q", err.Error(), want)
	}
	if strings.Contains(err.Error(), "exceptions[0]") {
		t.Fatalf("err = %q must not use index into filtered list", err.Error())
	}
}

func TestScanRepoWithOptions_Negative_SuppliedExceptionsFilteredToHISS19(t *testing.T) {
	tmp := t.TempDir()
	sourceA := `package test
import "fmt"
func DuplicateHelperA() {
	fmt.Println("line 1")
	fmt.Println("line 2")
	fmt.Println("line 3")
}
`
	sourceB := `package test
import "fmt"
func DuplicateHelperB() {
	fmt.Println("line 1")
	fmt.Println("line 2")
	fmt.Println("line 3")
}
`
	if err := os.WriteFile(filepath.Join(tmp, "cloneA.go"), []byte(sourceA), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "cloneB.go"), []byte(sourceB), 0o600); err != nil {
		t.Fatal(err)
	}

	today := time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)
	expires := today.AddDate(0, 0, 30).Format(config.ExceptionDateLayout)
	supplied := []config.Exception{
		{
			Rule:    config.ExceptionRuleCredits,
			Path:    "cloneA.go",
			Reason:  "upstream credits entry",
			Expires: expires,
		},
		{
			Rule:    config.ExceptionRuleCredits,
			Path:    "cloneB.go",
			Reason:  "upstream credits entry",
			Expires: expires,
		},
		{
			Rule:    config.ExceptionRuleClangTidyCoverage,
			Glob:    "**/*.c",
			Reason:  "foreign translation unit",
			Expires: expires,
		},
	}

	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
		RepoPath:   tmp,
		Exceptions: supplied,
		Today:      today,
	})
	if err != nil {
		t.Fatalf("expected ScanRepoWithOptions to succeed without validation error, got: %v", err)
	}
	if len(report.Duplicates) != 1 {
		t.Fatalf("expected 1 duplicate group (clone must not be excused by credits exceptions), got %d", len(report.Duplicates))
	}
	if len(report.Excepted) != 0 {
		t.Fatalf("expected 0 excepted groups, got %d", len(report.Excepted))
	}
	if report.Passed {
		t.Fatal("expected scan to fail because clones were not excused")
	}
}

func TestScanRepoWithOptions_Negative_CreditsExceptionDoesNotExcuseClone(t *testing.T) {
	tmp := t.TempDir()
	sourceA := `package test
import "fmt"
func DuplicateHelperA() {
	fmt.Println("step 1")
	fmt.Println("step 2")
	fmt.Println("step 3")
}
`
	sourceB := `package test
import "fmt"
func DuplicateHelperB() {
	fmt.Println("step 1")
	fmt.Println("step 2")
	fmt.Println("step 3")
}
`
	if err := os.WriteFile(filepath.Join(tmp, "cloneA.go"), []byte(sourceA), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "cloneB.go"), []byte(sourceB), 0o600); err != nil {
		t.Fatal(err)
	}

	today := time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)
	expires := today.AddDate(0, 0, 30).Format(config.ExceptionDateLayout)
	supplied := []config.Exception{
		{
			Rule:    config.ExceptionRuleDedupe,
			Path:    "cloneA.go",
			Reason:  "declared clone A",
			Expires: expires,
		},
		{
			Rule:    config.ExceptionRuleCredits,
			Path:    "cloneB.go",
			Reason:  "upstream credits entry",
			Expires: expires,
		},
	}

	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
		RepoPath:   tmp,
		Exceptions: supplied,
		Today:      today,
	})
	if err != nil {
		t.Fatalf("expected ScanRepoWithOptions to succeed, got: %v", err)
	}
	if len(report.Duplicates) != 1 {
		t.Fatalf("expected 1 duplicate group, got %d", len(report.Duplicates))
	}
	if len(report.Excepted) != 0 {
		t.Fatalf("expected 0 excepted groups, got %d", len(report.Excepted))
	}
	if report.Passed {
		t.Fatal("expected scan to fail because clone was not fully excused")
	}
}

// TestScanRepo_Positive_AdopterOneGitHelperIsPermitted verifies that an adopted repository
// declaring its own git helper with multiple git starts reports zero sprawl items when callers
// route through that helper (HISS-19).
func TestScanRepo_Positive_AdopterOneGitHelperIsPermitted(t *testing.T) {
	tmp := t.TempDir()
	writeFile(t, tmp, "go.mod", "module example.com/adopter\n")

	helperSource := `package gitutil

import (
	"context"
	"os/exec"
)

func RunGit(ctx context.Context, args ...string) error {
	_ = exec.CommandContext(ctx, "git", args...)
	_ = exec.Command("git", "version")
	return nil
}
`
	callerSource := `package app

import (
	"context"

	"example.com/adopter/gitutil"
)

func DoWork(ctx context.Context) error {
	return gitutil.RunGit(ctx, "status")
}

func OtherCaller(ctx context.Context) error {
	return gitutil.RunGit(ctx, "diff")
}
`
	writeFile(t, tmp, "gitutil/helper.go", helperSource)
	writeFile(t, tmp, "app/caller.go", callerSource)

	report, err := dedupe.ScanRepo(tmp)
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if len(report.SprawlItems) != 0 {
		t.Fatalf("SprawlItems = %+v, want zero sprawl items in adopter with one helper", report.SprawlItems)
	}
	if !report.Passed {
		t.Error("an adopted repository with one centralized git helper must pass")
	}
}

// TestScanRepo_Negative_AdopterMultipleGitHelpersReported verifies that an adopted repository
// where multiple functions start git reports exactly the sites outside the chosen helper,
// names the helper file and function, contains HISS-19, and mentions no internal/util symbols.
func TestScanRepo_Negative_AdopterMultipleGitHelpersReported(t *testing.T) {
	tmp := t.TempDir()
	writeFile(t, tmp, "go.mod", "module example.com/adopter\n")

	helperSource := `package gitutil

import (
	"context"
	"os/exec"
)

func RunGit(ctx context.Context, args ...string) error {
	_ = exec.CommandContext(ctx, "git", args...)
	_ = exec.Command("git", "version")
	return nil
}
`
	rogueSource := `package app

import (
	"context"
	"os/exec"
)

func AdHocGit(ctx context.Context) {
	_ = exec.CommandContext(ctx, "git", "status")
}
`
	writeFile(t, tmp, "gitutil/helper.go", helperSource)
	writeFile(t, tmp, "app/rogue.go", rogueSource)

	report, err := dedupe.ScanRepo(tmp)
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if len(report.SprawlItems) != 1 {
		t.Fatalf("SprawlItems = %+v, want exactly 1 sprawl item outside the chosen helper", report.SprawlItems)
	}
	item := report.SprawlItems[0]
	if item.File != "app/rogue.go" {
		t.Errorf("sprawl item file = %q, want app/rogue.go", item.File)
	}
	if strings.Contains(item.Replacement, "util.") {
		t.Errorf("sprawl replacement %q must not name internal/util symbols in adopter mode", item.Replacement)
	}
	if !strings.Contains(item.Replacement, "gitutil/helper.go:RunGit") {
		t.Errorf("sprawl replacement %q must name the helper gitutil/helper.go:RunGit", item.Replacement)
	}
	if !strings.Contains(item.Replacement, "HISS-19") {
		t.Errorf("sprawl replacement %q must mention HISS-19", item.Replacement)
	}
	if report.Passed {
		t.Error("a repository with an unresolved sprawl finding must not pass")
	}
}

// TestScanRepo_Boundary_AdopterMissingGoModPassesWithOneGitHelper verifies that a repository
// without go.mod and one git helper reports zero sprawl items.
func TestScanRepo_Boundary_AdopterMissingGoModPassesWithOneGitHelper(t *testing.T) {
	tmp := t.TempDir()
	helperSource := `package helper

import "os/exec"

func Helper() {
	_ = exec.Command("git", "status")
}
`
	writeFile(t, tmp, "helper/git.go", helperSource)

	report, err := dedupe.ScanRepo(tmp)
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if len(report.SprawlItems) != 0 {
		t.Fatalf("SprawlItems = %+v, want 0 sprawl items for repository without go.mod and one helper", report.SprawlItems)
	}
	if !report.Passed {
		t.Error("expected repository without go.mod and one helper to pass")
	}
}

// TestScanRepo_Boundary_GoModWithoutModuleIsAdopter verifies that a go.mod declaring no module
// directive counts as an adopted repository (gomanifest.ErrNoModulePath), not as a scan error:
// a second git-starting function gets the adopter advice naming the repository's own helper.
func TestScanRepo_Boundary_GoModWithoutModuleIsAdopter(t *testing.T) {
	tmp := t.TempDir()
	writeFile(t, tmp, "go.mod", "go 1.27\n")
	writeFile(t, tmp, "helper/git.go", "package helper\n\nimport \"os/exec\"\n\nfunc Helper() {\n\t_ = exec.Command(\"git\", \"status\")\n\t_ = exec.Command(\"git\", \"log\")\n}\n")
	writeFile(t, tmp, "other/run.go", "package other\n\nimport \"os/exec\"\n\nfunc Run() {\n\t_ = exec.Command(\"git\", \"fetch\")\n}\n")

	report, err := dedupe.ScanRepo(tmp)
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if len(report.SprawlItems) != 1 || report.SprawlItems[0].File != "other/run.go" {
		t.Fatalf("SprawlItems = %+v, want exactly the git start in other/run.go", report.SprawlItems)
	}
	advice := report.SprawlItems[0].Replacement
	if !strings.Contains(advice, "helper/git.go:Helper") || strings.Contains(advice, "util.") {
		t.Errorf("advice = %q, want the repository's own helper and no engine-internal util helper", advice)
	}
}

// TestScanRepo_Boundary_AdopterTiedHelpersBreaksTieBySmallerFilePath verifies that when two
// functions tie with one git start each, the function with the smaller file path is chosen as
// the helper and the other function is reported.
func TestScanRepo_Boundary_AdopterTiedHelpersBreaksTieBySmallerFilePath(t *testing.T) {
	tmp := t.TempDir()
	writeFile(t, tmp, "go.mod", "module example.com/adopter\n")

	alphaSource := `package alpha

import "os/exec"

func AlphaGit() {
	_ = exec.Command("git", "status")
}
`
	betaSource := `package beta

import "os/exec"

func BetaGit() {
	_ = exec.Command("git", "status")
}
`
	writeFile(t, tmp, "a/helper.go", alphaSource)
	writeFile(t, tmp, "b/helper.go", betaSource)

	report, err := dedupe.ScanRepo(tmp)
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if len(report.SprawlItems) != 1 {
		t.Fatalf("SprawlItems = %+v, want exactly 1 sprawl item for tied helpers", report.SprawlItems)
	}
	item := report.SprawlItems[0]
	// "a/helper.go" < "b/helper.go", so a/helper.go:AlphaGit is chosen as helper; b/helper.go is reported.
	if item.File != "b/helper.go" {
		t.Errorf("reported file = %q, want b/helper.go", item.File)
	}
	if !strings.Contains(item.Replacement, "a/helper.go:AlphaGit") {
		t.Errorf("sprawl replacement %q must name winning helper a/helper.go:AlphaGit", item.Replacement)
	}
	if strings.Contains(item.Replacement, "util.") {
		t.Errorf("sprawl replacement %q must not name internal/util symbols", item.Replacement)
	}
	if !strings.Contains(item.Replacement, "HISS-19") {
		t.Errorf("sprawl replacement %q must mention HISS-19", item.Replacement)
	}
	if report.Passed {
		t.Error("a repository with an unresolved sprawl finding must not pass")
	}
}

// TestScanRepo_ScopedExceptions pins that scoped HISS-19 exceptions with fingerprints and line ranges correctly excuse duplicate groups across Go and foreign scans.
func TestScanRepo_ScopedExceptions(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		t.Run(fmt.Sprintf("foreign=%v", foreign), func(t *testing.T) {
			root, path, groups := scopedExceptionFixture(t, foreign)
			first := groups[0]
			start, end := first.Locations[0].Line, first.Locations[1].Line
			unscopedExcepted, unscopedStale := 2, 0
			linesOnlyExcepted, linesOnlyStale := 1, 0
			oneCopyStale := 0
			if foreign {
				// Foreign jscpd groups require fingerprint; entries without fingerprint stay unused and stale.
				unscopedExcepted, unscopedStale = 0, 1
				linesOnlyExcepted, linesOnlyStale = 0, 1
				oneCopyStale = 1
			}
			cases := []struct {
				name, scope     string
				excepted, stale int
			}{
				{"unscoped", "", unscopedExcepted, unscopedStale},
				{"hash prefix", "fingerprint: " + first.Hash[:8], 1, 0},
				{"odd hash prefix", "fingerprint: " + first.Hash[:9], 1, 0},
				{"full hash", "fingerprint: " + first.Hash, 1, 0},
				{"uppercase", "fingerprint: " + strings.ToUpper(first.Hash[:8]), 1, 0},
				{"stale hash", "fingerprint: 00000000", 0, 1},
				{"inclusive lines", fmt.Sprintf("lines: %d-%d", start, end), linesOnlyExcepted, linesOnlyStale},
				{"one copy", fmt.Sprintf("lines: %d-%d", start, start), 0, oneCopyStale},
				{"stale lines", "lines: 1000-1001", 0, 1},
				{"hash and lines", fmt.Sprintf("fingerprint: %s\nlines: %d-%d", first.Hash[:8], start, end), 1, 0},
				{"hash and one copy", fmt.Sprintf("fingerprint: %s\nlines: %d-%d", first.Hash[:8], start, start), 0, 0},
				{"hash mismatch with matching lines", fmt.Sprintf("fingerprint: 00000000\nlines: %d-%d", start, end), 0, 1},
				{"line mismatch with matching hash", "fingerprint: " + first.Hash[:8] + "\nlines: 1000-1001", 0, 1},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					scope := strings.ReplaceAll(tc.scope, "\n", "\n    ")
					writeStandardsManifest(t, root, fmt.Sprintf("exceptions:\n  - rule: HISS-19\n    path: %s\n    reason: retained clone\n    expires: 2026-11-18\n    %s\n", path, scope))
					report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
						RepoPath: root, Today: time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC),
					})
					if err != nil {
						t.Fatal(err)
					}
					assertScopedExceptionReport(t, report, foreign, tc.excepted, tc.stale)
				})
			}
		})
	}
}

func scopedExceptionFixture(t *testing.T, foreign bool) (string, string, []dedupe.DuplicateGroup) {
	t.Helper()
	root, path := t.TempDir(), "clones.go"
	writeFile(t, root, path, deepCopyGeneratedClonesSource+`
func one(n int) int {
 n += 17
 n *= 19
 n -= 23
 return n
}
func two(n int) int {
 n += 17
 n *= 19
 n -= 23
 return n
}
`)
	if foreign {
		path = "app.py"
		writeFile(t, root, path, "print('fixture')\n")
		file := filepath.Join(root, path)
		canned := fmt.Sprintf(`{"duplicates":[
{"format":"python","lines":7,"tokens":50,"firstFile":{"name":%q,"start":1,"end":7},"secondFile":{"name":%q,"start":10,"end":16}},
{"format":"python","lines":7,"tokens":50,"firstFile":{"name":%q,"start":30,"end":36},"secondFile":{"name":%q,"start":50,"end":56}}]}`, file, file, file, file)
		t.Setenv("PRAETOR_TEST_FAKE_JSCPD", "1")
		t.Setenv("PRAETOR_JSCPD_BIN", os.Args[0])
		t.Setenv("PRAETOR_TEST_FAKE_JSCPD_REPORT_CONTENT", canned)
	}
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{RepoPath: root})
	if err != nil {
		t.Fatal(err)
	}
	groups := report.Duplicates
	if foreign {
		groups = report.ForeignDuplicates
	}
	if len(groups) != 2 {
		t.Fatalf("fixture needs two clone groups, got %+v", groups)
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Locations[0].Line < groups[j].Locations[0].Line })
	return root, path, groups
}

func assertScopedExceptionReport(t *testing.T, report *dedupe.DedupeReport, foreign bool, excepted, stale int) {
	t.Helper()
	gotExcepted, gotDuplicates := len(report.Excepted), len(report.Duplicates)
	if foreign {
		gotExcepted, gotDuplicates = len(report.ForeignExcepted), len(report.ForeignDuplicates)
	}
	if gotExcepted != excepted || gotDuplicates != 2-excepted || len(report.StaleExceptions) != stale {
		t.Fatalf("excepted/reported/stale = %d/%d/%d, want %d/%d/%d", gotExcepted, gotDuplicates, len(report.StaleExceptions), excepted, 2-excepted, stale)
	}
	if excepted == 1 {
		groups := report.Excepted
		if foreign {
			groups = report.ForeignExcepted
		}
		if len(groups[0].Exceptions) != 1 || groups[0].Exceptions[0].Reason != "retained clone" {
			t.Fatalf("missing exception metadata: %+v", groups[0])
		}
	}
}

// TestScanRepo_ScopedExceptionExpiry pins that expired scoped HISS-19 exceptions report as unexcused duplicates with their expiration date recorded.
func TestScanRepo_ScopedExceptionExpiry(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		t.Run(fmt.Sprintf("foreign=%v", foreign), func(t *testing.T) {
			root, path, groups := scopedExceptionFixture(t, foreign)
			first := groups[0]
			for _, tc := range scopedExpiryCases(first, foreign) {
				t.Run(tc.name, func(t *testing.T) {
					runScopedExpiryCase(t, root, path, tc.scope, first.Hash, foreign)
				})
			}
		})
	}
}

// scopedExpiryCases builds hash and line-scope cases, keeping fingerprint on foreign groups.
func scopedExpiryCases(first dedupe.DuplicateGroup, foreign bool) [2]struct{ name, scope string } {
	lineScope := fmt.Sprintf("lines: %d-%d", first.Locations[0].Line, first.Locations[1].Line)
	if foreign {
		lineScope = fmt.Sprintf("fingerprint: %s\n    %s", first.Hash[:8], lineScope)
	}
	return [2]struct{ name, scope string }{
		{"hash", "fingerprint: " + first.Hash[:8]},
		{"lines", lineScope},
	}
}

// runScopedExpiryCase executes one expired scoped HISS-19 test case and verifies its annotations.
func runScopedExpiryCase(t *testing.T, root, path, scope, wantHash string, foreign bool) {
	t.Helper()
	writeStandardsManifest(t, root, fmt.Sprintf("exceptions:\n  - rule: HISS-19\n    path: %s\n    reason: expired scoped clone\n    expires: 2026-10-20\n    %s\n", path, scope))
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
		RepoPath: root, Today: time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	assertScopedExceptionReport(t, report, foreign, 0, 0)
	found := report.Duplicates
	if foreign {
		found = report.ForeignDuplicates
	}
	assertScopedExpiry(t, found, wantHash)
}

func assertScopedExpiry(t *testing.T, groups []dedupe.DuplicateGroup, hash string) {
	t.Helper()
	for _, group := range groups {
		want := ""
		if group.Hash == hash {
			want = "2026-10-20"
		}
		for _, loc := range group.Locations {
			if loc.Expired != want {
				t.Errorf("%s:%d expired=%q, want %q", loc.Path, loc.Line, loc.Expired, want)
			}
		}
	}
}

func TestScanRepo_SeparateLineScopesKeepBothEntries(t *testing.T) {
	for _, foreign := range []bool{false, true} {
		t.Run(fmt.Sprintf("foreign=%v", foreign), func(t *testing.T) {
			root, path, groups := scopedExceptionFixture(t, foreign)
			first := groups[0]
			writeStandardsManifest(t, root, fmt.Sprintf(`exceptions:
  - rule: HISS-19
    path: %s
    fingerprint: %s
    lines: %d-%d
    reason: first retained copy
    expires: 2026-11-18
  - rule: HISS-19
    path: %s
    fingerprint: %s
    lines: %d-%d
    reason: second retained copy
    expires: 2026-11-18
`, path, first.Hash[:8], first.Locations[0].Line, first.Locations[0].Line,
				path, first.Hash[:8], first.Locations[1].Line, first.Locations[1].Line))
			report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
				RepoPath: root, Today: time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC),
			})
			if err != nil {
				t.Fatal(err)
			}
			found, remaining := report.Excepted, report.Duplicates
			if foreign {
				found, remaining = report.ForeignExcepted, report.ForeignDuplicates
			}
			if len(found) != 1 || len(remaining) != 1 || len(report.StaleExceptions) != 0 {
				t.Fatalf("separate scopes misclassified: %+v", report)
			}
			if len(found[0].Exceptions) != 2 || found[0].Exceptions[1].Reason != "second retained copy" {
				t.Fatalf("each scoped entry must retain metadata: %+v", found[0].Exceptions)
			}
		})
	}
}

func TestScanRepo_Positive_UnscannedLanguageExceptionNotChecked(t *testing.T) {
	t.Setenv("PRAETOR_JSCPD_BIN", "/nonexistent/jscpd")
	root := t.TempDir()
	writeFile(t, root, "clean.go", cleanGoSource)
	writeFile(t, root, "interop.c", "int f(void) { return 0; }\n")
	writeStandardsManifest(t, root, `exceptions:
  - rule: HISS-19
    path: interop.c
    reason: C interop files
    expires: 2026-11-01
`)
	today := time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
		RepoPath: root,
		Today:    today,
	})
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	// order engine-dedupe-jscpd-skip-fails-closed-20261027: a skipped foreign scan fails closed.
	if report.Passed {
		t.Fatalf("expected report to fail closed when foreign scan is skipped, got passed=true")
	}
	if report.ForeignSkipped == "" {
		t.Fatalf("expected ForeignSkipped to record skip reason")
	}
	if len(report.StaleExceptions) != 0 {
		t.Fatalf("expected 0 stale exceptions, got %d: %v", len(report.StaleExceptions), report.StaleExceptions)
	}
	if len(report.NotCheckedExceptions) != 1 {
		t.Fatalf("expected 1 not checked exception, got %d: %v", len(report.NotCheckedExceptions), report.NotCheckedExceptions)
	}
	want := "exceptions entry interop.c (HISS-19): c not scanned by this run; not checked"
	if report.NotCheckedExceptions[0] != want {
		t.Fatalf("not checked exception = %q, want %q", report.NotCheckedExceptions[0], want)
	}
}

func TestScanRepo_Negative_GoExceptionWithoutDuplicateIsStale(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "clean.go", cleanGoSource)
	writeStandardsManifest(t, root, `exceptions:
  - rule: HISS-19
    path: clean.go
    reason: unused Go exception
    expires: 2026-11-01
`)
	today := time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
		RepoPath: root,
		Today:    today,
	})
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if report.Passed {
		t.Fatal("expected report to fail when Go exception has no duplicate")
	}
	if len(report.StaleExceptions) != 1 {
		t.Fatalf("expected 1 stale exception, got %d", len(report.StaleExceptions))
	}
	want := "exceptions entry clean.go (HISS-19): excuses no duplicate function block; remove the entry"
	if report.StaleExceptions[0] != want {
		t.Fatalf("stale exception = %q, want %q", report.StaleExceptions[0], want)
	}
	if len(report.NotCheckedExceptions) != 0 {
		t.Fatalf("expected 0 not checked exceptions, got %d: %v", len(report.NotCheckedExceptions), report.NotCheckedExceptions)
	}
}

func TestScanRepo_Negative_MixedExceptionsFailsOnStaleOnly(t *testing.T) {
	t.Setenv("PRAETOR_JSCPD_BIN", "/nonexistent/jscpd")
	root := t.TempDir()
	writeFile(t, root, "clean.go", cleanGoSource)
	writeFile(t, root, "interop.c", "int f(void) { return 0; }\n")
	writeStandardsManifest(t, root, `exceptions:
  - rule: HISS-19
    path: clean.go
    reason: unused Go exception
    expires: 2026-11-01
  - rule: HISS-19
    path: interop.c
    reason: C interop files
    expires: 2026-11-01
`)
	today := time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
		RepoPath: root,
		Today:    today,
	})
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if report.Passed {
		t.Fatal("expected report to fail when stale Go exception is present")
	}
	if len(report.StaleExceptions) != 1 {
		t.Fatalf("expected 1 stale exception, got %d: %v", len(report.StaleExceptions), report.StaleExceptions)
	}
	wantStale := "exceptions entry clean.go (HISS-19): excuses no duplicate function block; remove the entry"
	if report.StaleExceptions[0] != wantStale {
		t.Fatalf("stale exception = %q, want %q", report.StaleExceptions[0], wantStale)
	}
	if len(report.NotCheckedExceptions) != 1 {
		t.Fatalf("expected 1 not checked exception, got %d: %v", len(report.NotCheckedExceptions), report.NotCheckedExceptions)
	}
	wantNotChecked := "exceptions entry interop.c (HISS-19): c not scanned by this run; not checked"
	if report.NotCheckedExceptions[0] != wantNotChecked {
		t.Fatalf("not checked exception = %q, want %q", report.NotCheckedExceptions[0], wantNotChecked)
	}
}

func TestScanRepo_Boundary_NotApplicableUnscannedExceptionNotChecked(t *testing.T) {
	t.Setenv("PRAETOR_JSCPD_BIN", "/nonexistent/jscpd")
	root := t.TempDir()
	writeFile(t, root, "interop.c", "int f(void) { return 0; }\n")
	writeStandardsManifest(t, root, `exceptions:
  - rule: HISS-19
    path: interop.c
    reason: C interop files
    expires: 2026-11-01
`)
	today := time.Date(2026, 10, 8, 0, 0, 0, 0, time.UTC)
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
		RepoPath: root,
		Today:    today,
	})
	if err != nil {
		t.Fatalf("scan repo failed: %v", err)
	}
	if report.Applicable {
		t.Fatalf("expected Applicable to be false, got true")
	}
	if len(report.StaleExceptions) != 0 {
		t.Fatalf("expected 0 stale exceptions, got %d: %v", len(report.StaleExceptions), report.StaleExceptions)
	}
	if len(report.NotCheckedExceptions) != 1 {
		t.Fatalf("expected 1 not checked exception, got %d: %v", len(report.NotCheckedExceptions), report.NotCheckedExceptions)
	}
	want := "exceptions entry interop.c (HISS-19): c not scanned by this run; not checked"
	if report.NotCheckedExceptions[0] != want {
		t.Fatalf("not checked exception = %q, want %q", report.NotCheckedExceptions[0], want)
	}
}
