package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/adopt"
	"github.com/cordanaLLM/praetor/internal/secretscan"
)

// resolvedFlags is the limits a run with the given --verification-max-* values walks under in a
// repository whose manifest declares no verification section.
func resolvedFlags(entries, files, depth int) *adopt.VerificationLimits {
	return adopt.ResolveVerificationLimits(nil, verificationLimitsFromFlags(entries, files, depth))
}

// TestVerificationLimitsFromFlags_Positive: a raised flag carries only its own bound, so every
// other one resolves to what the manifest declares or the default.
func TestVerificationLimitsFromFlags_Positive(t *testing.T) {
	defaults := adopt.DefaultVerificationLimits()
	raised := verificationLimitsFromFlags(defaults.MaxEntries*2, 0, 0)
	if raised == nil || *raised != (adopt.VerificationLimits{MaxEntries: defaults.MaxEntries * 2}) {
		t.Fatalf("a raised entry bound must be carried alone: %+v", raised)
	}
	resolved := resolvedFlags(defaults.MaxEntries*2, 0, 0)
	if resolved.MaxFiles != defaults.MaxFiles || resolved.MaxDepth != defaults.MaxDepth || resolved.MaxTotalBytes != defaults.MaxTotalBytes {
		t.Fatalf("one raised bound keeps the other defaults: %+v", resolved)
	}
	if _, err := adopt.NormalizeVerificationLimits(resolved); err != nil {
		t.Fatalf("a doubled default is admitted by adoption: %v", err)
	}
}

func TestVerificationLimitsFromFlags_Negative(t *testing.T) {
	if got := verificationLimitsFromFlags(0, 0, 0); got != nil {
		t.Fatalf("no raised bound must keep adoption defaults, got %+v", got)
	}
	if _, err := adopt.NormalizeVerificationLimits(resolvedFlags(-1, 0, 0)); err == nil {
		t.Fatal("a negative bound must be rejected by adoption, not silently defaulted")
	}
	err := runAdopt([]string{"--verification-max-entries=many", "--dry-run", "--path", t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "verification-max-entries") {
		t.Fatalf("a non-numeric bound must fail flag parsing: %v", err)
	}
}

// largeHarnessRepo is a repository declaring its identity, with go.mod and enough files under
// src/ that its walk meets entries entries in all.
func largeHarnessRepo(t *testing.T, entries int) string {
	t.Helper()
	root := t.TempDir()
	writeFixtureFile(t, root, ".standards.yaml", "repository:\n  owner: acme\n  name: widget\n  forge: github\n")
	writeFixtureFile(t, root, "go.mod", "module example.com/widget\n\ngo 1.27\n")
	for i := 0; i < entries-3; i++ {
		writeFixtureFile(t, root, "src/f"+strconv.Itoa(i), "")
	}
	return root
}

// harnessEntries is the entry bound TestPaperclipHarness_VerificationLimitFlags passes through the
// flag, so its fixtures stay small whatever the default is; the walk applies whichever bound it
// is given, and no flag leaves the limits nil (TestRegisterVerificationLimitFlags_NamesMatchAdopt),
// which adoption resolves to its default.
const harnessEntries = 64

// entriesFlag is --verification-max-entries set to n.
func entriesFlag(n int) string {
	return fmt.Sprintf("--%s=%d", adopt.VerificationEntriesFlag, n)
}

// TestPaperclipHarness_VerificationLimitFlags: `paperclip harness` takes the same
// --verification-max-* flags as adopt, so a large repository is read as far as adoption reads it
// (issue #535). Positive: a raised entry bound writes the harness, and no flag reads the tree under
// the default. Negative: a tree past the bound fails naming the flag that raises it, a value past
// the ceiling is refused naming its range, and a non-numeric value fails flag parsing. Boundary:
// exactly the bound's number of entries passes.
func TestPaperclipHarness_VerificationLimitFlags(t *testing.T) {
	large := largeHarnessRepo(t, harnessEntries+1)
	err := runPaperclipHarness(t.Context(), []string{"--path", large, entriesFlag(harnessEntries)})
	if err == nil || !strings.Contains(err.Error(), "raise max_entries with --"+adopt.VerificationEntriesFlag) {
		t.Fatalf("bound %d on a %d-entry repository = %v; want it to name --%s", harnessEntries, harnessEntries+1, err, adopt.VerificationEntriesFlag)
	}
	if err := runPaperclipHarness(t.Context(), []string{"--path", large, entriesFlag(adopt.VerificationEntriesCeiling + 1)}); err == nil || !strings.Contains(err.Error(), "must be 1..200000") {
		t.Fatalf("over-ceiling flag = %v; want a refusal naming the range", err)
	}
	if err := runPaperclipHarness(t.Context(), []string{"--path", large, "--verification-max-files=many"}); err == nil || !strings.Contains(err.Error(), adopt.VerificationFilesFlag) {
		t.Fatalf("a non-numeric bound must fail flag parsing: %v", err)
	}
	if err := runPaperclipHarness(t.Context(), []string{"--path", large, entriesFlag(2 * harnessEntries)}); err != nil {
		t.Fatalf("raised bound refused: %v", err)
	}
	if _, err := os.Stat(filepath.Join(large, ".paperclip", "harness.json")); err != nil {
		t.Fatalf("raised bound wrote no harness: %v", err)
	}
	if err := runPaperclipHarness(t.Context(), []string{"--path", largeHarnessRepo(t, harnessEntries+1)}); err != nil {
		t.Fatalf("the default bound refused a %d-entry repository: %v", harnessEntries+1, err)
	}
	if err := runPaperclipHarness(t.Context(), []string{"--path", largeHarnessRepo(t, harnessEntries), entriesFlag(harnessEntries)}); err != nil {
		t.Fatalf("exactly %d entries refused: %v", harnessEntries, err)
	}
}

func TestVerificationLimitsFromFlags_Boundary(t *testing.T) {
	if _, err := adopt.NormalizeVerificationLimits(resolvedFlags(adopt.VerificationEntriesCeiling, 0, 0)); err != nil {
		t.Fatalf("the ceiling itself is admitted: %v", err)
	}
	if _, err := adopt.NormalizeVerificationLimits(resolvedFlags(adopt.VerificationEntriesCeiling+1, 0, 0)); err == nil {
		t.Fatal("one past the ceiling must be rejected")
	}
	if _, err := adopt.NormalizeVerificationLimits(resolvedFlags(0, 0, adopt.VerificationDepthCeiling)); err != nil {
		t.Fatalf("the depth ceiling itself is admitted: %v", err)
	}
}

// TestRegisterVerificationLimitFlags_NamesMatchAdopt: the flag names registerVerificationLimitFlags
// spells as literals (for `praetorctl docs references`) are the ones adopt's bound errors advise.
// Positive: each adopt.Verification*Flag is registered and parses into its bound. Negative: no
// other flag is registered, so a misspelt literal cannot hide beside the right one. Boundary: no
// flag given keeps adoption's defaults (nil limits).
func TestRegisterVerificationLimitFlags_NamesMatchAdopt(t *testing.T) {
	fs := flag.NewFlagSet("limits", flag.ContinueOnError)
	limitFlags := registerVerificationLimitFlags(fs)
	if got := limitFlags.limits(); got != nil {
		t.Fatalf("no flag given = %+v; want nil, keeping adoption's defaults", got)
	}
	names := []string{adopt.VerificationEntriesFlag, adopt.VerificationFilesFlag, adopt.VerificationDepthFlag}
	registered := 0
	fs.VisitAll(func(*flag.Flag) { registered++ })
	if registered != len(names) {
		t.Fatalf("registered %d flags; want exactly %v", registered, names)
	}
	for i, name := range names {
		if fs.Lookup(name) == nil {
			t.Fatalf("adopt.Verification*Flag %q is not registered", name)
		}
		if err := fs.Set(name, strconv.Itoa(10+i)); err != nil {
			t.Fatalf("set --%s: %v", name, err)
		}
	}
	got := limitFlags.limits()
	if got == nil || got.MaxEntries != 10 || got.MaxFiles != 11 || got.MaxDepth != 12 {
		t.Fatalf("parsed flags = %+v; want entries 10, files 11, depth 12", got)
	}
}

// TestAdoptTimeoutCoversScan (Order: engine-adopt-windsurf-cap-vmafx-20261229): the scan of a full history may use its own bound and
// leaves the other steps their time. Under a run bound of two minutes the scan of a long history was stopped.
func TestAdoptTimeoutCoversScan(t *testing.T) {
	started := time.Now()
	ctx, cancel := adoptContext()
	defer cancel()
	ends, bounded := ctx.Deadline()
	if rest := ends.Sub(started) - secretscan.ScanTimeout; !bounded || rest < 2*time.Minute || rest > 3*time.Minute {
		t.Fatalf("an adoption run has %v beside a scan of %v, want 2m", rest, secretscan.ScanTimeout)
	}
}
