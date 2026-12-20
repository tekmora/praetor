package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/dedupe"
	"github.com/cordanaLLM/praetor/internal/util"
)

// rekeyManifestText is a minimal valid manifest whose one HISS-19 entry names a prior fingerprint.
const rekeyManifestText = `version: 1
exceptions:
  - rule: "HISS-19"
    path: "a.py"
    fingerprint: "111100000000"
    category: "D"
    reason: "category D: planted parallel test cases"
    entered: "2026-12-01"
    expires: "2027-03-01"
`

// rekeyGroup is the foreign group the fixture entry names by its prior hash.
func rekeyGroup() dedupe.DuplicateGroup {
	return dedupe.DuplicateGroup{Hash: strings.Repeat("a", 64), PriorHash: "1111" + strings.Repeat("0", 60)}
}

// rekeyFixture writes manifest at mode 0600 and returns its folder and a report holding the group as unexcused.
func rekeyFixture(t *testing.T, manifest string) (string, *dedupe.DedupeReport) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".standards.yaml"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, &dedupe.DedupeReport{ForeignDuplicates: []dedupe.DuplicateGroup{rekeyGroup()}}
}

// readManifest returns the fixture manifest text.
func readManifest(t *testing.T, dir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, ".standards.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// stubRekeyScan makes runDedupeRekey read report instead of scanning, for the length of the test, and returns the
// options of the last scan it stood in for.
func stubRekeyScan(t *testing.T, report *dedupe.DedupeReport) *dedupe.ScanOptions {
	t.Helper()
	original, seen := dedupeRekeyScan, &dedupe.ScanOptions{}
	dedupeRekeyScan = func(_ context.Context, options dedupe.ScanOptions) (*dedupe.DedupeReport, error) {
		*seen = options
		return report, nil
	}
	t.Cleanup(func() { dedupeRekeyScan = original })
	return seen
}

// TestRekeyManifestDryRunAndWrite lists moves without writing, then writes them with write set, keeping the mode.
func TestRekeyManifestDryRunAndWrite(t *testing.T) {
	dir, report := rekeyFixture(t, rekeyManifestText)
	if err := rekeyManifest(context.Background(), dir, report, false); err != nil {
		t.Fatal(err)
	}
	if got := readManifest(t, dir); got != rekeyManifestText {
		t.Errorf("dry run changed the manifest:\n%s", got)
	}
	if err := rekeyManifest(context.Background(), dir, report, true); err != nil {
		t.Fatal(err)
	}
	if got := readManifest(t, dir); !strings.Contains(got, `"aaaaaaaaaaaa"`) || strings.Contains(got, "1111") {
		t.Errorf("write left the manifest:\n%s", got)
	}
	info, err := os.Stat(filepath.Join(dir, ".standards.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 && os.PathSeparator == '/' {
		t.Errorf("manifest mode = %o, want 600 kept", mode)
	}
}

// TestRekeyManifestReadsExcusedGroups moves a fingerprint whose group the scan reports as excused.
func TestRekeyManifestReadsExcusedGroups(t *testing.T) {
	dir, report := rekeyFixture(t, rekeyManifestText)
	report.ForeignExcepted, report.ForeignDuplicates = report.ForeignDuplicates, nil
	if err := rekeyManifest(context.Background(), dir, report, true); err != nil {
		t.Fatal(err)
	}
	if got := readManifest(t, dir); !strings.Contains(got, `"aaaaaaaaaaaa"`) {
		t.Errorf("excused group entry not moved:\n%s", got)
	}
}

// TestRekeyManifestRefusals refuses a skipped foreign scan, a missing manifest and a rewrite that repeats an entry.
func TestRekeyManifestRefusals(t *testing.T) {
	dir, report := rekeyFixture(t, rekeyManifestText)
	report.ForeignSkipped = "jscpd not installed"
	if err := rekeyManifest(context.Background(), dir, report, true); err == nil || !strings.Contains(err.Error(), "foreign scan skipped") {
		t.Errorf("skipped scan error = %v, want refusal", err)
	}
	report.ForeignSkipped = ""
	if err := rekeyManifest(context.Background(), t.TempDir(), report, true); err == nil {
		t.Error("missing manifest must be refused")
	}
	// The old entry moves onto the new one already recorded for the same path: the two would repeat.
	repeated := rekeyManifestText + strings.Replace(rekeyManifestText[strings.Index(rekeyManifestText, "  - rule"):],
		`"111100000000"`, `"aaaaaaaaaaaa"`, 1)
	dir, report = rekeyFixture(t, repeated)
	for _, write := range []bool{false, true} {
		if err := rekeyManifest(context.Background(), dir, report, write); err == nil || !strings.Contains(err.Error(), "nothing written") {
			t.Errorf("repeating rewrite (write %v) error = %v, want refusal", write, err)
		}
	}
	if got := readManifest(t, dir); got != repeated {
		t.Errorf("refused rekey changed the manifest:\n%s", got)
	}
}

// TestRunDedupeRekeyCommand reaches rekey through the dedupe dispatch: --write writes, no flag lists only, two
// folders are refused and -h prints the usage.
func TestRunDedupeRekeyCommand(t *testing.T) {
	dir, report := rekeyFixture(t, rekeyManifestText)
	stubRekeyScan(t, report)
	if err := runDedupe([]string{"rekey", dir}); err != nil {
		t.Fatal(err)
	}
	if got := readManifest(t, dir); got != rekeyManifestText {
		t.Errorf("rekey without --write changed the manifest:\n%s", got)
	}
	if err := runDedupe([]string{"rekey", "--write", dir}); err != nil {
		t.Fatal(err)
	}
	if got := readManifest(t, dir); !strings.Contains(got, `"aaaaaaaaaaaa"`) {
		t.Errorf("rekey --write left the manifest:\n%s", got)
	}
	if err := runDedupe([]string{"rekey", dir, dir}); err == nil || !strings.Contains(err.Error(), "at most one directory") {
		t.Errorf("two folders error = %v, want refusal", err)
	}
	if err := runDedupe([]string{"rekey", "-h"}); err != nil {
		t.Errorf("rekey -h = %v, want usage", err)
	}
}

// TestRunDedupeRekeyAcross hands every --across root and the folder to the scan.
func TestRunDedupeRekeyAcross(t *testing.T) {
	dir, report := rekeyFixture(t, rekeyManifestText)
	seen := stubRekeyScan(t, report)
	if err := runDedupe([]string{"rekey", "--across=/other/root", "--across=/third", dir}); err != nil {
		t.Fatal(err)
	}
	if seen.RepoPath != dir || strings.Join(seen.AcrossRoots, ",") != "/other/root,/third" {
		t.Errorf("scan options = %+v, want the folder and both --across roots", *seen)
	}
}

// TestRekeyManifestCRLF moves a Windows CRLF manifest exactly, preserving CRLF line endings, and moves nothing on repeat.
func TestRekeyManifestCRLF(t *testing.T) {
	base := strings.Replace(rekeyManifestText, "    fingerprint: \"111100000000\"\n    category: \"D\"\n",
		"    category: \"D\"\n    fingerprint: \"111100000000\"\n", 1)
	assertRekeyManifestExactAndIdempotent(t, strings.ReplaceAll(base, "\n", "\r\n"))
}

// TestRekeyManifestAfterALineBreakInAReason moves the fingerprint of an entry whose quoted reason holds any YAML
// line break (CRLF, lone CR, NEL U+0085, LS U+2028, PS U+2029), checking exact rewrite and second-run idempotence.
func TestRekeyManifestAfterALineBreakInAReason(t *testing.T) {
	breaks := []struct{ name, sep string }{
		{"CRLF", "\r\n"}, {"CR", "\r"}, {"NEL", "\u0085"}, {"LS", "\u2028"}, {"PS", "\u2029"},
	}
	for i := 0; i < len(breaks); i++ {
		tc := breaks[i]
		t.Run(tc.name, func(t *testing.T) {
			manifest := strings.Replace(rekeyManifestText, `"category D: planted parallel test cases"`,
				"\"category D: planted parallel"+tc.sep+"test cases\"", 1)
			manifest = strings.Replace(manifest, "    fingerprint: \"111100000000\"\n", "", 1) + "    fingerprint: \"111100000000\"\n"
			assertRekeyManifestExactAndIdempotent(t, manifest)
		})
	}
}

// assertRekeyManifestExactAndIdempotent verifies write mode rewrites only the target fingerprint and is idempotent on repeat.
func assertRekeyManifestExactAndIdempotent(t *testing.T, manifest string) {
	t.Helper()
	want := strings.Replace(manifest, `"111100000000"`, `"aaaaaaaaaaaa"`, 1)
	dir, report := rekeyFixture(t, manifest)
	if err := rekeyManifest(context.Background(), dir, report, true); err != nil {
		t.Fatalf("first rekey: %v", err)
	}
	if got := readManifest(t, dir); got != want {
		t.Fatalf("manifest after first rekey:\n%q\nwant:\n%q", got, want)
	}
	out, err := captureStdout(t, func() error { return rekeyManifest(context.Background(), dir, report, true) })
	if err != nil {
		t.Fatalf("repeat rekey: %v", err)
	}
	mustContain(t, out, "0 fingerprints to move")
	if got := readManifest(t, dir); got != want {
		t.Fatalf("manifest changed on repeat rekey:\n%q\nwant:\n%q", got, want)
	}
}

// TestRekeyManifestBlockScalarFingerprint moves a fingerprint written as a block scalar, the field line read from the
// real parser.
func TestRekeyManifestBlockScalarFingerprint(t *testing.T) {
	manifest := strings.Replace(rekeyManifestText, "    fingerprint: \"111100000000\"\n", "    fingerprint: |-\n      111100000000\n", 1)
	dir, report := rekeyFixture(t, manifest)
	if err := rekeyManifest(context.Background(), dir, report, true); err != nil {
		t.Fatal(err)
	}
	if got := readManifest(t, dir); !strings.Contains(got, "|-\n      aaaaaaaaaaaa\n") {
		t.Errorf("block scalar fingerprint not moved:\n%s", got)
	}
}

// TestRekeyManifestTaggedOwnLineBlockScalar moves a block-scalar fingerprint whose !!str tag sits on its own line.
func TestRekeyManifestTaggedOwnLineBlockScalar(t *testing.T) {
	manifest := strings.Replace(rekeyManifestText,
		"    fingerprint: \"111100000000\"\n",
		"    fingerprint:\n      !!str\n      |-\n      111100000000\n", 1)
	dir, report := rekeyFixture(t, manifest)
	if err := rekeyManifest(context.Background(), dir, report, true); err != nil {
		t.Fatal(err)
	}
	if got := readManifest(t, dir); !strings.Contains(got, "!!str\n      |-\n      aaaaaaaaaaaa\n") {
		t.Errorf("tagged own-line block scalar fingerprint not moved:\n%s", got)
	}
}

// symlinkRekeyFixture sets up a repository whose .standards.yaml links to config/standards.yaml relatively or absolutely.
func symlinkRekeyFixture(t *testing.T, absolute bool) (dir, canonicalRel, linkTarget, manifestLink string) {
	t.Helper()
	dir = t.TempDir()
	canonicalRel = filepath.Join("config", "standards.yaml")
	if err := util.MkdirConfined(dir, "config", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := util.WriteFileConfined(dir, canonicalRel, []byte(rekeyManifestText), 0o600); err != nil {
		t.Fatal(err)
	}
	linkTarget = canonicalRel
	if absolute {
		linkTarget = filepath.Join(dir, canonicalRel)
	}
	manifestLink = filepath.Join(dir, ".standards.yaml")
	symlinkOrSkip(t, linkTarget, manifestLink)
	stubRekeyScan(t, &dedupe.DedupeReport{ForeignDuplicates: []dedupe.DuplicateGroup{rekeyGroup()}})
	return dir, canonicalRel, linkTarget, manifestLink
}

// TestRekeyManifestSymlinkPreviewAndWriteRefusal validates preview wording and ErrSymlinkDestination write refusal
// on both relative and absolute in-repository symlinked manifests.
func TestRekeyManifestSymlinkPreviewAndWriteRefusal(t *testing.T) {
	t.Run("relative", func(t *testing.T) { assertInRepoSymlinkRekey(t, false) })
	t.Run("absolute", func(t *testing.T) { assertInRepoSymlinkRekey(t, true) })
}

// assertInRepoSymlinkRekey checks preview output, ErrSymlinkDestination on --write, and untouched target and link.
func assertInRepoSymlinkRekey(t *testing.T, absolute bool) {
	t.Helper()
	dir, canonicalRel, linkTarget, manifestLink := symlinkRekeyFixture(t, absolute)
	out, err := captureStdout(t, func() error { return runDedupe([]string{"rekey", dir}) })
	if err != nil {
		t.Fatalf("preview on in-repo symlink failed: %v", err)
	}
	mustContain(t, out, "111100000000 -> aaaaaaaaaaaa", "plan is valid", "symbolic link")
	if strings.Contains(out, "rerun with --write") {
		t.Errorf("preview output on symlink promised --write: %q", out)
	}
	writeErr := runDedupe([]string{"rekey", "--write", dir})
	if !errors.Is(writeErr, util.ErrSymlinkDestination) || errors.Is(writeErr, util.ErrPathEscapesRoot) ||
		strings.Contains(writeErr.Error(), "escapes from parent") {
		t.Errorf("--write on symlink error = %v, want ErrSymlinkDestination without path-escapes error", writeErr)
	}
	if got, err := util.ReadConfinedLimited(dir, canonicalRel, 4096); err != nil || string(got) != rekeyManifestText {
		t.Errorf("canonical target modified: %q err=%v", got, err)
	}
	if target, err := os.Readlink(manifestLink); err != nil || target != linkTarget {
		t.Errorf("symlink changed: %q err=%v", target, err)
	}
}

// TestRekeyManifestEscapingSymlinkRefused refuses relative and absolute .standards.yaml symlinks leaving the repository root.
func TestRekeyManifestEscapingSymlinkRefused(t *testing.T) {
	outsideFile := filepath.Join(t.TempDir(), "standards.yaml")
	if err := os.WriteFile(outsideFile, []byte(rekeyManifestText), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, absolute := range []bool{false, true} {
		dir := t.TempDir()
		target := outsideFile
		if !absolute {
			relOutside, err := filepath.Rel(dir, outsideFile)
			if err != nil {
				t.Fatal(err)
			}
			target = relOutside
		}
		symlinkOrSkip(t, target, filepath.Join(dir, ".standards.yaml"))
		report := &dedupe.DedupeReport{ForeignDuplicates: []dedupe.DuplicateGroup{rekeyGroup()}}
		for _, write := range []bool{false, true} {
			err := rekeyManifest(context.Background(), dir, report, write)
			if !errors.Is(err, util.ErrPathEscapesRoot) || errors.Is(err, util.ErrSymlinkDestination) {
				t.Errorf("escaping symlink (abs=%v write=%v) = %v, want ErrPathEscapesRoot", absolute, write, err)
			}
		}
	}
}

// TestRekeyManifestWriteProtectedPreviewAndWriteRefusal checks writable preview wording, write-protected preview
// wording ("not writable", without promising --write), and write refusal on a write-protected regular manifest.
func TestRekeyManifestWriteProtectedPreviewAndWriteRefusal(t *testing.T) {
	dir, report := rekeyFixture(t, rekeyManifestText)
	stubRekeyScan(t, report)
	writableOut, err := captureStdout(t, func() error { return runDedupe([]string{"rekey", dir}) })
	if err != nil {
		t.Fatalf("preview on writable manifest failed: %v", err)
	}
	mustContain(t, writableOut, "111100000000 -> aaaaaaaaaaaa", "1 fingerprint(s) to move; rerun with --write")
	if strings.Contains(writableOut, "not writable") {
		t.Errorf("writable manifest preview reported not writable: %q", writableOut)
	}
	for _, roMode := range []os.FileMode{0o400, 0o444} {
		protectManifestFixture(t, filepath.Join(dir, ".standards.yaml"), roMode)
		assertWriteProtectedRekey(t, dir)
	}
}

// assertWriteProtectedRekey verifies preview reports not writable and --write refuses with os.ErrPermission.
func assertWriteProtectedRekey(t *testing.T, dir string) {
	t.Helper()
	protectedOut, err := captureStdout(t, func() error { return runDedupe([]string{"rekey", dir}) })
	if err != nil {
		t.Fatalf("preview on write-protected manifest failed: %v", err)
	}
	mustContain(t, protectedOut, "111100000000 -> aaaaaaaaaaaa", "plan is valid", "write-protected", "not writable")
	if strings.Contains(protectedOut, "rerun with --write") {
		t.Errorf("preview on write-protected manifest promised --write: %q", protectedOut)
	}
	writeErr := runDedupe([]string{"rekey", "--write", dir})
	if !errors.Is(writeErr, os.ErrPermission) || !strings.Contains(writeErr.Error(), "write-protected") {
		t.Errorf("--write on write-protected manifest = %v, want os.ErrPermission write-protected refusal", writeErr)
	}
	if got := readManifest(t, dir); got != rekeyManifestText {
		t.Errorf("write-protected manifest changed:\n%s", got)
	}
}

// protectManifestFixture sets mode on path and restores 0600 on cleanup for TempDir removal.
func protectManifestFixture(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %#o: %v", mode, err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(path, 0o600); err != nil {
			t.Errorf("restore manifest mode: %v", err)
		}
	})
}

// TestRekeyManifestRepeatRunCollisionRefused refuses a short prefix whose replacement would collide with another
// group's prior hash on repeat, while moving the lengthened prefix idempotently with 0 moves on the second run.
func TestRekeyManifestRepeatRunCollisionRefused(t *testing.T) {
	currentGroup := dedupe.DuplicateGroup{Hash: "aaaaaaaa1111" + strings.Repeat("0", 52), PriorHash: "11110000" + strings.Repeat("0", 56)}
	legacyGroup := dedupe.DuplicateGroup{Hash: "bbbbbbbb2222" + strings.Repeat("0", 52), PriorHash: "aaaaaaaa9999" + strings.Repeat("0", 52)}
	shortManifest := strings.Replace(rekeyManifestText, `"111100000000"`, `"11110000"`, 1)
	dir, report := rekeyFixture(t, shortManifest)
	report.ForeignDuplicates = []dedupe.DuplicateGroup{currentGroup, legacyGroup}
	for _, write := range []bool{false, true} {
		err := rekeyManifest(context.Background(), dir, report, write)
		if err == nil || !strings.Contains(err.Error(), currentGroup.Hash) || !strings.Contains(err.Error(), legacyGroup.PriorHash) {
			t.Fatalf("short collision (write=%v) err=%v, want refusal naming both hashes", write, err)
		}
	}
	if got := readManifest(t, dir); got != shortManifest {
		t.Fatalf("refused rekey modified manifest:\n%s", got)
	}
	longDir, longReport := rekeyFixture(t, rekeyManifestText)
	longReport.ForeignDuplicates = []dedupe.DuplicateGroup{currentGroup, legacyGroup}
	if err := rekeyManifest(context.Background(), longDir, longReport, true); err != nil {
		t.Fatalf("lengthened first run: %v", err)
	}
	out, repeatErr := captureStdout(t, func() error { return rekeyManifest(context.Background(), longDir, longReport, true) })
	if repeatErr != nil {
		t.Fatalf("lengthened repeat run failed: %v", repeatErr)
	}
	mustContain(t, out, "0 fingerprints to move")
}

// TestRekeyManifestProtectsFunctionCloneFingerprints refuses a manifest entry colliding across a function-clone hash
// and a foreign prior hash, and preserves unambiguous function-clone entries while rekeying foreign prior entries.
func TestRekeyManifestProtectsFunctionCloneFingerprints(t *testing.T) {
	foreignGroup := dedupe.DuplicateGroup{Hash: "aaaaaaaa1111" + strings.Repeat("0", 52), PriorHash: "111100002222" + strings.Repeat("0", 52)}
	funcGroup := dedupe.DuplicateGroup{Hash: "111100009999" + strings.Repeat("0", 52)}
	colliding := strings.Replace(rekeyManifestText, `"111100000000"`, `"11110000"`, 1)
	for _, inExcepted := range []bool{false, true} {
		dir, report := rekeyFixture(t, colliding)
		report.ForeignDuplicates = []dedupe.DuplicateGroup{foreignGroup}
		if inExcepted {
			report.Excepted = []dedupe.DuplicateGroup{funcGroup}
		} else {
			report.Duplicates = []dedupe.DuplicateGroup{funcGroup}
		}
		err := rekeyManifest(context.Background(), dir, report, true)
		if err == nil || !strings.Contains(err.Error(), funcGroup.Hash) || !strings.Contains(err.Error(), foreignGroup.PriorHash) {
			t.Fatalf("function-clone collision (excepted=%v) err=%v, want refusal naming both hashes", inExcepted, err)
		}
		if got := readManifest(t, dir); got != colliding {
			t.Fatalf("refused function-clone collision modified manifest:\n%s", got)
		}
	}
	assertDisjointFunctionAndForeignRekey(t, foreignGroup, funcGroup)
}

// assertDisjointFunctionAndForeignRekey verifies an unambiguous function-clone fingerprint stays untouched while a
// foreign prior fingerprint moves and reports zero moves on repeat.
func assertDisjointFunctionAndForeignRekey(t *testing.T, foreignGroup, funcGroup dedupe.DuplicateGroup) {
	t.Helper()
	foreignEntry := strings.Replace(rekeyManifestText, `"111100000000"`, `"111100002222"`, 1)
	goEntry := strings.Replace(strings.Replace(rekeyManifestText[strings.Index(rekeyManifestText, "  - rule"):],
		`"a.py"`, `"pkg/clone.go"`, 1), `"111100000000"`, `"111100009999"`, 1)
	combined := foreignEntry + goEntry
	dir, report := rekeyFixture(t, combined)
	report.ForeignDuplicates = []dedupe.DuplicateGroup{foreignGroup}
	report.Excepted = []dedupe.DuplicateGroup{funcGroup}
	if err := rekeyManifest(context.Background(), dir, report, true); err != nil {
		t.Fatalf("disjoint first run: %v", err)
	}
	got := readManifest(t, dir)
	if !strings.Contains(got, `"111100009999"`) || !strings.Contains(got, `"aaaaaaaa1111"`) {
		t.Fatalf("disjoint rewrite unexpected:\n%s", got)
	}
	out, repeatErr := captureStdout(t, func() error { return rekeyManifest(context.Background(), dir, report, true) })
	if repeatErr != nil {
		t.Fatalf("disjoint repeat run: %v", repeatErr)
	}
	mustContain(t, out, "0 fingerprints to move")
}
