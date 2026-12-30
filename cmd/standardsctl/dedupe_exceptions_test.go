// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/dedupe"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// plantForeignCopy makes a repository whose fake scanner reports one text of six lines in each two of files.
func plantForeignCopy(t *testing.T, files ...string) string {
	t.Helper()
	root := t.TempDir()
	rows := make([]string, 0, len(files))
	for i, file := range files {
		full := filepath.Join(root, filepath.FromSlash(file))
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture folder needs the owner search bit; 0o700 is least privilege
		if err := errors.Join(os.MkdirAll(filepath.Dir(full), 0o700), os.WriteFile(full, []byte("fixture\n"), 0o600)); err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			rows = append(rows, fmt.Sprintf(`{"format":"python","lines":6,"tokens":50,"fragment":"copy","firstFile":{"name":%q,"start":1,"end":6},"secondFile":{"name":%q,"start":1,"end":6}}`,
				filepath.Join(root, filepath.FromSlash(files[0])), full))
		}
	}
	testsupport.UseFakeJscpd(t, "")
	t.Setenv("PRAETOR_TEST_FAKE_JSCPD_REPORT_CONTENT", `{"duplicates":[`+strings.Join(rows, ",")+`]}`)
	return root
}

// writeExceptions runs the command over root and returns its output and the generated file.
func writeExceptions(t *testing.T, root string, options ...string) (out, file string, err error) {
	t.Helper()
	args := append([]string{"exceptions", "write", "--path=" + root, "--reason=two generated bindings share one protocol", "--category=C"}, options...)
	out, err = captureStdout(t, func() error { return runDedupe(args) })
	data, readErr := os.ReadFile(filepath.Join(root, dedupe.DedupeExceptionsFileName))
	if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
		t.Fatal(readErr)
	}
	return out, string(data), err
}

// TestDedupeExceptionsWrite: a run without --apply writes nothing, one with it writes an entry for each file, a second gives the same
// bytes, and the scan passes. A file name with the signs of a glob is taken like any other.
func TestDedupeExceptionsWrite(t *testing.T) {
	root := plantForeignCopy(t, "app/[id]/page.py", "b.py")
	out, file, err := writeExceptions(t, root)
	if err != nil || file != "" {
		t.Fatalf("dry run: %v, file %q", err, file)
	}
	mustContain(t, out, "Dedupe exceptions dry run: 2 entries, 2 added, 0 stale removed")
	out, file, err = writeExceptions(t, root, "--apply")
	if err != nil {
		t.Fatal(err)
	}
	mustContain(t, out, "Dedupe exceptions applied: 2 entries")
	mustContain(t, file, `"path": "app/[id]/page.py"`, `"path": "b.py"`)
	out, again, err := writeExceptions(t, root, "--apply", "--reason=another reason")
	if err != nil || again != file {
		t.Errorf("a second run changed the file: %v\n%s", err, again)
	}
	mustContain(t, out, "0 added, 0 stale removed")
	if out, err := captureStdout(t, func() error { return runDedupe([]string{"scan", root}) }); err != nil {
		t.Errorf("the scan does not take the file: %v\n%s", err, out)
	}
}

// TestDedupeExceptionsWriteRefused: a run that cannot judge the copies, or whose options no entry may hold, leaves the file as it is.
func TestDedupeExceptionsWriteRefused(t *testing.T) {
	root := plantForeignCopy(t, "a.py", "b.py")
	_, before, err := writeExceptions(t, root, "--apply")
	if err != nil || before == "" {
		t.Fatal(err, before)
	}
	for _, tc := range []struct{ option, want string }{
		{"--expires=soon", "options of the write"}, {"--expires=2026-01-01", "is over"}, {"--expires=2999-01-01", "options of the write"},
		{"--category=Z", "category"}, {"--reason=", "requires --reason"},
	} {
		if _, after, err := writeExceptions(t, root, "--apply", tc.option); err == nil || !strings.Contains(err.Error(), tc.want) || after != before {
			t.Errorf("%s: %v, file kept %v", tc.option, err, after == before)
		}
	}
	t.Setenv("PRAETOR_JSCPD_BIN", filepath.Join(root, "no-scanner"))
	if _, after, err := writeExceptions(t, root, "--apply"); err == nil || !strings.Contains(err.Error(), "did not run") || after != before {
		t.Errorf("without the scanner: %v, file kept %v", err, after == before)
	}
}

// TestDedupeExceptionsWriteBesideTheManifest: a copy that the manifest excuses gets no entry, also where it excuses only one of the files.
func TestDedupeExceptionsWriteBesideTheManifest(t *testing.T) {
	root := plantForeignCopy(t, "a.py", "b.py")
	_, file, err := writeExceptions(t, root, "--apply")
	if err != nil {
		t.Fatal(err)
	}
	_, group, _ := strings.Cut(file, `"group": "`)
	today := time.Now()
	manifest := fmt.Sprintf("version: 1\nrepository:\n  owner: fixture\n  name: repo\nprofiles: [framework]\nexceptions:\n  - rule: HISS-19\n    path: a.py\n    fingerprint: %s\n"+
		"    reason: kept by hand\n    category: C\n    entered: %q\n    expires: %q\n", group[:64], today.Format(config.ExceptionDateLayout), today.AddDate(0, 0, 5).Format(config.ExceptionDateLayout))
	if err := os.WriteFile(filepath.Join(root, ".standards.yaml"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	out, file, err := writeExceptions(t, root, "--apply")
	if err != nil || strings.Contains(file, `"a.py"`) || !strings.Contains(file, `"b.py"`) {
		t.Fatalf("%v: %s%s", err, out, file)
	}
	mustContain(t, out, "1 entries, 0 added, 1 stale removed")
	if out, err := captureStdout(t, func() error { return runDedupe([]string{"scan", root}) }); err != nil {
		t.Errorf("the scan does not take both together: %v\n%s", err, out)
	}
}

// TestBuildDedupeExceptionEntries_PreservesPresentAndDropsStale: an entry that still applies keeps its reason, one for a copy that is gone
// goes, a copy without one gets the new reason.
func TestBuildDedupeExceptionEntries_PreservesPresentAndDropsStale(t *testing.T) {
	today := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	group := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	oldReason := "old retained reason"
	existing := []dedupe.DedupeFileException{
		{Path: "a.py", Group: group, Places: 99, Reason: oldReason, Category: "C", Entered: "2026-12-30", Expires: "2027-01-09"},
		{Path: "gone.py", Group: group, Places: 1, Reason: "stale", Category: "C", Entered: "2026-12-30", Expires: "2027-01-09"},
	}
	report := &dedupe.DedupeReport{ForeignDuplicates: []dedupe.DuplicateGroup{{Hash: group, Locations: []dedupe.FileLocation{
		{Path: "a.py", Line: 1}, {Path: "a.py", Line: 20}, {Path: "b.py", Line: 1},
	}}}}
	entries, change := mustBuildDedupeExceptionEntries(t, report, existing, today)
	assertDedupeExceptionMerge(t, entries, change, oldReason)
	assertDedupeExceptionBytesStable(t, entries)
}

// TestBuildDedupeExceptionEntries_ManyFiles: the entries of many files come out in one order that the reader accepts.
func TestBuildDedupeExceptionEntries_ManyFiles(t *testing.T) {
	report := &dedupe.DedupeReport{}
	for i := range 200 {
		report.ForeignDuplicates = append(report.ForeignDuplicates, dedupe.DuplicateGroup{Hash: fmt.Sprintf("%064x", i*7919%200),
			Locations: []dedupe.FileLocation{{Path: fmt.Sprintf("src/%d.py", i%30), Line: i}, {Path: fmt.Sprintf("lib/%d.py", i), Line: i}}})
	}
	entries, change := mustBuildDedupeExceptionEntries(t, report, nil, time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC))
	if len(entries) != 400 || change.added != 400 {
		t.Fatalf("%d entries, %+v", len(entries), change)
	}
	assertDedupeExceptionBytesStable(t, entries)
}

// mustBuildDedupeExceptionEntries builds the entries of report with a fixed reason and category.
func mustBuildDedupeExceptionEntries(t *testing.T, report *dedupe.DedupeReport, existing []dedupe.DedupeFileException, today time.Time) ([]dedupe.DedupeFileException, dedupeExceptionChange) {
	t.Helper()
	entries, change, err := buildDedupeExceptionEntries(report, existing, "new reason", "C", "", today)
	if err != nil {
		t.Fatal(err)
	}
	return entries, change
}

// assertDedupeExceptionMerge checks the one kept and the one new entry of the merge case.
func assertDedupeExceptionMerge(t *testing.T, entries []dedupe.DedupeFileException, change dedupeExceptionChange, oldReason string) {
	t.Helper()
	if change.added != 1 || change.stale != 1 || len(entries) != 2 {
		t.Fatalf("entries=%+v change=%+v", entries, change)
	}
	if entries[0].Path != "a.py" || entries[0].Places != 2 || entries[0].Reason != oldReason {
		t.Fatalf("existing entry not preserved with measured places: %+v", entries[0])
	}
	if entries[1].Path != "b.py" || entries[1].Reason != "new reason" {
		t.Fatalf("new entry incorrect: %+v", entries[1])
	}
}

// assertDedupeExceptionBytesStable renders entries twice, once in reverse order, and wants the same bytes.
func assertDedupeExceptionBytesStable(t *testing.T, entries []dedupe.DedupeFileException) {
	t.Helper()
	first, err := dedupe.RenderDedupeExceptions(entries)
	if err != nil {
		t.Fatal(err)
	}
	reversed := slices.Clone(entries)
	slices.Reverse(reversed)
	second, err := dedupe.RenderDedupeExceptions(reversed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) || !bytes.HasSuffix(first, []byte("\n")) {
		t.Fatal("writer output is not byte-stable with a final newline")
	}
}
