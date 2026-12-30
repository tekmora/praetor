// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package dedupe

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// TestLoadDedupeExceptions_StrictSchemaAndCRLF reads a file with CRLF line ends.
func TestLoadDedupeExceptions_StrictSchemaAndCRLF(t *testing.T) {
	root := t.TempDir()
	body := "{\r\n  \"version\": 1,\r\n  \"entries\": [{\r\n    \"path\": \"src/a.py\",\r\n    \"group\": \"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\",\r\n    \"places\": 2,\r\n    \"reason\": \"retained generated copy\",\r\n    \"category\": \"C\",\r\n    \"entered\": \"2026-12-30\",\r\n    \"expires\": \"2027-01-09\"\r\n  }]\r\n}\r\n"
	if err := os.WriteFile(filepath.Join(root, DedupeExceptionsFileName), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := LoadDedupeExceptions(context.Background(), root, time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC))
	if err != nil || len(entries) != 1 || entries[0].Places != 2 {
		t.Fatalf("LoadDedupeExceptions = %#v, %v", entries, err)
	}
}

// TestLoadDedupeExceptions_NegativeStrictCases refuses each form that the strict reader does not take.
func TestLoadDedupeExceptions_NegativeStrictCases(t *testing.T) {
	cases := map[string]string{
		"unknown key":     `{"version":1,"entries":[],"extra":true}`,
		"duplicate key":   `{"version":1,"version":1,"entries":[]}`,
		"wrong type":      `{"version":"1","entries":[]}`,
		"duplicate entry": `{"version":1,"entries":[{"path":"a.py","group":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","places":1,"reason":"copy","category":"C","entered":"2026-12-30","expires":"2027-01-09"},{"path":"a.py","group":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","places":1,"reason":"copy","category":"C","entered":"2026-12-30","expires":"2027-01-09"}]}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, DedupeExceptionsFileName), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadDedupeExceptions(context.Background(), root, time.Now()); err == nil {
				t.Fatal("malformed generated exception file accepted")
			}
		})
	}
}

// TestForeignGroupHashV2_IgnoresSpansAndCounts: the shared part of the hash does not move with lines, the former hash did.
func TestForeignGroupHashV2_IgnoresSpansAndCounts(t *testing.T) {
	first := rawJscpdDuplicate{Format: "python", Lines: 10, Tokens: 50, Fragment: "copy"}
	second := first
	second.Lines, second.Tokens = 20, 100
	locations := []FileLocation{{Path: "a.py", Line: 1, EndLine: 10}, {Path: "b.py", Line: 20, EndLine: 29}}
	changedLocations := []FileLocation{{Path: "a.py", Line: 100, EndLine: 120}, {Path: "b.py", Line: 200, EndLine: 220}}
	roots := []rootMapping{{raw: "repo", abs: "/repo"}}
	got := computeJscpdGroupHash("python", []rawJscpdDuplicate{first}, locations, "/repo", roots)
	changed := computeJscpdGroupHash("python", []rawJscpdDuplicate{second}, changedLocations, "/repo", roots)
	if got != changed {
		t.Fatalf("v2 hash changed with spans/counts: %q != %q", got, changed)
	}
	if computeLegacyJscpdGroupHash("python", []rawJscpdDuplicate{first}, locations, "/repo", roots) ==
		computeLegacyJscpdGroupHash("python", []rawJscpdDuplicate{second}, changedLocations, "/repo", roots) {
		t.Fatal("v1 hash unexpectedly ignored spans/counts")
	}
}

// TestValidateDedupeExceptions_OverLimit refuses one entry more than the bound.
func TestValidateDedupeExceptions_OverLimit(t *testing.T) {
	entries := make([]DedupeFileException, MaxDedupeFileExceptions+1)
	for i := range entries {
		entries[i] = DedupeFileException{Path: strings.ReplaceAll("src/00000.py", "00000", formatTestNumber(i)), Group: strings.Repeat("a", 64), Places: 1, Reason: "retained copy", Category: "C", Entered: "2026-12-30", Expires: "2027-01-09"}
	}
	if err := ValidateDedupeExceptions(entries, time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("20001 generated exceptions accepted")
	}
}

// TestClassifyForeignGeneratedException_RequiresPlacesPerFile holds an entry to its number of places and its date.
func TestClassifyForeignGeneratedException_RequiresPlacesPerFile(t *testing.T) {
	group := DuplicateGroup{Hash: strings.Repeat("b", 64), Locations: []FileLocation{{Path: "a.py", Line: 1}, {Path: "a.py", Line: 20}}}
	entry := DedupeFileException{Path: "a.py", Group: group.Hash, Places: 2, Reason: "retained copies", Category: "C", Entered: "2026-12-30", Expires: "2027-01-09"}
	index := newForeignExceptionIndex([]DedupeFileException{entry})
	classified, excepted := classifyDuplicateGroup(group, "", nil, time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC), nil, index, true)
	if !excepted || len(classified.Exceptions) != 1 {
		t.Fatalf("equal generated places not excepted: excepted=%v group=%+v", excepted, classified)
	}

	entry.Places = 1
	index = newForeignExceptionIndex([]DedupeFileException{entry})
	classified, excepted = classifyDuplicateGroup(group, "", nil, time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC), nil, index, true)
	if excepted || classified.Locations[0].ExceptionNote != "generated exception expected 1 places, found 2" {
		t.Fatalf("wrong generated places accepted or unnamed: excepted=%v locations=%+v", excepted, classified.Locations)
	}

	entry.Places = 2
	entry.Expires = "2026-12-29"
	index = newForeignExceptionIndex([]DedupeFileException{entry})
	classified, excepted = classifyDuplicateGroup(group, "", nil, time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC), nil, index, true)
	if excepted || classified.Locations[0].Expired != "2026-12-29" {
		t.Fatalf("expired generated exception not reported: excepted=%v locations=%+v", excepted, classified.Locations)
	}
}

// TestClassifyForeignException_LegacyHashMatchesWithOneNote takes an entry with the former hash and notes it once for each entry.
func TestClassifyForeignException_LegacyHashMatchesWithOneNote(t *testing.T) {
	legacy := strings.Repeat("a", 64)
	group := DuplicateGroup{Hash: strings.Repeat("b", 64), Locations: []FileLocation{{Path: "a.py", Line: 1, LegacyHash: legacy}, {Path: "b.py", Line: 1, LegacyHash: legacy}}}
	exceptions := []config.Exception{
		{Rule: config.ExceptionRuleDedupe, Path: "a.py", Fingerprint: legacy, Reason: "old copy", Category: "C", Entered: "2026-12-30", Expires: "2027-01-09"},
		{Rule: config.ExceptionRuleDedupe, Path: "b.py", Fingerprint: legacy, Reason: "old copy", Category: "C", Entered: "2026-12-30", Expires: "2027-01-09"},
	}
	classified, excepted := classifyDuplicateGroup(group, "", exceptions, time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC), make([]bool, len(exceptions)), nil, true)
	if !excepted || len(classified.Exceptions) != 2 {
		t.Fatalf("legacy hash did not excuse group: excepted=%v group=%+v", excepted, classified)
	}
	for _, entry := range classified.Exceptions {
		if entry.Note != "old hash; write new one" {
			t.Fatalf("legacy exception note = %q, want one migration note", entry.Note)
		}
	}
}

// Two blocks of the same text in the same files are one group now. An entry with the former hash of one of them excuses that one alone.
func TestClassifyForeignException_LegacyHashOfOneBlock(t *testing.T) {
	block := func(line int, legacy string) DuplicateGroup {
		return DuplicateGroup{Hash: strings.Repeat("b", 64), LOC: line, Locations: []FileLocation{{Path: "a.py", Line: line, LegacyHash: legacy}, {Path: "b.py", Line: line, LegacyHash: legacy}}}
	}
	first, second := strings.Repeat("1", 64), strings.Repeat("2", 64)
	combined := combineForeignGroupsByHash([]DuplicateGroup{block(1, first), block(50, second)})
	if len(combined) != 1 || len(combined[0].Locations) != 4 || combined[0].LOC != 50 {
		t.Fatalf("combined groups = %+v", combined)
	}
	entry := func(path, hash string) config.Exception {
		return config.Exception{Rule: config.ExceptionRuleDedupe, Path: path, Fingerprint: hash, Reason: "old copy", Category: "C", Entered: "2026-12-30", Expires: "2027-01-09"}
	}
	today := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	both := []config.Exception{entry("a.py", first), entry("b.py", first), entry("a.py", second), entry("b.py", second)}
	for count, want := range map[int]bool{2: false, 4: true} {
		if _, excepted := classifyDuplicateGroup(combined[0], "", both[:count], today, make([]bool, count), nil, true); excepted != want {
			t.Errorf("%d entries: excepted=%t, want %t", count, excepted, want)
		}
	}
}

// jscpdPair is one pair of the fake scanner's report: the same text of six lines at a line of one file and of another.
type jscpdPair struct {
	first  string
	at     int
	second string
	other  int
}

// plantPairs makes the fake scanner report pairs below root.
func plantPairs(t *testing.T, root string, pairs ...jscpdPair) {
	t.Helper()
	rows := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		rows = append(rows, fmt.Sprintf(`{"format":"python","lines":6,"tokens":50,"fragment":"copy","firstFile":{"name":%q,"start":%d,"end":%d},"secondFile":{"name":%q,"start":%d,"end":%d}}`,
			filepath.Join(root, pair.first), pair.at, pair.at+5, filepath.Join(root, pair.second), pair.other, pair.other+5))
	}
	testsupport.UseFakeJscpd(t, "")
	t.Setenv("PRAETOR_TEST_FAKE_JSCPD_REPORT_CONTENT", `{"duplicates":[`+strings.Join(rows, ",")+`]}`)
}

// foreignScan is one scan of root with the pairs planted.
func foreignScan(t *testing.T, root string, across []string, pairs ...jscpdPair) *DedupeReport {
	t.Helper()
	plantPairs(t, root, pairs...)
	report, err := ScanRepoWithOptions(t.Context(), ScanOptions{RepoPath: root, AcrossRoots: across, Today: time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	return report
}

// excuseInManifest writes a manifest with one entry of the new hash for each file, excuseGenerated the generated file.
func excuseInManifest(t *testing.T, root, group string, files ...string) {
	t.Helper()
	text := "version: 1\nrepository:\n  owner: fixture\n  name: repo\nprofiles: [framework]\nexceptions:\n"
	for _, file := range files {
		text += fmt.Sprintf("  - rule: HISS-19\n    path: %s\n    fingerprint: %s\n    reason: retained copy\n    category: C\n    entered: \"2026-12-30\"\n    expires: \"2027-01-09\"\n", file, group)
	}
	writeGeneratedFixtureFile(t, filepath.Join(root, ".standards.yaml"), []byte(text))
}

// excuseGenerated writes the generated file with one entry for each file, all of one place.
func excuseGenerated(t *testing.T, root, group string, files ...string) {
	t.Helper()
	entries := make([]DedupeFileException, 0, len(files))
	for _, file := range files {
		entries = append(entries, DedupeFileException{Path: file, Group: group, Places: 1, Reason: "retained copy", Category: "C", Entered: "2026-12-30", Expires: "2027-01-09"})
	}
	data, err := RenderDedupeExceptions(entries)
	if err != nil {
		t.Fatal(err)
	}
	writeGeneratedFixtureFile(t, filepath.Join(root, DedupeExceptionsFileName), data)
}

// TestForeignExceptionHoldsForItsCopiesAlone: with an entry in the manifest or in the generated file, a comment line above a copy changes
// nothing, also in a scan with another root, and each further copy fails, wherever it stands: in another file, with other text between, as
// a second block of the same text, or pasted right below.
func TestForeignExceptionHoldsForItsCopiesAlone(t *testing.T) {
	first := jscpdPair{"a.py", 1, "b.py", 1}
	for name, excuse := range map[string]func(*testing.T, string, string, ...string){"manifest": excuseInManifest, "generated": excuseGenerated} {
		for _, tc := range []struct {
			name   string
			across bool
			pairs  []jscpdPair
			passes bool
		}{
			{"unchanged", false, []jscpdPair{first}, true},
			{"a comment above one copy", false, []jscpdPair{{"a.py", 2, "b.py", 1}}, true},
			{"scanned with another root", true, []jscpdPair{first}, true},
			{"a copy in another file", false, []jscpdPair{first, {"a.py", 1, "c.py", 1}}, false},
			{"one more in the same file", false, []jscpdPair{first, {"a.py", 1, "b.py", 40}}, false},
			{"pasted right below", false, []jscpdPair{first, {"a.py", 1, "b.py", 7}}, false},
			{"one more block in each file", false, []jscpdPair{first, {"a.py", 60, "b.py", 60}}, false},
			{"one more block with one end new", false, []jscpdPair{first, {"a.py", 60, "b.py", 1}}, false},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				root := t.TempDir()
				writeGeneratedFixtureFiles(t, root)
				baseline := foreignScan(t, root, nil, first)
				requireSingleForeignGroup(t, baseline)
				excuse(t, root, baseline.ForeignDuplicates[0].Hash, "a.py", "b.py")
				var across []string
				if tc.across {
					across = []string{t.TempDir()}
				}
				report := foreignScan(t, root, across, tc.pairs...)
				if report.Passed != tc.passes {
					t.Errorf("passed %v, want %v: open %+v, stale %v", report.Passed, tc.passes, report.ForeignDuplicates, report.StaleExceptions)
				}
			})
		}
	}
}

// TestManifestEntryComesFirst: where both name a copy, the entry of the manifest counts and the generated one is stale, whatever its date.
// Negative: without the scanner no entry is judged.
func TestManifestEntryComesFirst(t *testing.T) {
	root, pair := t.TempDir(), jscpdPair{"a.py", 1, "b.py", 1}
	writeGeneratedFixtureFiles(t, root)
	group := foreignScan(t, root, nil, pair).ForeignDuplicates[0].Hash
	excuseInManifest(t, root, group, "a.py")
	excuseGenerated(t, root, group, "b.py")
	if report := foreignScan(t, root, nil, pair); !report.Passed || !report.ForeignExcepted[0].Locations[0].InManifest || report.ForeignExcepted[0].Locations[1].InManifest {
		t.Errorf("one entry of each kind: %+v, stale %v", report.ForeignExcepted, report.StaleExceptions)
	}
	excuseGenerated(t, root, group, "a.py", "b.py")
	report := foreignScan(t, root, nil, pair)
	if len(report.StaleExceptions) != 1 || !strings.Contains(report.StaleExceptions[0], "generated exceptions entry a.py") {
		t.Errorf("stale = %v, want the generated entry of a.py", report.StaleExceptions)
	}
	t.Setenv("PRAETOR_JSCPD_BIN", filepath.Join(root, "no-scanner"))
	report, err := ScanRepoWithOptions(t.Context(), ScanOptions{RepoPath: root, Today: time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)})
	if err != nil || report.Passed || report.ForeignSkipped == "" {
		t.Fatalf("a scan without the scanner: %+v, %v", report, err)
	}
	for _, stale := range report.StaleExceptions {
		if strings.Contains(stale, "generated exceptions entry") {
			t.Errorf("called stale without a scan: %s", stale)
		}
	}
}

// TestDedupeEntryPath: an entry names one exact file, so the signs of a glob are part of its name. A path that leads elsewhere is refused.
func TestDedupeEntryPath(t *testing.T) {
	today := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	for file, valid := range map[string]bool{"app/[id]/page.py": true, "a*.py": true, "a.py": true, "../a.py": false, "/a.py": false, "./a.py": false,
		"src/../a.py": false, "a//b.py": false, "": false, ".": false, "a\\b.py": false, "a\nb.py": false} {
		entry := DedupeFileException{Path: file, Group: strings.Repeat("a", 64), Places: 1, Reason: "retained copy", Category: "C", Entered: "2026-12-30", Expires: "2027-01-09"}
		if err := ValidateDedupeExceptions([]DedupeFileException{entry}, today); (err == nil) != valid {
			t.Errorf("%q: %v, want valid %v", file, err, valid)
		}
	}
}

// TestRenderRefusesWhatTheReaderRefuses: a file over the reader's bound is not written, since no later run could read it.
func TestRenderRefusesWhatTheReaderRefuses(t *testing.T) {
	entries := make([]DedupeFileException, MaxDedupeFileExceptions)
	today := time.Now()
	for i := range entries {
		entries[i] = DedupeFileException{Path: "src/" + formatTestNumber(i) + ".py", Group: strings.Repeat("a", 64), Places: 1, Reason: strings.Repeat("r", 700),
			Category: "C", Entered: today.Format(config.ExceptionDateLayout), Expires: today.AddDate(0, 0, 9).Format(config.ExceptionDateLayout)}
	}
	if _, err := RenderDedupeExceptions(entries); err == nil || !strings.Contains(err.Error(), "shorten the reason") {
		t.Errorf("an oversized file was rendered: %v", err)
	}
}

// writeGeneratedFixtureFiles writes the three foreign files and the Go file of the fixture.
func writeGeneratedFixtureFiles(t *testing.T, root string) {
	t.Helper()
	for _, name := range []string{"a.py", "b.py", "c.py"} {
		writeGeneratedFixtureFile(t, filepath.Join(root, name), []byte("fixture\n"))
	}
	writeGeneratedFixtureFile(t, filepath.Join(root, "main.go"), []byte("package main\n"))
}

// writeGeneratedFixtureFile writes one file of the fixture.
func writeGeneratedFixtureFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// requireSingleForeignGroup wants one open foreign group in report.
func requireSingleForeignGroup(t *testing.T, report *DedupeReport) {
	t.Helper()
	if len(report.ForeignDuplicates) != 1 {
		t.Fatalf("baseline groups=%d", len(report.ForeignDuplicates))
	}
}

// formatTestNumber is value with five digits, so that names sort like numbers.
func formatTestNumber(value int) string {
	return fmt.Sprintf("%05d", value)
}

// TestLoadDedupeExceptions_LinkAndOrder: a link in the place of the file is refused, and so are entries out of order and a repeated one.
func TestLoadDedupeExceptions_LinkAndOrder(t *testing.T) {
	day := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	entry := func(path string) DedupeFileException {
		return DedupeFileException{Path: path, Group: strings.Repeat("a", 64), Places: 1, Reason: "retained copy", Category: "C", Entered: "2026-12-30", Expires: "2027-01-09"}
	}
	for want, entries := range map[string][]DedupeFileException{
		"entries[1] is not sorted by path and group": {entry("b.py"), entry("a.py")},
		"entries[1] repeats path \"a.py\"":           {entry("a.py"), entry("a.py")},
	} {
		if err := ValidateDedupeExceptions(entries, day); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q: %v", want, err)
		}
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "real.json"), []byte(`{"version":1,"entries":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.json", filepath.Join(root, DedupeExceptionsFileName)); err != nil {
		t.Skipf("no link here: %v", err)
	}
	if _, err := LoadDedupeExceptions(t.Context(), root, day); err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Errorf("a link was read: %v", err)
	}
}
