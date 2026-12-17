// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// TestFixtureNamesMatchTheFullSearch compares the index with the search of every test file it replaces, for each way a
// test can name a fixture and for close misses.
func TestFixtureNamesMatchTheFullSearch(t *testing.T) {
	contents := map[string]string{
		"a/a_test.go":                  `open("testdata/one.yml"); open("../b/testdata/deep/two.yml")`,
		"a/testdata/gen/gen_test.go":   `open("beside.txt"); open("sub/below.txt"); open("../up.txt")`,
		"b/b_test.go":                  `full "b/fixtures/three.txt", golden("report.golden"), golden("pre-prefixed.golden")`,
		"b/c_test.go":                  `again "testdata/one.yml" and testdata/testdata/nested.txt and fixtures/testdata/mixed.txt`,
		"z/testdata/z_test.go":         `open("one.yml")`,
		"z/empty_test.go":              ``,
		"fixtures/top/top_test.go":     `open("near.txt")`,
		"b/long_test.go":               "testdata/" + strings.Repeat("x", 5000) + "/far.txt",
		"b/ends_with_marker_test.go":   "testdata/",
		"b/ends_with_fixture_test.go":  "testdata/last.txt",
		"b/golden_at_start_test.go":    ".golden",
		"b/unicode_names_test.go":      "testdata/straße.txt testdata/two words.txt",
		"b/overlapping_marker_test.go": "testdata/testdata/testdata/x",
		"y/testdata/dots_test.go":      `open("..sample"); open("..deep/x.txt")`,
		"y/testdata/low_test.go":       `open("shared.txt") open("a.golden")`,
		"y/testdata/more_test.go":      `open("shared.txt") open("a.golden")`,
	}
	testFiles := make([]string, 0, len(contents))
	for name := range contents {
		testFiles = append(testFiles, name)
	}
	slices.Sort(testFiles)
	fixtures := []string{
		"a/testdata/one.yml", "b/testdata/deep/two.yml", "b/testdata/two.yml", "a/testdata/gen/beside.txt", "a/testdata/gen/sub/below.txt",
		"a/testdata/up.txt", "b/fixtures/three.txt", "c/fixtures/three.txt", "report.golden", "out/report.golden", "prefixed.golden",
		"x/report.golden.txt", "b/testdata/testdata/nested.txt", "b/fixtures/testdata/mixed.txt", "z/testdata/one.yml", "fixtures/top/near.txt",
		"q/testdata/" + strings.Repeat("x", 5000) + "/far.txt", "b/testdata/last.txt", "b/testdata/las", "b/testdata/straße.txt", "b/testdata/two words.txt",
		"b/testdata/testdata/testdata/x", "testdata/none.txt", "b/testdata/ONE.yml", "y/testdata/..sample", "y/testdata/..deep/x.txt",
		"y/testdata/shared.txt", "y/testdata/sub/shared.txt", "a.golden", "x/a.golden", "y/testdata/a.golden",
	}
	names := indexFixtureNames(testFiles, contents)
	named := 0
	for _, fixture := range fixtures {
		want := findTestNamingPath(fixture, testFiles, contents)
		if got := names.naming(fixture); got != want {
			t.Errorf("naming(%.60q) = %q, the full search says %q", fixture, got, want)
		}
		if want != "" {
			named++
		}
	}
	if named < 14 || named == len(fixtures) {
		t.Fatalf("%d of %d fixtures are named: the table must hold both answers", named, len(fixtures))
	}
}

// TestFixtureNamesOfThisRepository compares both answers on the real tree, the input the audit gets here.
func TestFixtureNamesOfThisRepository(t *testing.T) {
	const root = "../.."
	tracked, err := listTrackedFiles(t.Context(), root)
	if err != nil {
		t.Skipf("no Git checkout to list: %v", err)
	}
	testFiles, contents, _, err := scanTestFiles(root, tracked)
	if err != nil {
		t.Fatal(err)
	}
	names := indexFixtureNames(testFiles, contents)
	checked := 0
	for i := 0; i < len(tracked); i++ {
		// Every golden file and every fixture outside testdata, and a sample of the rest: the full search of them all is what
		// made the audit slow.
		rare := strings.HasSuffix(tracked[i], goldenSuffix) || !strings.Contains(tracked[i], "testdata/")
		if !isFixtureCandidate(tracked[i]) || IsTestFile(root, tracked[i]) || (!rare && i%101 != 0) {
			continue
		}
		checked++
		if got, want := names.naming(tracked[i]), findTestNamingPath(tracked[i], testFiles, contents); got != want {
			t.Errorf("naming(%q) = %q, the full search says %q", tracked[i], got, want)
		}
	}
	if checked < 20 {
		t.Fatalf("%d fixtures of this repository were checked, want each kind", checked)
	}
}

// TestFixtureNamesStayCheapOnDenseInput plants the two inputs that made the first index expensive: a generated test file
// full of golden suffixes, and one fixture name held by many packages.
func TestFixtureNamesStayCheapOnDenseInput(t *testing.T) {
	dense := strings.Repeat("x.golden\n", 1<<16)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	names := indexFixtureNames([]string{"a_test.go"}, map[string]string{"a_test.go": dense})
	runtime.ReadMemStats(&after)
	if grown := after.TotalAlloc - before.TotalAlloc; grown > 64<<20 {
		t.Errorf("a file of %d bytes with %d suffixes took %d bytes", len(dense), len(names.goldens), grown)
	}
	if got := names.naming("any/x.golden"); got != "a_test.go" {
		t.Errorf("dense golden names give %q", got)
	}

	contents, testFiles := map[string]string{}, []string{}
	for i := range 2000 {
		name := fmt.Sprintf("p%04d/a_test.go", i)
		testFiles, contents[name] = append(testFiles, name), `open("testdata/input.json")`
	}
	names = indexFixtureNames(testFiles, contents)
	for i := range 2000 {
		if got := names.naming(fmt.Sprintf("p%04d/testdata/input.json", i)); got != testFiles[0] {
			t.Fatalf("fixture %d named by %q", i, got)
		}
		names.tails = nil // the first answer is kept: later ones read no place again
	}
}

// TestFixtureNamesReadEachTestFileOnce plants the slow scan of 2026-12-17: the work for a fixture must not grow with the
// number and size of the test files. Four times the fixtures over 24 MB of test files stay far below one full search each.
func TestFixtureNamesReadEachTestFileOnce(t *testing.T) {
	filler := strings.Repeat("no fixture is named in this line of a test file\n", 1<<10)
	contents := map[string]string{}
	var testFiles []string
	for i := range 500 {
		name := fmt.Sprintf("pkg%03d/a_test.go", i)
		testFiles = append(testFiles, name)
		contents[name] = filler + fmt.Sprintf("testdata/f%03d.txt", i)
	}
	names := indexFixtureNames(testFiles, contents)
	if len(names.tails) != len(testFiles) {
		t.Fatalf("index holds %d places for %d test files", len(names.tails), len(testFiles))
	}
	allocated := testing.AllocsPerRun(1, func() {
		for i := range 2000 {
			want := ""
			if i < len(testFiles) {
				want = testFiles[i]
			}
			if got := names.naming(fmt.Sprintf("any/testdata/f%03d.txt", i)); got != want {
				t.Fatalf("fixture %d named by %q, want %q", i, got, want)
			}
		}
	})
	if allocated > 2000*8 {
		t.Errorf("2000 fixtures took %.0f allocations", allocated)
	}
	for i := range testFiles {
		contents[testFiles[i]] = "" // the contents are not read again
	}
	if got := names.naming("any/testdata/f007.txt"); got != "pkg007/a_test.go" {
		t.Errorf("a fixture searched the test files again: %q", got)
	}
}
