// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"fmt"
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
		"b/testdata/testdata/testdata/x", "testdata/none.txt", "b/testdata/ONE.yml",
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
	for i := 0; i < len(tracked); i += 101 { // a sample: the full search is what made the audit slow
		if !isFixtureCandidate(tracked[i]) {
			continue
		}
		checked++
		if got, want := names.naming(tracked[i]), findTestNamingPath(tracked[i], testFiles, contents); got != want {
			t.Errorf("naming(%q) = %q, the full search says %q", tracked[i], got, want)
		}
	}
	if checked == 0 {
		t.Fatal("no fixture of this repository was checked")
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
