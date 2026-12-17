// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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
		// Folders that differ in case only are one folder for filepath.Rel on Windows and two elsewhere.
		"w/TestData/case_test.go":   `open("cased.txt")`,
		"w/testdata/ς/fold_test.go": `open("sigma.txt")`,
		"w/testdata/İ/dot_test.go":  `open("dotted.txt")`,
		"v/bytes_test.go":           "open(\"\xff.golden\") testdata/\xfe\xff.txt",
		"v/bound_test.go":           boundName(-1) + " " + boundName(0) + " " + boundName(1),
		"v/root_test.go":            rootName("a"),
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
		"w/testdata/cased.txt", "W/testdata/cased.txt", "w/testdata/σ/sigma.txt", "w/testdata/ς/sigma.txt", "w/testdata/i/dotted.txt",
		"w/testdata/İ/dotted.txt", "v/\xff.golden", "v/\xfe.golden", "v/testdata/\xfe\xff.txt", "v/testdata/\xff\xfe.txt",
		"v/" + boundName(-1), "v/" + boundName(0), "v/" + boundName(1), "v/" + boundName(2),
		rootName("a"), rootName("b"),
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

// boundName returns a name below testdata whose path in folder v is longer than the index's bound by over bytes.
func boundName(over int) string {
	const marker = "testdata/"
	return marker + strings.Repeat("y", maxFixtureNameBytes+over-len("v/"+marker))
}

// rootName returns a fixture at the root whose whole path is as long as the index's bound and ends in last.
func rootName(last string) string {
	const marker = "testdata/"
	return marker + strings.Repeat("z", maxFixtureNameBytes-len(marker)-len(last)) + last
}

// TestRelativeName pins what counts as beside a test.
func TestRelativeName(t *testing.T) {
	for _, c := range []struct {
		dir, fixture, want string
		ok                 bool
	}{
		{"a/testdata", "a/testdata/x.txt", "x.txt", true},
		{".", "testdata/x.txt", "testdata/x.txt", true},
		{"a/testdata/x.txt", "a/testdata/x.txt", ".", true},
		{"a/b", "a/testdata/x.txt", "", false},
		{"a/testdata", "a/testdata/..x.txt", "", false},
	} {
		if got, ok := relativeName(filepath.FromSlash(c.dir), c.fixture); got != c.want || ok != c.ok {
			t.Errorf("relativeName(%q, %q) = %q, %v, want %q, %v", c.dir, c.fixture, got, ok, c.want, c.ok)
		}
	}
}

// TestFixtureNamesFixtureAsFolder pins an oddity of the full search that the index keeps: a folder that filepath.Rel takes
// for the fixture itself names it by a single dot. A checkout can hold that only on a case-sensitive Windows folder.
func TestFixtureNamesFixtureAsFolder(t *testing.T) {
	testFiles := []string{"a.golden/y_test.go", "testdata/case/a_test.go"}
	names := indexFixtureNames(testFiles, map[string]string{testFiles[0]: "a.b", testFiles[1]: `open("../other")`})
	folded := ""
	if runtime.GOOS == "windows" {
		folded = testFiles[1]
	}
	for fixture, want := range map[string]string{
		"testdata/case": testFiles[1], "testdata/Case": folded, "testdata/cas": "", "a.golden": testFiles[0],
	} {
		if got := names.naming(fixture); got != want {
			t.Errorf("naming(%q) = %q, want %q", fixture, got, want)
		}
	}
}

// TestFixtureNamesStopAtTheFirstTest plants many folders as deep as the fixtures behind a first test that names them all:
// no folder can hold an earlier test, so none is compared.
func TestFixtureNamesStopAtTheFirstTest(t *testing.T) {
	const folders, fixtures = 1000, 200
	testFiles := []string{"a_test.go"}
	contents := map[string]string{"a_test.go": `open("testdata/input.json")`}
	for i := range folders {
		testFiles = append(testFiles, fmt.Sprintf("p%04d/sub/a_test.go", i))
	}
	names := indexFixtureNames(testFiles, contents)
	allocated := testing.AllocsPerRun(1, func() {
		for i := range fixtures {
			if got := names.naming(fmt.Sprintf("p%04d/testdata/input.json", i)); got != testFiles[0] {
				t.Fatalf("fixture %d named by %q", i, got)
			}
		}
	})
	if allocated > fixtures*10 {
		t.Errorf("%d fixtures took %.0f allocations: folders behind the answer were compared", fixtures, allocated)
	}
}

// TestFixtureNamesReadBesideInOrder plants a first test two folders deep that names every fixture, and many later ones one
// folder up that name nothing. The full search ends at the first test, so the index must search no other.
func TestFixtureNamesReadBesideInOrder(t *testing.T) {
	const fixtures = 200
	testFiles := []string{"a/testdata/gen/a_test.go"}
	var first strings.Builder
	for i := range fixtures {
		fmt.Fprintf(&first, "f%03d.txt ", i)
		testFiles = append(testFiles, fmt.Sprintf("a/testdata/z%04d_test.go", i))
	}
	names := indexFixtureNames(testFiles, map[string]string{testFiles[0]: first.String()})
	for i := range fixtures {
		if got := names.naming(fmt.Sprintf("a/testdata/gen/f%03d.txt", i)); got != testFiles[0] {
			t.Fatalf("fixture %d named by %q", i, got)
		}
	}
	if names.searched != fixtures || names.compared != fixtures {
		t.Errorf("%d fixtures: %d test files searched and %d folders compared, want one each", fixtures, names.searched, names.compared)
	}
	if got := names.naming("a/testdata/gen/none.txt"); got != "" || names.searched != fixtures+len(testFiles) || names.compared != fixtures+2 {
		t.Errorf("an unnamed fixture: %q after %d searches and %d comparisons, want every test and folder around it once",
			got, names.searched-fixtures, names.compared-fixtures)
	}
}

// scanPlaces is the plain answer: the smallest test of all places that start with prefix, or none.
func scanPlaces(places []namedText, prefix string, none int) int {
	for _, place := range places {
		if strings.HasPrefix(place.text, prefix) {
			none = min(none, place.test)
		}
	}
	return none
}

// TestNamedIndexFirst compares the tree with a plain scan over many overlapping texts. The test numbers of the places are
// wiped before the questions, so an answer that visits the places is wrong.
func TestNamedIndexFirst(t *testing.T) {
	var places []namedText
	for i := range 300 {
		places = append(places, namedText{strings.Repeat("a", i%17) + strings.Repeat("b", i%5), (i*7919 + 13) % 1000})
	}
	for count := range len(places) {
		index := newNamedIndex(slices.Clone(places[:count]))
		want := map[string]int{}
		for _, prefix := range []string{"", "a", "aaaa", "aaaaaaaaaaaaaaaa", "ab", "b", "bbbb", "c", "aaaaaaaaaaaaaaaaaa"} {
			want[prefix] = scanPlaces(index.places, prefix, 1000)
		}
		for i := range index.places {
			index.places[i].test = -1
		}
		for prefix, test := range want {
			if got := index.first(prefix, 1000); got != test {
				t.Fatalf("%d places, prefix %q: test %d, want %d", count, prefix, got, test)
			}
		}
	}
}

// TestFixtureNamesBesideTheTest pins the answers for a fixture beside its test. The index and the full search share
// relativeName, so comparing the two says nothing about its rule.
func TestFixtureNamesBesideTheTest(t *testing.T) {
	names := indexFixtureNames([]string{"a/testdata/gen/gen_test.go", "y/testdata/dots_test.go", "y/testdata/low_test.go"}, map[string]string{
		"a/testdata/gen/gen_test.go": `open("beside.txt"); open("sub/below.txt"); open("../up.txt")`,
		"y/testdata/dots_test.go":    `open("..sample"); open("..deep/x.txt")`,
		"y/testdata/low_test.go":     `open("shared.txt")`,
	})
	for fixture, want := range map[string]string{
		"a/testdata/gen/beside.txt":    "a/testdata/gen/gen_test.go",
		"a/testdata/gen/sub/below.txt": "a/testdata/gen/gen_test.go",
		"y/testdata/shared.txt":        "y/testdata/low_test.go",
		"a/testdata/up.txt":            "",
		"y/testdata/..sample":          "",
		"y/testdata/..deep/x.txt":      "",
	} {
		if got := names.naming(fixture); got != want {
			t.Errorf("naming(%q) = %q, want %q", fixture, got, want)
		}
	}
}

// comparedFixture picks every golden file, every fixture outside testdata and a sample of the rest: the full search of them
// all is what made the audit slow.
func comparedFixture(tracked string, at int) bool {
	rare := strings.HasSuffix(tracked, goldenSuffix) || !strings.Contains(tracked, "testdata/")
	return isFixtureCandidate(tracked) && (rare || at%101 == 0)
}

// TestFixtureNamesOfThisRepository compares both answers on the real tree, the input the audit gets here.
func TestFixtureNamesOfThisRepository(t *testing.T) {
	const root = "../.."
	if _, err := os.Stat(filepath.Join(root, ".git")); errors.Is(err, fs.ErrNotExist) {
		t.Skip("the sources are no Git checkout")
	}
	tracked, err := listTrackedFiles(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	testFiles, contents, _, err := scanTestFiles(root, tracked)
	if err != nil {
		t.Fatal(err)
	}
	names := indexFixtureNames(testFiles, contents)
	checked := 0
	for i := 0; i < len(tracked); i++ {
		if !comparedFixture(tracked[i], i) || IsTestFile(root, tracked[i]) {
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
		t.Errorf("a file of %d bytes with %d suffixes took %d bytes", len(dense), len(names.goldens.places), grown)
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
	}
}

// TestFixtureNamesReadEachTestFileOnce plants the slow scan of 2026-12-17: the work for a fixture must not grow with the
// number and size of the test files. Once the index stands, every test file claims every fixture, so an answer that reads
// one of them again is wrong.
func TestFixtureNamesReadEachTestFileOnce(t *testing.T) {
	const fixtures = 2000
	contents := map[string]string{}
	var testFiles []string
	for i := range 500 {
		name := fmt.Sprintf("pkg%03d/a_test.go", i)
		testFiles = append(testFiles, name)
		contents[name] = fmt.Sprintf("testdata/f%04d.txt", i)
	}
	names := indexFixtureNames(testFiles, contents)
	if len(names.tails.places) != len(testFiles) {
		t.Fatalf("index holds %d places for %d test files", len(names.tails.places), len(testFiles))
	}
	var all strings.Builder
	for i := range fixtures {
		fmt.Fprintf(&all, "testdata/f%04d.txt ", i)
	}
	for _, name := range testFiles {
		contents[name] = all.String()
	}
	for i := range fixtures {
		want := ""
		if i < len(testFiles) {
			want = testFiles[i]
		}
		if got := names.naming(fmt.Sprintf("any/testdata/f%04d.txt", i)); got != want {
			t.Fatalf("fixture %d named by %q, want %q", i, got, want)
		}
	}
}
