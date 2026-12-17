// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// A fixture is pinned when a test file names it. Searching every test file for every fixture took 74 s of a 172 s audit
// under the race detector (1428 fixtures, 1840 test files, 16 MB), grew with each new fixture and spent the audit's whole
// deadline on a loaded runner. The index reads each test file once and answers a fixture by binary search.

const (
	// maxFixtureNameBytes bounds the text kept behind a folder marker and before a golden suffix. Git refuses no longer
	// path on the platforms the audit runs on; a fixture with a longer name is searched for in full.
	maxFixtureNameBytes = 4096
	goldenSuffix        = ".golden"
)

// fixtureMarkers are the folders whose files are fixtures, in the order fixtureSubpath looks for them.
var fixtureMarkers = []string{"testdata/", "fixtures/"}

// namedText is one place of a test file that can name a fixture: the text from a folder marker on, or, reversed, the text
// up to the end of a golden suffix.
type namedText struct {
	text string
	test int
}

// fixtureNames answers which test file names a fixture.
type fixtureNames struct {
	testFiles []string
	contents  map[string]string
	tails     []namedText
	goldens   []namedText
	// folders holds the folders with test files per depth: a test below a marker names a fixture beside it by a path that
	// holds no marker.
	folders map[int][]*testFolder
	// firstTail and firstGolden keep the answer per name, since many packages hold a fixture of the same name.
	firstTail, firstGolden map[string]int
	// searched counts the test files searched for a fixture beside them, the only work that still reads their text.
	searched int
}

// testFolder is one folder and the test files in it, in the order of testFiles.
type testFolder struct {
	dir   string
	tests []int
}

// indexFixtureNames reads every test file once.
func indexFixtureNames(testFiles []string, contents map[string]string) *fixtureNames {
	names := &fixtureNames{testFiles: testFiles, contents: contents, folders: map[int][]*testFolder{},
		firstTail: map[string]int{}, firstGolden: map[string]int{}}
	byDir := map[string]*testFolder{}
	for i := 0; i < len(testFiles) && i < maxTrackedFiles; i++ {
		content := contents[testFiles[i]]
		for _, marker := range fixtureMarkers {
			for _, at := range occurrences(content, marker) {
				names.tails = append(names.tails, namedText{content[at:min(len(content), at+maxFixtureNameBytes)], i})
			}
		}
		names.addGoldens(content, i)
		dir := filepath.Dir(testFiles[i])
		if byDir[dir] == nil {
			byDir[dir] = &testFolder{dir: dir}
			depth := strings.Count(testFiles[i], "/")
			names.folders[depth] = append(names.folders[depth], byDir[dir])
		}
		byDir[dir].tests = append(byDir[dir].tests, i)
	}
	sortNamed(names.tails)
	sortNamed(names.goldens)
	return names
}

// addGoldens keeps the places that end in a golden suffix. They share one reversed copy of the file, so a generated file
// full of suffixes costs its own size once.
func (n *fixtureNames) addGoldens(content string, test int) {
	found := occurrences(content, goldenSuffix)
	if len(found) == 0 {
		return
	}
	backwards := reversed(content)
	for _, at := range found {
		start := len(content) - at - len(goldenSuffix)
		n.goldens = append(n.goldens, namedText{backwards[start:min(len(backwards), start+maxFixtureNameBytes)], test})
	}
}

// occurrences returns every index of part in text, overlapping ones included.
func occurrences(text, part string) []int {
	var found []int
	for at := strings.Index(text, part); at >= 0; {
		found = append(found, at)
		next := strings.Index(text[at+1:], part)
		if next < 0 {
			break
		}
		at += 1 + next
	}
	return found
}

// sortNamed orders places by text, then by test file.
func sortNamed(places []namedText) {
	slices.SortFunc(places, func(a, b namedText) int {
		if order := strings.Compare(a.text, b.text); order != 0 {
			return order
		}
		return a.test - b.test
	})
}

// reversed returns text with its bytes in reverse order, so a common end becomes a common start.
func reversed(text string) string {
	raw := []byte(text)
	slices.Reverse(raw)
	return string(raw)
}

// naming returns the first test file, in the order of testFiles, that names fixture, or "".
func (n *fixtureNames) naming(fixture string) string {
	if len(fixture) > maxFixtureNameBytes {
		return findTestNamingPath(fixture, n.testFiles, n.contents)
	}
	first := len(n.testFiles)
	subpath := fixtureSubpath(fixture)
	if subpath != "" {
		first = min(first, firstWithPrefix(n.tails, subpath, n.firstTail, len(n.testFiles)))
	}
	if strings.HasSuffix(fixture, goldenSuffix) {
		first = min(first, firstWithPrefix(n.goldens, reversed(path.Base(fixture)), n.firstGolden, len(n.testFiles)))
	}
	first = n.firstBeside(fixture, subpath, first)
	if first == len(n.testFiles) {
		return ""
	}
	return n.testFiles[first]
}

// besideFolder is a folder that holds the fixture, the fixture's path from there and the tests not read yet.
type besideFolder struct {
	rel   string
	tests []int
}

// firstBeside looks for the path of fixture from the folder of a test. It reads the tests of all folders around fixture in
// the order of the full search and ends at the first answer, so it never reads more of them than that search did.
func (n *fixtureNames) firstBeside(fixture, subpath string, first int) int {
	around := n.foldersAround(fixture, subpath, first)
	for range n.testFiles {
		next := -1
		for i := range around {
			if len(around[i].tests) > 0 && (next < 0 || around[i].tests[0] < around[next].tests[0]) {
				next = i
			}
		}
		if next < 0 || around[next].tests[0] >= first {
			return first
		}
		test := around[next].tests[0]
		around[next].tests = around[next].tests[1:]
		n.searched++
		if strings.Contains(n.contents[n.testFiles[test]], around[next].rel) {
			return test
		}
	}
	return first
}

// foldersAround returns the folders that hold fixture and a test before first. The path from there is an end of fixture.
// One that is at least as long as subpath ends in subpath, so the marker index has found it; only folders deep enough for
// a shorter one are left. Whether a folder holds the fixture is decided by relativeName alone, for Windows too.
func (n *fixtureNames) foldersAround(fixture, subpath string, first int) []besideFolder {
	var around []besideFolder
	rest := fixture
	for depth := 1; depth <= strings.Count(fixture, "/"); depth++ {
		_, rest, _ = strings.Cut(rest, "/")
		if len(rest) >= len(subpath) {
			continue
		}
		for _, folder := range n.folders[depth] {
			if folder.tests[0] >= first {
				break // folders come in the order of their first test: none of the rest holds an earlier one
			}
			if rel, ok := relativeName(folder.dir, fixture); ok {
				around = append(around, besideFolder{rel, folder.tests})
			}
		}
	}
	return around
}

// firstWithPrefix returns the smallest test index of the places that start with prefix, or none. Each prefix is looked up
// once.
func firstWithPrefix(places []namedText, prefix string, known map[string]int, none int) int {
	if first, ok := known[prefix]; ok {
		return first
	}
	first := none
	start, _ := slices.BinarySearchFunc(places, prefix, func(place namedText, want string) int {
		return strings.Compare(place.text, want)
	})
	for i := start; i < len(places) && strings.HasPrefix(places[i].text, prefix); i++ {
		first = min(first, places[i].test)
	}
	known[prefix] = first
	return first
}

// findTestNamingPath searches every test file for fixture: the definition the index is tested against, and the way for a
// name above the index's bound.
func findTestNamingPath(fixture string, testFiles []string, testContents map[string]string) string {
	subpath := fixtureSubpath(fixture)
	for i := 0; i < len(testFiles) && i < maxTrackedFiles; i++ {
		if testNamesPath(testContents[testFiles[i]], testFiles[i], fixture, subpath) {
			return testFiles[i]
		}
	}
	return ""
}

// testNamesPath reports whether content names fixture in full, from its folder marker on, by its golden base name, or
// relative to the test's own folder.
func testNamesPath(content, testPath, fixture, subpath string) bool {
	if strings.Contains(content, fixture) ||
		(subpath != "" && strings.Contains(content, subpath)) ||
		(strings.HasSuffix(fixture, goldenSuffix) && strings.Contains(content, path.Base(fixture))) {
		return true
	}
	rel, ok := relativeName(filepath.Dir(testPath), fixture)
	return ok && strings.Contains(content, rel)
}

// relativeName returns the path of fixture from dir with forward slashes, and whether dir holds fixture. A path that starts
// with two dots counts as outside, and so does the folder itself: its path is a single dot, which any text holds.
func relativeName(dir, fixture string) (string, bool) {
	rel, err := filepath.Rel(dir, fixture)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

// fixtureSubpath returns rel from its first folder marker on, or "".
func fixtureSubpath(rel string) string {
	for _, marker := range fixtureMarkers {
		if idx := strings.Index(rel, marker); idx >= 0 {
			return rel[idx:]
		}
	}
	return ""
}
