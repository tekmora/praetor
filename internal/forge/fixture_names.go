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
	// insideMarker lists, per folder below a marker, the test files in it: such a test names a fixture beside it by a path
	// that holds no marker.
	insideMarker map[string][]int
}

// indexFixtureNames reads every test file once.
func indexFixtureNames(testFiles []string, contents map[string]string) *fixtureNames {
	names := &fixtureNames{testFiles: testFiles, contents: contents, insideMarker: map[string][]int{}}
	for i := 0; i < len(testFiles) && i < maxTrackedFiles; i++ {
		content := contents[testFiles[i]]
		for _, marker := range fixtureMarkers {
			for _, at := range occurrences(content, marker) {
				names.tails = append(names.tails, namedText{content[at:min(len(content), at+maxFixtureNameBytes)], i})
			}
		}
		for _, at := range occurrences(content, goldenSuffix) {
			end := at + len(goldenSuffix)
			names.goldens = append(names.goldens, namedText{reversed(content[max(0, end-maxFixtureNameBytes):end]), i})
		}
		if dir := path.Dir(testFiles[i]) + "/"; fixtureSubpath(dir) != "" {
			names.insideMarker[dir] = append(names.insideMarker[dir], i)
		}
	}
	sortNamed(names.tails)
	sortNamed(names.goldens)
	return names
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
	if subpath := fixtureSubpath(fixture); subpath != "" {
		first = firstWithPrefix(n.tails, subpath, first)
	}
	if strings.HasSuffix(fixture, goldenSuffix) {
		first = firstWithPrefix(n.goldens, reversed(path.Base(fixture)), first)
	}
	for dir := path.Dir(fixture); dir != "." && dir != "/"; dir = path.Dir(dir) {
		for _, test := range n.insideMarker[dir+"/"] {
			if test < first && strings.Contains(n.contents[n.testFiles[test]], strings.TrimPrefix(fixture, dir+"/")) {
				first = test
			}
		}
	}
	if first == len(n.testFiles) {
		return ""
	}
	return n.testFiles[first]
}

// firstWithPrefix returns the smallest test index of the places that start with prefix, or limit when none is smaller.
func firstWithPrefix(places []namedText, prefix string, limit int) int {
	start, _ := slices.BinarySearchFunc(places, prefix, func(place namedText, want string) int {
		return strings.Compare(place.text, want)
	})
	for i := start; i < len(places) && strings.HasPrefix(places[i].text, prefix); i++ {
		limit = min(limit, places[i].test)
	}
	return limit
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
	rel, err := filepath.Rel(filepath.Dir(testPath), fixture)
	if err == nil && !strings.HasPrefix(rel, "..") {
		return strings.Contains(content, filepath.ToSlash(rel))
	}
	return false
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
