// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"path"
	"path/filepath"
	"slices"
	"sort"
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

// namedIndex holds places in the order of their text, and in mins a tree of the smallest test of every range of them.
type namedIndex struct {
	places []namedText
	mins   []int
}

// fixtureNames answers which test file names a fixture.
type fixtureNames struct {
	testFiles []string
	contents  map[string]string
	tails     namedIndex
	goldens   namedIndex
	// folders holds the folders with test files in the order of their first test: a test below a marker names a fixture
	// beside it by a path that holds no marker.
	folders []*testFolder
	// compared and searched count the folders compared with a fixture and the test files searched for it.
	compared, searched int
}

// testFolder is one folder, its number of path components and the test files in it, in the order of testFiles.
type testFolder struct {
	dir   string
	depth int
	tests []int
}

// indexFixtureNames reads every test file once.
func indexFixtureNames(testFiles []string, contents map[string]string) *fixtureNames {
	names := &fixtureNames{testFiles: testFiles, contents: contents}
	byDir := map[string]*testFolder{}
	var tails, goldens []namedText
	for i := 0; i < len(testFiles) && i < maxTrackedFiles; i++ {
		content := contents[testFiles[i]]
		for _, marker := range fixtureMarkers {
			for _, at := range occurrences(content, marker) {
				tails = append(tails, namedText{content[at:min(len(content), at+maxFixtureNameBytes)], i})
			}
		}
		goldens = appendGoldens(goldens, content, i)
		dir := filepath.Dir(testFiles[i])
		if byDir[dir] == nil {
			byDir[dir] = &testFolder{dir: dir, depth: strings.Count(testFiles[i], "/")}
			names.folders = append(names.folders, byDir[dir])
		}
		byDir[dir].tests = append(byDir[dir].tests, i)
	}
	names.tails, names.goldens = newNamedIndex(tails), newNamedIndex(goldens)
	return names
}

// appendGoldens keeps the places that end in a golden suffix. They share one reversed copy of the file, so a generated
// file full of suffixes costs its own size once.
func appendGoldens(goldens []namedText, content string, test int) []namedText {
	found := occurrences(content, goldenSuffix)
	if len(found) == 0 {
		return goldens
	}
	backwards := reversed(content)
	for _, at := range found {
		start := len(content) - at - len(goldenSuffix)
		goldens = append(goldens, namedText{backwards[start:min(len(backwards), start+maxFixtureNameBytes)], test})
	}
	return goldens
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

// newNamedIndex orders places by text, then by test file, and builds the minimum tree over them.
func newNamedIndex(places []namedText) namedIndex {
	slices.SortFunc(places, func(a, b namedText) int {
		if order := strings.Compare(a.text, b.text); order != 0 {
			return order
		}
		return a.test - b.test
	})
	count := len(places)
	mins := make([]int, 2*count)
	for i := range places {
		mins[count+i] = places[i].test
	}
	for i := count - 1; i > 0; i-- {
		mins[i] = min(mins[2*i], mins[2*i+1])
	}
	return namedIndex{places, mins}
}

// first returns the smallest test of the places that start with prefix, or none. Those places stand side by side, and the
// tree answers their range in as many steps as the index has doublings.
func (x namedIndex) first(prefix string, none int) int {
	count := len(x.places)
	start := sort.Search(count, func(i int) bool { return x.places[i].text >= prefix })
	size := sort.Search(count-start, func(i int) bool { return !strings.HasPrefix(x.places[start+i].text, prefix) })
	first := none
	for low, high := count+start, count+start+size; low < high; low, high = low/2, high/2 {
		if low%2 == 1 {
			first = min(first, x.mins[low])
			low++
		}
		if high%2 == 1 {
			high--
			first = min(first, x.mins[high])
		}
	}
	return first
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
		first = n.tails.first(subpath, first)
	}
	if strings.HasSuffix(fixture, goldenSuffix) {
		first = n.goldens.first(reversed(path.Base(fixture)), first)
	}
	first = n.firstBeside(fixture, subpath, first)
	if first == len(n.testFiles) {
		return ""
	}
	return n.testFiles[first]
}

// besideFolder is a folder that holds the fixture, the fixture's path from there and its tests not read yet, at least one.
type besideFolder struct {
	rel   string
	tests []int
}

// firstBeside looks for the path of fixture from the folder of a test. It goes through the tests in the order of the full
// search and ends at the first answer: a folder is compared when its first test is due, a test file is searched when its
// folder holds the fixture. So it never does more than that search did.
func (n *fixtureNames) firstBeside(fixture, subpath string, first int) int {
	shallow, deep := besideDepths(fixture, subpath)
	var around []besideFolder
	unseen := n.folders
	for range len(n.folders) + len(n.testFiles) {
		next, due := earliest(around, first)
		if len(unseen) > 0 && unseen[0].tests[0] < due {
			if folder := unseen[0]; folder.depth >= shallow && folder.depth <= deep {
				around = n.appendBeside(around, folder, fixture)
			}
			unseen = unseen[1:]
			continue
		}
		if due == first {
			return first
		}
		n.searched++
		if strings.Contains(n.contents[n.testFiles[due]], around[next].rel) {
			return due
		}
		if around[next].tests = around[next].tests[1:]; len(around[next].tests) == 0 {
			around = slices.Delete(around, next, next+1)
		}
	}
	return first
}

// appendBeside adds folder to around when it holds fixture.
func (n *fixtureNames) appendBeside(around []besideFolder, folder *testFolder, fixture string) []besideFolder {
	n.compared++
	if rel, ok := relativeName(folder.dir, fixture); ok {
		return append(around, besideFolder{rel, folder.tests})
	}
	return around
}

// earliest returns the folder with the smallest test not read yet and that test, or limit when no test is below it.
func earliest(around []besideFolder, limit int) (int, int) {
	next, due := -1, limit
	for i := range around {
		if around[i].tests[0] < due {
			next, due = i, around[i].tests[0]
		}
	}
	return next, due
}

// besideDepths returns the depths of the folders that can name fixture by a path the marker index does not know. Such a
// path is an end of fixture. One that is at least as long as subpath ends in subpath, so the marker index has found it.
// The deepest is the fixture itself taken for a folder, which filepath.Rel does on Windows when only case differs.
func besideDepths(fixture, subpath string) (shallow, deep int) {
	deep = strings.Count(fixture, "/") + 1
	rest := fixture
	for shallow = 1; shallow < deep; shallow++ {
		_, rest, _ = strings.Cut(rest, "/")
		if len(rest) < len(subpath) {
			break
		}
	}
	return shallow, deep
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
// with two dots counts as outside.
func relativeName(dir, fixture string) (string, bool) {
	rel, err := filepath.Rel(dir, fixture)
	if err != nil || strings.HasPrefix(rel, "..") {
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
