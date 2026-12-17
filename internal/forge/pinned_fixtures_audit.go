// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// pinnedFixturesGate names the HISS-21 pinned fixture check on every line it prints.
	pinnedFixturesGate = "Platform neutrality (HISS-21)"

	// Bounds (HISS-02).
	maxTrackedFiles         = 20000
	maxTrackedListingBytes  = 16 * 1024 * 1024
	maxTestFileReadBytes    = 4 * 1024 * 1024
	maxFixtureFileReadBytes = 8 * 1024 * 1024
	maxAttrOutputBytes      = 8 * 1024 * 1024
)

var (
	// pinnedFixturesTimeout bounds each git call of the check (RunGitProbeWithin), not the
	// check as a whole: one deadline over the file scan and the calls let a slow scan on a
	// loaded runner spend the budget, and git check-attr then failed with nothing wrong in
	// the attributes (#1456). A variable so a test can shorten it.
	pinnedFixturesTimeout = 60 * time.Second
	// afterFixtureScan runs between the fixture scan and git check-attr; a test plants a slow
	// scan through it.
	afterFixtureScan = func() {}
)

var (
	// hex64Regex matches a 64-character hexadecimal SHA-256 literal.
	hex64Regex = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)
)

// PinnedFixtureEOLOptions is what AuditPinnedFixturesEOL reads: the repository root, the
// manifest's exceptions list (the check reads entries of rule HISS-21) and the day
// those entries' expiry is judged against.
type PinnedFixtureEOLOptions struct {
	Root       string
	Exceptions []config.Exception
	Today      time.Time
}

type pinnedFixture struct {
	path     string
	testFile string
}

// AuditPinnedFixturesEOL checks that every pinned text fixture has an explicit eol rule
// or unset text (-text, binary) in .gitattributes (HISS-21).
func AuditPinnedFixturesEOL(ctx context.Context, opts PinnedFixtureEOLOptions) (string, error) {
	if ctx == nil {
		return "", errors.New("[FAIL] " + pinnedFixturesGate + ": the check requires a context")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	tracked, err := listTrackedFiles(ctx, opts.Root)
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s: cannot list tracked files: %w", pinnedFixturesGate, err)
	}

	testFiles, testContents, pinnedHashes, err := scanTestFiles(opts.Root, tracked)
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s: cannot scan test files: %w", pinnedFixturesGate, err)
	}

	pinned, err := findPinnedFixtures(opts.Root, tracked, testFiles, testContents, pinnedHashes)
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s: cannot find pinned fixtures: %w", pinnedFixturesGate, err)
	}
	if len(pinned) == 0 {
		// No pinned fixture still evaluates the exceptions: an entry for an empty or unpinned fixture
		// excuses nothing and fails (PR #1929 review).
		return evaluateFindings(nil, opts.Exceptions, opts.Today)
	}
	afterFixtureScan()

	unpassed, err := checkAttributes(ctx, opts.Root, pinned)
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s: %w", pinnedFixturesGate, err)
	}
	return evaluateFindings(unpassed, opts.Exceptions, opts.Today)
}

func listTrackedFiles(ctx context.Context, root string) ([]string, error) {
	result, err := util.RunGitProbeWithin(ctx, root, maxTrackedListingBytes, pinnedFixturesTimeout, "ls-files", "-z", "--cached", "--", ".")
	if err != nil {
		return nil, err
	}
	raw := bytes.Split(bytes.TrimSuffix(result.Stdout, []byte{0}), []byte{0})
	if len(raw) > maxTrackedFiles {
		return nil, fmt.Errorf("%s tracks more than %d files", root, maxTrackedFiles)
	}
	tracked := make([]string, 0, len(raw))
	for i := 0; i < len(raw) && i < maxTrackedFiles; i++ {
		if len(raw[i]) > 0 {
			tracked = append(tracked, filepath.ToSlash(string(raw[i])))
		}
	}
	slices.Sort(tracked)
	return slices.Compact(tracked), nil
}

// scanTestFiles scans tracked repository files to identify test files, reads their contents,
// and extracts hex hash references for fixture matching.
func scanTestFiles(root string, tracked []string) ([]string, map[string]string, map[string]string, error) {
	testFiles := make([]string, 0, len(tracked)/4)
	for i := 0; i < len(tracked) && i < maxTrackedFiles; i++ {
		if IsTestFile(root, tracked[i]) {
			testFiles = append(testFiles, tracked[i])
		}
	}
	testContents := make(map[string]string, len(testFiles))
	pinnedHashes := make(map[string]string)
	for i := 0; i < len(testFiles) && i < maxTrackedFiles; i++ {
		data, err := util.ReadFileLimited(filepath.Join(root, testFiles[i]), maxTestFileReadBytes)
		if err != nil {
			continue
		}
		text := string(data)
		testContents[testFiles[i]] = text
		for _, match := range hex64Regex.FindAllString(text, -1) {
			pinnedHashes[strings.ToLower(match)] = testFiles[i]
		}
	}
	return testFiles, testContents, pinnedHashes, nil
}

// findPinnedFixtures finds non-test tracked files that match content or hash fixtures referenced
// by repository test files.
func findPinnedFixtures(root string, tracked []string, testFiles []string, testContents map[string]string, pinnedHashes map[string]string) ([]pinnedFixture, error) {
	var pinned []pinnedFixture
	names := indexFixtureNames(testFiles, testContents)
	for i := 0; i < len(tracked) && i < maxTrackedFiles; i++ {
		f := tracked[i]
		if IsTestFile(root, f) {
			continue
		}
		if match, ok := matchFixture(root, f, names, pinnedHashes); ok {
			pinned = append(pinned, match)
		}
	}
	return pinned, nil
}

// matchFixture excludes empty files, which have no line endings a checkout can convert. Emptiness
// comes from the file size, so a zero-byte file that cannot be read is excluded too; any other read
// error (a fixture over the read limit, a permission error) keeps path matching and fails closed.
func matchFixture(root, f string, names *fixtureNames, pinnedHashes map[string]string) (pinnedFixture, bool) {
	full := filepath.Join(root, f)
	if info, statErr := os.Stat(full); statErr == nil && info.Mode().IsRegular() && info.Size() == 0 {
		return pinnedFixture{}, false
	}
	data, err := util.ReadFileLimited(full, maxFixtureFileReadBytes)
	if err == nil {
		if len(data) == 0 {
			return pinnedFixture{}, false
		}
		sum := sha256.Sum256(data)
		h := hex.EncodeToString(sum[:])
		if test, ok := pinnedHashes[h]; ok {
			return pinnedFixture{path: f, testFile: test}, true
		}
	}
	if isFixtureCandidate(f) {
		if test := names.naming(f); test != "" {
			return pinnedFixture{path: f, testFile: test}, true
		}
	}
	return pinnedFixture{}, false
}

func isFixtureCandidate(rel string) bool {
	return strings.HasSuffix(rel, ".golden") ||
		strings.HasPrefix(rel, "testdata/") || strings.Contains(rel, "/testdata/") ||
		strings.HasPrefix(rel, "fixtures/") || strings.Contains(rel, "/fixtures/")
}

// checkAttributes returns the pinned fixtures git does not keep byte-stable on checkout: neither text unset
// nor an explicit eol, read through the shared check-attr reader.
func checkAttributes(ctx context.Context, root string, pinned []pinnedFixture) ([]pinnedFixture, error) {
	var paths []string
	for i := 0; i < len(pinned) && i < maxTrackedFiles; i++ {
		paths = append(paths, pinned[i].path)
	}
	stdinData := []byte(strings.Join(paths, "\x00") + "\x00")
	stdinCtx, err := util.WithCommandStdin(ctx, stdinData)
	if err != nil {
		return nil, fmt.Errorf("stdin for check-attr: %w", err)
	}
	res, err := util.RunGitProbeWithin(stdinCtx, root, maxAttrOutputBytes, pinnedFixturesTimeout, "check-attr", "--stdin", "-z", "text", "eol")
	if err != nil {
		return nil, fmt.Errorf("git check-attr in %s: %w", root, err)
	}
	attrMap, err := util.ParseCheckAttrOutput(res.Stdout)
	if err != nil {
		return nil, err
	}
	var unpassed []pinnedFixture
	for i := 0; i < len(pinned) && i < maxTrackedFiles; i++ {
		attrs := attrMap[pinned[i].path]
		if !passesAttribute(attrs["text"], attrs["eol"]) {
			unpassed = append(unpassed, pinned[i])
		}
	}
	return unpassed, nil
}

func passesAttribute(textVal, eolVal string) bool {
	return textVal == "unset" || eolVal == "lf" || eolVal == "crlf"
}

// evaluateFindings applies live exceptions to the fixtures without an eol rule, fails on expired
// entries, and fails on entries that excuse nothing (also when no fixture is pinned at all).
func evaluateFindings(unpassed []pinnedFixture, exceptions []config.Exception, today time.Time) (string, error) {
	entries := config.ExceptionsFor(exceptions, config.ExceptionRulePlatformNeutrality)
	used := make([]bool, len(entries))
	var findings, excepted []string

	for i := 0; i < len(unpassed) && i < maxTrackedFiles; i++ {
		u := unpassed[i]
		live, expired := config.ExceptionFor(entries, u.path, today, used)
		if live != nil {
			excepted = append(excepted, fmt.Sprintf("[PASS] %s: %s excepted until %s: %s", pinnedFixturesGate, u.path, live.Expires, live.Reason))
			continue
		}
		if expired != nil {
			findings = append(findings, fmt.Sprintf("[FAIL] %s: the exceptions entry for %s expired %s; add an eol rule in .gitattributes or renew the entry with a reason", pinnedFixturesGate, u.path, expired.Expires))
		}
		findings = append(findings, formatFixtureFinding(u.path, u.testFile))
	}
	for i := 0; i < len(entries) && i < config.MaxExceptions; i++ {
		if !used[i] {
			findings = append(findings, fmt.Sprintf("[FAIL] %s: the exceptions entry for %s excuses nothing, because the fixture is empty, not pinned by a test, or has an eol rule; remove it", pinnedFixturesGate, entries[i].Target()))
		}
	}
	if len(findings) > 0 {
		return "", errors.New(strings.Join(findings, "\n"))
	}
	return strings.Join(append(excepted, "[PASS] "+pinnedFixturesGate), "\n"), nil
}

func formatFixtureFinding(rel, testPath string) string {
	ext := filepath.Ext(rel)
	var fix string
	if ext != "" && ext != "." {
		fix = fmt.Sprintf("'%s -text' or '*%s eol=lf'", rel, ext)
	} else {
		fix = fmt.Sprintf("'%s -text' or '%s eol=lf'", rel, rel)
	}
	return fmt.Sprintf("[FAIL] %s: %s is pinned by %s without an eol rule in .gitattributes; add %s", pinnedFixturesGate, rel, testPath, fix)
}
