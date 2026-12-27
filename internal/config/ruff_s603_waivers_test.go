// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// ruffS603Space is one character of white space that ruff 0.17.6 skips inside a noqa comment: the
// Unicode White_Space property (Rust char::is_whitespace, probed with `ruff check --isolated
// --select S603`) without the line ends \r and \n, which end the comment. That is tab, VT, FF, NEL
// and the Z categories (space, no-break space, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F,
// U+205F, U+3000). U+180E, U+200B, U+FEFF and the controls U+001C to U+001F are none, and ruff
// treats them as text. Every form these tests read was probed with ruff 0.17.6 and with ruff 0.17.2,
// the version .config/hook-lint/requirements.txt pins for the hook lint run; the two read each form
// alike.
const ruffS603Space = `\t\x0b\x0c\x{85}\p{Z}`

// ruffS603Code is the code S603 inside the code list of a noqa comment, after its colon, as ruff 0.17.6
// reads the list: the list stops at a "#" or a line end, and codes may be joined without a separator
// ("# noqa: E501S603", "# noqa: S603E501": ruff warns "Missing or joined rule code(s)" and still
// suppresses S603). So S603 counts when no letter or underscore stands before it (a longer code such
// as AS603 is another code) and no digit, lower-case letter or underscore after it (S6030 and S603x
// are other codes). The list inside the brackets of "# ruff: ignore[...]" is no such list: ruff reads
// no joined code there, and its pattern keeps the word boundary.
const ruffS603Code = `(?:[^#\r\n]*[^A-Za-z_#\r\n])?S603(?:[^0-9a-z_]|\z)`

// ruffS603Waiver matches a ruff noqa comment that suppresses S603, as ruff 0.17.6 reads it: the
// named form alone or among other codes, separated by commas or spaces, in any case of "noqa"
// ("# NOQA: S603", "#noqa:S603", "# noqa : S603", "# noqa:S603#why"); and the bare form, which
// suppresses every rule on its line, when the word ends at white space, a "#" or the end of the line
// ("# noqa", "#noqa", "# noqa# why", "# type: ignore  # noqa", "# noqa because"). White space is
// ruffS603Space, and a line ends at "\n" or at a lone "\r" as well. A code list that ruff refuses as
// invalid suppresses nothing and does not match: an empty one ("# noqa:"), a code in lower case
// ("# noqa: s603"), and a separator other than a colon ("# noqa; S603", "# noqa-S603"). Where ruff
// reads a code list more strictly than this reads it ("# noqa: E501 explain S603", "# noqa: S603.",
// "# noqa::S603"), the form still matches and then demands an entry for a line that waives nothing:
// the safe side. It reads text, not Python tokens, and its limits are known: the words without the
// hash (a document, a string without "#") are no waiver, but a string literal that holds the whole
// comment form still matches and then needs an entry like a real waiver (a finding for a file that
// holds none). launch.py's waiver is the line form, and this repository holds no string of the
// comment form.
//
// The pattern also reads the other comments by which ruff 0.17.6 stops reporting S603 for more than
// one line, each probed the same way (ruffS603FileLevelRows): the file-level directive, which
// ruff reads on a line of its own and anywhere in the file, as "# ruff: noqa" or "# flake8: noqa",
// bare for every rule or with a code list, and with the same code-list and white-space rules as the
// line form ("# ruff: noqa: S603", "#flake8:noqa", "# ruff : NOQA : E501, S603"); the prefix is
// lower case only ("# RUFF: NOQA" and "# Flake8: noqa" waive nothing) and "noqa" is read in any
// case. Another "#" may stand before it ("# why # ruff: noqa"). The range comments "# ruff:
// disable[S603]" and "# ruff: ignore[S603]" (the code among others, in brackets, "disable" and
// "ignore" in lower case) waive S603 below the comment or on its line. A directive that ruff
// refuses and ignores, such as a trailing "x = f()  # ruff: noqa" (ruff warns that the file-level
// form needs a line of its own), still matches when its text is a waiver: the safe side, as above.
var ruffS603Waiver = regexp.MustCompile(strings.NewReplacer("{space}", ruffS603Space, "{code}", ruffS603Code).Replace(
	`#[{space}]*(?:` +
		`(?:(?:ruff|flake8)[{space}]*:[{space}]*)?(?i:noqa)(?:[{space}]*:{code}|[{space}]*(?:[\r\n#]|\z)|[{space}]+[^:\r\n{space}])` +
		`|ruff[{space}]*:[{space}]*(?:disable|ignore)[{space}]*\[[^\]\r\n]*\bS603\b[^\]\r\n]*\]` +
		`)`))

// lineWaiver is one inline suppression the exceptions list records: rule is the rule its entries
// name, pattern finds the comment, spared, when set, answers that a match waives nothing of the
// rule after all, comment and entry are the words a finding uses for the comment and the entry
// (article stands before entry), and directive names the comment to remove. With refuseLoneCR a
// file that holds a carriage return without a line feed behind it is an error: the tools do not
// agree whether it ends a line, so no reading of its comments is safe.
type lineWaiver struct {
	rule      string
	pattern   *regexp.Regexp
	spared    func(match []byte) bool
	comment   string
	article   string
	entry     string
	directive string

	refuseLoneCR bool
}

// ruffS603LineWaiver is the ruff S603 noqa comment.
var ruffS603LineWaiver = lineWaiver{
	rule: ExceptionRuleRuffS603, pattern: ruffS603Waiver,
	comment: "noqa S603", article: "an", entry: "S603", directive: "noqa",
}

const (
	// maxRuffS603Files bounds the tracked Python files the reader lists and reads (HISS-02).
	maxRuffS603Files = 100000
	// maxRuffS603WaiversPerFile bounds the noqa S603 matches counted in one Python file (HISS-02).
	maxRuffS603WaiversPerFile = 1024
	// maxRuffS603Bytes bounds one Python file the reader reads; a larger one fails the reader.
	maxRuffS603Bytes = 8 << 20
	// maxRuffS603ListBytes bounds the git listing at the most RunGitBytes allows, 16 MiB: about 160
	// bytes of name for each of maxRuffS603Files files. A longer listing fails the scan, and no
	// part of it is read as the whole.
	maxRuffS603ListBytes = 16 << 20
	// ruffS603GitTimeout bounds the one git listing.
	ruffS603GitTimeout = time.Minute
)

// ruffS603WaiverCounts groups waived path occurrences in first-seen order.
func ruffS603WaiverCounts(waived []string) ([]string, map[string]int) {
	counts := make(map[string]int, len(waived))
	var order []string
	for index := 0; index < len(waived) && index < maxRuffS603Files; index++ {
		if counts[waived[index]] == 0 {
			order = append(order, waived[index])
		}
		counts[waived[index]]++
	}
	return order, counts
}

// waiverPathFindings checks one waived file's waiver count (exactly one) and live exception entry.
func waiverPathFindings(waiver lineWaiver, path string, count int, entries []Exception, today time.Time, used []bool) []string {
	var findings []string
	if count > 1 {
		findings = append(findings, fmt.Sprintf("%s: holds %d %s lines, want exactly 1", path, count, waiver.comment))
	}
	live, expired := ExceptionFor(entries, path, today, used)
	switch {
	case live != nil:
	case expired != nil:
		findings = append(findings, fmt.Sprintf("%s: the %s exception expired %s; renew it or remove the %s line",
			path, waiver.entry, expired.Expires, waiver.directive))
	default:
		findings = append(findings, fmt.Sprintf("%s: %s line without %s %s exception entry in %s",
			path, waiver.comment, waiver.article, waiver.entry, ManifestFileName))
	}
	return findings
}

// ruffS603Findings is the reader of the S603 exception entries (ExceptionRuleRuffS603): waived
// lists each tracked Python file occurrence holding a noqa S603 comment, entries the manifest's
// S603 entries. Each waived file may hold at most one noqa S603 comment and needs a live entry
// for its path (through its expires day). A second waiver in one file, an expired entry, a missing
// one and a stale entry each fail, so the list and the single-start rule cannot drift apart
// (AGENTS.md rule 14).
func ruffS603Findings(waived []string, entries []Exception, today time.Time) []string {
	return waiverFindings(ruffS603LineWaiver, waived, entries, today)
}

// waiverFindings judges the waived path occurrences of one suppression against its entries.
func waiverFindings(waiver lineWaiver, waived []string, entries []Exception, today time.Time) []string {
	used := make([]bool, len(entries))
	order, counts := ruffS603WaiverCounts(waived)
	var findings []string
	for index := 0; index < len(order) && index < maxRuffS603Files; index++ {
		path := order[index]
		findings = append(findings, waiverPathFindings(waiver, path, counts[path], entries, today, used)...)
	}
	for index := 0; index < len(entries) && index < MaxExceptions; index++ {
		if !used[index] {
			findings = append(findings, fmt.Sprintf("%s: stale %s exception, no tracked Python file holds a %s line for it",
				entries[index].Target(), waiver.entry, waiver.comment))
		}
	}
	return findings
}

// readRuffS603File returns the body of one tracked file through util.ReadFileLimited, which
// refuses a file larger than the bound (util.ErrFileTooLarge) and a file that is not regular, such
// as a folder, a FIFO or a device (util.ErrNotRegularFile, before any open, so a named pipe cannot
// block the reader), and joins the close error into its answer. A tracked file that is gone from
// the working tree (deleted there while the index still lists it, or a link whose target is gone)
// holds no waiver: no body and no error.
func readRuffS603File(path string) ([]byte, error) {
	body, err := util.ReadFileLimited(path, maxRuffS603Bytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return body, err
}

// appendFileWaivers appends rel to waived once per match of the suppression in body.
func appendFileWaivers(waiver lineWaiver, waived []string, rel string, body []byte) ([]string, error) {
	if waiver.refuseLoneCR && bytes.Count(body, []byte("\r")) != bytes.Count(body, []byte("\r\n")) {
		return nil, fmt.Errorf("%s holds a carriage return without a line feed: Semgrep reads a %s comment across it, Python ends the line there", rel, waiver.comment)
	}
	matches := waiver.pattern.FindAll(body, maxRuffS603WaiversPerFile+1)
	if len(matches) > maxRuffS603WaiversPerFile {
		return nil, fmt.Errorf("%s exceeds %d %s lines", rel, maxRuffS603WaiversPerFile, waiver.comment)
	}
	for match := 0; match < len(matches) && match < maxRuffS603WaiversPerFile; match++ {
		if waiver.spared == nil || !waiver.spared(matches[match]) {
			waived = append(waived, rel)
		}
	}
	return waived, nil
}

// trackedRuffS603Paths returns how many tracked Python files root holds and the path occurrences
// among them that carry a noqa S603 comment (once per matching comment), each name as git lists it.
// A name is never rewritten: git keeps every byte but NUL on a POSIX host, so
// ".config\lefthook\scripts\launch.py" is a file of its own, not the slash path that has an
// exception entry, and it fails as a waiver without an entry (an entry's path holds no backslash,
// ValidateExceptions). A listing that fails is an error, never an empty answer.
func trackedRuffS603Paths(ctx context.Context, root string) (int, []string, error) {
	return trackedWaiverPaths(ctx, root, ruffS603LineWaiver)
}

// trackedWaiverPaths is trackedRuffS603Paths for any inline suppression.
func trackedWaiverPaths(ctx context.Context, root string, waiver lineWaiver) (int, []string, error) {
	// RunGitBytes is the audited exec entry point that keeps the bytes: it carries the context
	// deadline and the hardened git environment, and cancels at the bound instead of cutting the
	// listing short. RunGit trims its output, which would drop the leading space of a tracked name
	// such as " a.py" and read another file in its place.
	listing, err := util.RunGitBytes(ctx, root, maxRuffS603ListBytes, "ls-files", "-z", "--", "*.py")
	if err != nil {
		return 0, nil, fmt.Errorf("list tracked Python files: %w", util.CommandDiagnostic(err, listing.Stderr))
	}
	// Split at NUL alone: a tracked name keeps every other byte, and no empty field is a file.
	names := strings.FieldsFunc(string(listing.Stdout), func(r rune) bool { return r == 0 })
	if len(names) > maxRuffS603Files {
		return 0, nil, fmt.Errorf("repository exceeds %d tracked Python files", maxRuffS603Files)
	}
	var waived []string
	for index := 0; index < len(names) && index < maxRuffS603Files; index++ {
		body, err := readRuffS603File(filepath.Join(root, filepath.FromSlash(names[index])))
		if err != nil {
			return 0, nil, err
		}
		waived, err = appendFileWaivers(waiver, waived, names[index], body)
		if err != nil {
			return 0, nil, err
		}
	}
	return len(names), waived, nil
}

// ruffS603HoldsGitEntry reports whether root holds a .git entry of its own, a folder (a checkout)
// or a file (a linked worktree or a submodule). Only root is asked, never a parent, so a checkout
// that encloses a copy cannot answer for it. The entry is read with Lstat, so a link whose target
// is gone still counts: git then fails on it, and the scan reports that failure. A lookup that
// fails for any reason but a missing entry is an error, never "no entry", since a caller that
// skipped on it would pass a checkout it could not read. util.GitWorktreePresent is no fit: it
// walks the ancestors and skips a folder without a HEAD, where this answers for root alone.
func ruffS603HoldsGitEntry(root string) (bool, error) {
	_, err := os.Lstat(filepath.Join(root, ".git"))
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	default:
		return false, fmt.Errorf("look for the .git entry of %s: %w", root, err)
	}
}

// TestRuffS603WaiversHaveLiveEntries is the reader of the S603 exception entries: it reads this
// repository's manifest and tracked Python files, and fails on a noqa S603 comment without a live
// entry, on an expired entry and on a stale entry. When it fails after an entry's expires day, the
// waiver needs review: renew the entry with a new answer or remove the noqa comment.
//
// The scan lists the tracked files through git, so it needs a checkout. The owner overlay replay
// (internal/operationalsync) runs this package in a copy of the tracked files without a .git
// entry; there the test skips and says why, and the run in the real checkout reads the files. A
// root with a .git entry always scans, and every git error then fails the test.
func TestRuffS603WaiversHaveLiveEntries(t *testing.T) {
	checkWaiversHaveLiveEntries(t, ruffS603LineWaiver)
}

// checkWaiversHaveLiveEntries reads this repository's manifest and tracked Python files for one
// inline suppression.
func checkWaiversHaveLiveEntries(t *testing.T, waiver lineWaiver) {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	hasGit, err := ruffS603HoldsGitEntry(root)
	if err != nil {
		t.Fatal(err)
	}
	if !hasGit {
		t.Skipf("%s holds no .git entry: it is a copy of the tracked files (the owner overlay replay copies tracked files only), not a checkout, so git cannot list them; the run in the real checkout scans them", root)
	}
	ctx, cancel := context.WithTimeout(t.Context(), ruffS603GitTimeout)
	defer cancel()
	scanned, waived, err := trackedWaiverPaths(ctx, root, waiver)
	if err != nil {
		t.Fatal(err)
	}
	if scanned == 0 {
		t.Fatal("the reader found no tracked Python file; a scan that reads nothing proves nothing")
	}
	entries, err := LoadExceptionsFor(ctx, root, waiver.rule)
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range waiverFindings(waiver, waived, entries, time.Now()) {
		t.Error(finding)
	}
}

// Positive: a live entry per waived path passes, also on its expires day. Negative: an expired
// entry, a missing one and a stale one (live or expired) each fail with their own finding.
// Boundary: expires yesterday fails, expires today passes; one entry covers one path only.
func TestRuffS603FindingsEachDirection(t *testing.T) {
	today := time.Date(2026, 12, 17, 12, 30, 0, 0, time.UTC)
	entry := func(path, expires string) Exception {
		return Exception{Rule: ExceptionRuleRuffS603, Path: path, Expires: expires, Category: "D", Entered: "2026-12-17", Reason: "planted"}
	}
	cases := []struct {
		name    string
		waived  []string
		entries []Exception
		want    []string
	}{
		{"live passes", []string{"a/launch.py"}, []Exception{entry("a/launch.py", "2027-04-16")}, nil},
		{"expires today passes", []string{"a/launch.py"}, []Exception{entry("a/launch.py", "2026-12-17")}, nil},
		{"two copies two entries pass", []string{"a/launch.py", "b/launch.py"}, []Exception{entry("a/launch.py", "2027-04-16"), entry("b/launch.py", "2027-04-16")}, nil},
		{"second waiver in one file fails", []string{"a/common.py", "a/common.py"}, []Exception{entry("a/common.py", "2027-04-16")}, []string{"a/common.py: holds 2 noqa S603 lines, want exactly 1"}},
		{"no waiver no entry passes", nil, nil, nil},
		{"expired fails", []string{"a/launch.py"}, []Exception{entry("a/launch.py", "2026-12-16")}, []string{"a/launch.py: the S603 exception expired 2026-12-16"}},
		{"expires nothing fails", []string{"a/launch.py"}, []Exception{entry("a/launch.py", "")}, []string{"a/launch.py: the S603 exception expired"}},
		{"missing fails", []string{"a/launch.py"}, nil, []string{"a/launch.py: noqa S603 line without an S603 exception entry"}},
		{"one entry for two copies fails", []string{"a/launch.py", "b/launch.py"}, []Exception{entry("a/launch.py", "2027-04-16")}, []string{"b/launch.py: noqa S603 line without an S603 exception entry"}},
		{"stale live entry fails", nil, []Exception{entry("a/launch.py", "2027-04-16")}, []string{"a/launch.py: stale S603 exception"}},
		{"stale expired entry fails", nil, []Exception{entry("a/launch.py", "2026-12-16")}, []string{"a/launch.py: stale S603 exception"}},
		{"entry for another path is missing and stale", []string{"a/launch.py"}, []Exception{entry("b/launch.py", "2027-04-16")}, []string{"a/launch.py: noqa S603 line without", "b/launch.py: stale S603 exception"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ruffS603Findings(tc.waived, tc.entries, today)
			if len(got) != len(tc.want) {
				t.Fatalf("findings = %q, want %d starting %q", got, len(tc.want), tc.want)
			}
			for index := range tc.want {
				if !strings.HasPrefix(got[index], tc.want[index]) {
					t.Errorf("finding %d = %q, want prefix %q", index, got[index], tc.want[index])
				}
			}
		})
	}
}

// ruffS603Row is one line of text for the waiver pattern and whether it matches.
type ruffS603Row struct {
	line string
	want bool
}

// ruffS603WaiverRows are the lines TestRuffS603WaiverPattern reads: want is whether the pattern
// matches, which is whether ruff 0.17.6 suppresses S603 on the line, except for the rows marked
// as the safe side or as a known limit. Each white space and comment form was probed with
// `uvx ruff@0.17.6 check --isolated --select S603` on `args = input()` and `subprocess.run(args)`
// with the row as the comment, and again with ruff 0.17.2, the version the hook lint pins
// (.config/hook-lint/requirements.txt); the two answered every row alike.
var ruffS603WaiverRows = []ruffS603Row{
	{"x = f()  # noqa: S603", true},
	{"x = f()  # noqa: S603 2026-12-17 answer-id", true},
	{"x = f()  # noqa: E501, S603", true},
	{"x = f()  # noqa: E501 S603", true},
	{"x = f()  #noqa:S603", true},
	{"x = f()  # noqa : S603", true},
	{"x = f()  # noqa  : S603", true},
	{"x = f()  # NOQA: S603", true},
	{"x = f()  # NoQa:S603", true},
	{"x = f()  # noqa", true},
	{"x = f()  #noqa", true},
	{"x = f()  # NOQA", true},
	{"x = f()  # noqa some words", true},
	{"x = f()  # noqa  # another comment", true},
	{"x = f()  # type: ignore  # noqa", true},
	{"x = f()  # noqa  \ny = 1\n", true},
	{"x = f()  # noqa\r\ny = 1\r\n", true},
	{"x = f()  # noqa: S603\r\n", true},
	{"x = f()  # noqa: S607", false},
	{"x = f()  # noqa: S6030", false},
	// Codes joined without a separator: ruff warns about the missing or joined code and still
	// suppresses each one. A longer code or a code with letters round it is another code.
	{"x = f()  # noqa: E501S603", true},
	{"x = f()  # noqa:E501S603", true},
	{"x = f()  # noqa: S603E501", true},
	{"x = f()  # noqa: S607S603", true},
	{"x = f()  # noqa: S603S607", true},
	{"x = f()  # noqa: E501,S603", true},
	{"x = f()  # noqa: E501\tS603", true},
	{"x = f()  # noqa: AS603", false},
	{"x = f()  # noqa: xS603", false},
	{"x = f()  # noqa: S603x", false},
	{"x = f()  # noqa: S603_", false},
	{"x = f()  # noqa: E501S6030", false},
	{"x = f()  # noqa: E501", false},
	{"x = f()  # noqa: E501  # S603 elsewhere", false},
	{"x = f()  # noqa:", false},
	{"x = f()  # noqa: s603", false},
	{"x = f()  # noqa; S603", false},
	{"x = f()  # noqa-S603", false},
	{"x = f()  # noqax", false},
	{"x = f()  # nonoqa", false},
	{`"noqa: S603"`, false},
	{`"noqa"`, false},
	// A "#" ends the word "noqa" as white space does: the bare form, and a code list that a
	// later "#" cuts short.
	{"x = f()  # noqa# reason", true},
	{"x = f()  #noqa#", true},
	{"x = f()  # noqa #", true},
	{"x = f()  # noqa:S603#why", true},
	{"x = f()  # noqa: S603,", true},
	{"x = f()  # noqa: E501# S603", false},
	// A lone CR ends a line as LF does: the bare form at its end, and a code list that stops there.
	{"x = f()  # noqa\ry = 1\r", true},
	{"x = f()  # noqa\r", true},
	{"x = f()  # noqa: S603\ry = 1\r", true},
	{"x = f()  # noqa: E501\r# S603\r", false},
	// Unicode white space (Rust char::is_whitespace) may stand between the hash and the word, before
	// the colon, after it and after a bare word: tab, VT, FF, NEL, no-break space, U+1680, U+2000,
	// U+200A, U+2028, U+2029, U+202F, U+205F and U+3000. ruff reads each as a waiver.
	{"x = f()  #\u00a0noqa: S603", true},
	{"x = f()  #\u000cnoqa: S603", true},
	{"x = f()  #\u000bnoqa: S603", true},
	{"x = f()  #\u0085noqa: S603", true},
	{"x = f()  #\u3000noqa: S603", true},
	{"x = f()  # noqa\u00a0words", true},
	{"x = f()  # noqa\u00a0: S603", true},
	{"x = f()  # noqa:\u00a0S603", true},
	{"x = f()  # noqa\u00a0", true},
	{"x = f()  # noqa\u1680words", true},
	{"x = f()  # noqa\u2000: S603", true},
	{"x = f()  # noqa\u200awords", true},
	{"x = f()  # noqa\u2028words", true},
	{"x = f()  # noqa\u2029: S603", true},
	{"x = f()  # noqa\u202fwords", true},
	{"x = f()  # noqa\u205f: S603", true},
	{"x = f()  # noqa\u3000words", true},
	// What is no white space to ruff: U+180E, U+200B, U+FEFF and the controls U+001C and U+001F.
	{"x = f()  #\u180enoqa: S603", false},
	{"x = f()  # noqa\u180e: S603", false},
	{"x = f()  # noqa\u200bwords", false},
	{"x = f()  # noqa\ufeff", false},
	{"x = f()  #\u001cnoqa: S603", false},
	{"x = f()  # noqa\u001fwords", false},
	// The safe side: ruff reads these code lists as invalid or cuts them short and waives
	// nothing, and the pattern still matches, so the line needs an entry like a waiver.
	{"x = f()  # noqa: E501 explain S603", true},
	{"x = f()  # noqa: S603.", true},
	{"x = f()  # noqa: S603/S607", true},
	{"x = f()  # noqa::S603", true},
	{"x = f()  # noqa: -S603", true},
	{"x = f()  # noqa: S603:", true},
	// The known limit of reading text: a string holding the comment form matches.
	{`x = "# noqa: S603"`, true},
}

// ruffS603FileLevelRows are the lines TestRuffS603WaiverPatternFileLevel reads, probed like
// ruffS603WaiverRows. A row of one comment was probed as a line of its own at the top, in the
// middle and at the end of the file (also indented, inside parentheses, in a file with CRLF line
// ends, a lone CR and no final line end); ruff reads it wherever it stands, so no row has a place.
// The file-level directive is read on a line of its own only, and a trailing one is the safe side.
var ruffS603FileLevelRows = []ruffS603Row{
	// The directive ruff 0.17.6 honours for the whole file, both prefixes, alone or among codes.
	{"# ruff: noqa", true},
	{"# ruff: noqa: S603", true},
	{"# ruff: noqa: E501, S603", true},
	{"# ruff: noqa: E501 S603", true},
	{"# ruff: noqa: S603, S607", true},
	{"# ruff: noqa: S603,", true},
	{"# ruff: noqa:S603", true},
	{"# ruff: noqa:\tS603", true},
	{"# ruff: noqa:,S603", true},
	{"# flake8: noqa", true},
	{"# flake8: noqa: S603", true},
	{"# flake8: noqa: E501, S603", true},
	{"# flake8: noqa: E501 S603", true},
	{"# flake8: noqa:S603", true},
	{"# ruff: noqa: E501S603", true},
	{"# ruff: noqa: S603E501", true},
	{"# ruff: noqa: S607S603", true},
	{"# flake8: noqa: E501S603", true},
	{"# flake8: noqa: S603E501", true},
	{"# ruff: noqa: AS603", false},
	{"# flake8: noqa: AS603", false},
	// No space, a space before the colon, "noqa" in any case, words and comments after it.
	{"#ruff:noqa", true},
	{"#ruff:noqa:S603", true},
	{"#flake8:noqa", true},
	{"# ruff : noqa", true},
	{"# ruff : noqa : S603", true},
	{"# flake8 : noqa", true},
	{"# flake8: noqa : S603", true},
	{"# ruff:  noqa", true},
	{"# ruff: NOQA", true},
	{"# ruff: NoQa: S603", true},
	{"# flake8: NOQA", true},
	{"# flake8: NoQa: S603", true},
	{"# ruff: noqa # reason", true},
	{"# ruff: noqa#reason", true},
	{"# ruff: noqa: S603 # reason", true},
	{"# ruff: noqa: S603 reason", true},
	{"# ruff: noqa some words", true},
	{"# ruff: noqa S603", true},
	{"# flake8: noqa some words", true},
	{"# flake8: noqa: S603 # reason", true},
	// Another comment before it on the line: ruff reads the second hash as the start.
	{"# why # ruff: noqa", true},
	{"# why # ruff: noqa: S603", true},
	{"#why#ruff:noqa", true},
	{"# type: ignore # flake8: noqa", true},
	{"# type: ignore # flake8: noqa: S603", true},
	// The line ends and the places of the text: CRLF, a lone CR, the last line without a line end,
	// an indented comment, a comment between code, a comment in parentheses.
	{"import subprocess\n# ruff: noqa\nargs = input()\n", true},
	{"import subprocess\n    # ruff: noqa: S603\nargs = input()\n", true},
	{"import subprocess\r\n# flake8: noqa\r\nargs = input()\r\n", true},
	{"import subprocess\r# flake8: noqa: S603\rargs = input()\r", true},
	{"args = input()\n# ruff: noqa", true},
	{"args = input()\n# flake8: noqa: S603", true},
	{"run(\n    args,\n    # ruff: noqa: S603\n)\n", true},
	// Unicode white space (Rust char::is_whitespace) between the parts, and what is none.
	{"#\u00a0ruff: noqa", true},
	{"# ruff\u00a0: noqa", true},
	{"# ruff:\u3000noqa: S603", true},
	{"# ruff:\u2028noqa", true},
	{"# ruff: noqa\u2003: S603", true},
	{"# flake8:\u00a0noqa", true},
	{"# flake8\u3000: noqa", true},
	{"# ruff:\u180enoqa", false},
	{"# ruff:\u200bnoqa", false},
	{"#\ufeffruff: noqa", false},
	// What ruff reads as no waiver of S603: another code, a longer code, an empty list, a code in
	// lower case, a prefix of a code, ALL, a separator other than the colon, "noqa" glued to a letter,
	// a prefix in a case other than lower, and another ruff comment.
	{"# ruff: noqa: E501", false},
	{"# ruff: noqa: S607", false},
	{"# ruff: noqa: S6030", false},
	{"# ruff: noqa: S6", false},
	{"# ruff: noqa: ALL", false},
	{"# ruff: noqa: s603", false},
	{"# ruff: noqa:", false},
	{"# ruff: noqa; S603", false},
	{"# ruff: noqa-S603", false},
	{"# ruff: noqa,S603", false},
	{"# ruff: noqax", false},
	{"# ruff: noqa: E501# S603", false},
	{"# flake8: noqa: E501", false},
	{"# flake8: noqa: s603", false},
	{"# flake8: noqa:", false},
	{"# flake8: noqa,S603", false},
	{"# flake8: noqa: E501# S603", false},
	{"# RUFF: NOQA", false},
	{"# Ruff: noqa: S603", false},
	{"# FLAKE8: noqa", false},
	{"# Flake8: noqa: S603", false},
	{"# ruff: isort: skip_file", false},
	{"# pylint: disable=all", false},
	{"# nosec", false},
	// The safe side: ruff reads these code lists as invalid or cuts them short, or the directive is
	// not on a line of its own (ruff warns and ignores it), and the pattern still matches, so the
	// file needs an entry like a waiver.
	{"# ruff: noqa: E501 explain S603", true},
	{"# ruff: noqa: S603.", true},
	{"# ruff: noqa: S603/S607", true},
	{"# ruff: noqa::S603", true},
	{"# ruff: noqa: -S603", true},
	{"# ruff: noqa: S603:", true},
	{"# flake8: noqa: E501 explain S603", true},
	{"# flake8: noqa: S603.", true},
	{"# flake8: noqa::S603", true},
	{"x = f()  # ruff: noqa", true},
	{"x = f()  # ruff: noqa: S603", true},
	{"x = f()  # flake8: noqa: S603", true},
	// The known limit of reading text: a string holding the directive matches.
	{`x = "# ruff: noqa: S603"`, true},
}

// ruffS603RangeRows are the lines TestRuffS603WaiverPatternRange reads: the range comments of ruff
// 0.17.6, probed like ruffS603WaiverRows. "# ruff: disable[...]" waives from its own line to the
// "enable" for the code or to the end of the file, and "# ruff: ignore[...]" the line it ends or
// the line below a comment of its own. The prefix, the verb and the code are read in lower and
// upper case as written here only.
var ruffS603RangeRows = []ruffS603Row{
	{"# ruff: disable[S603]", true},
	{"# ruff:disable[S603]", true},
	{"# ruff: disable [S603]", true},
	{"# ruff: disable[E501, S603]", true},
	{"# ruff: disable[S603, S607]", true},
	{"# ruff: disable[S603] # reason", true},
	{"# ruff: disable[S603]  because", true},
	{"# ruff: ignore[S603]", true},
	{"# ruff:ignore[S603]", true},
	{"# ruff: ignore [S603]", true},
	{"# ruff: ignore[E501,S603]", true},
	{"# ruff:ignore[S603, E501]", true},
	{"# ruff: ignore[ S603 ]", true},
	{"# ruff: ignore[S603,]", true},
	{"# ruff: ignore[S603] S607", true},
	{"# ruff: ignore[S603] # reason", true},
	{"x = f()  # ruff: ignore[S603]", true},
	{"import subprocess\n# ruff: disable[S603]\nargs = input()\n", true},
	{"# ruff: enable[S603]", false},
	{"# ruff: disable[E501]", false},
	{"# ruff: disable[]", false},
	{"# ruff: disable[s603]", false},
	{"# ruff: disable[S6030]", false},
	{"# ruff: disable[S603", false},
	{"# ruff: DISABLE[S603]", false},
	{"# ruff: IGNORE[S603]", false},
	{"# Ruff: ignore[S603]", false},
	{"# ruff: ignore[E501]", false},
	{"# ruff: ignore[S607] # S603", false},
	// ruff reads no joined code inside the brackets.
	{"# ruff: ignore[E501S603]", false},
	{"# ruff: ignore[S603E501]", false},
	{"# ruff: ignore[S607S603]", false},
	{"# ruff: ignore[AS603]", false},
	{"# ruff: ignore[S6030]", false},
	{"# ruff: disable[E501S603]", false},
	{"# ruff: disable[S603E501]", false},
	// The safe side: ruff refuses a list with a word after the code and waives nothing.
	{"# ruff: ignore[S603 reason]", true},
}

// checkRuffS603Rows fails the test for each row whose answer from the pattern differs from want.
func checkRuffS603Rows(t *testing.T, rows []ruffS603Row) {
	t.Helper()
	for _, tc := range rows {
		if got := ruffS603Waiver.MatchString(tc.line); got != tc.want {
			t.Errorf("%q matches = %v, want %v", tc.line, got, tc.want)
		}
	}
}

// Positive: every comment form ruff 0.17 reads as a waiver of S603 matches (checked with a probe of
// ruff 0.17.6 on a call it flags): a lone code, among codes with commas or spaces, no spaces, a
// space before the colon, "noqa" in any case, and the bare form, alone, with words after it and after
// another comment. Negative: a string, a document form without the hash, another code, a longer
// code, and the forms ruff refuses as invalid and then ignores (an empty list, a lower-case code,
// a separator other than the colon) do not. Boundary: S603 at the end of the line matches, S6030
// does not, and S603 joined to another code ("E501S603", "S603E501") matches while AS603 does not;
// the bare form at the end of a CRLF line and of the text matches, "noqa" glued to letters does not.
func TestRuffS603WaiverPattern(t *testing.T) {
	checkRuffS603Rows(t, ruffS603WaiverRows)
}

// Positive: the file-level directives "# ruff: noqa" and "# flake8: noqa", bare and with S603 in
// the code list, match wherever they stand, as ruff reads them. Negative: the same directives for
// other codes, an empty or lower-case list, a prefix or "noqa" in another case, and the white space
// ruff reads as text do not. Boundary: S603 at the end of the list matches, S6030 does not; the
// directive on the last line without a line end matches.
func TestRuffS603WaiverPatternFileLevel(t *testing.T) {
	checkRuffS603Rows(t, ruffS603FileLevelRows)
}

// Positive: "# ruff: disable[...]" and "# ruff: ignore[...]" with S603 in the list match. Negative:
// "enable", another code, an empty, lower-case or unclosed list and a verb or prefix in another
// case do not. Boundary: S603 among codes matches, S6030 does not.
func TestRuffS603WaiverPatternRange(t *testing.T) {
	checkRuffS603Rows(t, ruffS603RangeRows)
}

// ruffS603WaiverLine is one Python line that carries a noqa S603 waiver.
const ruffS603WaiverLine = "x = f()  # noqa: S603\n"

// ruffS603WithinLimit bounds one reader or scan call in these tests. A reader that opens a FIFO
// blocks in open(2), which no context can interrupt, so a regression fails the test at this limit
// and does not hang the test binary (HISS-02).
const ruffS603WithinLimit = 30 * time.Second

// ruffS603Plant puts one kind of file at path, where no file exists yet. A platform that cannot
// hold the kind skips the test with its reason (HISS-21), never passes the row.
type ruffS603Plant func(t testing.TB, path string)

// ruffS603PlantBody returns a plant that writes body to a regular file.
func ruffS603PlantBody(body []byte) ruffS603Plant {
	return func(t testing.TB, path string) {
		t.Helper()
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// ruffS603PlantFolder makes an empty folder. The reader only stats it, so mode 0o600 serves.
func ruffS603PlantFolder(t testing.TB, path string) {
	t.Helper()
	if err := os.Mkdir(path, 0o600); err != nil {
		t.Fatal(err)
	}
}

// ruffS603PlantDanglingLink makes a symbolic link whose target does not exist. Windows may refuse
// a link without a privilege, so the row is skipped there with that reason; any other platform
// that refuses fails the test, so a host that cannot build the row never passes it silently.
func ruffS603PlantDanglingLink(t testing.TB, path string) {
	t.Helper()
	if err := os.Symlink(path+".gone", path); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symbolic links need a privilege on Windows: %v", err)
		}
		t.Fatal(err)
	}
}

// ruffS603ReadCase is one row of TestReadRuffS603File. plant builds the file the reader reads (nil
// leaves the path empty). want is the body the reader must return (nil where it must return none),
// wantErr the sentinel its error must wrap (nil where it must return no error).
type ruffS603ReadCase struct {
	name    string
	plant   ruffS603Plant
	want    []byte
	wantErr error
}

// Positive: a small regular file and one of exactly the bound return their body. Negative: a file
// one byte over the bound, a folder and a FIFO each fail with their util sentinel and return no
// body. Boundary: maxRuffS603Bytes passes and maxRuffS603Bytes+1 fails; an absent file (a tracked
// file deleted on disk) and a link whose target is gone return no body and no error, since they
// hold no waiver, and that answer must not swallow the other refusals.
func TestReadRuffS603File(t *testing.T) {
	small := []byte(ruffS603WaiverLine)
	atBound := bytes.Repeat([]byte("a"), maxRuffS603Bytes)
	overBound := bytes.Repeat([]byte("a"), maxRuffS603Bytes+1)
	cases := []ruffS603ReadCase{
		{"small regular file returns its body", ruffS603PlantBody(small), small, nil},
		{"file of exactly the bound returns its body", ruffS603PlantBody(atBound), atBound, nil},
		{"file one byte over the bound is refused", ruffS603PlantBody(overBound), nil, util.ErrFileTooLarge},
		{"absent file holds no waiver", nil, nil, nil},
		{"link whose target is gone holds no waiver", ruffS603PlantDanglingLink, nil, nil},
		{"folder is refused", ruffS603PlantFolder, nil, util.ErrNotRegularFile},
		{"FIFO is refused without opening it", testsupport.MakeFIFO, nil, util.ErrNotRegularFile},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "x.py")
			if tc.plant != nil {
				tc.plant(t, path)
			}
			var got []byte
			err := testsupport.RunWithin(t, ruffS603WithinLimit, func() error {
				var readErr error
				got, readErr = readRuffS603File(path)
				return readErr
			})
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("error = %v, want one wrapping %v", err, tc.wantErr)
			}
			if (got == nil) != (tc.want == nil) || !bytes.Equal(got, tc.want) {
				t.Errorf("body = %d bytes (nil: %v), want %d bytes (nil: %v)", len(got), got == nil, len(tc.want), tc.want == nil)
			}
		})
	}
}

// ruffS603ScanFiles is the count of tracked Python files in the repository ruffS603ScanRepo builds.
const ruffS603ScanFiles = 3

// ruffS603ScanRepo makes a git repository that tracks three Python files (sub/a.py holds a noqa
// S603 line, sub/b.py and x.py hold none) and one text file that holds the same line and is no
// Python file. Every file is regular, on disk and in the index; a test then changes x.py on disk.
func ruffS603ScanRepo(t *testing.T) string {
	t.Helper()
	return ruffS603RepoWith(t, [][2]string{
		{"sub/a.py", ruffS603WaiverLine},
		{"sub/b.py", "y = 1\n"},
		{"x.py", "z = 2\n"},
		{"notes.txt", ruffS603WaiverLine},
	})
}

// ruffS603RepoWith makes a git repository that tracks files, each a slash path and a body; the
// folders of a path are made. Every file is regular, on disk and in the index. Each name is added
// as a literal pathspec, so a backslash in a name is a character of it and no escape.
func ruffS603RepoWith(t *testing.T, files [][2]string) string {
	t.Helper()
	root := t.TempDir()
	testsupport.InitGitRepoWithOrigin(t, root, "")
	add := []string{"add", "--"}
	for index := 0; index < len(files); index++ {
		path := filepath.Join(root, filepath.FromSlash(files[index][0]))
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a folder the test writes files into needs the owner execute bit; 0o700 is least privilege
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		ruffS603PlantBody([]byte(files[index][1]))(t, path)
		add = append(add, ":(literal)"+files[index][0])
	}
	testsupport.RunFixtureGit(t, root, add)
	return root
}

// ruffS603ReplaceTracked removes x.py from disk in the repository root, which still tracks it as a
// regular file, and plants plant in its place; a nil plant leaves the path empty.
func ruffS603ReplaceTracked(t *testing.T, root string, plant ruffS603Plant) {
	t.Helper()
	path := filepath.Join(root, "x.py")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if plant != nil {
		plant(t, path)
	}
}

// ruffS603ScanCase is one row of TestTrackedRuffS603Paths. plant replaces the tracked x.py on disk
// (nil deletes it, the deletion not staged). wantErr is the sentinel the scan's error must wrap
// (nil where it must return none), wantCount the Python files it counts and wantWaived the slash
// paths it lists; a failed scan counts none and lists none.
type ruffS603ScanCase struct {
	name       string
	plant      ruffS603Plant
	wantErr    error
	wantCount  int
	wantWaived []string
}

// Positive: regular files count and list their waived path, in slash form below a folder, and a
// waiver in x.py is listed after it. Negative: a tracked file that is over the bound, a folder or
// a FIFO on disk fails the whole scan with its util sentinel, no count and no list, though a waived
// file precedes it; a scan that skipped it would pass a waiver it never read. Boundary: a file of
// exactly the bound is read; a tracked file deleted on disk and a link whose target is gone hold no
// waiver and fail nothing; the count is the Python files only, not the text file that holds the
// same line.
func TestTrackedRuffS603Paths(t *testing.T) {
	waiver := []byte(ruffS603WaiverLine)
	atBound := bytes.Repeat([]byte("a"), maxRuffS603Bytes)
	overBound := bytes.Repeat([]byte("a"), maxRuffS603Bytes+1)
	only := []string{"sub/a.py"}
	cases := []ruffS603ScanCase{
		{"regular files list the waived one", ruffS603PlantBody([]byte("z = 3\n")), nil, ruffS603ScanFiles, only},
		{"regular file with a waiver is listed after it", ruffS603PlantBody(waiver), nil, ruffS603ScanFiles, []string{"sub/a.py", "x.py"}},
		{"upper-case waiver is listed", ruffS603PlantBody([]byte("x = f()  # NOQA: S603\n")), nil, ruffS603ScanFiles, []string{"sub/a.py", "x.py"}},
		{"bare noqa is listed", ruffS603PlantBody([]byte("x = f()  # noqa\n")), nil, ruffS603ScanFiles, []string{"sub/a.py", "x.py"}},
		{"noqa with joined codes is listed", ruffS603PlantBody([]byte("x = f()  # noqa: E501S603\n")), nil, ruffS603ScanFiles, []string{"sub/a.py", "x.py"}},
		{"noqa for a longer code is not listed", ruffS603PlantBody([]byte("x = f()  # noqa: AS603\n")), nil, ruffS603ScanFiles, only},
		{"noqa for another code is not listed", ruffS603PlantBody([]byte("x = f()  # noqa: E501\n")), nil, ruffS603ScanFiles, only},
		{"file-level ruff noqa S603 is listed", ruffS603PlantBody([]byte("# ruff: noqa: S603\nx = f()\n")), nil, ruffS603ScanFiles, []string{"sub/a.py", "x.py"}},
		{"file-level bare ruff noqa is listed", ruffS603PlantBody([]byte("x = f()\n# ruff: noqa\n")), nil, ruffS603ScanFiles, []string{"sub/a.py", "x.py"}},
		{"file-level flake8 noqa S603 is listed", ruffS603PlantBody([]byte("# flake8: noqa: S603\nx = f()\n")), nil, ruffS603ScanFiles, []string{"sub/a.py", "x.py"}},
		{"file-level flake8 noqa for another code is not listed", ruffS603PlantBody([]byte("# flake8: noqa: E501\nx = f()\n")), nil, ruffS603ScanFiles, only},
		{"file of exactly the bound is read", ruffS603PlantBody(atBound), nil, ruffS603ScanFiles, only},
		{"file deleted on disk holds no waiver", nil, nil, ruffS603ScanFiles, only},
		{"link whose target is gone holds no waiver", ruffS603PlantDanglingLink, nil, ruffS603ScanFiles, only},
		{"file one byte over the bound fails the scan", ruffS603PlantBody(overBound), util.ErrFileTooLarge, 0, nil},
		{"folder fails the scan", ruffS603PlantFolder, util.ErrNotRegularFile, 0, nil},
		{"FIFO fails the scan without opening it", testsupport.MakeFIFO, util.ErrNotRegularFile, 0, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := ruffS603ScanRepo(t)
			ruffS603ReplaceTracked(t, root, tc.plant)
			ctx, cancel := context.WithTimeout(t.Context(), ruffS603GitTimeout)
			defer cancel()
			var count int
			var waived []string
			err := testsupport.RunWithin(t, ruffS603WithinLimit, func() error {
				var scanErr error
				count, waived, scanErr = trackedRuffS603Paths(ctx, root)
				return scanErr
			})
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("error = %v, want one wrapping %v", err, tc.wantErr)
			}
			if count != tc.wantCount || !slices.Equal(waived, tc.wantWaived) {
				t.Errorf("count = %d, waived = %q, want %d and %q", count, waived, tc.wantCount, tc.wantWaived)
			}
		})
	}
}

// ruffS603NameCase is one row of TestTrackedRuffS603PathsKeepsFilenameBytes: the tracked files
// (path and body), the Python files the scan counts and the slash paths it lists as waived.
type ruffS603NameCase struct {
	name       string
	files      [][2]string
	wantCount  int
	wantWaived []string
}

// Positive: a tracked name keeps its leading space, first in git's listing or not, so its own file
// is read and its waiver listed, and a twin without the space is a file of its own. Negative: a
// name that only looks like a waived one lists nothing for it. Boundary: a repository that tracks
// no Python file counts none, so the reader's "scan that reads nothing" check can fire; the text
// file holding the same line is not counted.
func TestTrackedRuffS603PathsKeepsFilenameBytes(t *testing.T) {
	probe := filepath.Join(t.TempDir(), " probe.py")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("this Windows host refuses a file name with a leading space: %v", err)
		}
		t.Fatal(err)
	}
	waiver := ruffS603WaiverLine
	cases := []ruffS603NameCase{
		{"leading space is the first name", [][2]string{{" a.py", waiver}, {"b.py", "y = 1\n"}}, 2, []string{" a.py"}},
		{"leading space beside a twin without it", [][2]string{{" a.py", waiver}, {"a.py", "x = 1\n"}}, 2, []string{" a.py"}},
		{"twin without the space holds the waiver", [][2]string{{" a.py", "x = 1\n"}, {"a.py", waiver}}, 2, []string{"a.py"}},
		{"leading and inner spaces below a folder", [][2]string{{"sub/ a b.py", waiver}, {"sub/b.py", "y = 1\n"}}, 2, []string{"sub/ a b.py"}},
		{"no tracked Python file counts none", [][2]string{{"notes.txt", waiver}}, 0, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := ruffS603RepoWith(t, tc.files)
			ctx, cancel := context.WithTimeout(t.Context(), ruffS603GitTimeout)
			defer cancel()
			var count int
			var waived []string
			err := testsupport.RunWithin(t, ruffS603WithinLimit, func() error {
				var scanErr error
				count, waived, scanErr = trackedRuffS603Paths(ctx, root)
				return scanErr
			})
			if err != nil {
				t.Fatal(err)
			}
			if count != tc.wantCount || !slices.Equal(waived, tc.wantWaived) {
				t.Errorf("count = %d, waived = %q, want %d and %q", count, waived, tc.wantCount, tc.wantWaived)
			}
		})
	}
}

// ruffS603ScanWaived lists the waived paths of root, bounded by ruffS603WithinLimit.
func ruffS603ScanWaived(t *testing.T, root string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), ruffS603GitTimeout)
	defer cancel()
	var waived []string
	err := testsupport.RunWithin(t, ruffS603WithinLimit, func() error {
		var scanErr error
		_, waived, scanErr = trackedRuffS603Paths(ctx, root)
		return scanErr
	})
	if err != nil {
		t.Fatal(err)
	}
	return waived
}

// ruffS603LiveEntry is a live S603 entry for path on ruffS603Today.
func ruffS603LiveEntry(path string) Exception {
	return Exception{Rule: ExceptionRuleRuffS603, Path: path, Expires: "2027-04-16", Category: "D", Entered: "2026-12-17", Reason: "planted"}
}

// ruffS603Today is the day the end-to-end tests judge the entries on.
var ruffS603Today = time.Date(2026, 12, 17, 12, 30, 0, 0, time.UTC)

// ruffS603WholeFileCase is one row of TestRuffS603WholeFileWaiverNeedsEntry: the body of the one
// tracked file, whose comment waives S603 below the call in it.
type ruffS603WholeFileCase struct {
	name string
	body string
}

// Positive: a tracked file that waives S603 with a file-level or range comment is listed, and a
// live entry for its path passes. Negative: the same file without an entry fails with the finding
// for its path (a reader that did not see the comment passed it), and a file whose comment waives
// another code is no waiver and needs no entry. Boundary: the entry is read for the one path.
func TestRuffS603WholeFileWaiverNeedsEntry(t *testing.T) {
	call := "import subprocess\nargs = input()\nsubprocess.run(args)\n"
	cases := []ruffS603WholeFileCase{
		{"ruff noqa S603", "# ruff: noqa: S603\n" + call},
		{"bare ruff noqa", "# ruff: noqa\n" + call},
		{"flake8 noqa", "# flake8: noqa\n" + call},
		{"flake8 noqa S603 in the middle", "import subprocess\n# flake8: noqa: S603\nargs = input()\nsubprocess.run(args)\n"},
		{"ruff disable S603", "# ruff: disable[S603]\n" + call},
		{"ruff ignore S603", "import subprocess\nargs = input()\nsubprocess.run(args)  # ruff: ignore[S603]\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := ruffS603RepoWith(t, [][2]string{{"tools/hook.py", tc.body}})
			waived := ruffS603ScanWaived(t, root)
			if !slices.Equal(waived, []string{"tools/hook.py"}) {
				t.Fatalf("waived = %q, want [tools/hook.py]", waived)
			}
			got := ruffS603Findings(waived, nil, ruffS603Today)
			if len(got) != 1 || !strings.HasPrefix(got[0], "tools/hook.py: noqa S603 line without an S603 exception entry") {
				t.Errorf("findings without an entry = %q, want one for tools/hook.py", got)
			}
			if got := ruffS603Findings(waived, []Exception{ruffS603LiveEntry("tools/hook.py")}, ruffS603Today); len(got) != 0 {
				t.Errorf("findings with a live entry = %q, want none", got)
			}
		})
	}
	for _, other := range []string{"# ruff: noqa: E501\n", "# flake8: noqa: E501\n", "# ruff: disable[E501]\n"} {
		root := ruffS603RepoWith(t, [][2]string{{"tools/hook.py", other + call}})
		if waived := ruffS603ScanWaived(t, root); waived != nil {
			t.Errorf("%q waives S603: waived = %q, want none", other, waived)
		}
	}
}

// Positive: a tracked name with backslashes keeps its bytes beside the slash path, and the scan
// lists each name as git lists it. Negative: the backslash name has no entry (an entry's path
// holds no backslash), so it fails by its own name, while the entry of the slash path serves the
// slash path alone; the scan never gives one file the identity of the other, which would let a
// copy of the launcher share its exception. Boundary: both names hold the waiver, and the entry
// is used once. A Windows host cannot hold a file name with a backslash (the system reads it as a
// folder separator), so the case is skipped there and the POSIX hosts run it.
func TestTrackedRuffS603PathsKeepsBackslashNames(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Windows host reads a backslash in a file name as a folder separator, so it cannot hold both names; the POSIX hosts run this case")
	}
	const launcher = ".config/lefthook/scripts/launch.py"
	const lookalike = `.config\lefthook\scripts\launch.py`
	root := ruffS603RepoWith(t, [][2]string{{launcher, ruffS603WaiverLine}, {lookalike, ruffS603WaiverLine}})
	waived := ruffS603ScanWaived(t, root)
	if want := []string{launcher, lookalike}; !slices.Equal(waived, want) {
		t.Fatalf("waived = %q, want %q", waived, want)
	}
	if got := ruffS603Findings(waived, []Exception{ruffS603LiveEntry(launcher)}, ruffS603Today); len(got) != 1 || !strings.HasPrefix(got[0], lookalike+": noqa S603 line without an S603 exception entry") {
		t.Errorf("findings = %q, want one for %q", got, lookalike)
	}
}

// Negative: a tracked Python file holding two noqa S603 waivers fails even when a live S603
// exception entry exists for its path; each entry authorizes a single waived process start.
func TestRuffS603SecondWaiverInOneFileFails(t *testing.T) {
	const commonPy = ".config/lefthook/scripts/common_process.py"
	twoWaivers := ruffS603WaiverLine + "y = g()  # noqa: S603, RUF100 2026-12-19\n"
	root := ruffS603RepoWith(t, [][2]string{{commonPy, twoWaivers}})
	waived := ruffS603ScanWaived(t, root)
	if want := []string{commonPy, commonPy}; !slices.Equal(waived, want) {
		t.Fatalf("waived = %q, want %q", waived, want)
	}
	got := ruffS603Findings(waived, []Exception{ruffS603LiveEntry(commonPy)}, ruffS603Today)
	if len(got) != 1 || !strings.HasPrefix(got[0], commonPy+": holds 2 noqa S603 lines, want exactly 1") {
		t.Fatalf("findings = %q, want single-waiver count failure for %s", got, commonPy)
	}
}

// ruffS603GitEntryCase is one row of TestRuffS603HoldsGitEntry; plant puts the .git entry at the
// path it is given (nil leaves none) and want is the answer for the root that holds it.
type ruffS603GitEntryCase struct {
	name  string
	plant ruffS603Plant
	want  bool
}

// Positive: a .git folder (a checkout) and a .git file (a linked worktree or a submodule) each
// count as an entry. Negative: a root without a .git entry holds none, the shape of the copied
// tree in the owner overlay replay. Boundary: the entry is read with Lstat, so a link whose target
// is gone is still an entry; git then fails on it and the scan reports that, never skips it.
func TestRuffS603HoldsGitEntry(t *testing.T) {
	cases := []ruffS603GitEntryCase{
		{".git folder is an entry", ruffS603PlantFolder, true},
		{".git file is an entry", ruffS603PlantBody([]byte("gitdir: /elsewhere/.git/worktrees/x\n")), true},
		{"link whose target is gone is an entry", ruffS603PlantDanglingLink, true},
		{"no .git entry is none", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if tc.plant != nil {
				tc.plant(t, filepath.Join(root, ".git"))
			}
			got, err := ruffS603HoldsGitEntry(root)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("holds a .git entry = %v, want %v", got, tc.want)
			}
		})
	}
}

// Boundary: only the root is asked. A .git entry in the folder above a copy does not make the copy
// a checkout, so an enclosing checkout cannot hide that the copy has none.
func TestRuffS603HoldsGitEntryIgnoresParents(t *testing.T) {
	parent := t.TempDir()
	ruffS603PlantFolder(t, filepath.Join(parent, ".git"))
	root := filepath.Join(parent, "copy")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a folder whose .git entry is looked up needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := ruffS603HoldsGitEntry(root)
	if err != nil {
		t.Fatal(err)
	}
	if got {
		t.Error("a .git entry above the root was read as the root's own")
	}
}

// Negative: a lookup that fails for a reason other than a missing entry is an error, not "no
// entry". The root is a folder without the search bit (mode 0o600, as ruffS603PlantFolder makes
// it), so Lstat of its .git entry is refused; a skip on that answer would pass a checkout the test
// could not read. A host that does not enforce folder modes (root, or ACL protection on Windows)
// skips with its reason, since the refusal cannot be provoked there.
func TestRuffS603HoldsGitEntryLookupFails(t *testing.T) {
	testsupport.SkipIfDirectoryModeUnenforced(t)
	root := filepath.Join(t.TempDir(), "root")
	ruffS603PlantFolder(t, root)
	got, err := ruffS603HoldsGitEntry(root)
	if err == nil {
		t.Fatal("a lookup that was refused returned no error")
	}
	if got {
		t.Error("a lookup that was refused reported an entry")
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Errorf("error = %v, want one wrapping %v", err, fs.ErrPermission)
	}
}

// ruffS603RootAt returns a root builder that plants plant at a fresh path below the test's
// temporary folder; a nil plant leaves the path missing.
func ruffS603RootAt(plant ruffS603Plant) func(t *testing.T) string {
	return func(t *testing.T) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "root")
		if plant != nil {
			plant(t, path)
		}
		return path
	}
}

// ruffS603RootNoRepo is a root that is a folder and no git repository.
func ruffS603RootNoRepo(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

// ruffS603ListCase is one row of TestTrackedRuffS603PathsListingFails; root builds the root the
// scan lists.
type ruffS603ListCase struct {
	name string
	root func(t *testing.T) string
}

// Negative: a root that cannot be listed (missing, a regular file, a folder outside any
// repository) fails the scan with the listing error, no count and no list; a scan that answered
// empty would read as a repository without waivers. The hermetic git environment stops the search
// for a repository above the fixture folder, so a checkout that encloses the temporary folder
// cannot answer for it.
func TestTrackedRuffS603PathsListingFails(t *testing.T) {
	cases := []ruffS603ListCase{
		{"missing root", ruffS603RootAt(nil)},
		{"root that is a regular file", ruffS603RootAt(ruffS603PlantBody([]byte("x = 1\n")))},
		{"folder that is no repository", ruffS603RootNoRepo},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := tc.root(t)
			ctx, err := util.WithCommandEnvironment(t.Context(), testsupport.HermeticGitEnv(t))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(ctx, ruffS603GitTimeout)
			defer cancel()
			count, waived, err := trackedRuffS603Paths(ctx, root)
			if err == nil || !strings.Contains(err.Error(), "list tracked Python files") {
				t.Errorf("error = %v, want the listing error", err)
			}
			if count != 0 || waived != nil {
				t.Errorf("count = %d, waived = %q, want 0 and nil", count, waived)
			}
		})
	}
}
