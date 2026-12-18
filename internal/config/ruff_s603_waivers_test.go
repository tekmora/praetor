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
// treats them as text.
const ruffS603Space = `\t\x0b\x0c\x{85}\p{Z}`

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
// holds none), and the file-level form `# ruff: noqa: S603` does not match at all, so a file waived
// that way is not seen. launch.py's waiver is the line form, and this repository holds no string of
// the comment form.
var ruffS603Waiver = regexp.MustCompile(strings.NewReplacer("{space}", ruffS603Space).Replace(
	`#[{space}]*(?i:noqa)(?:[{space}]*:[^#\r\n]*\bS603\b|[{space}]*(?:[\r\n#]|\z)|[{space}]+[^:\r\n{space}])`))

const (
	// maxRuffS603Files bounds the tracked Python files the reader lists and reads (HISS-02).
	maxRuffS603Files = 100000
	// maxRuffS603Bytes bounds one Python file the reader reads; a larger one fails the reader.
	maxRuffS603Bytes = 8 << 20
	// maxRuffS603ListBytes bounds the git listing at the most RunGitBytes allows, 16 MiB: about 160
	// bytes of name for each of maxRuffS603Files files. A longer listing fails the scan, and no
	// part of it is read as the whole.
	maxRuffS603ListBytes = 16 << 20
	// ruffS603GitTimeout bounds the one git listing.
	ruffS603GitTimeout = time.Minute
)

// ruffS603Findings is the reader of the S603 exception entries (ExceptionRuleRuffS603): waived
// lists the tracked Python files holding a noqa S603 comment, entries the manifest's S603 entries.
// Each waived file needs a live entry for its path (it holds through its expires day). An expired
// entry and a missing one both fail the file, and an entry that names no waived file is stale and
// fails too, so the list and the comments cannot drift apart (AGENTS.md rule 14).
func ruffS603Findings(waived []string, entries []Exception, today time.Time) []string {
	used := make([]bool, len(entries))
	var findings []string
	for index := 0; index < len(waived) && index < maxRuffS603Files; index++ {
		live, expired := ExceptionFor(entries, waived[index], today, used)
		switch {
		case live != nil:
		case expired != nil:
			findings = append(findings, fmt.Sprintf("%s: the S603 exception expired %s; renew it or remove the noqa line", waived[index], expired.Expires))
		default:
			findings = append(findings, fmt.Sprintf("%s: noqa S603 line without an S603 exception entry in %s", waived[index], ManifestFileName))
		}
	}
	for index := 0; index < len(entries) && index < MaxExceptions; index++ {
		if !used[index] {
			findings = append(findings, fmt.Sprintf("%s: stale S603 exception, no tracked Python file holds a noqa S603 line for it", entries[index].Target()))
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

// trackedRuffS603Paths returns how many tracked Python files root holds and the slash paths among
// them that carry a noqa S603 comment. A listing that fails is an error, never an empty answer.
func trackedRuffS603Paths(ctx context.Context, root string) (int, []string, error) {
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
		if ruffS603Waiver.Match(body) {
			waived = append(waived, util.NormalizeSlashes(names[index]))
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
	scanned, waived, err := trackedRuffS603Paths(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if scanned == 0 {
		t.Fatal("the reader found no tracked Python file; a scan that reads nothing proves nothing")
	}
	entries, err := LoadExceptionsFor(ctx, root, ExceptionRuleRuffS603)
	if err != nil {
		t.Fatal(err)
	}
	for _, finding := range ruffS603Findings(waived, entries, time.Now()) {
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

// Positive: every comment form ruff 0.17 reads as a waiver of S603 matches (checked with a probe of
// ruff 0.17.6 on a call it flags): a lone code, among codes with commas or spaces, no spaces, a
// space before the colon, "noqa" in any case, and the bare form, alone, with words after it and after
// another comment. Negative: a string, a document form without the hash, another code, a longer
// code, and the forms ruff refuses as invalid and then ignores (an empty list, a lower-case code,
// a separator other than the colon) do not. Boundary: S603 at the end of the line matches, S6030
// does not; the bare form at the end of a CRLF line and of the text matches, "noqa" glued to
// letters does not.
// ruffS603WaiverRows are the lines TestRuffS603WaiverPattern reads: want is whether the pattern
// matches, which is whether ruff 0.17.6 suppresses S603 on the line, except for the rows marked
// as the safe side or as a known limit. Each white space and comment form was probed with
// `uvx ruff@0.17.6 check --isolated --select S603` on `args = input()` and `subprocess.run(args)`
// with the row as the comment.
var ruffS603WaiverRows = []struct {
	line string
	want bool
}{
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
	// The known limits of reading text: a string holding the comment form matches, and the
	// file-level form does not.
	{`x = "# noqa: S603"`, true},
	{"# ruff: noqa: S603", false},
}

func TestRuffS603WaiverPattern(t *testing.T) {
	for _, tc := range ruffS603WaiverRows {
		if got := ruffS603Waiver.MatchString(tc.line); got != tc.want {
			t.Errorf("%q matches = %v, want %v", tc.line, got, tc.want)
		}
	}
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
// folders of a path are made. Every file is regular, on disk and in the index.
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
		add = append(add, files[index][0])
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
		{"noqa for another code is not listed", ruffS603PlantBody([]byte("x = f()  # noqa: E501\n")), nil, ruffS603ScanFiles, only},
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
