// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// ruffS603Waiver matches a ruff noqa comment that names S603, alone or among other codes. It
// reads text, not Python tokens, and its limits are known: the words without the hash (a
// document, a string without "#") are no waiver, but a string literal that holds the whole
// comment form still matches and then needs an entry like a real waiver (a finding for a file
// that holds none), and the file-level form `# ruff: noqa: S603` does not match at all, so a
// file waived that way is not seen. launch.py's waiver is the line form, and this repository
// holds no string of the comment form.
var ruffS603Waiver = regexp.MustCompile(`(?m)#[ \t]*noqa[ \t]*:[^#\r\n]*\bS603\b`)

const (
	// maxRuffS603Files bounds the tracked Python files the reader lists and reads (HISS-02).
	maxRuffS603Files = 100000
	// maxRuffS603Bytes bounds one Python file the reader reads; a larger one fails the reader.
	maxRuffS603Bytes = 8 << 20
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

// readRuffS603File returns the body of one tracked file, or an error when it is larger than the
// bound. A tracked file that is gone from the working tree (a staged deletion) holds no waiver.
func readRuffS603File(path string) ([]byte, error) {
	file, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	body, err := io.ReadAll(io.LimitReader(file, maxRuffS603Bytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxRuffS603Bytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, maxRuffS603Bytes)
	}
	return body, nil
}

// trackedRuffS603Paths returns how many tracked Python files root holds and the slash paths among
// them that carry a noqa S603 comment. A listing that fails is an error, never an empty answer.
func trackedRuffS603Paths(ctx context.Context, root string) (int, []string, error) {
	// RunGit is the audited exec entry point: it carries the context deadline and the hardened
	// git environment.
	listing, err := util.RunGit(ctx, root, "ls-files", "-z", "--", "*.py")
	if err != nil {
		return 0, nil, fmt.Errorf("list tracked Python files: %w", err)
	}
	names := strings.Split(strings.TrimRight(listing, "\x00"), "\x00")
	if len(names) > maxRuffS603Files {
		return 0, nil, fmt.Errorf("repository exceeds %d tracked Python files", maxRuffS603Files)
	}
	var waived []string
	for index := 0; index < len(names) && index < maxRuffS603Files; index++ {
		if names[index] == "" {
			continue
		}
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

// TestRuffS603WaiversHaveLiveEntries is the reader of the S603 exception entries: it reads this
// repository's manifest and tracked Python files, and fails on a noqa S603 comment without a live
// entry, on an expired entry and on a stale entry. When it fails after an entry's expires day, the
// waiver needs review: renew the entry with a new answer or remove the noqa comment.
func TestRuffS603WaiversHaveLiveEntries(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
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

// Positive: the comment forms ruff reads (a lone code, among codes, no spaces) match. Negative: a
// string, a document form without the hash, another code and a longer code do not. Boundary: S603
// at the end of the line matches, S6030 does not.
func TestRuffS603WaiverPattern(t *testing.T) {
	cases := []struct {
		line string
		want bool
	}{
		{"x = f()  # noqa: S603", true},
		{"x = f()  # noqa: S603 2026-12-17 answer-id", true},
		{"x = f()  # noqa: E501, S603", true},
		{"x = f()  #noqa:S603", true},
		{"x = f()  # noqa: S607", false},
		{"x = f()  # noqa: S6030", false},
		{"x = f()  # noqa", false},
		{"x = f()  # noqa: E501  # S603 elsewhere", false},
		{`"noqa: S603"`, false},
		// The known limits of reading text: a string holding the comment form matches, and the
		// file-level form does not.
		{`x = "# noqa: S603"`, true},
		{"# ruff: noqa: S603", false},
	}
	for _, tc := range cases {
		if got := ruffS603Waiver.MatchString(tc.line); got != tc.want {
			t.Errorf("%q matches = %v, want %v", tc.line, got, tc.want)
		}
	}
}
