// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"context"
	"regexp"
	"strings"
	"testing"
)

// semgrepSubprocessWaiver matches, once per line, a comment that holds the word Semgrep reads as
// a suppression ("nosem", in any case), from the first "#" before it to the end of the line.
// Semgrep has many spellings: it silences every rule, the subprocess audit rule
// (ExceptionRuleSemgrepSubprocessAudit) with it, when it can read no rule id after the word, as
// with a bare colon, two spaces after the colon, a leading comma or a longer word. So the reader
// is an allow-list: each such comment counts as a suppression of the audit rule, except the one
// form sparesSemgrepComment accepts. A comment ends at the line feed for Semgrep and at a lone
// carriage return for Python, so a file with one is refused (refuseLoneCR). Like the S603 reader
// it reads comment text only: Semgrep also reads the word inside a string or a docstring, which
// scripts/test_emitted_hook_lint.py refuses in the checkpoint scripts and nothing refuses in
// other files (docs/guides/git-hooks.md says so).
var semgrepSubprocessWaiver = regexp.MustCompile(`#[^\r\n]*?(?i:nosem)[^\r\n]*`)

// semgrepOtherRuleForm is a suppression naming one rule: "# nosemgrep: <rule id>", one space
// after the colon, alone or followed by " - " and a reason without a comma (Semgrep reads the word
// after a comma as a further id) and without a further "#". Another comment may stand before it.
var semgrepOtherRuleForm = regexp.MustCompile(`^(?:[^\r\n]*[ \t])?# nosemgrep: [A-Za-z0-9_.-]+(?: - [^,#]*)?$`)

// sparesSemgrepComment reports that comment suppresses another rule only: it has that form, holds
// the word once, and nowhere the last segment of the audit rule's id, by which Semgrep matches it.
func sparesSemgrepComment(comment []byte) bool {
	lower := strings.ToLower(string(comment))
	full := ExceptionRuleSemgrepSubprocessAudit
	return semgrepOtherRuleForm.Match(comment) && strings.Count(lower, "nosem") == 1 &&
		!strings.Contains(lower, full[strings.LastIndex(full, ".")+1:])
}

// semgrepSubprocessLineWaiver is the Semgrep suppression of the subprocess audit rule.
var semgrepSubprocessLineWaiver = lineWaiver{
	rule: ExceptionRuleSemgrepSubprocessAudit, pattern: semgrepSubprocessWaiver, spared: sparesSemgrepComment,
	comment: "nosemgrep", article: "a", entry: "Semgrep subprocess audit", directive: "nosemgrep",

	refuseLoneCR: true,
}

// semgrepWaiverLine is one Python line that carries the named suppression.
const semgrepWaiverLine = "x = f()  # nosemgrep: " + ExceptionRuleSemgrepSubprocessAudit + " - reason\n"

// TestSemgrepSubprocessWaiversHaveLiveEntries is the reader of the entries: it fails on a tracked
// Python suppression of the rule without a live entry, on an expired entry and on a stale one.
func TestSemgrepSubprocessWaiversHaveLiveEntries(t *testing.T) {
	checkWaiversHaveLiveEntries(t, semgrepSubprocessLineWaiver)
}

// semgrepCommentRow is one comment on a Python line. silences is what semgrep 1.183.0 and 1.189.0
// answered for the registry rule on a call carrying it (asked once, both alike); counted is
// whether the reader asks for an exceptions entry.
type semgrepCommentRow struct {
	comment  string
	silences bool
	counted  bool
}

// semgrepCommentRows covers each spelling asked. A comment that silences the rule must count. One
// that does not may count all the same: the reader spares a well-formed suppression of another
// rule and nothing else that holds the word.
func semgrepCommentRows() []semgrepCommentRow {
	full := ExceptionRuleSemgrepSubprocessAudit
	short := full[strings.LastIndex(full, ".")+1:]
	named := "# nosemgrep: " + full + " - why"
	return []semgrepCommentRow{
		{named, true, true},
		{"# noqa: S603 2026-12-19  " + named, true, true},
		{"# nosemgrep:", true, true},
		{"# nosemgrep:  some.other.rule", true, true},
		{"# nosemgrep: , some.other.rule", true, true},
		{"# nosemgrep :some.other.rule", true, true},
		{"# nosemgrep=" + full, true, true},
		{"# nosemgrep:  " + full, true, true},
		{"# nosemgrep: " + short + "." + short, true, true},
		{"# nosemgrep: some.other.rule - x, " + short, true, true},
		{"# NOSEM: " + full, true, true},
		{"# nosemantics", true, true},
		{"# nosemgrepped", true, true},
		{"# why nosemgrep is not wanted here", true, true},
		{"# nosemgrep  " + named, true, true},
		{"# nosemgrep:  " + named, true, true},
		{"# nosemantics  " + named, true, true},
		{named + ", some.other.rule", true, true},
		{named + "\x0c, some.other.rule", true, true},
		{"# nosemgrep: " + full + " - why, no shell", true, true},
		{"# nosemgrep: some.other.rule  " + named, false, true},
		{"# nosemgrep:\tsome.other.rule", false, true},
		{"#\tnosemgrep", false, true},
		{"#\u00a0nosemgrep", false, true},
		{"#nosemgrep:" + full, false, true},
		{"# nosemgrep=some.other.rule", false, true},
		{"# nosemgrep: - why", false, true},
		{"# nosemgrep: # why", false, true},
		{"# nosemgrep: some.other.rule  # nosemgrep", false, true},
		{"# nosemgrep  # nosemgrep: some.other.rule", false, true},
		{"# nosemgrep: some.other.rule - see " + short, false, true},
		{"# nosemgrep: some.other.rule - why, audit", false, true},
		{"# nosemgrep: " + strings.ToUpper(short), false, true},
		{"# nosemgrep: some.other.rule", false, false},
		{"# nosemgrep: some.other.rule - plain reason", false, false},
		{"# noqa: E501  # nosemgrep: some.other.rule - plain reason", false, false},
		{"# nosemgrep: python.lang.security.audit", false, false},
		{"# nosemgrep: use-audit", false, false},
		{"# nosemgrep: audit", false, false},
		{"# noqa: S603", false, false},
		{`"nosemgrep:" in source, "unused nosemgrep suppression"`, false, false},
	}
}

// Positive: every spelling that silences the rule counts. Negative: a well-formed suppression of
// another rule, another comment and the word outside a comment do not. Boundary: a line ending in
// CRLF reads as one ending in LF.
func TestSemgrepSubprocessWaiverPattern(t *testing.T) {
	for _, tc := range semgrepCommentRows() {
		if tc.silences && !tc.counted {
			t.Fatalf("row %q silences the rule and is recorded as uncounted", tc.comment)
		}
		for _, end := range []string{"\n", "\r\n"} {
			waived, err := appendFileWaivers(semgrepSubprocessLineWaiver, nil, "x.py", []byte("x = f()  "+tc.comment+end))
			if err != nil {
				t.Fatal(err)
			}
			if got := len(waived) == 1; got != tc.counted || len(waived) > 1 {
				t.Errorf("%q (end %q) counted %d times, want counted = %v", tc.comment, end, len(waived), tc.counted)
			}
		}
	}
}

// Positive: one suppression with a live entry passes. Negative: without an entry, after its
// expiry, and for a file that lost its comment (stale) the reader fails. Boundary: a second
// suppression in the same file fails beside the live entry.
func TestSemgrepSubprocessWaiverNeedsEntry(t *testing.T) {
	const path = "tools/hook.py"
	live := ruffS603LiveEntry(path)
	live.Rule = ExceptionRuleSemgrepSubprocessAudit
	expired := live
	expired.Expires = "2000-01-01"
	cases := []struct {
		name    string
		body    string
		entries []Exception
		want    string
	}{
		{"live entry passes", semgrepWaiverLine, []Exception{live}, ""},
		{"another rule's suppression beside it passes",
			semgrepWaiverLine + "y = g()  # nosemgrep: some.other.rule - reason\n", []Exception{live}, ""},
		{"missing entry fails", semgrepWaiverLine, nil,
			path + ": nosemgrep line without a Semgrep subprocess audit exception entry"},
		{"expired entry fails", semgrepWaiverLine, []Exception{expired},
			path + ": the Semgrep subprocess audit exception expired 2000-01-01"},
		{"stale entry fails", "x = f()\n", []Exception{live},
			path + ": stale Semgrep subprocess audit exception"},
		{"second line fails", semgrepWaiverLine + "y = g()  # nosemgrep\n", []Exception{live},
			path + ": holds 2 nosemgrep lines, want exactly 1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := ruffS603RepoWith(t, [][2]string{{path, tc.body}})
			ctx, cancel := context.WithTimeout(t.Context(), ruffS603GitTimeout)
			defer cancel()
			_, waived, err := trackedWaiverPaths(ctx, root, semgrepSubprocessLineWaiver)
			if err != nil {
				t.Fatal(err)
			}
			got := waiverFindings(semgrepSubprocessLineWaiver, waived, tc.entries, ruffS603Today)
			if tc.want == "" && len(got) != 0 {
				t.Errorf("findings = %q, want none", got)
			}
			if tc.want != "" && (len(got) != 1 || !strings.HasPrefix(got[0], tc.want)) {
				t.Errorf("findings = %q, want one starting %q", got, tc.want)
			}
		})
	}
}

// Negative: a carriage return without a line feed is an error wherever it stands, also behind a
// spared suppression of another rule, where Semgrep reads on to this rule's id. Boundary: lines
// that end in CRLF are read, and a lone carriage return beside them is still refused.
func TestSemgrepSubprocessWaiverRefusesLoneCarriageReturn(t *testing.T) {
	short := ExceptionRuleSemgrepSubprocessAudit[strings.LastIndex(ExceptionRuleSemgrepSubprocessAudit, ".")+1:]
	other := "x = f()  # nosemgrep: some.other.rule"
	for _, body := range []string{
		other + "\r# , " + short + "\n", other + " - reason\r# , " + short + "\n", "x = 1\r", "x = 1\r\r\n", "x = 1\r\ny = 2\rz = 3\r\n",
	} {
		if _, err := appendFileWaivers(semgrepSubprocessLineWaiver, nil, "x.py", []byte(body)); err == nil || !strings.Contains(err.Error(), "x.py holds a carriage return without a line feed") {
			t.Errorf("%q: error = %v, want the refusal of a lone carriage return", body, err)
		}
	}
	if waived, err := appendFileWaivers(semgrepSubprocessLineWaiver, nil, "x.py", []byte(other+"\r\ny = 2\r\n")); err != nil || len(waived) != 0 {
		t.Errorf("CRLF lines: waived = %q, error = %v, want none", waived, err)
	}
}

// Negative: the S603 reader and this one each count their own comment only, so a line waiving one
// rule never asks for, or uses up, the other rule's entry.
func TestSemgrepSubprocessWaiverIsNotTheS603Waiver(t *testing.T) {
	if semgrepSubprocessWaiver.MatchString(strings.TrimSpace(ruffS603WaiverLine)) {
		t.Error("the Semgrep pattern counts a ruff noqa comment")
	}
	if ruffS603Waiver.MatchString(strings.TrimSpace(semgrepWaiverLine)) {
		t.Error("the S603 pattern counts a Semgrep suppression")
	}
}
