// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/hiss"
)

// unreadShellScript holds an eval behind a delimiter the shell reader refuses, so no rule runs over it.
const unreadShellScript = "#!/bin/sh\nset -eu\neval \"$1\"\ncat <<EOF<(x)\nEOF<(x)\n"

// unreadCauseForm is the cause the reader gives for that delimiter.
const unreadCauseForm = "here-document form, or nesting deeper than 32, that the shell reader does not follow"

// unreadWorkflow is a workflow whose one run: block holds run, started by shell.
func unreadWorkflow(shell, run string) string {
	return "on: push\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - shell: " + shell + "\n        run: |\n          " +
		strings.ReplaceAll(run, "\n", "\n          ") + "\n"
}

// auditPlanted runs the invariant audit over the planted files with an empty baseline and returns what it printed.
func auditPlanted(t *testing.T, files map[string]string, touched ...string) (string, error) {
	t.Helper()
	root := t.TempDir()
	for rel, source := range files {
		writeFixtureFile(t, root, rel, source)
	}
	path := filepath.Join(root, ".standards-baseline.json")
	if err := baseline.SaveBaseline(path, &baseline.Baseline{Version: 1, Infractions: []baseline.Infraction{}}); err != nil {
		t.Fatal(err)
	}
	opts := &auditOptions{rootDir: root, baselinePath: path, touched: touched}
	return captureStdout(t, func() error { return auditBaselineAndInvariants(context.Background(), opts) })
}

// A touched script or run: block that was not read is named with its line and cause, the verdict line does not call its file
// clean, and the audit passes as before.
func TestAuditBaselineAndInvariants_Positive_TouchedUnreadShellNamed(t *testing.T) {
	for _, tc := range []struct{ name, rel, source, named string }{
		{"script", "tools/run.sh", unreadShellScript, "tools/run.sh:4: " + unreadCauseForm},
		{"script without an extension", "tools/run", unreadShellScript, "tools/run:4: " + unreadCauseForm},
		{"open quote", "tools/open.sh", "#!/bin/sh\nset -eu\necho 'x\n", "tools/open.sh:3: single quote still open at the end of the script"},
		{"run block", ".github/workflows/ci.yml", unreadWorkflow("bash", "echo a\n}"), ".github/workflows/ci.yml:9: '}' closes no brace group"},
		{"NUL byte", "tools/nul.sh", "#!/bin/sh\nset -eu\n# \x00\n", "tools/nul.sh:3: holds a NUL byte"},
		{"workflow that does not parse", ".github/workflows/ci.yml", "on: [\n", ".github/workflows/ci.yml: " + "workflow that cannot be parsed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := auditPlanted(t, map[string]string{tc.rel: tc.source}, tc.rel)
			if err != nil {
				t.Fatalf("audit: %v\n%s", err, out)
			}
			mustContain(t, out, "[UNSCANNED] touched "+tc.named, "(0 touched files clean, 1 not read)")
		})
	}
}

// An unread unit outside the change set, a readable touched one and a touched unit of a language no shell rule reads are not named.
func TestAuditBaselineAndInvariants_Negative_UnreadNotNamed(t *testing.T) {
	for _, tc := range []struct{ name, rel, source, touched string }{
		{"untouched", "tools/run.sh", unreadShellScript, "tools/other.sh"},
		{"readable", "tools/run.sh", "#!/bin/sh\nset -eu\ncat <<EOF>\\out\nEOF\n", "tools/run.sh"},
		{"shell no rule reads", "tools/run.sh", "#!/usr/bin/env zsh\necho 'x\n", "tools/run.sh"},
		{"run block of a shell no rule reads", ".github/workflows/ci.yml", unreadWorkflow("pwsh", "Write-Output 'x"), ".github/workflows/ci.yml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := auditPlanted(t, map[string]string{tc.rel: tc.source}, tc.touched)
			if err != nil {
				t.Fatalf("audit: %v\n%s", err, out)
			}
			if strings.Contains(out, "[UNSCANNED] touched") || strings.Contains(out, "not read)") {
				t.Errorf("named a unit:\n%s", out)
			}
			mustContain(t, out, "(1 touched files clean)")
		})
	}
}

// A rejection by the ratchet names the unread units too, so they are not lost behind the findings.
func TestAuditBaselineAndInvariants_Negative_RejectionStillNamesUnread(t *testing.T) {
	files := map[string]string{"tools/run.sh": unreadShellScript, "tools/bad.sh": "#!/bin/sh\nset -eu\neval \"$1\"\n"}
	out, err := auditPlanted(t, files, "tools/run.sh", "tools/bad.sh")
	if err == nil {
		t.Fatalf("a touched file with a finding passed:\n%s", out)
	}
	mustContain(t, out, "[UNSCANNED] touched tools/run.sh:4: ")
}

// reportedUnread returns what reportUnreadTouched prints for units against the change set, and the count it returns.
func reportedUnread(t *testing.T, units []hiss.UnreadUnit, changed []string) (string, int) {
	t.Helper()
	files := 0
	out, err := captureStdout(t, func() error {
		files = reportUnreadTouched(units, changed)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out, files
}

// At most maxNamedUnread units are named and the rest are counted.
func TestReportUnreadTouched_Boundary_NamedUnitsBounded(t *testing.T) {
	var unread []hiss.UnreadUnit
	var touched []string
	for i := 0; i <= maxNamedUnread; i++ {
		path := fmt.Sprintf("s%02d.sh", i)
		unread = append(unread, hiss.UnreadUnit{Path: path, Cause: "x"})
		touched = append(touched, path)
	}
	out, files := reportedUnread(t, unread[:maxNamedUnread], touched)
	if files != maxNamedUnread || strings.Count(out, "[UNSCANNED] touched") != maxNamedUnread || strings.Contains(out, "more") {
		t.Errorf("at the bound: %d files\n%s", files, out)
	}
	out, files = reportedUnread(t, unread, touched)
	if files != maxNamedUnread+1 || strings.Count(out, "[UNSCANNED] touched") != maxNamedUnread || strings.Contains(out, touched[maxNamedUnread]) {
		t.Errorf("past the bound: %d files\n%s", files, out)
	}
	mustContain(t, out, "[UNSCANNED] 1 more touched unit(s) not read.")
}

// A file with several units is one file of the verdict line, and no change set names and counts nothing.
func TestReportUnreadTouched_Boundary_FilesCountedOnce(t *testing.T) {
	blocks := []hiss.UnreadUnit{{Path: "w.yml", Line: 3, Cause: "x"}, {Path: "w.yml", Line: 9, Cause: "y"}}
	out, files := reportedUnread(t, blocks, []string{"w.yml", "other.sh"})
	if files != 1 || touchedSummary(2, files) != "1 touched files clean, 1 not read" {
		t.Errorf("two blocks of one file: %d files", files)
	}
	mustContain(t, out, "touched w.yml:3: x;", "touched w.yml:9: y;")
	if out, files = reportedUnread(t, blocks, nil); files != 0 || out != "" {
		t.Errorf("no change set: %d files\n%s", files, out)
	}
}

// The change set comes from git NUL-separated: a name a line listing would quote is still the file on disk, so the touched rules and
// the unread lines see it, from the working tree and from the commits since --base.
func TestAuditBaselineAndInvariants_Boundary_GitQuotedNameNamed(t *testing.T) {
	dir := initAuditE2ERepo(t)
	writeAndCommitAuditTestFile(t, dir, "README.md", "x\n", "init")
	writeAndCommitAuditTestFile(t, dir, "tools/läuft.sh", unreadShellScript, "add a script")
	writeFixtureFile(t, dir, "tools/über uns.sh", unreadShellScript)
	runGitForAuditTest(t, dir, "add", "tools/über uns.sh")
	path := filepath.Join(dir, ".standards-baseline.json")
	if err := baseline.SaveBaseline(path, &baseline.Baseline{Version: 1, Infractions: []baseline.Infraction{}}); err != nil {
		t.Fatal(err)
	}
	opts := &auditOptions{rootDir: dir, baselinePath: path, baseRef: "HEAD~1"}
	out, err := captureStdout(t, func() error { return auditBaselineAndInvariants(context.Background(), opts) })
	if err != nil {
		t.Fatalf("audit: %v\n%s", err, out)
	}
	mustContain(t, out, "[UNSCANNED] touched tools/läuft.sh:4: ", "[UNSCANNED] touched tools/über uns.sh:4: ",
		"(0 touched files clean, 2 not read)")
}
