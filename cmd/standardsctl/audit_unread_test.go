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
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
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
	return auditPlantedUnder(t, nil, files, touched...)
}

// auditPlantedUnder is auditPlanted under a manifest whose exceptions list holds exceptions.
func auditPlantedUnder(t *testing.T, exceptions []config.Exception, files map[string]string, touched ...string) (string, error) {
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
	if exceptions != nil {
		opts.effective = &config.EffectivePolicy{Manifest: &config.Manifest{Exceptions: exceptions}}
	}
	return captureStdout(t, func() error { return auditBaselineAndInvariants(context.Background(), opts) })
}

// unreadEntry is a shell-unread entry for path that expires days from today.
func unreadEntry(path string, days int) config.Exception {
	day := config.ExceptionDay(time.Now())
	return config.Exception{Rule: "shell-unread", Path: path, Category: "C", Reason: "the reader does not follow it yet",
		Entered: day.AddDate(0, 0, min(days, 0)-1).Format(time.DateOnly), Expires: day.AddDate(0, 0, days).Format(time.DateOnly)}
}

// requireRefused fails unless err holds every text of wants.
func requireRefused(t *testing.T, out string, err error, wants ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("audit passed:\n%s", out)
	}
	mustContain(t, err.Error(), wants...)
}

// A touched script or run: block that was not read fails the audit behind the ratchet verdict, with its file, line, cause and both
// ways out, and the verdict line does not call its file clean.
func TestAuditBaselineAndInvariants_Negative_TouchedUnreadShellFails(t *testing.T) {
	for _, tc := range []struct{ name, rel, source, named string }{
		{"script", "tools/run.sh", unreadShellScript, "tools/run.sh:4: " + unreadCauseForm},
		{"script without an extension", "tools/run", unreadShellScript, "tools/run:4: " + unreadCauseForm},
		{"open quote", "tools/open.sh", "#!/bin/sh\nset -eu\necho 'x\n", "tools/open.sh:3: single quote still open at the end of the script"},
		{"run block", ".github/workflows/ci.yml", unreadWorkflow("bash", "echo a\n}"), ".github/workflows/ci.yml:9: '}' closes no brace group"},
		{"NUL byte", "tools/nul.sh", "#!/bin/sh\nset -eu\n# \x00\n", "tools/nul.sh:3: holds a NUL byte"},
		{"workflow that does not parse", ".github/workflows/ci.yml", "on: [\n", ".github/workflows/ci.yml: workflow the parser refuses (parse"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := auditPlanted(t, map[string]string{tc.rel: tc.source}, tc.rel)
			requireRefused(t, out, err, "[FAIL] Unread shell: touched "+tc.named, "rewrite the construct",
				"  - rule: shell-unread\n    path: \""+tc.rel+"\"")
			mustContain(t, out, "(0 touched files clean, 1 not read)", "[PASS] ")
		})
	}
}

// A live entry keeps the audit passing, and the unit is printed with the entry's reason and expiry.
func TestAuditBaselineAndInvariants_Positive_ExceptedUnreadShellPasses(t *testing.T) {
	for name, days := range map[string]int{"ahead": 5, "expires today": 0} {
		t.Run(name, func(t *testing.T) {
			entry := unreadEntry("tools/run.sh", days)
			out, err := auditPlantedUnder(t, []config.Exception{entry}, map[string]string{"tools/run.sh": unreadShellScript},
				"tools/run.sh")
			if err != nil {
				t.Fatalf("audit: %v\n%s", err, out)
			}
			mustContain(t, out, "[UNSCANNED] touched tools/run.sh:4: "+unreadCauseForm,
				"Excused until "+entry.Expires+": "+entry.Reason, "(0 touched files clean, 1 not read)")
		})
	}
}

// An expired entry excuses nothing, and the failure says that it expired.
func TestAuditBaselineAndInvariants_Negative_ExpiredUnreadExceptionFails(t *testing.T) {
	entry := unreadEntry("tools/run.sh", -1)
	out, err := auditPlantedUnder(t, []config.Exception{entry}, map[string]string{"tools/run.sh": unreadShellScript}, "tools/run.sh")
	requireRefused(t, out, err, "[FAIL] Unread shell: touched tools/run.sh:4: ",
		"(rule shell-unread, tools/run.sh) expired on "+entry.Expires)
}

// An entry whose file holds no unread unit fails, changed or not, as the stale entries of the other gates do.
func TestAuditBaselineAndInvariants_Negative_StaleUnreadExceptionFails(t *testing.T) {
	files := map[string]string{"tools/run.sh": "#!/bin/sh\nset -eu\n:\n"}
	out, err := auditPlantedUnder(t, []config.Exception{unreadEntry("tools/run.sh", 5)}, files, "tools/other.sh")
	requireRefused(t, out, err, "[FAIL] Unread shell: the exceptions entry (rule shell-unread, tools/run.sh) excuses nothing")
}

// The entry a failure shows is a valid one, and the audit passes under it.
func TestAuditBaselineAndInvariants_Positive_ShownExceptionEntryHolds(t *testing.T) {
	files := map[string]string{"tools/run.sh": unreadShellScript}
	out, err := auditPlanted(t, files, "tools/run.sh")
	if err == nil {
		t.Fatalf("audit passed:\n%s", out)
	}
	_, shown, found := strings.Cut(err.Error(), "for example:\n")
	var entries []config.Exception
	if !found || yaml.Unmarshal([]byte(shown), &entries) != nil || len(entries) != 1 {
		t.Fatalf("no entry to copy in:\n%v", err)
	}
	if err := config.ValidateExceptions(entries, time.Now()); err != nil {
		t.Fatalf("shown entry refused: %v", err)
	}
	if out, err := auditPlantedUnder(t, entries, files, "tools/run.sh"); err != nil {
		t.Fatalf("audit under the shown entry: %v\n%s", err, out)
	}
}

// At most twenty units are named and the rest are counted.
func TestAuditBaselineAndInvariants_Boundary_TwentyUnreadUnitsNamed(t *testing.T) {
	files, touched := map[string]string{}, []string{}
	for i := range 21 {
		rel := fmt.Sprintf("s%02d.sh", i)
		files[rel], touched = unreadShellScript, append(touched, rel)
	}
	out, err := auditPlanted(t, files, touched[:20]...)
	requireRefused(t, out, err, "[FAIL] Unread shell: touched s19.sh:4: ")
	if got := err.Error(); strings.Count(got, "Unread shell: touched ") != 20 || strings.Contains(got, "more touched") {
		t.Errorf("at the bound:\n%s", got)
	}
	out, err = auditPlanted(t, files, touched...)
	requireRefused(t, out, err, "[FAIL] Unread shell: 1 more touched unit(s) not read without a live exception.")
	mustContain(t, out, "(0 touched files clean, 21 not read)")
	if got := err.Error(); strings.Count(got, "Unread shell: touched ") != 20 || strings.Contains(got, "s20.sh") {
		t.Errorf("past the bound:\n%s", got)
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

// A rejection by the ratchet carries the unread units too, so they are not lost behind the findings.
func TestAuditBaselineAndInvariants_Negative_RejectionStillNamesUnread(t *testing.T) {
	files := map[string]string{"tools/run.sh": unreadShellScript, "tools/bad.sh": "#!/bin/sh\nset -eu\neval \"$1\"\n"}
	out, err := auditPlanted(t, files, "tools/run.sh", "tools/bad.sh")
	requireRefused(t, out, err, "[FAIL] ", "tools/bad.sh", "[FAIL] Unread shell: touched tools/run.sh:4: ")
}

// A new script Git does not track yet is a change: it fails before it is added. An ignored one is not scanned, and a --touched list
// is taken as it is.
func TestAuditBaselineAndInvariants_Boundary_NewUnreadScriptFails(t *testing.T) {
	dir := initAuditE2ERepo(t)
	writeAndCommitAuditTestFile(t, dir, ".gitignore", "scratch.sh\n", "init")
	path := filepath.Join(dir, ".standards-baseline.json")
	if err := baseline.SaveBaseline(path, &baseline.Baseline{Version: 1, Infractions: []baseline.Infraction{}}); err != nil {
		t.Fatal(err)
	}
	audit := func(touched ...string) (string, error) {
		opts := &auditOptions{rootDir: dir, baselinePath: path, touched: touched}
		return captureStdout(t, func() error { return auditBaselineAndInvariants(context.Background(), opts) })
	}
	writeFixtureFile(t, dir, "scratch.sh", unreadShellScript)
	if out, err := audit(); err != nil {
		t.Fatalf("an ignored script: %v\n%s", err, out)
	}
	writeFixtureFile(t, dir, "tools/neu ü.sh", unreadShellScript)
	out, err := audit()
	requireRefused(t, out, err, "[FAIL] Unread shell: touched tools/neu ü.sh:4: ")
	mustContain(t, out, "(0 touched files clean, 1 not read)")
	if out, err := audit("other.sh"); err != nil {
		t.Fatalf("a list given with --touched: %v\n%s", err, out)
	}
}

// A new script staged between the list of changed files and the next read of the index is named by neither: the audit fails it,
// with a base and without one.
func TestAuditBaselineAndInvariants_Negative_UnreadScriptStagedDuringRead(t *testing.T) {
	for _, base := range []string{"", "HEAD"} {
		t.Run("base="+base, func(t *testing.T) {
			dir := initAuditE2ERepo(t)
			writeAndCommitAuditTestFile(t, dir, "seed", "x\n", "init")
			path := filepath.Join(dir, ".standards-baseline.json")
			if err := baseline.SaveBaseline(path, &baseline.Baseline{Version: 1, Infractions: []baseline.Infraction{}}); err != nil {
				t.Fatal(err)
			}
			writeFixtureFile(t, dir, "tools/run.sh", unreadShellScript)
			testsupport.StageAfterDiff(t, dir, "tools/run.sh")
			opts := &auditOptions{rootDir: dir, baselinePath: path, baseRef: base}
			out, err := captureStdout(t, func() error { return auditBaselineAndInvariants(context.Background(), opts) })
			requireRefused(t, out, err, "[FAIL] Unread shell: touched tools/run.sh:4: ")
			if left, err := util.GitUntrackedPaths(t.Context(), dir, []string{"tools/run.sh"}); err != nil || len(left) != 0 {
				t.Errorf("the script was not staged during the audit: %q %v", left, err)
			}
		})
	}
}

// A change set Git lists past its bound is refused, not cut: an unread script sorted behind the first names passed audit --base.
// The names are in the index alone, so no test writes them to disk.
func TestAuditBaselineAndInvariants_Boundary_ChangeSetPastBoundRefused(t *testing.T) {
	dir := initAuditE2ERepo(t)
	writeAndCommitAuditTestFile(t, dir, "seed", "x\n", "init")
	blob, err := util.RunGit(t.Context(), dir, "rev-parse", "HEAD:seed")
	if err != nil {
		t.Fatal(err)
	}
	var records strings.Builder
	names := make([]string, util.MaxChangedFiles)
	for i := range names {
		names[i] = fmt.Sprintf("aa-bulk/%05d", i)
		fmt.Fprintf(&records, "100644 %s\t%s\n", strings.TrimSpace(blob), names[i])
	}
	ctx, err := util.WithCommandStdin(t.Context(), []byte(records.String()))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := util.RunGit(ctx, dir, "update-index", "--index-info"); err != nil {
		t.Fatalf("git update-index: %v\n%s", err, out)
	}
	writeAndCommitAuditTestFile(t, dir, "zz.sh", unreadShellScript, "bulk and a script")
	path := filepath.Join(dir, ".standards-baseline.json")
	if err := baseline.SaveBaseline(path, &baseline.Baseline{Version: 1, Infractions: []baseline.Infraction{}}); err != nil {
		t.Fatal(err)
	}
	opts := &auditOptions{rootDir: dir, baselinePath: path, baseRef: "HEAD~1"}
	out, err := captureStdout(t, func() error { return auditBaselineAndInvariants(context.Background(), opts) })
	requireRefused(t, out, err,
		fmt.Sprintf("holds %d files, more than the bound of %d", util.MaxChangedFiles+1, util.MaxChangedFiles))
}

// touchedList is a --touched argument of count names with last as the last one.
func touchedList(count int, last string) string {
	names := make([]string, count)
	for i := range names {
		names[i] = fmt.Sprintf("x%05d", i)
	}
	names[count-1] = last
	return "--touched=" + strings.Join(names, ",")
}

// The command reads a --touched list whole up to the bound of a change set and refuses a longer one: cut at 1024 names, as it was,
// it passed an unread script named behind them.
func TestAudit_Boundary_TouchedListReadWholeOrRefused(t *testing.T) {
	f := newAuditFixture(t)
	writeFixtureFile(t, f.dir, "zz.sh", unreadShellScript)
	for _, count := range []int{1025, util.MaxChangedFiles} {
		t.Run(fmt.Sprintf("%d names", count), func(t *testing.T) {
			out, err := f.audit(t, touchedList(count, "zz.sh"))
			mustErrContain(t, err, "[FAIL] Unread shell: touched zz.sh:4: ")
			mustContain(t, out, fmt.Sprintf("(%d touched files clean, 1 not read)", count-1))
		})
	}
	t.Run("past the bound", func(t *testing.T) {
		_, err := f.audit(t, touchedList(util.MaxChangedFiles+1, "zz.sh"))
		mustErrContain(t, err, fmt.Sprintf("[FAIL] --touched: the list holds %d names, more than the bound of %d",
			util.MaxChangedFiles+1, util.MaxChangedFiles))
	})
}

// The other list flags refuse a list past the bound as well, instead of acting on a part of it.
func TestListFlags_Negative_PastBoundRefused(t *testing.T) {
	long := strings.Repeat("a,", util.MaxCSVFields) + "a"
	manifest := filepath.Join(t.TempDir(), ".standards.yaml")
	for flagName, err := range map[string]error{
		"--facets: the list holds": runInit([]string{"--facets=" + long, "--output=" + manifest}),
		"--flavor: the list holds": runFlavors([]string{"plan", "--flavor=" + long, "--dir=" + t.TempDir()}),
	} {
		mustErrContain(t, err, flagName)
	}
	if util.FileExists(manifest) {
		t.Error("init wrote a manifest from a list it refused")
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
	requireRefused(t, out, err, "[FAIL] Unread shell: touched tools/läuft.sh:4: ", "[FAIL] Unread shell: touched tools/über uns.sh:4: ")
	mustContain(t, out, "(0 touched files clean, 2 not read)")
}
