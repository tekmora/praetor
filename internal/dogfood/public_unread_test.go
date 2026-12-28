// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package dogfood

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// A changed script no rule ran over fails a public verification, live and replayed from its evidence; an unchanged one does not.
func TestPublicCheckoutRefusesChangedUnreadShell(t *testing.T) {
	report, anchor := adoptedPolicyFixture(t, 35, 35)
	dir := report.Results[0].Checkout
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(filepath.Join(dir, "tools"), 0o700); err != nil {
		t.Fatal(err)
	}
	publicWrite(t, filepath.Join(dir, "tools", "run.sh"), "#!/bin/sh\nset -eu\ncat <<EOF<(x)\nEOF<(x)\n", 0o600)

	check, err := verifyPublicCheckout(t.Context(), dir, anchor, nil)
	if err != nil {
		t.Fatalf("an unchanged script: %v", err)
	}
	if err := validateRepairVerification(check, anchor, check.PolicySHA256, nil); err != nil {
		t.Fatalf("replay without the change: %v", err)
	}
	changed := []string{"tools/run.sh"}
	if err := validateRepairVerification(check, anchor, check.PolicySHA256, changed); err == nil ||
		!strings.Contains(err.Error(), "Unread shell: touched tools/run.sh:3: ") {
		t.Errorf("replayed evidence: %v", err)
	}
	check, err = verifyPublicCheckout(t.Context(), dir, anchor, changed)
	if err == nil || !strings.Contains(err.Error(), "Unread shell: touched tools/run.sh:3: ") || !check.Ratchet.Passed {
		t.Errorf("changed script: %v (%+v)", err, check.Ratchet)
	}
}

// unreadGate is a script the shell reader cannot follow, at line 3.
const unreadGate = "#!/bin/sh\nset -eu\ncat <<EOF<(x)\nEOF<(x)\n"

// unreadManifest declares a shell-unread entry for each of paths, entered on entered and expiring three days later.
func unreadManifest(entered time.Time, paths ...string) string {
	manifest := "version: 1\nrepository:\n  owner: example\n  name: fixture\nprofiles: [framework]\nexceptions:\n"
	for _, path := range paths {
		manifest += fmt.Sprintf("  - rule: shell-unread\n    path: %s\n    category: C\n    reason: \"not followed yet\"\n"+
			"    entered: %q\n    expires: %q\n", path, entered.Format(time.DateOnly), entered.AddDate(0, 0, 3).Format(time.DateOnly))
	}
	return manifest
}

// unreadReport is a suite report of one verified public case whose checkout holds two scripts no shell rule reads: run.sh, which
// its committed manifest waives from entered on, and gate.sh, which it does not. With changed, run.sh is among the changed files
// of every attempt and was judged under the waiver. The loop runs once per manifest and package run (sharedLoopTemplate); every
// caller judges, and may damage, its own copy of the checkout with its git objects.
func unreadReport(t *testing.T, entered time.Time, changed bool) *SuiteReport {
	t.Helper()
	loop := copyLoopTemplate(t, sharedLoopTemplate(t, map[string]string{
		".standards.yaml": unreadManifest(entered, "run.sh"), "run.sh": unreadGate, "gate.sh": unreadGate,
	}))
	item := &loop.Results[0]
	anchor := publicPolicyAnchor{Policy: item.Plan.EffectivePolicy, Scan: item.OriginalScan}
	for i := range item.Attempts {
		attempt := &item.Attempts[i]
		if changed {
			attempt.ChangedFiles = append(attempt.ChangedFiles, "run.sh")
		}
		check, err := verifyPublicCheckout(t.Context(), item.Checkout, anchor, attempt.ChangedFiles)
		if err != nil {
			t.Fatalf("live verdict under the waiver: %v", err)
		}
		attempt.Verification = check
	}
	item.RequestedSHA = item.SourceSHA
	pinned := item.Repository + "#" + item.SourceSHA
	loop.Options.Repositories = []string{pinned}
	report := repairTestReport(t, 1)
	report.Status, report.Verified = "verified", true
	report.StartedAt, report.FinishedAt = loop.StartedAt, time.Now().UTC()
	report.Cases[0] = SuiteCase{ID: "public-unread", Kind: "public", Status: "verified", Repository: pinned, Public: loop}
	return report
}

// waivedUnreadReport is unreadReport with an entry that is live today and run.sh changed.
func waivedUnreadReport(t *testing.T) *SuiteReport {
	t.Helper()
	return unreadReport(t, time.Now(), true)
}

// savedUnreadEdit changes the saved form of an unreadReport as a document: the run itself and each attempt.
type savedUnreadEdit func(run map[string]any, attempts []map[string]any)

// loadEditedReport saves report with edit applied to it and loads it with LoadRepairReport.
func loadEditedReport(t *testing.T, report *SuiteReport, edit savedUnreadEdit) (*SuiteReport, error) {
	t.Helper()
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var run map[string]any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&run); err != nil {
		t.Fatal(err)
	}
	public := jsonObject(t, jsonList(t, run["cases"])[0])["public"]
	var attempts []map[string]any
	for _, attempt := range jsonList(t, jsonObject(t, jsonList(t, jsonObject(t, public)["results"])[0])["attempts"]) {
		attempts = append(attempts, jsonObject(t, attempt))
	}
	edit(run, attempts)
	if data, err = json.Marshal(run); err != nil {
		t.Fatal(err)
	}
	return loadBesideRun(t, report, data)
}

// runFolder is the folder of the run of an unreadReport: the one above the public loop of its case, where a suite writes
// report.json and below which its checkouts lie.
func runFolder(report *SuiteReport) string { return filepath.Dir(report.Cases[0].Public.RunDir) }

// loadBesideRun saves data as a report file in the run folder of report and loads it with LoadRepairReport.
func loadBesideRun(t *testing.T, report *SuiteReport, data []byte) (*SuiteReport, error) {
	t.Helper()
	return loadFromFolder(t, runFolder(report), data)
}

// loadFromFolder saves data as a new report file in folder and loads it with LoadRepairReport.
func loadFromFolder(t *testing.T, folder string, data []byte) (*SuiteReport, error) {
	t.Helper()
	file, err := os.CreateTemp(folder, "report-*.json")
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		t.Fatal(err)
	}
	return LoadRepairReport(t.Context(), file.Name())
}

// marshalReport is report as a suite saves it.
func marshalReport(t *testing.T, report *SuiteReport) []byte {
	t.Helper()
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func jsonObject(t *testing.T, value any) map[string]any {
	t.Helper()
	object, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("saved report: %T is no object", value)
	}
	return object
}

func jsonList(t *testing.T, value any) []any {
	t.Helper()
	list, ok := value.([]any)
	if !ok || len(list) == 0 {
		t.Fatalf("saved report: %T is no list with entries", value)
	}
	return list
}

// eachDecision applies edit to the recorded unread-shell decision of every attempt and to its first entry.
func eachDecision(t *testing.T, edit func(decision, entry map[string]any)) savedUnreadEdit {
	t.Helper()
	return func(_ map[string]any, attempts []map[string]any) {
		for _, attempt := range attempts {
			decision := jsonObject(t, jsonObject(t, attempt["verification"])["unread_shell_decision"])
			edit(decision, jsonObject(t, jsonList(t, decision["exceptions"])[0]))
		}
	}
}

// addedEntry appends to every decision a copy of its first entry that names path.
func addedEntry(t *testing.T, path string) savedUnreadEdit {
	t.Helper()
	return eachDecision(t, func(decision, entry map[string]any) {
		other := map[string]any{}
		for key, value := range entry {
			other[key] = value
		}
		other["path"] = path
		decision["exceptions"] = append(jsonList(t, decision["exceptions"]), other)
	})
}

// changedToo adds path to the changed files of every attempt.
func changedToo(t *testing.T, path string) savedUnreadEdit {
	t.Helper()
	return func(_ map[string]any, attempts []map[string]any) {
		for _, attempt := range attempts {
			attempt["changed_files"] = append(jsonList(t, attempt["changed_files"]), path)
		}
	}
}

// edits applies each of list in turn.
func edits(list ...savedUnreadEdit) savedUnreadEdit {
	return func(run map[string]any, attempts []map[string]any) {
		for _, edit := range list {
			edit(run, attempts)
		}
	}
}

// datedOn moves the run and every recorded decision to day.
func datedOn(t *testing.T, day time.Time) savedUnreadEdit {
	t.Helper()
	return edits(func(run map[string]any, _ []map[string]any) {
		run["started_at"], run["finished_at"] = day.Format(time.RFC3339), day.Add(time.Hour).Format(time.RFC3339)
	}, eachDecision(t, func(decision, _ map[string]any) { decision["decided_at"] = day.Format(time.RFC3339) }))
}

// A verified case that a live shell-unread entry excused loads from its saved report and makes no repair work. It still loads
// after that entry expired: the replay judges on the recorded day, not on the day it is loaded.
func TestRepairReplaysWaivedUnreadShell(t *testing.T) {
	report := waivedUnreadReport(t)
	loaded, err := loadBesideRun(t, report, marshalReport(t, report))
	if err != nil {
		t.Fatalf("saved report of a waived case: %v", err)
	}
	plan, err := PlanRepairs(t.Context(), loaded, repairTestPolicy(t))
	if err != nil || plan.Status != "no_failures" {
		t.Fatalf("waived case made repair work: %v (%+v)", err, plan)
	}
	// A report from before the decision was recorded replays as long as no changed unit needs it.
	if _, err := loadEditedReport(t, report, func(_ map[string]any, attempts []map[string]any) {
		for _, attempt := range attempts {
			delete(jsonObject(t, attempt["verification"]), "unread_shell_decision")
			files := jsonList(t, attempt["changed_files"])
			attempt["changed_files"] = files[:len(files)-1]
		}
	}); err != nil {
		t.Fatalf("older report without the decision and without a changed unread unit: %v", err)
	}
}

// The committed manifest of this checkout declares an entry that expired years ago. A run dated while it held loads today, with
// the waived script changed; the same entry excuses nothing in a run dated today.
func TestRepairReplaysExpiredUnreadWaiver(t *testing.T) {
	entered := time.Date(2020, 3, 1, 10, 0, 0, 0, time.UTC)
	report := unreadReport(t, entered, false)
	if _, err := loadEditedReport(t, report, edits(changedToo(t, "run.sh"), datedOn(t, entered))); err != nil {
		t.Fatalf("a run whose entry has expired since: %v", err)
	}
	if _, err := loadEditedReport(t, report, changedToo(t, "run.sh")); err == nil || !strings.Contains(err.Error(), "expired on") {
		t.Errorf("a run dated after the entry expired: %v", err)
	}
}

// The recorded decision sits in the report it is checked in, so its entries are held against the manifest committed at the source
// commit: an entry added for a changed unread script excuses nothing, whatever the report or the working tree say.
func TestRepairRefusesUndeclaredUnreadWaiver(t *testing.T) {
	entered := time.Now()
	report := unreadReport(t, entered, true)
	forged := edits(changedToo(t, "gate.sh"), addedEntry(t, "gate.sh"))
	if _, err := loadEditedReport(t, report, changedToo(t, "gate.sh")); err == nil ||
		!strings.Contains(err.Error(), "Unread shell: touched gate.sh:3: ") {
		t.Fatalf("the changed script without an entry: %v", err)
	}
	refused := func(name, want string, edit savedUnreadEdit) {
		t.Helper()
		if _, err := loadEditedReport(t, report, edit); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want %q, got %v", name, want, err)
		}
	}
	refused("added live entry", "does not declare", forged)
	refused("reworded reason", "does not declare", eachDecision(t, func(_, entry map[string]any) { entry["reason"] = "other words" }))
	checkout := report.Cases[0].Public.Results[0].Checkout
	both := unreadManifest(entered, "run.sh", "gate.sh")
	publicWrite(t, filepath.Join(checkout, ".standards.yaml"), both, 0o600)
	refused("entry added to the working tree too", "does not declare", forged)
	replaceCommittedManifest(t, checkout, both)
	refused("entry behind a replace ref", "does not declare", forged)
	if err := os.Rename(checkout, checkout+".gone"); err != nil {
		t.Fatal(err)
	}
	refused("checkout gone", "rerun required", func(map[string]any, []map[string]any) {})
}

// replaceCommittedManifest makes git show text for the committed manifest of checkout wherever replace refs are honoured.
func replaceCommittedManifest(t *testing.T, checkout, text string) {
	t.Helper()
	git := func(args ...string) string {
		t.Helper()
		out, err := util.RunGit(t.Context(), checkout, args...)
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(out)
	}
	path := repairTestFile(t, text)
	git("replace", git("rev-parse", "HEAD:.standards.yaml"), git("hash-object", "-w", path))
	if shown := git("cat-file", "blob", "HEAD:.standards.yaml"); !strings.Contains(shown, "gate.sh") {
		t.Fatalf("the replace ref is not in effect: %s", shown)
	}
}

// The recorded decision is evidence like the rest of the report: a list or a day that does not hold up is refused.
func TestRepairRefusesTamperedUnreadDecision(t *testing.T) {
	// Use the original manifest date even when adoption crosses midnight.
	// A second clock read could turn the altered dates back into the real ones.
	today := time.Now()
	report := unreadReport(t, today, true)
	day := func(offset int) string { return today.AddDate(0, 0, offset).Format(time.DateOnly) }
	otherDays := eachDecision(t, func(_, entry map[string]any) {
		entry["entered"], entry["expires"] = day(-1), day(2)
	})
	for _, test := range []struct {
		name string
		want string
		edit savedUnreadEdit
	}{
		{"no decision", "no unread_shell_decision to replay it with; rerun required",
			func(_ map[string]any, attempts []map[string]any) {
				for _, attempt := range attempts {
					delete(jsonObject(t, attempt["verification"]), "unread_shell_decision")
				}
			}},
		{"entry of another file", "excuses nothing", eachDecision(t, func(_, entry map[string]any) { entry["path"] = "other.sh" })},
		{"entry with other days", "does not declare", otherDays},
		{"entry after midnight", "does not declare", edits(datedOn(t, today.AddDate(0, 0, 1)), otherDays)},
		{"added entry", "excuses nothing", addedEntry(t, "other.sh")},
		{"entry that excuses nothing", "excuses nothing", func(_ map[string]any, attempts []map[string]any) {
			for _, attempt := range attempts {
				scan := jsonObject(t, jsonObject(t, attempt["verification"])["scan"])
				var kept []any
				for _, unit := range jsonList(t, scan["unread"]) {
					if jsonObject(t, unit)["path"] != "run.sh" {
						kept = append(kept, unit)
					}
				}
				scan["unread"] = kept
			}
		}},
		{"expiry past its category", "unread_shell_decision", eachDecision(t, func(_, entry map[string]any) {
			entry["expires"] = day(400)
		})},
		{"entry of another rule", "unread_shell_decision", eachDecision(t, func(_, entry map[string]any) {
			entry["rule"] = "HISS-21"
		})},
		{"day before the run", "outside its run", eachDecision(t, func(decision, _ map[string]any) {
			decision["decided_at"] = today.AddDate(0, 0, -2).Format(time.RFC3339)
		})},
		{"day after the run", "outside its run", eachDecision(t, func(decision, _ map[string]any) {
			decision["decided_at"] = today.AddDate(0, 0, 2).Format(time.RFC3339)
		})},
	} {
		if _, err := loadEditedReport(t, report, test.edit); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: want %q, got %v", test.name, test.want, err)
		}
	}
}

// refusedCheckout is a recorded checkout the loader must refuse, and the words of the refusal.
type refusedCheckout struct{ checkout, want string }

// misplacedCheckouts plants, beside the retained checkout below folder, every recorded checkout the loader refuses. The foreign
// repository is a copy, so it holds the same commit and nothing but its place refuses it. git clone needs a shell for that, and
// the narrowed PATH holds none on Windows.
func misplacedCheckouts(t *testing.T, folder, checkout string) map[string]refusedCheckout {
	t.Helper()
	foreign := filepath.Join(t.TempDir(), "foreign")
	copyFixtureTree(t, checkout, foreign)
	gitlink := filepath.Join(folder, "gitlink")
	borrowed := filepath.Join(folder, "borrowed")
	fixtureGit(t, folder, "init", "-q", borrowed)
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := errors.Join(os.Mkdir(gitlink, 0o700), os.MkdirAll(filepath.Join(borrowed, ".git", "objects", "info"), 0o700)); err != nil {
		t.Fatal(err)
	}
	publicWrite(t, filepath.Join(gitlink, ".git"), "gitdir: "+filepath.Join(foreign, ".git")+"\n", 0o600)
	publicWrite(t, filepath.Join(borrowed, ".git", "objects", "info", "alternates"),
		filepath.ToSlash(filepath.Join(foreign, ".git", "objects"))+"\n", 0o600)
	dots := func(parts ...string) string { return strings.Join(parts, string(filepath.Separator)) }
	refused := map[string]refusedCheckout{
		"foreign absolute path": {foreign, "which is not below"},
		"the folder itself":     {folder, "which is not below"},
		"dot-dot back inside":   {dots(folder, "..", filepath.Base(folder), strings.TrimPrefix(checkout, folder)), "dot-dot element"},
		"dot-dot out":           {dots(folder, "..", "..", filepath.Base(filepath.Dir(foreign)), "foreign"), "dot-dot element"},
		"relative path":         {"checkout", "is no absolute path"},
		"git file of another":   {gitlink, "is no directory of the checkout itself"},
		"borrowed objects":      {borrowed, "takes git data from outside the checkout"},
	}
	link := filepath.Join(folder, "link")
	if err := os.Symlink(foreign, link); err == nil {
		refused["link out"] = refusedCheckout{link, "which is not below"}
	} else if runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	return refused
}

// The report names the checkout git reads the committed manifest from, so only one below the folder of the report is read,
// named without a dot-dot element, reached without a link out and holding its own git data. Each refusal names it.
func TestRepairReadsOnlyARetainedCheckoutBelowItsReport(t *testing.T) {
	report := waivedUnreadReport(t)
	item := &report.Cases[0].Public.Results[0]
	checkout := item.Checkout
	refused := misplacedCheckouts(t, runFolder(report), checkout)
	if _, err := loadBesideRun(t, report, marshalReport(t, report)); err != nil {
		t.Fatalf("the checkout the run kept: %v", err)
	}
	for name, tc := range refused {
		item.Checkout = tc.checkout
		_, err := loadBesideRun(t, report, marshalReport(t, report))
		if err == nil || !errors.Is(err, errRepairUnreadManifest) || !strings.Contains(err.Error(), tc.want) ||
			!strings.Contains(err.Error(), strconv.Quote(tc.checkout)) {
			t.Errorf("%s: want %q naming %q, got %v", name, tc.want, tc.checkout, err)
		}
	}
	item.Checkout = checkout
	if _, err := loadFromFolder(t, t.TempDir(), marshalReport(t, report)); err == nil || !strings.Contains(err.Error(), "which is not below") {
		t.Errorf("a report copied out of its run folder: %v", err)
	}
}

// An entry that names no unread unit is refused from the report alone: the checkout it names is not asked for.
func TestRepairReadsNoCheckoutForAnEntryThatMatchesNothing(t *testing.T) {
	report := waivedUnreadReport(t)
	report.Cases[0].Public.Results[0].Checkout = absentPath(t, "retained-public-checkout")
	stale := eachDecision(t, func(_, entry map[string]any) { entry["path"] = "other.sh" })
	_, err := loadEditedReport(t, report, stale)
	if err == nil || errors.Is(err, errRepairUnreadManifest) || !strings.Contains(err.Error(), "excuses nothing") {
		t.Errorf("entry that matches no unread unit: %v", err)
	}
}

// The manifest is the one of the source commit. HEAD of the retained checkout moved after the run changes nothing: a commit that
// declares another entry adds none, and one that drops the recorded entry takes none away.
func TestRepairReadsManifestAtSourceCommitNotHead(t *testing.T) {
	entered := time.Now()
	report := unreadReport(t, entered, true)
	checkout := report.Cases[0].Public.Results[0].Checkout
	forged := edits(changedToo(t, "gate.sh"), addedEntry(t, "gate.sh"))
	commit := func(manifest string) {
		t.Helper()
		publicWrite(t, filepath.Join(checkout, ".standards.yaml"), manifest, 0o600)
		fixtureGit(t, checkout, "add", ".standards.yaml")
		fixtureGit(t, checkout, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--no-gpg-sign", "-m", "moved")
	}
	commit(unreadManifest(entered, "run.sh", "gate.sh"))
	if _, err := loadEditedReport(t, report, forged); err == nil || !strings.Contains(err.Error(), "does not declare") {
		t.Errorf("entry that HEAD declares and the source commit does not: %v", err)
	}
	commit(unreadManifest(entered, "gate.sh"))
	if _, err := loadBesideRun(t, report, marshalReport(t, report)); err != nil {
		t.Errorf("entry that the source commit declares and HEAD no longer does: %v", err)
	}
}

// A suite keeps its checkouts below its run directory, where it writes report.json. Its report plans repairs as it was returned
// and as it is loaded from that file.
func TestRepairReadsTheCheckoutOfASuiteRun(t *testing.T) {
	shim := pinnedFetchShim(t)
	loop, sha := publicLoopFixture(t, map[string]string{
		".standards.yaml": unreadManifest(time.Now(), "run.sh"), "run.sh": unreadGate, "gate.sh": unreadGate,
	})
	answerPinnedFetch(t, shim)
	config, err := json.Marshal(SuiteConfig{Version: 1, PublicRepositories: []string{loop.Repositories[0] + "#" + sha},
		Transcripts: []SuiteTranscript{}})
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	publicWrite(t, filepath.Join(root, "suite.json"), string(config), 0o600)
	report, err := RunSuite(t.Context(), SuiteOptions{ConfigPath: filepath.Join(root, "suite.json"), SourceRoot: loop.SourceRoot,
		ArtifactDir: filepath.Join(root, "run"), Stage: "verify", AllowRemote: true})
	if err != nil || !report.Verified {
		t.Fatalf("suite with a waived unread script: %v (%+v)", err, report.Cases[0].Public.Results[0].Error)
	}
	loaded, err := LoadRepairReport(t.Context(), filepath.Join(root, "run", "report.json"))
	if err != nil {
		t.Fatalf("the report of the run: %v", err)
	}
	for name, candidate := range map[string]*SuiteReport{"returned": report, "loaded": loaded} {
		if plan, err := PlanRepairs(t.Context(), candidate, repairTestPolicy(t)); err != nil || plan.Status != "no_failures" {
			t.Errorf("%s report: %v (%+v)", name, err, plan)
		}
	}
}

// fixtureGit runs one fixture git command in dir.
func fixtureGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	if out, err := util.RunGit(t.Context(), dir, args...); err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
}

// pinnedFetchSource answers the fetch of a pinned commit, which the fixture clone already holds, and hands every other call to
// the git named in the file beside it. A suite takes pinned repositories alone, and the fixture answers no fetch.
const pinnedFetchSource = `package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
)

func main() {
	args := os.Args[1:]
	if len(args) > 1 && args[0] == "fetch" {
		if err := os.WriteFile(filepath.Join(".git", "FETCH_HEAD"), []byte(args[len(args)-1]+"\t\t\n"), 0o600); err != nil {
			os.Exit(126)
		}
		return
	}
	self, err := os.Executable()
	if err != nil {
		os.Exit(125)
	}
	next, err := os.ReadFile(filepath.Join(filepath.Dir(self), "next"))
	if err != nil {
		os.Exit(125)
	}
	cmd := exec.Command(string(next), args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	var exit *exec.ExitError
	if err := cmd.Run(); errors.As(err, &exit) {
		os.Exit(exit.ExitCode())
	} else if err != nil {
		os.Exit(127)
	}
}
`

// pinnedFetchShim builds that git while the go command is still on PATH; publicLoopFixture narrows it.
func pinnedFetchShim(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	testsupport.BuildExecutable(t, dir, "git", pinnedFetchSource)
	return dir
}

// answerPinnedFetch puts the git of pinnedFetchShim before the git of the public fixture.
func answerPinnedFetch(t *testing.T, dir string) {
	t.Helper()
	next, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	publicWrite(t, filepath.Join(dir, "next"), next, 0o600)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}
