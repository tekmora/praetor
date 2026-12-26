// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/rulearrival"
)

const (
	arrivalWorkflowRel = ".github/workflows/arrival.yml"
	// arrivalFailing writes an unread record to GITHUB_ENV, so the GOFLAGS of the test step
	// behind it cannot be verified.
	arrivalFailing = "      - run: echo \"$record\" >> \"$GITHUB_ENV\"\n      - run: go test ./...\n"
	// arrivalFixed pins GOFLAGS on the test step.
	arrivalFixed = arrivalFailing + "        env:\n          GOFLAGS: ''\n"
	arrivalRow   = "test-timeout-verifiable"
)

// arrivalFixture is an adopted repository and an engine checkout of three commits: before, the
// head that adds the rule (the row's commit) and one diverged from it.
type arrivalFixture struct {
	repo, source, before, head string
	rows                       []rulearrival.Row
}

// arrivalWorkflow is a workflow that pins the engine at pin and runs steps.
func arrivalWorkflow(pin, steps string) string {
	env := ""
	if pin != "" {
		env = "env:\n  PRAETOR_REF: " + pin + "\n"
	}
	return "on: push\n" + env + "jobs:\n  test:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 20\n    steps:\n" + steps
}

// newArrivalFixture adopts a fresh repository, then gives its engine source a git history.
func newArrivalFixture(t *testing.T) arrivalFixture {
	t.Helper()
	source := newAdoptLockSource(t)
	repo := newTestRepo(t, "arrivals")
	if _, err := Adopt(t.Context(), AdoptOptions{Path: repo, LockSourceRoot: source, SkipHookActivation: true}); err != nil {
		t.Fatalf("adopt the fixture: %v", err)
	}
	before, head, _ := pinHistoryAt(t, source)
	return arrivalFixture{repo: repo, source: source, before: before, head: head,
		rows: []rulearrival.Row{{ID: arrivalRow, Rule: config.ExceptionRuleTestTimeout, Commit: head, Category: "C", Change: "pin GOFLAGS"}}}
}

// workflow writes the fixture's workflow into the working tree.
func (f arrivalFixture) workflow(t *testing.T, pin, steps string) {
	t.Helper()
	mustWrite(t, filepath.Join(f.repo, filepath.FromSlash(arrivalWorkflowRel)), arrivalWorkflow(pin, steps))
}

// commitMain makes the working tree the default branch, through plumbing that runs no hook.
func (f arrivalFixture) commitMain(t *testing.T) {
	t.Helper()
	pinGit(t, f.repo, "add", "-A")
	tree := pinGit(t, f.repo, "write-tree")
	pinGit(t, f.repo, "update-ref", "refs/heads/main", pinGit(t, f.repo, "commit-tree", tree, "-m", "main"))
}

// update is a pin update: main pins old, the working tree pins moved and runs steps.
func (f arrivalFixture) update(t *testing.T, old, moved, steps string) {
	t.Helper()
	f.workflow(t, old, "      - run: go test ./...\n")
	f.commitMain(t)
	f.workflow(t, moved, steps)
}

// run replays the rule-arrivals step alone.
func (f arrivalFixture) run(t *testing.T, opts AdoptOptions) (*AdoptReport, error) {
	t.Helper()
	opts.Path = f.repo
	return adoptOrStep(t, opts, false, func(ctx context.Context, s *adoptSession) error {
		return s.reconcileArrivals(ctx, f.rows)
	})
}

// manifest returns the text of the fixture's manifest.
func (f arrivalFixture) manifest(t *testing.T) string {
	t.Helper()
	return mustRead(t, filepath.Join(f.repo, manifestFile))
}

// arrivals returns the arrival entries of the fixture's manifest.
func (f arrivalFixture) arrivals(t *testing.T) []config.Exception {
	t.Helper()
	manifest, err := config.LoadManifest(filepath.Join(f.repo, manifestFile))
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}
	var entries []config.Exception
	for _, entry := range manifest.Exceptions {
		if entry.Arrived != "" {
			entries = append(entries, entry)
		}
	}
	return entries
}

// Positive and boundary: a rule newer than the previous pin gets one entry dated today; a second
// run, on any later day, leaves entry and date as they are; a fixed file removes the entry.
func TestRuleArrivals_Positive_WrittenOnceRemovedWhenFixed(t *testing.T) {
	f := newArrivalFixture(t)
	f.update(t, f.before, f.head, arrivalFailing)
	opts := AdoptOptions{LockSourceRoot: f.source}

	today := config.ExceptionDay(time.Now().UTC())
	report, err := f.run(t, opts)
	if err != nil {
		t.Fatal(err)
	}
	want := assertDatedArrival(t, f.arrivals(t), today)
	if digest := ghworkflow.WindowDigest(arrivalWorkflowRel, []byte(arrivalWorkflow(f.head, arrivalFailing))); want.SHA256 != digest {
		t.Errorf("sha256 = %s; want the window digest of the workflow", want.SHA256)
	}
	assertWarns(t, report, "before "+want.Expires+", after which this fails",
		"was read at the merge base of HEAD and refs/heads/main; if that ref is stale")

	aged := strings.Replace(strings.Replace(f.manifest(t), want.Entered, "2026-01-01", 1), want.Expires, "2026-01-11", 1)
	mustWrite(t, filepath.Join(f.repo, manifestFile), aged)
	for name, dryRun := range map[string]bool{"dry run": true, "second run": false} {
		report, err := f.run(t, AdoptOptions{LockSourceRoot: f.source, DryRun: dryRun})
		if err != nil || slices.Contains(report.ReconciledFiles, manifestFile) {
			t.Fatalf("%s: %v, %+v; want the manifest not reconciled", name, err, report)
		}
		if got := f.manifest(t); got != aged {
			t.Fatalf("%s rewrote an entry that stands:\n%s", name, got)
		}
	}

	f.assertChangedFileKeptAsWritten(t, opts, aged)

	f.workflow(t, f.head, arrivalFixed)
	if _, err := f.run(t, AdoptOptions{LockSourceRoot: f.source, DryRun: true}); err != nil || f.manifest(t) != aged {
		t.Fatalf("a dry run wrote the manifest: %v", err)
	}
	if _, err := f.run(t, opts); err != nil {
		t.Fatal(err)
	}
	if entries := f.arrivals(t); len(entries) != 0 {
		t.Fatalf("the fixed file kept its entry: %+v", entries)
	}
}

// A later pin update in the dated file, run through adoption again, leaves the entry and its date
// as they are, and the gate still passes the file on it.
func TestRuleArrivals_Positive_LaterPinUpdateKeepsTheWindow(t *testing.T) {
	f := newArrivalFixture(t)
	f.update(t, f.before, f.head, arrivalFailing)
	opts := AdoptOptions{LockSourceRoot: f.source}
	if _, err := f.run(t, opts); err != nil {
		t.Fatal(err)
	}
	want := assertDatedArrival(t, f.arrivals(t), config.ExceptionDay(time.Now().UTC()))
	manifest := f.manifest(t)

	f.commitMain(t)
	f.workflow(t, strings.Repeat("3", 40), arrivalFailing)
	if _, err := f.run(t, opts); err != nil || f.manifest(t) != manifest {
		t.Fatalf("adoption after a later pin update rewrote the entry: %v\n%s", err, f.manifest(t))
	}
	out, err := forge.AuditTestTimeouts(t.Context(), forge.TestTimeoutOptions{Root: f.repo, Exceptions: f.arrivals(t), Today: time.Now().UTC()})
	if err != nil || !strings.Contains(out, "before "+want.Expires+", after which this fails") {
		t.Fatalf("the gate after a later pin update: %q, %v; want the window of %s", out, err, want.Expires)
	}
}

// assertChangedFileKeptAsWritten changes the dated file: the window is void then, and adoption
// renews neither the date nor the digest of manifest.
func (f arrivalFixture) assertChangedFileKeptAsWritten(t *testing.T, opts AdoptOptions, manifest string) {
	t.Helper()
	f.workflow(t, f.head, arrivalFailing+"# changed\n")
	if _, err := f.run(t, opts); err != nil || f.manifest(t) != manifest {
		t.Fatalf("a run over the changed file rewrote the entry: %v\n%s", err, f.manifest(t))
	}
}

// assertWarns checks that the report's warnings hold every wanted text.
func assertWarns(t *testing.T, report *AdoptReport, wanted ...string) {
	t.Helper()
	warnings := strings.Join(report.Warnings, "\n")
	for _, want := range wanted {
		if !strings.Contains(warnings, want) {
			t.Errorf("warnings lack %q:\n%s", want, warnings)
		}
	}
}

// assertDatedArrival checks the one entry an adoption run on or after day writes.
func assertDatedArrival(t *testing.T, entries []config.Exception, day time.Time) config.Exception {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("arrival entries = %+v; want one", entries)
	}
	entry := entries[0]
	entered, err := time.Parse(config.ExceptionDateLayout, entry.Entered)
	if err != nil || entered.Before(day) || entered.After(day.AddDate(0, 0, 1)) {
		t.Fatalf("entered = %q; want the day of the run", entry.Entered)
	}
	if entry.Rule != config.ExceptionRuleTestTimeout || entry.Path != arrivalWorkflowRel || entry.Category != "C" ||
		entry.Arrived != arrivalRow || entry.Expires != entered.AddDate(0, 0, 10).Format(config.ExceptionDateLayout) || len(entry.SHA256) != 64 {
		t.Fatalf("entry = %+v", entry)
	}
	return entry
}

// Negative: a rule the previous pin already held opens no window.
func TestRuleArrivals_Negative_RuleHeldBeforeOpensNoWindow(t *testing.T) {
	f := newArrivalFixture(t)
	f.update(t, f.head, f.head, arrivalFailing)
	before := f.manifest(t)
	report, err := f.run(t, AdoptOptions{LockSourceRoot: f.source})
	if err != nil {
		t.Fatal(err)
	}
	if f.manifest(t) != before {
		t.Fatalf("a rule held before got a window:\n%s", f.manifest(t))
	}
	assertWarns(t, report, "already held the rule", "--from-engine=")
	if warnings := strings.Join(report.Warnings, "\n"); strings.Contains(warnings, "if that ref is stale") {
		t.Errorf("a run without new entries asks to check them:\n%s", warnings)
	}
}

// Negative: a previous pin the engine checkout does not hold is refused by name, before an
// adoption writes anything.
func TestRuleArrivals_Negative_AbsentPreviousPinIsRefused(t *testing.T) {
	f := newArrivalFixture(t)
	absent := strings.Repeat("0123456789", 4)
	f.update(t, absent, f.head, arrivalFailing)
	before := snapshotTree(t, f.repo)
	for name, run := range map[string]func() (*AdoptReport, error){
		"step": func() (*AdoptReport, error) { return f.run(t, AdoptOptions{LockSourceRoot: f.source}) },
		"whole adoption": func() (*AdoptReport, error) {
			return Adopt(t.Context(), AdoptOptions{Path: f.repo, LockSourceRoot: f.source, SkipHookActivation: true})
		},
	} {
		if _, err := run(); err == nil || !strings.Contains(err.Error(), "does not hold the previous engine pin "+absent[:12]) {
			t.Fatalf("%s: err = %v; want the absent pin named", name, err)
		}
	}
	assertTreeUnchanged(t, before, snapshotTree(t, f.repo))
}

// Boundary: without a previous pin, without an engine checkout, or with one that is no git
// checkout, no window opens and the report says why; --from-engine names the previous pin.
func TestRuleArrivals_Boundary_UnjudgedSaysWhyAndFromEngine(t *testing.T) {
	f := newArrivalFixture(t)
	// The fixture lock names a release; a catalog lock names no engine build.
	lock := filepath.Join(f.repo, lockFile)
	released := mustRead(t, lock)
	mustWrite(t, lock, strings.Replace(released, adoptFixtureVersion, "v0.0.0+catalog.3495794d2176", 1))
	f.update(t, "", f.head, arrivalFailing)
	before := f.manifest(t)
	notACheckout := newAdoptLockSource(t)
	for want, opts := range map[string]AdoptOptions{
		"no engine pin is recorded before this change": {LockSourceRoot: f.source},
		"no git checkout": {LockSourceRoot: notACheckout, FromEngine: f.before},
	} {
		report, err := f.run(t, opts)
		if err != nil || !strings.Contains(strings.Join(report.Warnings, "\n"), want) {
			t.Fatalf("%s: err = %v, warnings = %v", want, err, report.Warnings)
		}
	}
	mustWrite(t, lock, released)
	f.update(t, f.before, f.head, "      - run: go test ./...\n")
	if report, err := f.run(t, AdoptOptions{}); err != nil || strings.Contains(strings.Join(report.Warnings, "\n"), "no dated window") {
		t.Fatalf("nothing to date and no source: err = %v, warnings = %v; want nothing compared", err, report.Warnings)
	}
	f.update(t, f.before, f.head, arrivalFailing)
	report, err := f.run(t, AdoptOptions{})
	if err != nil || !strings.Contains(strings.Join(report.Warnings, "\n"), "needs --lock-source-root") {
		t.Fatalf("without a source: err = %v, warnings = %v", err, report.Warnings)
	}
	if f.manifest(t) != before {
		t.Fatalf("an unjudged run wrote the manifest:\n%s", f.manifest(t))
	}

	f.update(t, f.head, f.head, arrivalFailing)
	if _, err := f.run(t, AdoptOptions{LockSourceRoot: f.source, FromEngine: f.before}); err != nil {
		t.Fatal(err)
	}
	assertDatedArrival(t, f.arrivals(t), config.ExceptionDay(time.Now().UTC()))
}

// Boundary: a shallow clone that shows no merge base says that it is shallow.
func TestRuleArrivals_Boundary_ShallowCloneIsNamed(t *testing.T) {
	f := newArrivalFixture(t)
	f.update(t, f.before, f.head, arrivalFailing)
	tree := pinGit(t, f.repo, "write-tree")
	orphan := pinGit(t, f.repo, "commit-tree", tree, "-m", "update")
	pinGit(t, f.repo, "update-ref", "refs/heads/update", orphan)
	pinGit(t, f.repo, "symbolic-ref", "HEAD", "refs/heads/update")
	for _, want := range []string{"no engine pin is recorded before this change", "this checkout is shallow"} {
		report, err := f.run(t, AdoptOptions{LockSourceRoot: f.source})
		if err != nil || !strings.Contains(strings.Join(report.Warnings, "\n"), want) {
			t.Fatalf("%s: err = %v, warnings = %v", want, err, report.Warnings)
		}
		mustWrite(t, filepath.Join(f.repo, ".git", "shallow"), orphan+"\n")
	}
}

// Negative: the step keeps every entry it may not remove: an ordinary one of a file that passes,
// and an arrival one of a file the gate cannot read.
func TestRuleArrivals_Negative_KeepsOrdinaryAndUnreadEntries(t *testing.T) {
	f := newArrivalFixture(t)
	f.update(t, f.before, f.head, "      - run: go test ./...\n")
	const broken = ".github/workflows/broken.yml"
	mustWrite(t, filepath.Join(f.repo, filepath.FromSlash(broken)), "on: push\njobs: [\n")
	ordinary := config.Exception{Rule: config.ExceptionRuleTestTimeout, Path: arrivalWorkflowRel, Reason: "slow",
		Category: "C", Expires: time.Now().AddDate(0, 0, 5).Format(config.ExceptionDateLayout)}
	unread := arrivalException(f.rows[0], openFile{path: broken, digest: strings.Repeat("0", 64)}, time.Now())
	f.addEntries(t, ordinary, unread)
	before := f.manifest(t)
	if _, err := f.run(t, AdoptOptions{LockSourceRoot: f.source}); err != nil {
		t.Fatal(err)
	}
	if got := f.manifest(t); got != before {
		t.Fatalf("the step changed entries it must keep:\n%s", got)
	}
}

// Positive: a file excepted for a long timeout still gets the arrival entry of its other calls.
func TestRuleArrivals_Positive_DatedBesideAnOrdinaryEntry(t *testing.T) {
	f := newArrivalFixture(t)
	f.update(t, f.before, f.head, "      - run: go test -timeout 45m ./...\n"+arrivalFailing)
	f.addEntries(t, config.Exception{Rule: config.ExceptionRuleTestTimeout, Path: arrivalWorkflowRel, Reason: "slow",
		Category: "C", Expires: time.Now().AddDate(0, 0, 5).Format(config.ExceptionDateLayout)})
	day := config.ExceptionDay(time.Now().UTC())
	if _, err := f.run(t, AdoptOptions{LockSourceRoot: f.source}); err != nil {
		t.Fatal(err)
	}
	assertDatedArrival(t, f.arrivals(t), day)
}

// Rule 1 at adoption: a file the former engine refused gets no window unless an ordinary entry
// excepted that finding, and the report says why.
func TestRuleArrivals_Negative_FormerRefusedFileGetsNoWindow(t *testing.T) {
	f := newArrivalFixture(t)
	f.update(t, f.before, f.head, "      - run: go test ./...\n")
	mustWrite(t, filepath.Join(f.repo, "Makefile"), "A := go test -timeout 2h\nB := $(A) -v\ntest:\n\t$(B) ./...\n")
	before := f.manifest(t)
	report, err := f.run(t, AdoptOptions{LockSourceRoot: f.source})
	if err != nil || f.manifest(t) != before {
		t.Fatalf("a refused file was dated: %v\n%s", err, f.manifest(t))
	}
	assertWarns(t, report, "Makefile (test-timeout): the former engine refused this file too, so no window opens")

	// Its ordinary entry excepts it while it is live, and no longer once it expired.
	past := time.Now().AddDate(0, 0, -2).Format(config.ExceptionDateLayout)
	f.addEntries(t, config.Exception{Rule: config.ExceptionRuleTestTimeout, Path: "Makefile", Reason: "slow", Category: "C", Expires: past})
	if _, err := f.run(t, AdoptOptions{LockSourceRoot: f.source}); err != nil || len(f.arrivals(t)) != 0 {
		t.Fatalf("an expired ordinary entry opened a window: %v, %+v", err, f.arrivals(t))
	}

	mustWrite(t, filepath.Join(f.repo, manifestFile),
		strings.Replace(f.manifest(t), past, time.Now().AddDate(0, 0, 5).Format(config.ExceptionDateLayout), 1))
	if _, err := f.run(t, AdoptOptions{LockSourceRoot: f.source}); err != nil {
		t.Fatal(err)
	}
	if entries := f.arrivals(t); len(entries) != 1 || entries[0].Path != "Makefile" {
		t.Fatalf("arrival entries = %+v; want the excepted Makefile dated", entries)
	}
}

// addEntries appends entries to the fixture manifest's exceptions list.
func (f arrivalFixture) addEntries(t *testing.T, entries ...config.Exception) {
	t.Helper()
	manifest, err := config.LoadManifest(filepath.Join(f.repo, manifestFile))
	if err != nil {
		t.Fatal(err)
	}
	updated, err := setManifestExceptions(t.Context(), []byte(f.manifest(t)), append(manifest.Exceptions, entries...))
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(f.repo, manifestFile), string(updated))
}

// Boundary: the window counts from the UTC day of the adopter's own run, however late.
func TestArrivalException_CountsFromTheRunsDay(t *testing.T) {
	row := rulearrival.Row{ID: arrivalRow, Rule: config.ExceptionRuleTestTimeout, Category: "C", Change: "c"}
	// 00:30 on the first of March, one hour east of UTC, is still the last day of February.
	run := time.Date(2029, time.March, 1, 0, 30, 0, 0, time.FixedZone("east", 3600))
	entry := arrivalException(row, openFile{path: "a.yml", digest: "d"}, run)
	if entry.Entered != "2029-02-28" || entry.Expires != "2029-03-10" || entry.Path != "a.yml" || entry.SHA256 != "d" {
		t.Fatalf("entry = %+v; want the UTC day of the run, ten days, and the file's path and digest", entry)
	}
}

// Every previous pin must lack the rule: one that holds it ends the window, wherever it stands.
func TestArrivedRow_EveryPreviousPinMustLackTheRule(t *testing.T) {
	f := newArrivalFixture(t)
	for name, tc := range map[string]struct {
		previous []string
		window   bool
	}{
		"older only": {[]string{f.before}, true}, "holding only": {[]string{f.head}, false},
		"older first": {[]string{f.before, f.head}, false}, "holding first": {[]string{f.head, f.before}, false},
	} {
		row, err := arrivedRow(t.Context(), f.rows, config.ExceptionRuleTestTimeout, f.source, tc.previous)
		if err != nil || (row != nil) != tc.window {
			t.Errorf("%s: row = %v, %v; want a window %v", name, row, err, tc.window)
		}
	}
}

// The previous pin is the one at the merge base with origin's default branch, before the local
// branch's, and the tools module alone declares one.
func TestMergeBaseEngineBuilds_OriginBeforeLocalAndToolsModule(t *testing.T) {
	repo := t.TempDir()
	pinGit(t, repo, "init", "-q", "-b", "main")
	commit := func(parent ...string) string {
		pinGit(t, repo, "add", "-A")
		args := []string{"commit-tree", pinGit(t, repo, "write-tree"), "-m", "c"}
		for _, p := range parent {
			args = append(args, "-p", p)
		}
		return pinGit(t, repo, args...)
	}
	mustWrite(t, filepath.Join(repo, "README.md"), "no engine pin\n")
	pinGit(t, repo, "update-ref", "refs/heads/main", commit())
	if builds, _, err := mergeBaseEngineBuilds(t.Context(), repo, nil); err != nil || len(builds) != 0 {
		t.Fatalf("a base without pin files: %v, %v; want none", buildRefs(builds), err)
	}
	mustWrite(t, filepath.Join(repo, filepath.FromSlash(toolsModuleFile)), "module example.invalid/tools\n\ngo 1.27\n\n"+
		"tool "+engineToolPackage+"\n\nrequire github.com/cordanaLLM/praetor v0.0.0-20260101000000-aaaaaaaaaaaa\n")
	published := commit()
	mustWrite(t, filepath.Join(repo, filepath.FromSlash(arrivalWorkflowRel)), arrivalWorkflow(strings.Repeat("b", 40), "      - run: true\n"))
	local := commit(published)
	pinGit(t, repo, "update-ref", "refs/remotes/origin/main", published)
	pinGit(t, repo, "update-ref", "refs/heads/main", local)

	builds, ref, err := mergeBaseEngineBuilds(t.Context(), repo, nil)
	if err != nil || ref != "refs/remotes/origin/main" || !slices.Equal(buildRefs(builds), []string{"aaaaaaaaaaaa"}) {
		t.Fatalf("builds = %v at %q, %v; want the tools module pin at origin/main", buildRefs(builds), ref, err)
	}
}

// Negative: --from-engine without the checkout it is compared in is refused.
func TestRuleArrivals_Negative_FromEngineNeedsSource(t *testing.T) {
	_, err := Adopt(t.Context(), AdoptOptions{Path: t.TempDir(), FromEngine: "c295f14d8"})
	if !errors.Is(err, ErrArrivalOptions) {
		t.Fatalf("err = %v; want ErrArrivalOptions", err)
	}
}

// Every row of the register has a gate here, and a row without one stops the run.
func TestRuleArrivals_Positive_EveryRegisterRowHasAGate(t *testing.T) {
	rows, err := rulearrival.Rows()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if arrivalGates[row.Rule] == nil {
			t.Errorf("row %s: no gate judges rule %s", row.ID, row.Rule)
		}
	}
	ungated := []rulearrival.Row{{ID: "ungated", Rule: config.ExceptionRuleJobTimeout, Category: "C", Change: "x"}}
	if _, err := judgeArrivalRules(t.Context(), t.TempDir(), ungated); err == nil || !strings.Contains(err.Error(), "row ungated: no gate judges rule job-timeout") {
		t.Fatalf("a row without a gate: %v", err)
	}
}

// The audit names the command only when the pin moved since the default branch, or cannot be
// compared, and only for a rule the register holds.
func TestPinUpdateHint(t *testing.T) {
	repo := t.TempDir()
	pinGit(t, repo, "init", "-q", "-b", "main")
	f := arrivalFixture{repo: repo}
	old, moved := strings.Repeat("a", 40), strings.Repeat("b", 40)
	hint := func(rule string) string { return PinUpdateHint(t.Context(), repo, nil, rule) }

	if got := hint(config.ExceptionRuleTestTimeout); got != "" {
		t.Errorf("no pin: %q", got)
	}
	f.workflow(t, old, "      - run: true\n")
	if got := hint(config.ExceptionRuleTestTimeout); !strings.Contains(got, "cannot be told") || !strings.Contains(got, "praetorctl adopt --lock-source-root=") {
		t.Errorf("no default branch yet: %q", got)
	}
	f.commitMain(t)
	if got := hint(config.ExceptionRuleTestTimeout); got != "" {
		t.Errorf("unmoved pin: %q", got)
	}
	f.workflow(t, moved, "      - run: true\n")
	got := hint(config.ExceptionRuleTestTimeout)
	for _, want := range []string{"moved from aaaaaaaaaaaa to bbbbbbbbbbbb", "'praetorctl adopt --lock-source-root=<engine checkout at bbbbbbbbbbbb>'",
		"it dates a file only when aaaaaaaaaaaa did not hold the rule yet"} {
		if !strings.Contains(got, want) {
			t.Errorf("moved pin: %q lacks %q", got, want)
		}
	}
	if got := hint(config.ExceptionRuleJobTimeout); got != "" {
		t.Errorf("rule outside the register: %q", got)
	}
}

// Only an arrival entry of the same rule and file closes a file to a new one, only an ordinary
// entry of that rule excepts a former refusal, and a name no entry can hold gets a note instead.
func TestUnenteredFiles_OwnRuleAndFile(t *testing.T) {
	const bot = ".github/workflows/[bot] ci.yml"
	verdicts := map[string]forge.ArrivalFiles{config.ExceptionRuleTestTimeout: {
		Datable: map[string]string{"Makefile": "m", "a.yml": "a", bot: "b"}, Former: map[string]bool{"Makefile": true}}}
	entries := []config.Exception{
		{Rule: config.ExceptionRuleDedupe, Path: "Makefile", Expires: "2026-10-18"},
		{Rule: config.ExceptionRuleTestTimeout, Path: "b.yml", Arrived: arrivalRow},
	}
	open, closed := unenteredFiles(verdicts, entries, time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC))
	if len(open) != 1 || open[0].path != "a.yml" || open[0].digest != "a" {
		t.Errorf("open = %+v; want a.yml alone", open)
	}
	notes := strings.Join(closed, "\n")
	for _, want := range []string{
		bot + " (test-timeout): no entry of the exceptions list can name this file, so no window opens; rename it and rerun adopt",
		"Makefile (test-timeout): the former engine refused this file too",
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
}
