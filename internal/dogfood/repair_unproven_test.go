// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package dogfood

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// waivedSuiteWithFailure is waivedUnreadReport with a failed transcript case beside the verified, waived one.
func waivedSuiteWithFailure(t *testing.T) *SuiteReport {
	t.Helper()
	report := waivedUnreadReport(t)
	report.Cases = append(report.Cases, repairTestReport(t, 1).Cases[0])
	report.Status, report.Verified = "failed", false
	return report
}

// plannedRepairs saves data beside the run of report, loads it and plans its repairs.
func plannedRepairs(t *testing.T, report *SuiteReport, data []byte) *RepairPlan {
	t.Helper()
	loaded, err := loadBesideRun(t, report, data)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	plan, err := PlanRepairs(t.Context(), loaded, repairTestPolicy(t))
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	return plan
}

// jobPlanText is plan as it is saved; a plan that does not hold one job to be reviewed fails the test.
func jobPlanText(t *testing.T, plan *RepairPlan) string {
	t.Helper()
	text, err := encodeRepairPlan(plan)
	if err != nil || plan.Status != "ready_for_review" || len(plan.Jobs) != 1 {
		t.Fatalf("plan: %v %s", err, text)
	}
	return string(text)
}

// renameAway moves path aside and returns what moves it back.
func renameAway(t *testing.T, path string) func() {
	t.Helper()
	if err := os.Rename(path, path+".gone"); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := os.Rename(path+".gone", path); err != nil {
			t.Fatal(err)
		}
	}
}

// A verified case whose committed manifest or checkout cannot be read is named as unproven, in the saved plan too. The failed case
// beside it is planned under the same job ID as with the manifest at hand.
func TestRepairPlansAFailedCaseBesideAnUnprovenOne(t *testing.T) {
	report := waivedSuiteWithFailure(t)
	saved := marshalReport(t, report)
	item := &report.Cases[0].Public.Results[0]
	proven := plannedRepairs(t, report, saved)
	if text := jobPlanText(t, proven); strings.Contains(text, `"unproven":`) {
		t.Fatalf("with the manifest at hand: %s", text)
	}
	unproven := func(lost, want string) {
		t.Helper()
		plan := plannedRepairs(t, report, saved)
		text := jobPlanText(t, plan)
		if plan.Jobs[0].ID != proven.Jobs[0].ID || len(plan.Unproven) != 1 ||
			!strings.Contains(text, `"case_id": "public-unread"`) {
			t.Fatalf("%s: %s", lost, text)
		}
		if reason := plan.Unproven[0].Reason; !strings.Contains(reason, want) || !strings.Contains(reason, "rerun required") {
			t.Errorf("%s: reason %q lacks %q", lost, reason, want)
		}
	}
	blob := fixtureRevision(t, item.Checkout, item.SourceSHA+":.standards.yaml")
	restore := renameAway(t, filepath.Join(item.Checkout, ".git", "objects", blob[:2], blob[2:]))
	unproven("manifest object gone", "git cat-file blob")
	restore()
	renameAway(t, item.Checkout)
	unproven("checkout gone", strconv.Quote(item.Checkout))
}

// With no failed case the report has nothing else to plan, so the unproven case refuses it: never a plan that says no_failures.
func TestRepairRefusesAnUnprovenCaseWithNothingElseToPlan(t *testing.T) {
	report := waivedUnreadReport(t)
	report.retained = runFolder(report)
	saved := marshalReport(t, report)
	policy := repairTestPolicy(t)
	if plan, err := PlanRepairs(t.Context(), report, policy); err != nil || plan.Status != "no_failures" || plan.Unproven != nil {
		t.Fatalf("with the checkout at hand: %+v %v", plan, err)
	}
	renameAway(t, report.Cases[0].Public.Results[0].Checkout)
	if _, err := loadBesideRun(t, report, saved); !errors.Is(err, errRepairUnreadManifest) ||
		!strings.Contains(err.Error(), "repair case 1: ") {
		t.Errorf("load: %v", err)
	}
	if plan, err := PlanRepairs(t.Context(), report, policy); plan != nil || !errors.Is(err, errRepairUnreadManifest) {
		t.Errorf("plan: %+v %v", plan, err)
	}
}

// Only a manifest that cannot be read stays with its case. Every other defect refuses the whole report, the failed case with it,
// with the checkout at hand or gone.
func TestRepairRefusesEveryOtherDefectBesideAnUnprovenCase(t *testing.T) {
	report := waivedSuiteWithFailure(t)
	refused := func(name, want string, edit savedUnreadEdit) {
		t.Helper()
		_, err := loadEditedReport(t, report, edit)
		if err == nil || errors.Is(err, errRepairUnreadManifest) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want %q, got %v", name, want, err)
		}
	}
	refused("edited entry", "does not declare",
		eachDecision(t, func(_, entry map[string]any) { entry["reason"] = "other words" }))
	renameAway(t, report.Cases[0].Public.Results[0].Checkout)
	refused("changed unread unit without an entry", "Unread shell: touched gate.sh:3: ", changedToo(t, "gate.sh"))
	refused("entry of another file", "excuses nothing",
		eachDecision(t, func(_, entry map[string]any) { entry["path"] = "other.sh" }))
	refused("decided outside the run", "outside its run", eachDecision(t, func(decision, _ map[string]any) {
		decision["decided_at"] = time.Now().AddDate(0, 0, -2).Format(time.RFC3339)
	}))
}

// One unproven case refuses a report with no failed case, although the other verified case in it is proven.
func TestRepairRefusesAnUnprovenCaseBesideAProvenOne(t *testing.T) {
	replayed, err := RunSuite(t.Context(), suiteOptions(t, suiteFixture(t, suiteFixtureRecord)))
	if err != nil {
		t.Fatal(err)
	}
	report := waivedUnreadReport(t)
	report.retained = runFolder(report)
	report.Cases = append(report.Cases, replayed.Cases[0])
	policy := repairTestPolicy(t)
	if plan, err := PlanRepairs(t.Context(), report, policy); err != nil || plan.Status != "no_failures" || plan.Unproven != nil {
		t.Fatalf("with the checkout at hand: %+v %v", plan, err)
	}
	renameAway(t, report.Cases[0].Public.Results[0].Checkout)
	if plan, err := PlanRepairs(t.Context(), report, policy); plan != nil || !errors.Is(err, errRepairUnreadManifest) {
		t.Errorf("one case of two unproven: %+v %v", plan, err)
	}
}

// A context that ends during the replay is the answer, not a case named unproven: what could not be read then says nothing of
// the checkout.
func TestRepairReturnsAnEndedContextNotAnUnprovenCase(t *testing.T) {
	report := waivedSuiteWithFailure(t)
	report.retained = runFolder(report)
	if unproven, err := validateRepairCases(t.Context(), report); err != nil || unproven != nil {
		t.Fatalf("with a live context: %+v %v", unproven, err)
	}
	ended, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	unproven, err := validateRepairCases(ended, report)
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errRepairUnreadManifest) || unproven != nil {
		t.Errorf("past its deadline: %+v %v", unproven, err)
	}
}
