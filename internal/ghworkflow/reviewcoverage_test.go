// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package ghworkflow

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/cordanaLLM/praetor/internal/util"
)

// reviewCoverageBase is the environment the review-event step reads the base branch from.
const reviewCoverageBase = "${{ github.event.pull_request.base.ref }}"

// reviewCoverageFaults returns why the review-event step of spec names coverage wrongly: it names the pull_request
// run as coverage only for the bases the pull_request trigger runs on (the branch list read from the workflow, never a
// second list), says no run covers the skipped jobs for any other base, reads the base from the event, and writes the
// step summary. A review starts the workflow on every base, since pull_request_review has no branch filter.
func reviewCoverageFaults(spec Spec, step *Step) []string {
	branches := sequenceValues(util.YAMLMappingValue(util.YAMLMappingValue(&spec.On, "pull_request"), "branches"))
	if len(branches) == 0 {
		return []string{"the pull_request trigger has no branch list to name coverage for"}
	}
	var faults []string
	wants := map[string]string{
		`case "$BASE" in ` + strings.Join(branches, "|") + `) c="the pull_request run of this head covers them";;`: "coverage named for exactly the pull_request branches " + strings.Join(branches, ", "),
		`*) c="no run covers them: base $BASE is outside the pull_request branches";;`:                             "no coverage named for any other base",
		"GITHUB_STEP_SUMMARY": "the step summary",
	}
	for want, what := range wants {
		if !strings.Contains(step.Run, want) {
			faults = append(faults, "the review-event step lacks "+what+": "+want)
		}
	}
	if base := util.YAMLMappingValue(&step.Env, "BASE"); base == nil || base.Value != reviewCoverageBase {
		faults = append(faults, "the review-event step does not read BASE from "+reviewCoverageBase)
	}
	return faults
}

// reviewCoverageSpec parses a planted workflow for reviewCoverageFaults.
func reviewCoverageSpec(t *testing.T, branches, run string) (Spec, *Step) {
	t.Helper()
	doc := "on:\n  pull_request:\n    branches: [" + branches + "]\njobs:\n  review-gate:\n    steps:\n      - name: Name the jobs a review skips\n" +
		"        env:\n          BASE: " + reviewCoverageBase + "\n        run: '" + strings.ReplaceAll(run, "'", "''") + "'\n"
	var spec Spec
	if err := yaml.Unmarshal([]byte(doc), &spec); err != nil {
		t.Fatalf("planted workflow: %v", err)
	}
	return spec, reviewSkipStep(t, spec)
}

// Positive: the step of the workflow and a planted twin name coverage for exactly the filter. Negative: a case list that
// differs from the filter, a missing fallback, a fixed BASE or no branch filter is a fault. Boundary: one branch.
func TestReviewCoverageFaults(t *testing.T) {
	spec := loadPortabilityWorkflow(t)
	if faults := reviewCoverageFaults(spec, reviewSkipStep(t, spec)); len(faults) != 0 {
		t.Errorf("portability.yml review-event step: %v", faults)
	}
	good := `case "$BASE" in main|lts-*) c="the pull_request run of this head covers them";; ` +
		`*) c="no run covers them: base $BASE is outside the pull_request branches";; esac; echo "$c" | tee -a "$GITHUB_STEP_SUMMARY"`
	cases := []struct {
		name, branches, run string
		faults              int
	}{
		{"filter and step agree", "main, 'lts-*'", good, 0},
		{"one branch", "main", strings.Replace(good, "main|lts-*)", "main)", 1), 0},
		{"the step names a branch the filter does not hold", "main", good, 1},
		{"the step leaves out a branch of the filter", "main, 'lts-*', 'release-*'", good, 1},
		{"no fallback for another base", "main, 'lts-*'", strings.Replace(good, `*) c="no run covers them`, `*) c="covered`, 1), 1},
	}
	for _, tc := range cases {
		planted, step := reviewCoverageSpec(t, tc.branches, tc.run)
		if got := reviewCoverageFaults(planted, step); len(got) != tc.faults {
			t.Errorf("%s: faults %v, want %d", tc.name, got, tc.faults)
		}
	}
	planted, step := reviewCoverageSpec(t, "main, 'lts-*'", good)
	step.Env = yaml.Node{}
	if got := reviewCoverageFaults(planted, step); len(got) != 1 {
		t.Errorf("a step without BASE from the event: faults %v, want 1", got)
	}
	planted.On = yaml.Node{}
	if got := reviewCoverageFaults(planted, step); len(got) != 1 {
		t.Errorf("a workflow without a pull_request branch list: faults %v, want 1", got)
	}
}
