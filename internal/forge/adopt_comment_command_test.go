package forge

import (
	"regexp"
	"strings"
	"testing"
)

// commentBodyTest matches one body test of the adopt-comment conditions: a startsWith or contains call over the
// comment body with a literal, negated or not.
var commentBodyTest = regexp.MustCompile(`(!?)(startsWith|contains)\(github\.event\.comment\.body, '([^']*)'\)`)

// bodyTestHolds evaluates every body test of condition over body, joined by || as the job condition joins them.
func bodyTestHolds(t *testing.T, condition, body string) bool {
	t.Helper()
	tests := commentBodyTest.FindAllStringSubmatch(condition, 8)
	if len(tests) == 0 {
		t.Fatalf("condition holds no comment body test: %q", condition)
	}
	for _, test := range tests {
		held := strings.HasPrefix(body, test[3])
		if test[2] == "contains" {
			held = strings.Contains(body, test[3])
		}
		if held != (test[1] == "!") {
			return true
		}
	}
	return false
}

// TestAdoptCommentStartsOnACommandOnly reads the job and step conditions of adopt-comment.yml and runs their comment
// body tests over planted comments: a comment starting with /adopt or /dogfood starts the job, and a mention later
// in a comment (a path under internal/adopt/, a quoted or later-line command) starts nothing. A comment naming
// internal/adopt/ paths started a red adoption run on main on 2026-12-19.
func TestAdoptCommentStartsOnACommandOnly(t *testing.T) {
	job := adoptJob(t, parseAdoptWorkflow(t), adoptCommentJob)
	condition := strings.ReplaceAll(job.If, "\n", " ")
	for _, body := range []string{"/adopt", "/adopt please", "/dogfood", "/dogfood\nwith a note"} {
		if !bodyTestHolds(t, condition, body) {
			t.Errorf("command %q does not start the job: %q", body, condition)
		}
	}
	for _, body := range []string{
		"The changes are in internal/adopt/checkpoint.go.",
		"Run `/adopt` once this lands.",
		"Thanks.\n/adopt",
		"see .github/actions/praetor-adopt and /dogfood-results",
	} {
		if bodyTestHolds(t, condition, body) {
			t.Errorf("a mention starts the job: %q", body)
		}
	}
	dogfood := job.Steps[mustStepIndex(t, job, func(step workflowStep) bool { return step.Name == "Execute Dogfood Benchmark" })]
	if !bodyTestHolds(t, dogfood.If, "/dogfood") || bodyTestHolds(t, dogfood.If, "/adopt\nthen /dogfood") {
		t.Errorf("the dogfood step does not take a first-line /dogfood only: %q", dogfood.If)
	}
}
