package forge

import (
	"regexp"
	"strings"
	"testing"
)

// commentBodyTest matches one body test of the adopt-comment conditions: a startsWith or contains call over the
// comment body with a literal, negated or not.
var commentBodyTest = regexp.MustCompile(`(!?)(startsWith|contains)\(github\.event\.comment\.body, '([^']*)'\)`)

// bodyTestHolds evaluates the body tests of condition over body as GitHub does: startsWith and contains compare
// without case, and the tests join by the connective that stands between them in condition (|| or &&).
func bodyTestHolds(t *testing.T, condition, body string) bool {
	t.Helper()
	spans := commentBodyTest.FindAllStringSubmatchIndex(condition, 8)
	if len(spans) == 0 {
		t.Fatalf("condition holds no comment body test: %q", condition)
	}
	all := bodyTestsJoinedByAnd(t, condition, spans)
	lower := strings.ToLower(body)
	for _, span := range spans {
		held := bodyTestHeld(condition, span, lower)
		if held && !all {
			return true
		}
		if !held && all {
			return false
		}
	}
	return all
}

// bodyTestsJoinedByAnd reports whether the body tests join by && (true) or || (false); one test joins by neither.
func bodyTestsJoinedByAnd(t *testing.T, condition string, spans [][]int) bool {
	t.Helper()
	if len(spans) < 2 {
		return false
	}
	between := condition[spans[0][1]:spans[1][0]]
	if !strings.Contains(between, "&&") && !strings.Contains(between, "||") {
		t.Fatalf("body tests joined by neither || nor &&: %q", condition)
	}
	return strings.Contains(between, "&&")
}

// bodyTestHeld evaluates one body test (a commentBodyTest match at span) over the lowered body.
func bodyTestHeld(condition string, span []int, lower string) bool {
	literal := strings.ToLower(condition[span[6]:span[7]])
	held := strings.HasPrefix(lower, literal)
	if condition[span[4]:span[5]] == "contains" {
		held = strings.Contains(lower, literal)
	}
	return held != (condition[span[2]:span[3]] == "!")
}

// adoptCommentStep is the condition of the named step of the adopt-comment job.
func adoptCommentStep(t *testing.T, job workflowJob, name string) string {
	t.Helper()
	return job.Steps[mustStepIndex(t, job, func(step workflowStep) bool { return step.Name == name })].If
}

// TestAdoptCommentStartsOnACommandOnly reads the job and step conditions of adopt-comment.yml and runs their comment
// body tests over planted comments: a comment starting with /adopt or /dogfood starts the job, and a mention later
// in a comment (a path under internal/adopt/, a quoted or later-line command) starts nothing. A comment naming
// internal/adopt/ paths started a red adoption run on main on 2026-12-19.
func TestAdoptCommentStartsOnACommandOnly(t *testing.T) {
	job := adoptJob(t, parseAdoptWorkflow(t), adoptCommentJob)
	condition := strings.ReplaceAll(job.If, "\n", " ")
	// GitHub compares without case and takes the prefix as written, so /ADOPT and /adoption start the job too.
	for _, body := range []string{"/adopt", "/adopt please", "/dogfood", "/dogfood\nwith a note", "/ADOPT", "/adoption run"} {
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
}

// TestAdoptCommentStepsSplitOnTheCommand runs the dogfood, adoption and ratchet step conditions over the comments
// that start the job: exactly one of dogfood and adoption runs, and the ratchet runs with the adoption.
func TestAdoptCommentStepsSplitOnTheCommand(t *testing.T) {
	job := adoptJob(t, parseAdoptWorkflow(t), adoptCommentJob)
	dogfood := adoptCommentStep(t, job, "Execute Dogfood Benchmark")
	adopt := adoptCommentStep(t, job, "Execute Fast Adoption")
	ratchet := adoptCommentStep(t, job, "Enforce Monotonic Debt Ratchet")
	for body, wantDogfood := range map[string]bool{
		"/dogfood": true, "/Dogfood now": true, "/adopt": false, "/adopt, not /dogfood": false, "/adopt\nthen /dogfood": false,
	} {
		gotDogfood, gotAdopt, gotRatchet := bodyTestHolds(t, dogfood, body), bodyTestHolds(t, adopt, body), bodyTestHolds(t, ratchet, body)
		if gotDogfood != wantDogfood || gotAdopt == gotDogfood || gotRatchet != gotAdopt {
			t.Errorf("%q: dogfood %v, adoption %v, ratchet %v; want dogfood %v and the other two its opposite",
				body, gotDogfood, gotAdopt, gotRatchet, wantDogfood)
		}
	}
}

// TestBodyTestHoldsReadsTheConnective evaluates && and || joins and refuses a condition with neither.
func TestBodyTestHoldsReadsTheConnective(t *testing.T) {
	either := "(startsWith(github.event.comment.body, '/a') || startsWith(github.event.comment.body, '/b'))"
	both := "(startsWith(github.event.comment.body, '/a') && contains(github.event.comment.body, 'x'))"
	if !bodyTestHolds(t, either, "/b") || bodyTestHolds(t, both, "/a") || !bodyTestHolds(t, both, "/a x") {
		t.Errorf("connective not read: either(/b)=%v both(/a)=%v both(/a x)=%v",
			bodyTestHolds(t, either, "/b"), bodyTestHolds(t, both, "/a"), bodyTestHolds(t, both, "/a x"))
	}
}
