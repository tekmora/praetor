package forge

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// commentBodyTest matches one body test of the adopt-comment conditions: a startsWith or contains call over the
// comment body with a literal, negated or not.
var commentBodyTest = regexp.MustCompile(`(!?)(startsWith|contains)\(github\.event\.comment\.body, '([^']*)'\)`)

// bodyTestHolds evaluates one or two commentBodyTest matches in condition over body as GitHub does: startsWith and
// contains compare without case, and two tests join by the sole connective between them (|| or &&). Conditions with
// zero or more than two body tests, or whose text between two body tests holds neither or both of || and &&, return an
// error.
func bodyTestHolds(condition, body string) (bool, error) {
	spans := commentBodyTest.FindAllStringSubmatchIndex(condition, 3)
	if len(spans) == 0 {
		return false, fmt.Errorf("condition holds no comment body test: %q", condition)
	}
	all, err := bodyTestsJoinedByAnd(condition, spans)
	if err != nil {
		return false, err
	}
	lower := strings.ToLower(body)
	for _, span := range spans {
		held := bodyTestHeld(condition, span, lower)
		if held && !all {
			return true, nil
		}
		if !held && all {
			return false, nil
		}
	}
	return all, nil
}

// bodyTestsJoinedByAnd reports whether two body tests join by && (true) or || (false); a single test returns false,
// and more than two tests or a gap between two tests with neither or both of || and && returns an error.
func bodyTestsJoinedByAnd(condition string, spans [][]int) (bool, error) {
	if len(spans) < 2 {
		return false, nil
	}
	if len(spans) > 2 {
		return false, fmt.Errorf("condition holds more than two comment body tests: %q", condition)
	}
	between := condition[spans[0][1]:spans[1][0]]
	hasAnd, hasOr := strings.Contains(between, "&&"), strings.Contains(between, "||")
	if !hasAnd && !hasOr {
		return false, fmt.Errorf("body tests joined by neither || nor &&: %q", condition)
	}
	if hasAnd && hasOr {
		return false, fmt.Errorf("body tests mix && and ||: %q", condition)
	}
	return hasAnd, nil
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

// TestAdoptCommentStartsOnACommandOnly reads the job condition of adopt-comment.yml and runs its comment body tests
// over planted comments: a comment starting with /adopt or /dogfood starts the job, while an empty body, leading
// whitespace before a command, a command after a blank first line, or a mention later in a comment (a path under
// internal/adopt/, a quoted or later-line command) starts nothing. A comment naming internal/adopt/ paths started a red
// adoption run on main on 2026-12-19.
func TestAdoptCommentStartsOnACommandOnly(t *testing.T) {
	job := adoptJob(t, parseAdoptWorkflow(t), adoptCommentJob)
	condition := strings.ReplaceAll(job.If, "\n", " ")
	// GitHub compares without case and takes the prefix as written, so /ADOPT and /adoption start the job too.
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"adopt_bare", "/adopt", true},
		{"adopt_trailing_words", "/adopt please", true},
		{"dogfood_bare", "/dogfood", true},
		{"dogfood_multiline", "/dogfood\nwith a note", true},
		{"adopt_uppercase", "/ADOPT", true},
		{"adopt_prefix_extension", "/adoption run", true},
		{"empty_body", "", false},
		{"leading_space_before_adopt", " /adopt", false},
		{"leading_tab_before_dogfood", "\t/dogfood", false},
		{"adopt_after_blank_first_line", "\n/adopt", false},
		{"dogfood_after_crlf_blank_first_line", "\r\n/dogfood", false},
		{"internal_adopt_path_mention", "The changes are in internal/adopt/checkpoint.go.", false},
		{"quoted_adopt_mention", "Run `/adopt` once this lands.", false},
		{"adopt_on_second_line", "Thanks.\n/adopt", false},
		{"action_and_dogfood_path_mention", "see .github/actions/praetor-adopt and /dogfood-results", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := bodyTestHolds(condition, tc.body)
			if err != nil || got != tc.want {
				t.Errorf("body %q: got (%v, %v), want (%v, nil) for %q", tc.body, got, err, tc.want, condition)
			}
		})
	}
}

// TestAdoptCommentStepsSplitOnTheCommand runs the dogfood, adoption and ratchet step conditions over comments that
// start the job, including commands that mention the other command on the same or a later line: exactly one of dogfood
// and adoption runs, and the ratchet runs only with adoption.
func TestAdoptCommentStepsSplitOnTheCommand(t *testing.T) {
	job := adoptJob(t, parseAdoptWorkflow(t), adoptCommentJob)
	dogfood := adoptCommentStep(t, job, "Execute Dogfood Benchmark")
	adopt := adoptCommentStep(t, job, "Execute Fast Adoption")
	ratchet := adoptCommentStep(t, job, "Enforce Monotonic Debt Ratchet")
	for _, tc := range []struct {
		name, body  string
		wantDogfood bool
	}{
		{"dogfood_bare", "/dogfood", true},
		{"dogfood_uppercase_with_note", "/Dogfood now", true},
		{"dogfood_mentions_adopt_same_line", "/dogfood, not /adopt", true},
		{"dogfood_mentions_adopt_next_line", "/dogfood\nthen /adopt", true},
		{"dogfood_mentions_adopt_path", "/dogfood internal/adopt/checkpoint.go", true},
		{"adopt_bare", "/adopt", false},
		{"adopt_mentions_dogfood_same_line", "/adopt, not /dogfood", false},
		{"adopt_mentions_dogfood_next_line", "/adopt\nthen /dogfood", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotDogfood, errDogfood := bodyTestHolds(dogfood, tc.body)
			gotAdopt, errAdopt := bodyTestHolds(adopt, tc.body)
			gotRatchet, errRatchet := bodyTestHolds(ratchet, tc.body)
			if err := errors.Join(errDogfood, errAdopt, errRatchet); err != nil {
				t.Fatalf("evaluate step conditions: %v", err)
			}
			if gotDogfood != tc.wantDogfood || gotAdopt == gotDogfood || gotRatchet != gotAdopt {
				t.Errorf("%q: dogfood=%v adoption=%v ratchet=%v; want dogfood=%v, adoption=%v, ratchet=%v",
					tc.body, gotDogfood, gotAdopt, gotRatchet, tc.wantDogfood, !tc.wantDogfood, !tc.wantDogfood)
			}
		})
	}
}

// TestBodyTestHoldsReadsTheConnective evaluates || and && joins and refuses conditions with zero or more than two body
// tests, neither connective, or mixed && and || between two body tests.
func TestBodyTestHoldsReadsTheConnective(t *testing.T) {
	const (
		testA = "startsWith(github.event.comment.body, '/a')"
		testB = "startsWith(github.event.comment.body, '/b')"
		testX = "contains(github.event.comment.body, 'x')"
	)
	either, both := "("+testA+" || "+testB+")", "("+testA+" && "+testX+")"
	for _, tc := range []struct {
		name, condition, body string
		want                  bool
	}{
		{"or_first_branch", either, "/a", true},
		{"or_second_branch", either, "/b", true},
		{"or_neither_branch", either, "/c", false},
		{"and_missing_second", both, "/a", false},
		{"and_missing_first", both, "/b x", false},
		{"and_both_hold", both, "/a x", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := bodyTestHolds(tc.condition, tc.body); err != nil || got != tc.want {
				t.Errorf("bodyTestHolds(%q, %q) = (%v, %v), want (%v, nil)", tc.condition, tc.body, got, err, tc.want)
			}
		})
	}
	for _, tc := range []struct{ name, condition, wantErr string }{
		{"zero_body_tests", "github.event_name == 'issue_comment'", "no comment body test"},
		{"neither_connective", "(" + testA + " == " + testB + ")", "neither || nor &&"},
		{"three_body_tests", "(" + testA + " || " + testB + " || " + testX + ")", "more than two"},
		{"four_body_tests", "(" + testA + " && " + testB + " && " + testX + " && " + testA + ")", "more than two"},
		{"mixed_connectives_adjacent", "(" + testA + " && || " + testB + ")", "mix && and ||"},
		{"mixed_connectives_with_clause", "(" + testA + " && github.event.issue.pull_request || " + testB + ")", "mix && and ||"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := bodyTestHolds(tc.condition, "/a"); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("bodyTestHolds(%q) = (%v, %v), want error containing %q", tc.condition, got, err, tc.wantErr)
			}
		})
	}
}
