// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package ghworkflow

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestTargetedReviewRelease exercises the rendered scheduler without contacting the forge.
func TestTargetedReviewRelease(t *testing.T) {
	sha := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name, number, head string
		wantError, rerun   bool
	}{
		{"current", "1", sha, false, true},
		{"stale", "1", strings.Repeat("b", 40), false, false},
		{"number only", "1", "", true, false},
		{"head only", "", sha, true, false},
		{"bad number", "1/2", sha, true, false},
		{"trailing newline", "1\n", sha, true, false},
		{"short head", "1", "abc", true, false},
		{"bad head", "1", strings.Repeat("x", 40), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := reviewFixtures(t)
			prepareTargetedReview(t, dir, sha)
			writeReviewFixture(t, dir, "event.json", fmt.Sprintf(
				`{"inputs":{"pull_request_number":%q,"expected_head_sha":%q}}`, tc.number, tc.head))
			out, err := runReviewScript(t, dir, "GITHUB_EVENT_NAME=workflow_dispatch\n"+reviewHoldReleaseScript)
			if (err != nil) != tc.wantError {
				t.Fatalf("dispatch: %s %v", out, err)
			}
			checkDispatchCalls(t, dir, tc.rerun)
		})
	}
}

// checkDispatchCalls verifies both the rerun and the scope of reads that precede it.
func checkDispatchCalls(t *testing.T, dir string, rerun bool) {
	t.Helper()
	want := ""
	if rerun {
		want = "42\n"
	}
	data, err := readReviewFixture(t, dir, "reruns")
	if err != nil && !os.IsNotExist(err) || string(data) != want {
		t.Errorf("reruns: %q, %v", data, err)
	}
	calls, err := readReviewFixture(t, dir, "calls")
	if err != nil && !os.IsNotExist(err) || strings.Contains(string(calls), "pulls?") {
		t.Errorf("targeted dispatch scanned other pulls: %q %v", calls, err)
	}
	if rerun && strings.Count(string(calls), "repos/fixture/repo/pulls/1") != 2 {
		t.Error("must read the requested head before the scan and revalidate it before rerunning")
	}
}

// prepareTargetedReview gives each API response the same full commit id.
func prepareTargetedReview(t *testing.T, dir, sha string) {
	t.Helper()
	for _, name := range []string{"runs.json", "threads.json", "current-pr.json"} {
		data, err := readReviewFixture(t, dir, name)
		if err != nil {
			t.Fatal(err)
		}
		body := strings.ReplaceAll(string(data), `:"head"`, `:"`+sha+`"`)
		body = strings.Replace(body, `"state":"open"`, `"number":1,"state":"open"`, 1)
		writeReviewFixture(t, dir, name, body)
	}
}

// TestReviewDispatchHeadRace changes the head between selection and the final eligibility check.
func TestReviewDispatchHeadRace(t *testing.T) {
	dir := reviewFixtures(t)
	sha := strings.Repeat("a", 40)
	prepareTargetedReview(t, dir, sha)
	writeReviewFixture(t, dir, "event.json", fmt.Sprintf(
		`{"inputs":{"pull_request_number":"1","expected_head_sha":%q}}`, sha))
	// Selection reads current-pr.json. Once the candidate has set PR_NUMBER,
	// the same endpoint returns the updated current-pr-1.json instead.
	writeReviewFixture(t, dir, "current-pr-1.json", fmt.Sprintf(
		`{"number":1,"state":"open","draft":false,"head":{"sha":%q}}`, strings.Repeat("b", 40)))
	out, err := runReviewScript(t, dir, "PR_NUMBER=0\nGITHUB_EVENT_NAME=workflow_dispatch\n"+reviewHoldReleaseScript)
	if err != nil {
		t.Fatalf("dispatch: %s %v", out, err)
	}
	calls, err := readReviewFixture(t, dir, "calls")
	if err != nil || strings.Count(string(calls), "repos/fixture/repo/pulls/1") != 2 {
		t.Fatalf("head revalidation missing: %q %v", calls, err)
	}
	if data, err := readReviewFixture(t, dir, "reruns"); !os.IsNotExist(err) {
		t.Errorf("head changed before rerun: %q %v", data, err)
	}
}

// TestReviewDispatchAmbiguousRun rejects runs that the selected head shares with a different pull request.
func TestReviewDispatchAmbiguousRun(t *testing.T) {
	sha := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name, refs, newer string
	}{
		{"unlinked", "[]", ""},
		{"unrelated", `[{"number":2}]`, ""},
		{"shared", `[{"number":1},{"number":2}]`, ""},
		{"newer unlinked success", "[]", "success"},
		{"newer shared running", `[{"number":1},{"number":2}]`, "in_progress"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := reviewFixtures(t)
			prepareTargetedReview(t, dir, sha)
			writeReviewFixture(t, dir, "current-pr.json", fmt.Sprintf(
				`{"number":1,"state":"open","draft":false,"head":{"sha":%q,"repo":{"full_name":"fixture/fork"}}}`, sha))
			writeReviewFixture(t, dir, "event.json", fmt.Sprintf(
				`{"inputs":{"pull_request_number":"1","expected_head_sha":%q}}`, sha))
			runs := strings.Replace(reviewForkRun("fixture/fork", sha), `"pull_requests":[]`, `"pull_requests":`+tc.refs, 1)
			if tc.newer != "" {
				// The older held run is uniquely linked. Selecting it would
				// supersede a later run that cannot authorize a targeted retry.
				older := strings.Replace(reviewForkRun("fixture/fork", sha), `"pull_requests":[]`, `"pull_requests":[{"number":1}]`, 1)
				runs = strings.NewReplacer(`"id":42`, `"id":43`, `"run_number":8`, `"run_number":9`).Replace(runs)
				if tc.newer == "success" {
					runs = strings.Replace(runs, `"failure"`, `"success"`, 1)
				} else {
					runs = strings.Replace(runs, `"status":"completed","conclusion":"failure"`, `"status":"in_progress","conclusion":null`, 1)
				}
				runs = strings.TrimSuffix(older, "]}") + "," + strings.TrimPrefix(runs, `{"workflow_runs":[`)
			}
			writeReviewFixture(t, dir, "runs.json", runs)
			out, err := runReviewScript(t, dir, "GITHUB_EVENT_NAME=workflow_dispatch\n"+reviewHoldReleaseScript)
			if err != nil {
				t.Fatalf("dispatch: %s %v", out, err)
			}
			checkDispatchCalls(t, dir, false)
		})
	}
}
