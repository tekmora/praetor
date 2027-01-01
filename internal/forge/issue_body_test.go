package forge

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// Positive: GetIssue reads one issue with its body, labels and sub-issue progress, and
// EditIssueBody PATCHes the body alone.
func TestGitHubDriver_GetIssueEditIssueBody_Positive(t *testing.T) {
	gh, fake := newFakeForge(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		if r.Method == http.MethodGet {
			writeJSON(t, w, http.StatusOK, map[string]any{
				"number": 12, "title": "Epic", "state": "open", "body": "- [ ] #13",
				"labels":             []map[string]string{{"name": "epic"}},
				"sub_issues_summary": map[string]int{"total": 3, "completed": 2, "percent_completed": 66},
			})
			return
		}
		writeJSON(t, w, http.StatusOK, map[string]any{"number": 12})
	})
	ctx := context.Background()

	issue, err := gh.GetIssue(ctx, 12)
	if err != nil {
		t.Fatalf("GetIssue: %v", err)
	}
	if issue.ID != 12 || issue.Body != "- [ ] #13" || len(issue.Labels) != 1 || issue.Labels[0] != "epic" {
		t.Fatalf("unexpected issue: %+v", issue)
	}
	if issue.SubIssues == nil || issue.SubIssues.Total != 3 || issue.SubIssues.Completed != 2 {
		t.Fatalf("sub-issue progress not read: %+v", issue.SubIssues)
	}
	if fake.requests[0].Path != "/repos/acme/widgets/issues/12" {
		t.Fatalf("unexpected read path %s", fake.requests[0].Path)
	}

	if err := gh.EditIssueBody(ctx, 12, "- [x] #13"); err != nil {
		t.Fatalf("EditIssueBody: %v", err)
	}
	patch := fake.requests[1]
	if patch.Method != http.MethodPatch || patch.Path != "/repos/acme/widgets/issues/12" {
		t.Fatalf("unexpected edit request: %s %s", patch.Method, patch.Path)
	}
	if len(patch.Body) != 1 || patch.Body["body"] != "- [x] #13" {
		t.Fatalf("the edit must carry the body alone: %s", patch.Raw)
	}
}

// Negative: a refused read, a pull request, a mismatched number and a refused edit are
// errors; an invalid number never reaches the forge.
func TestGitHubDriver_GetIssueEditIssueBody_Negative(t *testing.T) {
	gh, fake := newFakeForge(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/7"):
			writeJSON(t, w, http.StatusOK, map[string]any{"number": 7, "title": "PR", "pull_request": map[string]string{"url": "u"}})
		case strings.HasSuffix(r.URL.Path, "/8"):
			writeJSON(t, w, http.StatusOK, map[string]any{"number": 9, "title": "other"})
		default:
			writeJSON(t, w, http.StatusForbidden, map[string]any{"message": "no"})
		}
	})
	ctx := context.Background()

	for _, number := range []int{5, 7, 8} {
		if _, err := gh.GetIssue(ctx, number); err == nil {
			t.Errorf("GetIssue(%d) accepted a refused, pull-request or mismatched read", number)
		}
	}
	if err := gh.EditIssueBody(ctx, 5, "x"); err == nil {
		t.Fatal("expected an error for a 403 edit")
	}
	before := len(fake.requests)
	if _, err := gh.GetIssue(ctx, 0); err == nil {
		t.Fatal("expected an error for issue number 0")
	}
	if err := gh.EditIssueBody(ctx, -1, "x"); err == nil {
		t.Fatal("expected an error for a negative issue number")
	}
	if len(fake.requests) != before {
		t.Fatalf("an invalid number reached the forge: %d requests", len(fake.requests)-before)
	}
}

// Boundary: an empty body is a valid edit, and an issue without sub-issue progress reads
// as nil rather than as zero sub-issues.
func TestGitHubDriver_GetIssueEditIssueBody_Boundary(t *testing.T) {
	gh, fake := newFakeForge(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		writeJSON(t, w, http.StatusOK, map[string]any{"number": 3, "title": "Plain", "state": "closed"})
	})
	ctx := context.Background()

	issue, err := gh.GetIssue(ctx, 3)
	if err != nil || issue.SubIssues != nil || issue.State != "closed" {
		t.Fatalf("plain issue: %+v, %v", issue, err)
	}
	if err := gh.EditIssueBody(ctx, 3, ""); err != nil {
		t.Fatalf("empty body edit: %v", err)
	}
	if raw := fake.requests[1].Raw; raw != `{"body":""}` {
		t.Fatalf("empty body must be sent explicitly, got %s", raw)
	}
}

// GetIssue tells an issue that is gone from a number that is no issue, and neither from a read the forge refuses or an answer that names no
// issue at all.
func TestGitHubDriver_GetIssue_NamesWhatIsMissing(t *testing.T) {
	answers := map[string]struct {
		status int
		body   map[string]any
	}{
		"5": {http.StatusForbidden, map[string]any{"message": "no"}}, "7": {http.StatusOK, map[string]any{"number": 7, "pull_request": map[string]string{"url": "u"}}},
		"8": {http.StatusOK, map[string]any{"number": 9}}, "10": {http.StatusNotFound, map[string]any{"message": "Not Found"}},
		"11": {http.StatusGone, map[string]any{"message": "This issue was deleted"}},
		"12": {http.StatusOK, map[string]any{}}, "13": {http.StatusOK, nil}, "14": {http.StatusOK, map[string]any{"number": -14}},
	}
	gh, _ := newFakeForge(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		answer := answers[r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]]
		writeJSON(t, w, answer.status, answer.body)
	})
	for number, want := range map[int][2]bool{5: {false, false}, 7: {false, true}, 8: {false, true}, 10: {true, false}, 11: {true, false},
		12: {false, false}, 13: {false, false}, 14: {false, false}} {
		_, err := gh.GetIssue(t.Context(), number)
		if got := [2]bool{errors.Is(err, ErrIssueGone), errors.Is(err, ErrNotAnIssue)}; err == nil || got != want {
			t.Errorf("GetIssue(%d): %v is gone and no issue %v, want %v", number, err, got, want)
		}
	}
}

// Positive: lines the forge shows as text are named, also behind a block in a list, and with carriage returns. Negative: lines of a code block, of
// raw HTML and of a comment, at any depth, and each line of a body that is nested too deeply.
func TestPlainLines_CommentsAndCodeBlocks(t *testing.T) {
	for body, want := range map[string][]int{
		"a\n<!-- x -->\nb":                       {0, 2},
		"a\n\n   <!--\nhidden\n-->\nb":           {0, 1, 5},
		"<!-- a --> <!--\n```\nin code\n```\nb":  {1, 3, 4},
		"```\n<!--\n```\nb":                      {0, 2, 3},
		"<!--\n```\n-->\nb":                      {3},
		"Write `<!--` first\nb":                  {0, 1},
		"a\n\n    <!--\n\nb":                     {0, 1, 3, 4},
		"- item\n\n  <!--\n\nb":                  {0, 1, 4},
		"- item\n\n  ```\n  in code\n  ```\nb":   {0, 1, 2, 4, 5},
		"<details>\nraw\n\ntext\n\n</details>\n": {2, 3, 4, 6},
		"a\r\n\r\n<!--\r\nhidden\r\n-->\r\nb":    {0, 1, 5},
		strings.Repeat("> ", 200) + "a":          nil,
	} {
		if got := PlainLines(body); !slices.Equal(got, want) {
			t.Errorf("%q: %v, want %v", body[:min(len(body), 60)], got, want)
		}
	}
}

// Positive: a listed issue has the address of its page, not the one of the API.
func TestGitHubDriver_ListIssuesReadsTheAddress(t *testing.T) {
	gh, _ := newFakeForge(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		writeJSON(t, w, http.StatusOK, []map[string]any{{"number": 7, "title": "a", "state": "open",
			"url": "https://api.forge.test/repos/a/b/issues/7", "html_url": "https://forge.test/a/b/issues/7"}})
	})
	listed, err := gh.ListIssues(t.Context(), "all")
	if err != nil || len(listed) != 1 || listed[0].URL != "https://forge.test/a/b/issues/7" {
		t.Errorf("%+v, %v", listed, err)
	}
}

// oneIssueForge lists issue #7 and creates #8.
func oneIssueForge(t *testing.T) *GitHubDriver {
	t.Helper()
	gh, _ := newFakeForge(t, func(w http.ResponseWriter, r *http.Request, _ int) {
		if r.Method == http.MethodPost {
			writeJSON(t, w, http.StatusCreated, map[string]any{"number": 8, "title": "New", "state": "open"})
			return
		}
		writeJSON(t, w, http.StatusOK, []map[string]any{{"number": 7, "title": "a", "state": "open", "html_url": "https://forge.test/a/b/issues/7"}})
	})
	return gh
}

// assertListed checks which of the numbers 0, 7, 8 and 9 the batch lists.
func assertListed(t *testing.T, batch *IssueBatch, want ...int) {
	t.Helper()
	var got []int
	for _, number := range []int{0, 7, 8, 9} {
		if batch.Listed(number) {
			got = append(got, number)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("listed %v, want %v", got, want)
	}
}

// Address and Listed on a prepared batch. Positive: what the inventory holds and what Ensure creates is listed. Negative: another number is
// not.
func TestIssueBatch_AddressAndListed(t *testing.T) {
	spec := IssueSpec{Title: "New", Body: "text"}
	batch, err := PrepareIssueBatch(t.Context(), oneIssueForge(t), []IssueSpec{spec})
	if err != nil {
		t.Fatal(err)
	}
	if got := batch.Address(); got != "https://forge.test/a/b/issues/" {
		t.Errorf("address %q", got)
	}
	assertListed(t, batch, 7)
	if _, err := batch.Ensure(t.Context(), spec); err != nil {
		t.Fatal(err)
	}
	assertListed(t, batch, 7, 8)
}

// Boundary: an empty inventory has no address and lists nothing.
func TestIssueBatch_EmptyInventory(t *testing.T) {
	gh, _ := newFakeForge(t, func(w http.ResponseWriter, _ *http.Request, _ int) {
		writeJSON(t, w, http.StatusOK, []map[string]any{})
	})
	batch, err := PrepareIssueBatch(t.Context(), gh, []IssueSpec{{Title: "New", Body: "text"}})
	if err != nil {
		t.Fatal(err)
	}
	if batch.Address() != "" {
		t.Errorf("address %q", batch.Address())
	}
	assertListed(t, batch)
}

// Positive: the address comes from the first listed issue that has one for its own number. Negative: none, and one for another number.
func TestIssueAddress_FromTheInventory(t *testing.T) {
	for want, issues := range map[string][]IssueSpec{
		"https://forge.test/a/b/issues/": {{ID: 1}, {ID: 2, URL: "https://forge.test/a/b/issues/2"}, {ID: 3, URL: "https://forge.test/c/d/issues/3"}},
		"":                               {{ID: 1}, {ID: 2, URL: "https://forge.test/a/b/issues/12"}},
	} {
		if got := issueAddress(issues); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
