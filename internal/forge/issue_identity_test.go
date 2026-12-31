// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"errors"
	"strings"
	"testing"
)

// Only a whole line of the exact form that starts in the first column is a marker. The last one outside a code block counts.
func TestIssueIdentity_Lines(t *testing.T) {
	marker := issueMarker("epic/task-1")
	for _, tc := range []struct{ name, body, want string }{
		{"none", "text", ""},
		{"empty", "", ""},
		{"last line", "text\n\n" + marker + "\n", "epic/task-1"},
		{"line ends of Windows", "text\r\n" + marker + "\r\n", "epic/task-1"},
		{"in a sentence", "the line " + marker + " names it", ""},
		{"quoted", "> " + marker, ""},
		{"capital letters", "<!-- praetor-issue: Epic/Task-1 -->", ""},
		{"more words", "<!-- praetor-issue: epic/task-1 now -->", ""},
		{"too long", issueMarker(strings.Repeat("a", 129)), ""},
		{"two", issueMarker("epic/task-2") + "\n" + marker, "epic/task-1"},
		{"in a code block", "```text\n" + marker + "\n```\n", ""},
		{"in a code block of tildes", "~~~\n" + marker + "\n~~~\n", ""},
		{"in an indented block", "    " + marker, ""},
		{"below a code block of a list item", "1. ```bash\n   make\n   ```\n\n" + marker, "epic/task-1"},
		{"below a code block of a bullet", "- ~~~\n  make\n  ~~~\n" + marker, "epic/task-1"},
		{"below a quoted code block", "> ```\n> make\n> ```\n" + marker, "epic/task-1"},
		{"below a quoted code block in a list", "- > ```\n  > make\n  > ```\n" + marker, "epic/task-1"},
		{"in a code block below a quoted one", "> ```\n> x\n> ```\n```\n" + issueMarker("epic/task-2") + "\n```\n\n" + marker, "epic/task-1"},
		{"behind a fence that stands too deep to close", "```markdown\n    ```\n" + marker + "\n```\n", ""},
		{"behind a tab in front of the fence", "```markdown\n\t```\n" + marker + "\n```\n", ""},
		{"behind a list item that ends with an open block", "- ```\n      ```\n" + marker + "\n  ```\n", "epic/task-1"},
		{"below a fence of an item closed one column deeper", "1. step\n\n   ```\n   make\n    ```\n\n" + marker, "epic/task-1"},
		{"below that one, in front of another block", "1. step\n\n   ```\n   make\n    ```\n\n" + marker + "\n\n```\nmake\n```\n", "epic/task-1"},
		{"below that one, in front of a block with another marker",
			"1. step\n\n   ```\n   make\n    ```\n\n" + marker + "\n\n```\n" + issueMarker("epic/task-2") + "\n```\n", "epic/task-1"},
		{"below a fence of an item with a tab, closed two columns deeper", "-\t```\n\tmake\n      ```\n" + marker, "epic/task-1"},
		{"below a fence closed three columns in", "```\nmake\n   ```\n" + marker, "epic/task-1"},
		{"below the block of a nested item", "- a\n  - b\n\n    ```\n    make\n    ```\n\n" + marker, "epic/task-1"},
		{"below the block of an item with a tab", "-\t```\n\tmake\n\t```\n" + marker, "epic/task-1"},
		{"between fences one column in, behind one too deep to close", " ```\n    ```\n" + marker + "\n ```\n", ""},
		{"below that block", " ```\n    ```\n" + issueMarker("epic/task-2") + "\n ```\n\n" + marker + "\n\n```\nmake\n```\n", "epic/task-1"},
		{"below an example of a fence, indented by four", "text\n\n    ```\n\n" + marker + "\n\n```\n" + issueMarker("epic/task-2") + "\n```\n", "epic/task-1"},
		{"below a block of a list item closed with a tab", "- step\n\n  ```\n  make\n  \t```\n\n" + marker, "epic/task-1"},
		{"behind the end of a list item with an open block", "- ```\n  make\n" + marker, "epic/task-1"},
		{"in a list item", "- text\n\n  " + marker, ""},
		{"in a block with line ends of Windows", "```\r\n" + marker + "\r\n```\r\n", ""},
		{"below a block with line ends of Windows", "```\r\nmake\r\n```\r\n" + marker + "\r\n", "epic/task-1"},
		{"behind an open code block", "```\nmake\n" + marker, ""},
		{"below a code block", "```\n" + issueMarker("epic/task-2") + "\n```\n" + marker, "epic/task-1"},
		{"ends an open comment", "Intro\n\n<!-- TODO: fill in\n" + marker + "\n", "epic/task-1"},
		{"ends an open comment above a blank line", "<!-- draft\n\n" + marker, "epic/task-1"},
		{"ends an open comment, with an end of its own below", "<!--\n" + marker + "\n-->\n", "epic/task-1"},
		{"ends an open comment with line ends of Windows", "<!-- draft\r\n" + marker + "\r\n", "epic/task-1"},
		{"ends a declaration", "<!X\n" + marker, "epic/task-1"},
		{"below many lines", strings.Repeat("line\n", 5*MaxLinesLimit) + marker, "epic/task-1"},
	} {
		if got := issueIdentity(tc.body); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The marker line goes below a body, and above one that leaves a code block open. A body where it cannot be read back is refused, since each
// run would add one more. A marked body stays as it is.
func TestWithIssueMarker(t *testing.T) {
	marker, other := issueMarker("epic/task-1"), issueMarker("epic/task-2")
	for _, tc := range []struct{ name, body, want string }{
		{"empty", "", marker + "\n"},
		{"text", "text\n\n", "text\n\n" + marker + "\n"},
		{"marked", "text\n" + marker, "text\n" + marker},
		{"another marker above", other + "\ntext", other + "\ntext\n\n" + marker + "\n"},
		{"open code block", "text\n```\ncode", marker + "\n\ntext\n```\ncode"},
		{"another marker above an open code block", other + "\n```\ncode", ""},
		{"open comment", "text\n\n<!-- draft\n", "text\n\n<!-- draft\n\n" + marker + "\n"},
		{"100 list items in one line", strings.Repeat("- ", 100) + "x", strings.Repeat("- ", 100) + "x\n\n" + marker + "\n"},
		{"101 list items in one line", strings.Repeat("- ", 101) + "x", ""},
	} {
		got, err := withIssueMarker(tc.body, "epic/task-1")
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("%s: %q, %v", tc.name, got, err)
		}
	}
	if got, err := withIssueMarker("text", ""); got != "text" || err != nil {
		t.Errorf("without an identity: %q, %v", got, err)
	}
}

// A planned issue without an identity resolves by its title alone: it never edits the issue it finds, marked or not, and never takes one that
// another planned issue has by its marker.
func TestIssueBatch_WithoutIdentityLeavesMarkedIssues(t *testing.T) {
	f := &recordingForge{existing: []IssueSpec{{ID: 1, Title: "A", Body: issueMarker("epic/a"), State: "open"}}}
	batch, err := PrepareIssueBatch(t.Context(), f, []IssueSpec{{Title: "A"}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := batch.Ensure(t.Context(), IssueSpec{Title: "A"})
	if err != nil || result.Outcome != IssueUnchanged || result.Number != 1 {
		t.Errorf("%+v, %v", result, err)
	}
	index, err := resolveIssues([]IssueSpec{{Title: "New name", Identity: "epic/a"}, {Title: "A"}}, f.existing)
	if _, taken := index["A"]; err != nil || taken || index["New name"].ID != 1 {
		t.Errorf("%+v, %v", index, err)
	}
}

// An issue with the marker is found under any title, one with another marker is never taken for its title, and an unmarked one is found by
// its title. Without an identity the title alone counts, as before.
func TestResolveIssues_MarkerBeforeTitle(t *testing.T) {
	planned := []IssueSpec{{Title: "New name", Identity: "epic/a"}, {Title: "B", Identity: "epic/b"}, {Title: "C", Identity: "epic/c"}, {Title: "D"}}
	current := []IssueSpec{
		{ID: 1, Title: "B", Body: issueMarker("epic/a")},
		{ID: 2, Title: "B"},
		{ID: 3, Title: "C", Body: issueMarker("epic/other")},
		{ID: 4, Title: "D", Body: issueMarker("epic/other")},
		{ID: 5, Title: "unrelated", Body: issueMarker("epic/other")},
	}
	index, err := resolveIssues(planned, current)
	if err != nil {
		t.Fatal(err)
	}
	if len(index) != 3 || index["New name"].ID != 1 || index["B"].ID != 2 || index["D"].ID != 4 {
		t.Errorf("%+v", index)
	}
	var title *IssueTitleConflictError
	if _, err := resolveIssues(planned, append(current, IssueSpec{ID: 6, Title: "B"})); !errors.As(err, &title) {
		t.Errorf("two unmarked issues of one title: %v", err)
	}
	var identity *IssueIdentityConflictError
	_, err = resolveIssues(planned, append(current, IssueSpec{ID: 7, Title: "x", Body: issueMarker("epic/a")}))
	if !errors.As(err, &identity) || !strings.Contains(err.Error(), "#1 and #7") {
		t.Errorf("two issues of one marker: %v", err)
	}
}

// A marker behind a code block that never closes stops the run, and one in a closed block names no issue.
func TestResolveIssues_MarkerInACodeBlock(t *testing.T) {
	planned := []IssueSpec{{Title: "C", Identity: "epic/c"}}
	var hidden *IssueMarkerHiddenError
	_, err := resolveIssues(planned, []IssueSpec{{ID: 8, Title: "x", Body: "```\ncode\n" + issueMarker("epic/c") + "\n"}})
	if !errors.As(err, &hidden) || !strings.Contains(err.Error(), `issue #8 has the marker "epic/c"`) {
		t.Errorf("behind an open block: %v", err)
	}
	index, err := resolveIssues(planned, []IssueSpec{{ID: 9, Title: "x", Body: "```\n" + issueMarker("epic/c") + "\n```\n"}})
	if err != nil || len(index) != 0 {
		t.Errorf("in a closed block: %v, %v", index, err)
	}
}

// A marker behind an open code block stops the run whatever else its issue shows, unless another issue shows it in the open.
func TestResolveIssues_MarkerBesideAHiddenOne(t *testing.T) {
	planned := []IssueSpec{{Title: "C", Identity: "epic/c"}}
	var err error
	var hidden *IssueMarkerHiddenError
	open := IssueSpec{ID: 8, Title: "x", Body: issueMarker("epic/z") + "\n```\n" + issueMarker("epic/c")}
	if _, err = resolveIssues(planned, []IssueSpec{open}); !errors.As(err, &hidden) {
		t.Errorf("behind an open block below the marker of an issue nobody planned: %v", err)
	}
	two := IssueSpec{ID: 8, Title: "x", Body: "```\n" + issueMarker("epic/c") + "\n" + issueMarker("epic/z")}
	if _, err = resolveIssues(planned, []IssueSpec{two}); !errors.As(err, &hidden) || hidden.Identity != "epic/c" {
		t.Errorf("the first of two behind an open block: %v", err)
	}
	both := []IssueSpec{{Title: "C", Identity: "epic/c"}, {Title: "Z", Identity: "epic/z"}}
	if _, err = resolveIssues(both, []IssueSpec{open}); !errors.As(err, &hidden) || hidden.Identity != "epic/c" {
		t.Errorf("behind an open block below the marker of another planned issue: %v", err)
	}
	for _, current := range [][]IssueSpec{{open, {ID: 2, Title: "C", Body: issueMarker("epic/c")}}, {{ID: 2, Title: "C", Body: issueMarker("epic/c")}, open}} {
		if index, err := resolveIssues(planned, current); err != nil || index["C"].ID != 2 {
			t.Errorf("another issue shows the marker: %v, %v", index, err)
		}
	}
}

// Planned issues need identities of the form a marker can hold, and each its own.
func TestValidateIdentities(t *testing.T) {
	for _, tc := range []struct {
		name    string
		planned []IssueSpec
		want    string
	}{
		{"none", []IssueSpec{{Title: "A"}, {Title: "B"}}, ""},
		{"own ones", []IssueSpec{{Title: "A", Identity: "epic/a"}, {Title: "B", Identity: "epic/b"}}, ""},
		{"shared", []IssueSpec{{Title: "A", Identity: "epic/a"}, {Title: "B", Identity: "epic/a"}}, `"A" and "B" share the identity "epic/a"`},
		{"a line end", []IssueSpec{{Title: "A", Identity: "epic/a\nx"}}, "no lower-case path"},
		{"the end of the comment", []IssueSpec{{Title: "A", Identity: "a -->"}}, "no lower-case path"},
	} {
		err := validateIdentities(tc.planned)
		if (err != nil) != (tc.want != "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

// A body with a marker that is nested beyond reason is named before the parser spends minutes on it. One without a marker is not parsed, and
// neither is a marker line that starts in the second column a hidden one.
func TestResolveIssues_NestedBodies(t *testing.T) {
	planned := []IssueSpec{{Title: "C", Identity: "epic/c"}}
	deep := strings.Repeat("- ", 1<<14) + "x\n" + strings.Repeat("\n", 1<<15)
	for name, body := range map[string]string{
		"list items": deep, "quotes": strings.Repeat("> ", 101) + "x\n", "numbers": "text\n" + strings.Repeat("1. ", 101) + "x\n",
	} {
		var nested *IssueNestingError
		_, err := resolveIssues(planned, []IssueSpec{{ID: 8, Title: "x", Body: body + "\n" + issueMarker("epic/other")}})
		if !errors.As(err, &nested) || nested.Number != 8 || !strings.Contains(err.Error(), "issue #8 has a marker line") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, body := range map[string]string{"no marker": deep, "second column": " ```\n " + issueMarker("epic/c") + "\n"} {
		if index, err := resolveIssues(planned, []IssueSpec{{ID: 9, Title: "x", Body: body}}); err != nil || len(index) != 0 {
			t.Errorf("%s: %v, %v", name, index, err)
		}
	}
}

// Boundary: without an identity in the batch no body is read, so one that cannot be read stops nothing. With one it does.
func TestResolveIssues_Boundary_TitlesAloneReadNoBody(t *testing.T) {
	deep := strings.Repeat("- ", 101) + "x\n\n" + issueMarker("epic/a")
	current := []IssueSpec{{ID: 1, Title: "A", Body: deep}, {ID: 2, Title: "B", Body: deep}}
	index, err := resolveIssues([]IssueSpec{{Title: "A"}}, current)
	if err != nil || len(index) != 1 || index["A"].ID != 1 {
		t.Errorf("titles alone: %+v, %v", index, err)
	}
	var nested *IssueNestingError
	if _, err := resolveIssues([]IssueSpec{{Title: "A"}, {Title: "C", Identity: "epic/c"}}, current); !errors.As(err, &nested) {
		t.Errorf("with an identity: %v", err)
	}
}

// Negative: an issue found by its title whose body takes no marker fails the preparation, before anything is written. One without an identity
// to mark, and one that no planned issue has, do not.
func TestResolveIssues_Negative_BodyThatTakesNoMarker(t *testing.T) {
	deep := strings.Repeat("- ", 101) + "x"
	current := []IssueSpec{{ID: 3, Title: "A", Body: "text"}, {ID: 4, Title: "B", Body: deep}}
	planned := []IssueSpec{{Title: "A", Identity: "epic/a"}, {Title: "B", Identity: "epic/b"}}
	if _, err := resolveIssues(planned, current); err == nil || !strings.Contains(err.Error(), `issue #4 "B" cannot be marked`) {
		t.Errorf("%v", err)
	}
	unborn := []IssueSpec{planned[0], {Title: "B", Identity: "epic/b", Body: deep}}
	if _, err := resolveIssues(unborn, current[:1]); err == nil || !strings.Contains(err.Error(), `planned issue "B" cannot be marked`) {
		t.Errorf("still to create: %v", err)
	}
	if _, err := resolveIssues(unborn, []IssueSpec{current[0], {ID: 5, Title: "B", Body: issueMarker("epic/b")}}); err != nil {
		t.Errorf("the planned body of a marked issue is not used: %v", err)
	}
	for name, planned := range map[string][]IssueSpec{"no identity": {planned[0], {Title: "B"}}, "not planned": planned[:1]} {
		if _, err := resolveIssues(planned, current); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A task line in a code block names nothing. A shorter run of the sign, one of the other sign and one with an info text do not end the block, and
// a no-break space in front of the sign opens none.
func TestParseTaskItems_Boundary_CodeBlocks(t *testing.T) {
	for body, want := range map[string]int{
		"```\n- [ ] #1\n```\n- [ ] #2":          1,
		"````\n```\n- [ ] #1\n`````\n- [ ] #2":  1,
		"~~~\n```\n- [ ] #1\n~~~  \r\n- [ ] #2": 1,
		"```\n```go\n- [ ] #1\n```\n- [ ] #2":   1,
		"```a```\n- [ ] #1\n- [ ] #2":           2,
		"- [ ] #1\n\u00a0```\n- [ ] #2":         2,
		"- [ ] #1\n```\n- [ ] #2":               1,
	} {
		if items, complete := ParseTaskItems(body); !complete || len(items) != want {
			t.Errorf("%q: %d items, complete %v; want %d", body, len(items), complete, want)
		}
	}
}
