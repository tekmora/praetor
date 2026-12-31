// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package needs

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/forge"
)

// fiveTaskEpic is an epic of a parent and five tasks.
func fiveTaskEpic() *PreMigrationEpic {
	epic := testEpic()
	epic.ChildIssues = append(epic.ChildIssues, slotEpic().ChildIssues[2:]...)
	return epic
}

// publishedNumbers publishes epic to f and returns the issue numbers, the parent first.
func publishedNumbers(t *testing.T, f *fakeForge, epic *PreMigrationEpic) []int {
	t.Helper()
	parent, children, err := PublishPreMigrationEpic(t.Context(), f, epic)
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	for _, child := range children {
		if !strings.Contains(f.existing[0].Body, "#"+itoa(child.Number)) {
			t.Errorf("the parent does not name #%d: %s", child.Number, f.existing[0].Body)
		}
	}
	return issueNumbers(parent, children)
}

// A publish that failed on the third task resumes, and the six issues stay the same ones when the title of a task and then that of the
// parent and of another task change (#298). A changed text of an existing issue is not written, as before.
func TestPublishPreMigrationEpic_KeepsItsIssuesUnderNewTitles(t *testing.T) {
	epic, f := fiveTaskEpic(), &fakeForge{failOn: 4}
	if _, partial, err := PublishPreMigrationEpic(t.Context(), f, epic); err == nil || len(partial) != 2 {
		t.Fatalf("expected the third task to fail: %d published, %v", len(partial), err)
	}
	f.failOn = 0
	first := publishedNumbers(t, f, epic)
	for _, change := range []func(){
		func() {},
		func() { epic.ChildIssues[0].Title += " (clarified)"; epic.ChildIssues[0].Body = "revised" },
		func() {
			epic.ParentEpic.Title = "[EPIC] Another name"
			epic.ChildIssues[4].Title = "[TASK 5/5] Lockdown"
		},
		func() { // two tasks change their titles with each other
			epic.ChildIssues[1].Title, epic.ChildIssues[2].Title = epic.ChildIssues[2].Title, epic.ChildIssues[1].Title
		},
	} {
		change()
		edits := len(f.edits)
		if again := publishedNumbers(t, f, epic); !slices.Equal(again, first) || len(f.existing) != 6 {
			t.Fatalf("published as %v, then as %v; %d issues", first, again, len(f.existing))
		}
		if len(f.edits) != edits {
			t.Errorf("an existing issue was edited: %+v", f.edits[edits:])
		}
	}
}

// Issues of an earlier release carry no marker. They are found by their titles once and marked, and then keep their numbers under new titles.
// Nothing else of their text changes.
func TestPublishPreMigrationEpic_AdoptsUnmarkedIssues(t *testing.T) {
	epic, f := fiveTaskEpic(), &fakeForge{}
	first := publishedNumbers(t, f, epic)
	for i := range f.existing {
		text, _, found := strings.Cut(f.existing[i].Body, "<!-- praetor-issue:")
		if !found {
			t.Fatalf("issue #%d has no marker: %s", f.existing[i].ID, f.existing[i].Body)
		}
		f.existing[i].Body = text + "Edited by hand.\n"
	}
	// The cut took the child lines of the parent with it, so the parent gains them again.
	if again := publishedNumbers(t, f, epic); !slices.Equal(again, first) || len(f.existing) != 6 {
		t.Fatalf("published as %v, then as %v; %d issues", first, again, len(f.existing))
	}
	for i := range epic.ChildIssues {
		epic.ChildIssues[i].Title += " (new)"
	}
	if again := publishedNumbers(t, f, epic); !slices.Equal(again, first) || len(f.existing) != 6 {
		t.Fatalf("published as %v, then as %v; %d issues", first, again, len(f.existing))
	}
	for _, issue := range f.existing {
		if !strings.Contains(issue.Body, "Edited by hand.") || strings.Count(issue.Body, "<!-- praetor-issue:") != 1 {
			t.Errorf("issue #%d: %q", issue.ID, issue.Body)
		}
	}
}

// Two issues with one marker stop the publish with nothing written, and the error names both. So does a marker that cannot be written.
func TestPublishPreMigrationEpic_RefusesOneMarkerTwice(t *testing.T) {
	epic, f := fiveTaskEpic(), &fakeForge{}
	publishedNumbers(t, f, epic)
	created, edits := len(f.created), len(f.edits)
	f.existing = append(f.existing, forge.IssueSpec{ID: 9, Title: "A copy", Body: f.existing[2].Body, State: "open"})
	_, _, err := PublishPreMigrationEpic(t.Context(), f, epic)
	var conflict *forge.IssueIdentityConflictError
	if !errors.As(err, &conflict) || conflict.Identity != "pre-migration-epic/test/repo/task-2" || conflict.First != f.existing[2].ID || conflict.Second != 9 {
		t.Fatalf("%v", err)
	}
	if len(f.created) != created || len(f.edits) != edits {
		t.Errorf("written before the refusal: %d created, %d edited", len(f.created)-created, len(f.edits)-edits)
	}
	unmarked := &fakeForge{existing: []forge.IssueSpec{{ID: 5, Title: epic.ParentEpic.Title}}, editErr: errors.New("edit refused")}
	if _, _, err := PublishPreMigrationEpic(t.Context(), unmarked, epic); err == nil || !strings.Contains(err.Error(), "failed to mark issue") || len(unmarked.created) != 0 {
		t.Errorf("%v, %d created", err, len(unmarked.created))
	}
}

// A task keeps its marker when a slot in front of it is omitted now and was not before.
func TestWithEpicIdentities_FollowsTheSlots(t *testing.T) {
	epic := slotEpic()
	epic.RepoName = "example.com/Acme/service"
	const prefix = "pre-migration-epic/example.com/acme/service/"
	named := withEpicIdentities(epic)
	var got []string
	for _, child := range named.ChildIssues {
		got = append(got, child.Identity)
	}
	if want := []string{prefix + "task-1", prefix + "task-2", prefix + "task-4", prefix + "task-5"}; !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
	if named.ParentEpic.Identity != prefix+"parent" || epic.ChildIssues[0].Identity != "" || epic.ParentEpic.Identity != "" {
		t.Errorf("parent %q, and the given epic changed: %+v", named.ParentEpic.Identity, epic)
	}
}

// The epics of two repositories in one forge repository stay apart, also for issues of an earlier release without markers.
func TestPublishPreMigrationEpic_TwoRepositoriesInOneForge(t *testing.T) {
	of := func(repository string) *PreMigrationEpic {
		epic := fiveTaskEpic()
		epic.RepoName = repository
		epic.ParentEpic.Title += ": " + repository
		for i := range epic.ChildIssues {
			epic.ChildIssues[i].Title += ": " + repository
		}
		return epic
	}
	f, alpha, beta := &fakeForge{}, of("example.com/acme/alpha"), of("example.com/acme/beta")
	for i, epic := range []*PreMigrationEpic{alpha, beta} {
		if _, _, err := PublishPreMigrationEpic(t.Context(), f, epic); err != nil || len(f.existing) != 6*(i+1) {
			t.Fatalf("%s: %d issues, %v", epic.RepoName, len(f.existing), err)
		}
	}
	for i := range f.existing {
		f.existing[i].Body, _, _ = strings.Cut(f.existing[i].Body, "<!-- praetor-issue:")
	}
	for i, epic := range []*PreMigrationEpic{alpha, beta, alpha, beta} {
		parent, children, err := PublishPreMigrationEpic(t.Context(), f, epic)
		if err != nil {
			t.Fatal(err)
		}
		if got := issueNumbers(parent, children); got[0] != f.existing[6*(i%2)].ID || got[5] != f.existing[6*(i%2)+5].ID || len(f.existing) != 12 {
			t.Errorf("%s: %v of %d issues", epic.RepoName, got, len(f.existing))
		}
	}
}

// Every repository name gives a key that a marker holds, and two names give two keys.
func TestEpicKey(t *testing.T) {
	long := "example.com/" + strings.Repeat("a", 200)
	seen := map[string]string{}
	for _, name := range []string{"example.com/acme/service", "@acme/service", "-acme/service", "", "Dienst für alles", long, long + "b"} {
		key := epicKey(name)
		if !plainEpicKey.MatchString(key) || seen[key] != "" {
			t.Errorf("%q gives %q, as %q does", name, key, seen[key])
		}
		seen[key] = name
		if _, err := forge.PrepareIssueBatch(t.Context(), &fakeForge{}, []forge.IssueSpec{{Title: "A", Identity: "pre-migration-epic/" + key + "/task-5"}}); err != nil {
			t.Error(err)
		}
	}
	if epicKey("Example.com/Acme/Service") != epicKey("example.com/acme/service") {
		t.Error("letter case makes two keys")
	}
}

// markedMeanwhile marks an issue whose body turns into now between the listing and the mark. It returns the outcome or the refusal, the edits
// and the body that is left.
func markedMeanwhile(t *testing.T, now string) (outcome string, edits int, body string) {
	t.Helper()
	spec := forge.IssueSpec{Title: "A", Identity: "epic/a"}
	f := &fakeForge{existing: []forge.IssueSpec{{ID: 5, Title: "A", Body: "as listed", State: "open"}}}
	batch, err := forge.PrepareIssueBatch(t.Context(), f, []forge.IssueSpec{spec})
	if err != nil {
		t.Fatal(err)
	}
	f.meanwhile = func(issues []forge.IssueSpec) { issues[0].Body = now }
	result, err := batch.Ensure(t.Context(), spec)
	if err != nil {
		return err.Error(), len(f.edits), f.existing[0].Body
	}
	return string(result.Outcome), len(f.edits), f.existing[0].Body
}

// Planted: an issue that a person edits between the listing and its mark keeps the edit. One that got another marker or a body that takes
// none meanwhile is not written to, and one that got its own marker needs no write.
func TestPublishPreMigrationEpic_MarksTheBodyAsItIsNow(t *testing.T) {
	const own, other = "<!-- praetor-issue: epic/a -->\n", "<!-- praetor-issue: epic/b -->\n"
	nested := strings.Repeat("- ", 101) + "x"
	for name, c := range map[string]struct {
		now, outcome, body string
		edits              int
	}{
		"edited":         {"text by a person", string(forge.IssueUpdated), "text by a person\n\n" + own, 1},
		"marked":         {own, string(forge.IssueUnchanged), own, 0},
		"another marker": {other, "since the issues were listed", other, 0},
		"nested":         {nested, "more than 100 quotes", nested, 0},
	} {
		outcome, edits, body := markedMeanwhile(t, c.now)
		if !strings.Contains(outcome, c.outcome) || edits != c.edits || body != c.body {
			t.Errorf("%s: %s, body %q after %d edits, want %q", name, outcome, body, edits, c.body)
		}
	}
}

// Planted: a parent that a person edits while its tasks are published keeps the edit when it gets their lines: one this run creates, one of an
// earlier release and one that has its marker. An edit between the listing and the mark is kept too.
func TestPublishPreMigrationEpic_ParentKeepsAnEditMeanwhile(t *testing.T) {
	const own = "<!-- praetor-issue: pre-migration-epic/test/repo/parent -->\n"
	edit := func(issues []forge.IssueSpec) {
		if !strings.Contains(issues[0].Body, "Note by a person") {
			issues[0].Body += "\n\nNote by a person"
		}
	}
	parent := testEpic().ParentEpic.Title
	for name, f := range map[string]*fakeForge{
		"created":     {onCreate: edit},
		"by title":    {onCreate: edit, existing: []forge.IssueSpec{{ID: 9, Title: parent, Body: "Checklist", State: "open"}}, next: 9},
		"by marker":   {onCreate: edit, existing: []forge.IssueSpec{{ID: 9, Title: "Other", Body: own, State: "open"}}, next: 9},
		"before mark": {meanwhile: edit, existing: []forge.IssueSpec{{ID: 9, Title: parent, Body: "Checklist", State: "open"}}, next: 9},
	} {
		numbers := publishedNumbers(t, f, testEpic())
		if numbers[0] != f.existing[0].ID || len(f.existing) != 4 || strings.Count(f.existing[0].Body, "Note by a person") != 1 {
			t.Errorf("%s: issues %v, parent:\n%s", name, numbers, f.existing[0].Body)
		}
	}
}

// Planted: while the tasks are published a person replaces the checklist of the parent with notes that leave a code block open, or puts the
// checklist itself into one. The lines of the tasks are readable in both, the notes stay, and the next publish writes nothing.
func TestPublishPreMigrationEpic_ChildLinesOutsideAnOpenCodeBlock(t *testing.T) {
	const own = "<!-- praetor-issue: pre-migration-epic/test/repo/parent -->\n"
	for name, notes := range map[string]string{
		"open block":           own + "\nNotes\n\n```\nlog of a run\n",
		"checklist in a block": own + "\n~~~\n- [ ] **Task 1**: Invariants\n- [ ] **Task 2**: Decoupling\n",
		"longer block":         own + "\n````\n```\n- [ ] **Task 1**: quoted\n",
		"closed block":         own + "\n```\nlog\n```\n",
	} {
		f := &fakeForge{}
		f.onCreate = func(issues []forge.IssueSpec) { issues[0].Body = notes }
		numbers := publishedNumbers(t, f, testEpic())
		items, complete := forge.ParseTaskItems(f.existing[0].Body)
		if !complete || len(items) != len(numbers)-1 || !strings.Contains(f.existing[0].Body, notes) {
			t.Errorf("%s: %d readable lines for %d tasks:\n%s", name, len(items), len(numbers)-1, f.existing[0].Body)
		}
		f.onCreate = nil
		edits := len(f.edits)
		if again := publishedNumbers(t, f, testEpic()); !slices.Equal(again, numbers) || len(f.edits) != edits {
			t.Errorf("%s: the next publish gave %v after %v and %d more edits", name, again, numbers, len(f.edits)-edits)
		}
	}
}

// Planted: a parent that begins with an indented code block and leaves a block open for the reader of tasks. The lines of the tasks go above it,
// the marker below stays readable, and the next publish finds the parent by it and writes nothing.
func TestPublishPreMigrationEpic_LinesAboveABodyHideNoMarker(t *testing.T) {
	f := &fakeForge{}
	first := publishedNumbers(t, f, fiveTaskEpic())
	marker := f.existing[0].Body[strings.Index(f.existing[0].Body, "<!-- praetor-issue: "):]
	marker = marker[:strings.Index(marker, "\n")+1]
	f.existing[0].Title = "renamed"
	f.existing[0].Body = "    ```\n  ```\n```\n\n" + marker
	for run := range 2 {
		edits := len(f.edits)
		parent, _, err := PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic())
		if err != nil || parent.Number != first[0] || len(f.existing) != len(first) {
			t.Fatalf("publish %d: %+v, %d issues, %v\n%s", run+1, parent, len(f.existing), err, f.existing[0].Body)
		}
		if named, err := namedChildren(f.existing[0].Body); err != nil || len(named) != 5 || len(f.edits)-edits != 1-run {
			t.Errorf("publish %d names %v with %d edits, %v:\n%s", run+1, named, len(f.edits)-edits, err, f.existing[0].Body)
		}
	}
}
