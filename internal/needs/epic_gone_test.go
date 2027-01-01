// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
//
// SPDX-License-Identifier: EUPL-1.2

package needs

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/forge"
)

// ownPlace reads the references of the epic every test here publishes.
var ownPlace = taskPlace{repo: "test/repo", parent: &forge.IssueUpsertResult{}}

// deleteIssues takes the issues of those numbers off the fake forge.
func deleteIssues(f *fakeForge, numbers ...int) {
	f.existing = slices.DeleteFunc(f.existing, func(issue forge.IssueSpec) bool { return slices.Contains(numbers, issue.ID) })
}

// requireNoMention fails for each issue that still names one of the numbers.
func requireNoMention(t *testing.T, f *fakeForge, numbers ...int) {
	t.Helper()
	for _, issue := range f.existing {
		for _, number := range numbers {
			if strings.Contains(issue.Body, fmt.Sprintf("#%d", number)) {
				t.Errorf("issue #%d still names #%d:\n%s", issue.ID, number, issue.Body)
			}
		}
	}
}

// Planted: issues of a published epic are deleted on the forge. The next publish creates them again, and no line it wrote before still names an
// old number: not in the parent, not in the task behind, and not in the tasks of a deleted parent. The publish after that writes nothing.
func TestPublishPreMigrationEpic_ReplacesReferencesToGoneIssues(t *testing.T) {
	for name, lost := range map[string][]int{
		"a task between others": {3}, "the first task": {1}, "the last task": {5}, "two in a row": {2, 3}, "two apart": {1, 4}, "the parent": {0},
	} {
		t.Run(name, func(t *testing.T) { requireRepublished(t, lost) })
	}
}

// requireRepublished publishes an epic, deletes the issues at the places in lost, 0 being the parent, and publishes it twice more.
func requireRepublished(t *testing.T, lost []int) {
	t.Helper()
	f := &fakeForge{}
	first := publishedNumbers(t, f, fiveTaskEpic())
	gone := make([]int, len(lost))
	for i, place := range lost {
		gone[i] = first[place]
	}
	deleteIssues(f, gone...)
	parent, children, err := PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic())
	if err != nil || len(f.existing) != len(first) {
		t.Fatalf("%d issues, %v", len(f.existing), err)
	}
	again := issueNumbers(parent, children)
	for place := range first {
		if kept := !slices.Contains(lost, place); (again[place] == first[place]) != kept {
			t.Errorf("place %d: #%d after #%d", place, again[place], first[place])
		}
	}
	requireNoMention(t, f, gone...)
	requireChain(t, f, again)
	edits := len(f.edits)
	if _, _, err := PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic()); err != nil || len(f.edits) != edits {
		t.Errorf("the next publish: %v, %d more edits", err, len(f.edits)-edits)
	}
}

// requireChain compares the parent and each task with the numbers they have to name: the tasks in their order, the task before, the epic.
func requireChain(t *testing.T, f *fakeForge, numbers []int) {
	t.Helper()
	body := func(number int) string {
		i := slices.IndexFunc(f.existing, func(issue forge.IssueSpec) bool { return issue.ID == number })
		return f.existing[i].Body
	}
	if got := ownPlace.childNumbers(body(numbers[0])); !slices.Equal(got, numbers[1:]) {
		t.Errorf("the parent lists %v, want %v", got, numbers[1:])
	}
	for i, number := range numbers[1:] {
		want := []int{numbers[i], numbers[0]}
		if i == 0 {
			want = want[1:]
		}
		if got := ownPlace.named(body(number)); !slices.Equal(got, want) {
			t.Errorf("task #%d names %v, want the task before and the epic, %v", number, got, want)
		}
	}
}

// Negative: what a person wrote stays, also beside a task that is created again: a sentence, a line with words behind the number, a line in a
// code block, a pull request in the form of a task line, and a dependency line that was changed. The task item and the dependency are named,
// behind the publish of every task.
func TestPublishPreMigrationEpic_Negative_KeepsHandWrittenReferences(t *testing.T) {
	f := &fakeForge{pulls: map[int]bool{55: true}}
	first := publishedNumbers(t, f, fiveTaskEpic())
	lost := first[3]
	notes := fmt.Sprintf("\nSee #%d.\n- [ ] #%d was hard\n- [ ] #55\n```\n- [ ] #%d\n```\n", lost, lost, lost)
	f.existing[0].Body += notes
	changed := strings.Replace(f.existing[4].Body, fmt.Sprintf("#%d", lost), fmt.Sprintf("#%d, other/repo#9", lost), 1)
	f.existing[4].Body = changed
	deleteIssues(f, lost, first[5])
	_, children, err := PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic())
	if !errors.Is(err, errStaleReference) || !strings.Contains(err.Error(), fmt.Sprintf("child task 4 (#%d)", first[4])) || len(children) != 5 {
		t.Fatalf("%d children, %v", len(children), err)
	}
	if want := fmt.Sprintf("the task list of parent epic #%d: a reference is out of date: its text names #%d,", first[0], lost); !strings.Contains(err.Error(), want) {
		t.Errorf("%v does not say %q", err, want)
	}
	if !strings.Contains(f.existing[0].Body, notes) || strings.Contains(f.existing[0].Body, fmt.Sprintf("- [ ] #%d\n-", lost)) {
		t.Errorf("parent:\n%s", f.existing[0].Body)
	}
	if f.existing[3].Body != changed {
		t.Errorf("a changed dependency line was rewritten:\n%s", f.existing[3].Body)
	}
}

// Negative: a line of a gone issue that no new task can take is named, in every publish until a person removes it. A forge that does not say
// whether the issue exists fails the publish as well, and nothing that names it is changed.
func TestPublishPreMigrationEpic_Negative_GoneIssueWithoutSuccessor(t *testing.T) {
	f := &fakeForge{}
	first := publishedNumbers(t, f, fiveTaskEpic())
	f.existing[0].Body += "- [ ] #77\n"
	for range 2 {
		if _, children, err := PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic()); err == nil || len(children) != 5 ||
			!strings.Contains(err.Error(), "names #77, which the forge no longer has: correct or remove the line") {
			t.Errorf("%d children, %v", len(children), err)
		}
	}
	deleteIssues(f, first[2])
	_, children, err := PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic())
	if err == nil || !strings.Contains(err.Error(), "names #77,") || !slices.Contains(ownPlace.childNumbers(f.existing[0].Body), children[1].Number) {
		t.Errorf("beside a task that is created again: %v\n%s", err, f.existing[0].Body)
	}
	before := f.existing[0].Body
	f.lookupErr = errors.New("no answer")
	if _, _, err := PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic()); !errors.Is(err, f.lookupErr) || f.existing[0].Body != before {
		t.Errorf("without an answer: %v\n%s", err, f.existing[0].Body)
	}
}

// Planted: the forms both reviews found rewritten, missed or left without a word. want is the body of a task behind the loss of the epic #9 and
// of the task #3 before it, where it changes; left names the gone issues that stay in it for a person to correct.
func TestTaskPlace_RepairsTheGeneratedEndAndNamesTheRest(t *testing.T) {
	const (
		end  = "Depends-On: test/repo#3\n\n---\n*Part of Epic #9*\n"
		next = "Depends-On: test/repo#30\n\n---\n*Part of Epic #70 (https://forge.test/a/b/issues/70)*\n"
	)
	epicOnly := next[strings.Index(next, "---"):]
	long := "```\n" + strings.Repeat("ok\n", 20000) + "```\n"    // a log that a forge takes whole
	growing := strings.Repeat("\u023a", 13) + " Depends-On:\n\n" // a letter whose small form is longer
	for name, tc := range map[string]struct{ body, want, left string }{
		"both lines":                  {body: "Text\n\n" + end, want: "Text\n\n" + next},
		"carriage returns":            {body: strings.ReplaceAll(end, "\n", "\r\n"), want: strings.ReplaceAll(next, "\n", "\r\n")},
		"the address of the epic":     {body: "---\n*Part of Epic #9 (https://forge.test/a/b/issues/9)*\n", want: epicOnly},
		"other letter case":           {body: strings.Replace(end, "test/repo", "Test/Repo", 1), want: next},
		"blanks behind the lines":     {body: strings.ReplaceAll(end, "\n", "  \n"), want: "Depends-On: test/repo#30\n  \n---  \n" + epicOnly[4:]},
		"the mark of a comment":       {body: "Write `<!--` first.\n" + end, want: "Write `<!--` first.\n" + next},
		"a quote beside the real end": {body: "```\n" + end + "```\n" + end, want: "```\n" + end + "```\n" + next},
		"another repository":          {body: "Depends-On: acme/other#3\n\n" + end[25:], want: "Depends-On: acme/other#3\n\n" + epicOnly},
		"a repository that ends so":   {body: "Depends-On: my-test/repo#3\n\n" + end[25:], want: "Depends-On: my-test/repo#3\n\n" + epicOnly},
		"the epic of another one":     {body: "---\n*Part of Epic #9 (https://forge.test/acme/other/issues/9)*\n"},
		"a quote in a code block":     {body: "```\n" + end + "```\n"},
		"a comment":                   {body: "<!--\n" + end + "-->\n"},
		"an indented comment mark":    {body: "- item\n\n      <!--\n" + end, want: "- item\n\n      <!--\n" + next},
		"a comment in a list item":    {body: "- item\n\n  <!--\n\n" + end, want: "- item\n\n  <!--\n\n" + next},
		"the address of the API":      {body: "---\n*Part of Epic #9 (https://api.forge.test/repos/a/b/issues/9)*\n", want: epicOnly},
		"the same name elsewhere":     {body: "---\n*Part of Epic #9 (https://forge.test/other/B/issues/9)*\n", left: "#9"},
		"the address of GitLab":       {body: "---\n*Part of Epic #9 (https://forge.test/A/b/-/issues/9)*\n", want: epicOnly},
		"a number with a zero before": {body: "Depends-On: test/repo#03\n\n---\n*Part of Epic #09*\n", left: "#3, #9"},
		"zeros in the address":        {body: "---\n*Part of Epic #09 (https://forge.test/a/b/issues/09)*\n", left: "#9"},
		"words of an opening mark":    {body: "```Depends-On: test/repo#3\nx\n```\n" + end, want: "```Depends-On: test/repo#3\nx\n```\n" + next},
		"an address without issues":   {body: "---\n*Part of Epic #9 (https://wiki.test/notes/b/9)*\n", left: "#9"},
		"a tag in other letters":      {body: "DEPENDS-ON: test/repo#3\n\n" + end[25:], want: "DEPENDS-ON: test/repo#3\n\n" + epicOnly, left: "#3"},
		"a tag in raw HTML":           {body: "<div>\n" + end, want: "<div>\nDepends-On: test/repo#3\n\n" + epicOnly},
		"a long log above the end":    {body: long + end, want: long + next},
		"a long log above a note":     {body: long + "Depends-On: #3\n", left: "#3"},
		"letters that grow":           {body: growing + end, want: growing + next},
		"two dependencies":            {body: "Depends-On: test/repo#8, test/repo#3\n\n" + end[25:], want: "Depends-On: test/repo#8, test/repo#3\n\n" + epicOnly, left: "#3"},
		"a number alone":              {body: "Depends-On: #3\n\n" + end[25:], want: "Depends-On: #3\n\n" + epicOnly, left: "#3"},
		"a note below the dependency": {body: "Depends-On: test/repo#3\nNote.\n\n" + end[25:], want: "Depends-On: test/repo#3\nNote.\n\n" + epicOnly, left: "#3"},
		"words above the rule":        {body: "Depends-On: test/repo#3\nNote.\n" + end[25:], want: "Depends-On: test/repo#3\nNote.\n" + epicOnly, left: "#3"},
		"an end below the end":        {body: end + end[25:], want: end + epicOnly, left: "#3, #9"},
		"a note behind the epic":      {body: "---\n*Part of Epic #9 (keep until the review)*\n", left: "#9"},
		"an address of another issue": {body: "---\n*Part of Epic #9 (https://forge.test/a/b/issues/8)*\n", left: "#9"},
		"words behind the backlink":   {body: "---\n*Part of Epic #9* since May\n", left: "#9"},
		"no rule above it":            {body: "Text\n*Part of Epic #9*\n", left: "#9"},
	} {
		t.Run(name, func(t *testing.T) {
			parent := forge.IssueResponse{Number: 70, URL: "https://forge.test/a/b/issues/70"}
			place := taskPlace{repo: "test/repo", address: "https://forge.test/a/b/issues/", parent: &forge.IssueUpsertResult{IssueResponse: parent}, previous: 30}
			gone := map[int]bool{3: true, 9: true}
			got := place.repaired(tc.body, gone)
			if want := cmp.Or(tc.want, tc.body); got != want {
				t.Errorf("got  %q\nwant %q", got, want)
			}
			err := goneLeft(place.named(got), gone)
			if (err != nil) != (tc.left != "") || (err != nil && !strings.Contains(err.Error(), "names "+tc.left+",")) {
				t.Errorf("left %q: %v", tc.left, err)
			}
		})
	}
}

// Negative: an address that cannot be compared, and a first task that names one before it. Both lines are named and stay.
func TestTaskPlace_Negative_NothingToCompareOrToPut(t *testing.T) {
	const end = "Depends-On: test/repo#3\n\n---\n*Part of Epic #9*\n"
	nowhere, addressed := taskPlace{repo: "test/repo", parent: &forge.IssueUpsertResult{IssueResponse: forge.IssueResponse{Number: 70}}},
		"---\n*Part of Epic #9 (https://forge.test/acme/other/issues/9)*\n"
	if got := nowhere.repaired(addressed, map[int]bool{9: true}); got != addressed || !slices.Equal(nowhere.named(addressed), []int{9}) {
		t.Errorf("an address that cannot be compared: %q names %v", got, nowhere.named(addressed))
	}
	first := taskPlace{repo: "test/repo", parent: &forge.IssueUpsertResult{IssueResponse: forge.IssueResponse{Number: 9}}}
	if got := first.repaired(end, map[int]bool{3: true}); got != end || !slices.Equal(first.named(end), []int{3}) {
		t.Errorf("a first task with a gone one before it: %q", got)
	}
}

// Planted: a backlink that a person wrote with a zero in front, behind a rule at the end of the text, was taken for the end that the program
// wrote, and the line of the real end kept the gone number.
func TestTaskPlace_RepairsTheEndTheProgramWrote(t *testing.T) {
	place := taskPlace{repo: "test/repo", parent: &forge.IssueUpsertResult{IssueResponse: forge.IssueResponse{Number: 9}}, previous: 40}
	const body = "Depends-On: test/repo#3\n\n---\n*Part of Epic #9*\n\n---\n*Part of Epic #09*\n"
	want := strings.Replace(body, "#3", "#40", 1)
	if got := place.repaired(body, map[int]bool{3: true}); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Boundary: a replaced line keeps its line ending. Negative: a line in a code block that the forge sees, behind a comment that closes in its
// first line and opens another, is no place for a task.
func TestTaskLines_KeepLineEndingsAndCode(t *testing.T) {
	links := []epicChildLink{{slot: 1, number: 7}}
	if got := replaceSlotLines("- [ ] **Task 1**: x\r\n", links, map[int]bool{}); got != "- [ ] #7\r\n" {
		t.Errorf("slot line: %q", got)
	}
	if got := replaceGoneLines("- [x] #3\r\n", links, map[int]bool{}, map[int]bool{3: true}); got != "- [ ] #7\r\n" {
		t.Errorf("gone line: %q", got)
	}
	for _, other := range []string{"- [X] #3\n", "- [ ] #03\n"} {
		if got := replaceGoneLines(other, links, map[int]bool{}, map[int]bool{3: true}); got != other {
			t.Errorf("a line in another form: %q", got)
		}
	}
	code := "<!-- a --> <!--\n```\n-->\n- [ ] #3\n"
	if got := replaceGoneLines(code, links, map[int]bool{}, map[int]bool{3: true}); got != code {
		t.Errorf("line in a code block: %q", got)
	}
}

// writesMeanwhile returns a person who, while a publish runs, puts note in front of the issue noted once, and a line for the first issue made
// after last at the end of the parent.
func writesMeanwhile(note string, noted, parent, last int) func([]forge.IssueSpec) {
	add := func(issues []forge.IssueSpec, number int, edit func(body string) string) {
		i := slices.IndexFunc(issues, func(issue forge.IssueSpec) bool { return issue.ID == number })
		issues[i].Body = edit(issues[i].Body)
	}
	wroteNote, wroteLine := false, false
	return func(issues []forge.IssueSpec) {
		if !wroteNote {
			wroteNote = true
			add(issues, noted, func(body string) string { return note + body })
		}
		if newest := issues[len(issues)-1].ID; newest > last && !wroteLine {
			wroteLine = true
			add(issues, parent, func(body string) string { return body + fmt.Sprintf("- [ ] #%d\n", newest) })
		}
	}
}

// Planted: a person writes while the publish runs. A note in the task that is repaired stays, and a parent that names the new task already, with
// the line of the gone one left, is reported.
func TestPublishPreMigrationEpic_KeepsWhatAPersonWritesMeanwhile(t *testing.T) {
	f := &fakeForge{}
	first := publishedNumbers(t, f, fiveTaskEpic())
	deleteIssues(f, first[3])
	const note = "A note.\n"
	f.meanwhile = writesMeanwhile(note, first[4], first[0], first[5])
	_, _, err := PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic())
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("names #%d, which the forge no longer has", first[3])) {
		t.Errorf("the line of the gone task beside the new one: %v", err)
	}
	i := slices.IndexFunc(f.existing, func(issue forge.IssueSpec) bool { return issue.ID == first[4] })
	if body := f.existing[i].Body; !strings.HasPrefix(body, note) || strings.Contains(body, fmt.Sprintf("#%d", first[3])) {
		t.Errorf("the task behind it:\n%s", body)
	}
}

// Negative: a task line in a comment is no place for a new task, and #0 is no issue.
func TestPublishPreMigrationEpic_Negative_TaskLines(t *testing.T) {
	f := &fakeForge{}
	first := publishedNumbers(t, f, fiveTaskEpic())
	hidden := fmt.Sprintf("<!--\n- [ ] #%d\n-->\n- [ ] #0\n", first[3])
	f.existing[0].Body = hidden + strings.Replace(f.existing[0].Body, fmt.Sprintf("- [ ] #%d\n", first[3]), "", 1)
	deleteIssues(f, first[3])
	parent, children, err := PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic())
	if err != nil || !strings.HasPrefix(f.existing[0].Body, hidden) || !slices.Contains(ownPlace.childNumbers(f.existing[0].Body), children[2].Number) {
		t.Errorf("parent %+v, %v:\n%s", parent, err, f.existing[0].Body)
	}
}

// assertAskedOnce checks that the forge was asked for count issues from #5001 on, each once: a number that the inventory does not hold is no
// proof that the issue is gone.
func assertAskedOnce(t *testing.T, f *fakeForge, count int) {
	t.Helper()
	asked := slices.Sorted(slices.Values(f.lookups))
	if len(asked) != count || asked[0] != 5001 || len(slices.Compact(asked)) != count {
		t.Errorf("asked %d times for %v", len(f.lookups), asked)
	}
}

// Planted: a reference to a deleted issue that a person adds while the publish runs was neither repaired nor named, in a task and in the parent.
func TestPublishPreMigrationEpic_Negative_ReferenceAddedMeanwhile(t *testing.T) {
	for name, at := range map[string]int{"parent": 0, "task": 4} {
		f := &fakeForge{}
		first := publishedNumbers(t, f, fiveTaskEpic())
		deleteIssues(f, first[3])
		f.meanwhile = func(issues []forge.IssueSpec) {
			i := slices.IndexFunc(issues, func(issue forge.IssueSpec) bool { return issue.ID == first[at] })
			if line := "- [ ] #77 by hand\nDepends-On: test/repo#77\n"; !strings.Contains(issues[i].Body, line) {
				issues[i].Body = line + issues[i].Body
			}
		}
		_, _, err := PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic())
		if !errors.Is(err, errStaleReference) || !strings.Contains(err.Error(), "names #77") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Planted: a body that a person nests too deeply while the publish runs counted as one that names nothing. In the inventory it ends the
// publish before anything is written.
func TestPublishPreMigrationEpic_Negative_BodyNestedTooDeep(t *testing.T) {
	deep := strings.Repeat("> ", 101) + "see #77\n"
	for name, at := range map[string]int{"parent": 0, "task": 4} {
		f := &fakeForge{}
		first := publishedNumbers(t, f, fiveTaskEpic())
		deleteIssues(f, first[3])
		f.meanwhile = func(issues []forge.IssueSpec) {
			i := slices.IndexFunc(issues, func(issue forge.IssueSpec) bool { return issue.ID == first[at] })
			if !strings.Contains(issues[i].Body, deep) {
				issues[i].Body = deep + issues[i].Body
			}
		}
		_, _, err := PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic())
		if !errors.Is(err, errStaleReference) || !strings.Contains(err.Error(), "more than 100 quotes") {
			t.Errorf("%s: %v", name, err)
		}
	}
	f := &fakeForge{}
	publishedNumbers(t, f, fiveTaskEpic())
	edits := len(f.edits)
	f.existing[2].Body = deep + f.existing[2].Body
	var nested *forge.IssueNestingError
	if _, _, err := PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic()); !errors.As(err, &nested) || len(f.edits) != edits {
		t.Errorf("inventory: %v, %d edits", err, len(f.edits)-edits)
	}
}

// failingPublish publishes an epic again whose issue lost (an index) was deleted while fail breaks the forge, and returns the error.
func failingPublish(t *testing.T, lost int, fail func(f *fakeForge, first []int)) (first []int, err error) {
	t.Helper()
	f := &fakeForge{}
	first = publishedNumbers(t, f, fiveTaskEpic())
	deleteIssues(f, first[lost])
	fail(f, first)
	_, _, err = PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic())
	return first, err
}

// Planted: when reading or writing an issue failed, the error did not name the gone issue that was found before. Issue 3 is named by the task
// behind it and by the parent, issue 5 by the parent alone.
func TestPublishPreMigrationEpic_Negative_FailureNamesWhatWasFound(t *testing.T) {
	down := errors.New("forge is down")
	refuseRead := func(at int) func(*fakeForge, []int) {
		return func(f *fakeForge, first []int) { f.unread = map[int]error{first[at]: down} }
	}
	for name, test := range map[string]struct {
		lost int
		fail func(*fakeForge, []int)
	}{
		"write of a task":   {3, func(f *fakeForge, _ []int) { f.editErr = down }},
		"read of a task":    {3, refuseRead(4)},
		"write of a parent": {5, func(f *fakeForge, _ []int) { f.editErr = down }},
		"read of a parent":  {5, refuseRead(0)},
		"a later lookup": {3, func(f *fakeForge, first []int) {
			i := slices.IndexFunc(f.existing, func(issue forge.IssueSpec) bool { return issue.ID == first[4] })
			f.existing[i].Body += "Depends-On: test/repo#78\n"
			f.unread = map[int]error{78: down}
		}},
		"a later lookup of the parent": {5, func(f *fakeForge, _ []int) {
			f.existing[0].Body += "- [ ] #78 by hand\n"
			f.unread = map[int]error{78: down}
		}},
	} {
		first, err := failingPublish(t, test.lost, test.fail)
		if !errors.Is(err, down) || !errors.Is(err, errStaleReference) || !strings.Contains(err.Error(), fmt.Sprintf("names #%d,", first[test.lost])) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Planted: the lookups of what a person added stood between the reading and the write, so words saved during them were lost. The person adds a
// reference in front of the first reading and words while that one is looked up, in a task and in the parent.
func TestPublishPreMigrationEpic_KeepsWordsSavedDuringALookup(t *testing.T) {
	for name, at := range map[string]int{"parent": 0, "task": 4} {
		f := &fakeForge{}
		first := publishedNumbers(t, f, fiveTaskEpic())
		deleteIssues(f, first[3])
		issue := func(issues []forge.IssueSpec) *forge.IssueSpec {
			return &issues[slices.IndexFunc(issues, func(issue forge.IssueSpec) bool { return issue.ID == first[at] })]
		}
		f.meanwhile = func(issues []forge.IssueSpec) {
			switch body := &issue(issues).Body; f.lookups[len(f.lookups)-1] {
			case first[at]:
				if !strings.Contains(*body, "#77") {
					*body += "- [ ] #77 by hand\nDepends-On: test/repo#77\n"
				}
			case 77:
				*body += "SECOND WORDS\n"
			}
		}
		_, _, err := PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic())
		if !errors.Is(err, errStaleReference) || !strings.Contains(err.Error(), "names #77") {
			t.Errorf("%s: %v", name, err)
		}
		if body := issue(f.existing).Body; strings.Count(body, "SECOND WORDS") != 1 || strings.Contains(body, fmt.Sprintf("#%d", first[3])) {
			t.Errorf("%s:\n%s", name, body)
		}
	}
}

// Boundary: a body that names another issue at each reading ends the readings, keeps every word and is written, and the publish fails with the
// number it did not look up.
func TestPublishPreMigrationEpic_Boundary_EditedAtEachReading(t *testing.T) {
	f := &fakeForge{}
	first := publishedNumbers(t, f, fiveTaskEpic())
	deleteIssues(f, first[3])
	readings := 0
	f.meanwhile = func(issues []forge.IssueSpec) {
		if f.lookups[len(f.lookups)-1] == first[4] {
			readings++
			i := slices.IndexFunc(issues, func(issue forge.IssueSpec) bool { return issue.ID == first[4] })
			issues[i].Body = fmt.Sprintf("Depends-On: test/repo#%d\n", 9000+readings) + issues[i].Body
		}
	}
	_, _, err := PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic())
	last := fmt.Sprintf("#%d was not looked up", 9000+maxBodyReadings+1)
	if readings != maxBodyReadings+1 || !errors.Is(err, errStaleReference) || !strings.Contains(err.Error(), last) {
		t.Errorf("%d readings, %v", readings, err)
	}
	task := f.existing[slices.IndexFunc(f.existing, func(issue forge.IssueSpec) bool { return issue.ID == first[4] })]
	if strings.Count(task.Body, "test/repo#90") != readings || strings.Contains(task.Body, fmt.Sprintf("#%d", first[3])) {
		t.Errorf("task:\n%s", task.Body)
	}
}

// Boundary: a hundred foreign task lines are looked up, one more is refused without a request.
func TestGoneIssues_Bounds(t *testing.T) {
	f := &fakeForge{}
	batch, err := forge.PrepareIssueBatch(t.Context(), f, nil)
	if err != nil {
		t.Fatal(err)
	}
	var many strings.Builder
	for number := range maxGoneLookups {
		fmt.Fprintf(&many, "- [ ] #%d\n", 5001+number)
	}
	seen := issueLookups{}
	if err := seen.add(t.Context(), f, batch, ownPlace.foreignChildren(many.String(), nil)); err != nil || len(seen) != maxGoneLookups {
		t.Errorf("%d gone, %v", len(seen), err)
	}
	assertAskedOnce(t, f, maxGoneLookups)
	f.lookupErr = errors.New("asked")
	for name, lookups := range map[string]issueLookups{"at once": {}, "in a second reading": seen} {
		err = lookups.add(t.Context(), f, batch, ownPlace.foreignChildren(many.String()+"- [ ] #5000\n", nil))
		if !errors.Is(err, errStaleReference) || errors.Is(err, f.lookupErr) {
			t.Errorf("one line more %s: %v", name, err)
		}
	}
}

// Planted: a list of dependencies was cut at a hundred, so the ones behind were neither looked up nor refused. Boundary: a list of a hundred is
// looked up, and one that names an issue twice counts it once.
func TestGoneIssues_LongDependencyList(t *testing.T) {
	f := &fakeForge{}
	batch, err := forge.PrepareIssueBatch(t.Context(), f, nil)
	if err != nil {
		t.Fatal(err)
	}
	list := make([]string, 0, maxGoneLookups+2)
	for number := range maxGoneLookups {
		list = append(list, fmt.Sprintf("#%d", 5001+number))
	}
	list = append(list, "#5001")
	line := "Depends-On: " + strings.Join(list, ", ") + "\n"
	seen := issueLookups{}
	if err := seen.add(t.Context(), f, batch, ownPlace.named(line)); err != nil || len(seen) != maxGoneLookups {
		t.Errorf("%d gone, %v", len(seen), err)
	}
	assertAskedOnce(t, f, maxGoneLookups)
	line = "Depends-On: " + strings.Join(append(list, "#6000"), ", ") + "\n"
	numbers := ownPlace.named(line)
	if err := (issueLookups{}).add(t.Context(), f, batch, numbers); !errors.Is(err, errStaleReference) || !slices.Contains(numbers, 6000) {
		t.Errorf("one more behind the hundredth: %d numbers, %v", len(numbers), err)
	}
}

// The task items the program reads as children are the ones it names, in each form forge.ParseTaskItems takes. Negative: another repository, a
// number later in the text, no number, and a line in a comment.
func TestTaskPlace_ChildNumbersAreTheTaskItems(t *testing.T) {
	body := "- [ ] #1\n- [x] #2 (done in March)\n  - [ ] test/repo#3\n- [ ] Test/Repo#4 waits\n- [ ] #1\n" +
		"- [ ] acme/other#5\n- [ ] see #6\n- [ ] #0\n<!--\n- [ ] #7\n-->\nSee #8.\n"
	if got := ownPlace.childNumbers(body); !slices.Equal(got, []int{1, 2, 3, 4}) {
		t.Errorf("read %v", got)
	}
}

// Planted: the name of the epic's repository comes from a module path or a folder and can hold more than owner and name.
func TestPublishPreMigrationEpic_ReplacesReferencesOfLongNames(t *testing.T) {
	for _, name := range []string{"test/epic-target/v2", "gitlab.test/group/sub/tool", "my folder", "acme/tool/", "a/b//"} {
		epic := func() *PreMigrationEpic {
			e := fiveTaskEpic()
			e.RepoName = name
			return e
		}
		f := &fakeForge{}
		first := publishedNumbers(t, f, epic())
		deleteIssues(f, first[3])
		_, children, err := PublishPreMigrationEpic(t.Context(), f, epic())
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		i := slices.IndexFunc(f.existing, func(issue forge.IssueSpec) bool { return issue.ID == first[4] })
		if want := fmt.Sprintf("Depends-On: %s#%d\n", name, children[2].Number); !strings.Contains(f.existing[i].Body, want) {
			t.Errorf("%s: no %q in\n%s", name, want, f.existing[i].Body)
		}
	}
}

// Planted: hand-written forms with a name the parsers of references do not take stayed without a word. Each is named, and the publish fails.
// Negative: the same number behind the name of another repository is not.
func TestPublishPreMigrationEpic_Negative_NamesHandFormsOfLongNames(t *testing.T) {
	for _, name := range []string{"test/repo", "test/epic-target/v2", "rust-engine", "my folder", "acme/tool/"} {
		place := taskPlace{repo: name, parent: &forge.IssueUpsertResult{}}
		last := name[strings.LastIndex(name, "/")+1:]
		for line, want := range map[string][]int{
			"Depends-On: " + name + "#77 (old)":                {77},
			"See depends-on: " + strings.ToUpper(name) + "#77": {77},
			"Depends-On: " + name + "#78, " + name + "#77":     {78, 77},
			"Depends-On: " + last + "#77":                      {77},
			"Depends-On: other/" + last + "#77":                nil,
			"Depends-On:" + name + "#77":                       {77},
			"Depends-On: #78," + name + "#77":                  {78, 77},
			"Depends-On: x" + last + "#77":                     nil,
		} {
			if got := place.named(line); !slices.Equal(got, want) {
				t.Errorf("%s: %q names %v, want %v", name, line, got, want)
			}
		}
		if got := place.childNumbers("- [ ] " + name + "#77\n- [x] " + last + "#78 done\n- [ ] other/" + last + "#79\n"); !slices.Equal(got, []int{77, 78}) {
			t.Errorf("%s: the task items begin with %v", name, got)
		}
	}
}

// Planted: a task line behind a mark that the reader of task items takes for an open code block, and the forge does not. It got the new number,
// and since that reader does not count it, the new task was listed a second time. Now the line stays and is named, and the next publish writes
// nothing more.
func TestPublishPreMigrationEpic_Negative_LineTheTaskReaderSkips(t *testing.T) {
	f := &fakeForge{}
	first := publishedNumbers(t, f, fiveTaskEpic())
	line := fmt.Sprintf("- [ ] #%d\n", first[5])
	f.existing[0].Body = strings.Replace(f.existing[0].Body, line, "    ```\n"+line, 1)
	deleteIssues(f, first[5])
	edits := 0
	for run := range 3 {
		_, children, err := PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic())
		if !errors.Is(err, errStaleReference) || !strings.Contains(err.Error(), fmt.Sprintf("names #%d,", first[5])) || len(children) != 5 {
			t.Fatalf("%d children, %v", len(children), err)
		}
		if got := strings.Count(f.existing[0].Body, fmt.Sprintf("#%d\n", children[4].Number)); got != 1 {
			t.Errorf("publish %d lists the new task %d times:\n%s", run, got, f.existing[0].Body)
		}
		if run == 0 {
			edits = len(f.edits)
		}
	}
	if len(f.edits) != edits {
		t.Errorf("%d more edits", len(f.edits)-edits)
	}
}

// Negative: a real failure of the forge ends the publish at once and still brings the line that was found stale before it.
func TestPublishPreMigrationEpic_Negative_FailureBehindAStaleLine(t *testing.T) {
	f := &fakeForge{}
	first := publishedNumbers(t, f, fiveTaskEpic())
	f.existing[1].Body += "\nDepends-On: test/repo#77\n"
	deleteIssues(f, first[4])
	f.failOn = len(f.created) + 1
	_, children, err := PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic())
	if len(children) != 3 || !errors.Is(err, errStaleReference) || !strings.Contains(err.Error(), "failed to publish child task 4") ||
		!strings.Contains(err.Error(), "names #77, which the forge no longer has") {
		t.Errorf("%d children, %v", len(children), err)
	}
}

// Planted: a backlink a person wrote to an epic elsewhere, whose number this repository does not have, stays without an error, in a publish that
// knows the address of its issues from the inventory alone.
func TestPublishPreMigrationEpic_Negative_KeepsTheEpicOfAnotherRepository(t *testing.T) {
	generatedLine := regexp.MustCompile(`(?m)^\*Part of Epic #.*$`)
	f := &fakeForge{}
	first := publishedNumbers(t, f, fiveTaskEpic())
	for i := range f.existing {
		f.existing[i].URL = fmt.Sprintf("https://forge.test/test/repo/issues/%d", f.existing[i].ID)
	}
	changed := generatedLine.ReplaceAllString(f.existing[2].Body, "*Part of Epic #2500 (https://forge.test/acme/programme/issues/2500)*")
	if changed == f.existing[2].Body {
		t.Fatalf("no backlink of #%d in it:\n%s", first[0], changed)
	}
	f.existing[2].Body = changed
	for range 2 {
		if _, _, err := PublishPreMigrationEpic(t.Context(), f, fiveTaskEpic()); err != nil || f.existing[2].Body != changed {
			t.Errorf("%v:\n%s", err, f.existing[2].Body)
		}
	}
}
