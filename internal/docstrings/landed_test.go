// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package docstrings_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/docstrings"
)

// landedRepo is a repository with a default branch and a topic that was pushed once with one bare function.
type landedRepo struct {
	t                   *testing.T
	dir, fork, pushed   string
	defaultHead, merged string
}

// commit writes one file on the current branch and returns the new head.
func (r *landedRepo) commit(rel, body string) string {
	r.t.Helper()
	writeTestFile(r.t, r.dir, rel, "package pkg\n\n"+body)
	runGitCmd(r.t, r.dir, "add", ".")
	runGitCmd(r.t, r.dir, "commit", "-q", "-m", rel)
	return runGitOut(r.t, r.dir, "rev-parse", "HEAD")
}

// check counts what the push of head over base is charged for.
func (r *landedRepo) check(label, base, head string, defaultRef func() (docstrings.DefaultRef, error), passed bool, counted, covered int) {
	r.t.Helper()
	landed, note := docstrings.LandedMerge(r.t.Context(), r.dir, "origin", base, head, defaultRef)
	if note != "" {
		r.t.Fatalf("%s: note %q", label, note)
	}
	rep, err := docstrings.Check(r.t.Context(), docstrings.Options{RepoDir: r.dir, BaseRef: base, HeadRef: head,
		LandedMerge: func() docstrings.Landed { return landed }})
	assertDocstringReport(r.t, label, rep, err, passed, counted, covered)
	if rep.Note != "" {
		r.t.Fatalf("%s: the report says %q", label, rep.Note)
	}
}

// newLandedRepo builds the repository; the topic has merged the default branch after its push.
func newLandedRepo(t *testing.T) *landedRepo {
	t.Helper()
	r := &landedRepo{t: t, dir: newDocstringTestRepo(t, map[string]string{"pkg/a.go": "package pkg\n"})}
	r.fork = runGitOut(t, r.dir, "rev-parse", "HEAD")
	runGitCmd(t, r.dir, "checkout", "-q", "-b", "topic")
	r.pushed = r.commit("pkg/b.go", "// B is documented.\nfunc B() {}\n\nfunc OldBare() {}\n")
	runGitCmd(t, r.dir, "update-ref", "refs/remotes/origin/topic", r.pushed)
	runGitCmd(t, r.dir, "checkout", "-q", "--detach", r.fork)
	r.defaultHead = r.commit("pkg/main.go", "func FromMain() {}\n\nfunc AlsoFromMain() {}\n")
	runGitCmd(t, r.dir, "update-ref", "refs/remotes/origin/main", r.defaultHead)
	runGitCmd(t, r.dir, "checkout", "-q", "topic")
	runGitCmd(t, r.dir, "merge", "-q", "--no-edit", r.defaultHead)
	r.merged = runGitOut(t, r.dir, "rev-parse", "HEAD")
	return r
}

// knownDefault answers with the default branch of the fixture.
func knownDefault() (docstrings.DefaultRef, error) {
	return docstrings.DefaultRef{Name: "origin/main", Source: "remote"}, nil
}

// landed returns the sides of the merge of the fixture, as LandedMerge names them for the push over r.pushed.
func (r *landedRepo) landed() docstrings.Landed {
	return docstrings.Landed{Old: r.pushed, Defaults: []string{r.defaultHead}}
}

// TestLandedMerge_Positive_MergeIsNotCharged: what a merge of the default branch brings is not charged, and neither is what an earlier
// push of the branch holds. What the pushed range adds itself is.
func TestLandedMerge_Positive_MergeIsNotCharged(t *testing.T) {
	r := newLandedRepo(t)
	r.check("a merge alone", r.pushed, r.merged, knownDefault, true, 0, 0)
	bare := r.commit("pkg/c.go", "// C is documented.\nfunc C() {}\n\nfunc D() {}\n")
	r.check("own functions behind the merge", r.pushed, bare, knownDefault, false, 2, 1)
	edited := r.commit("pkg/main.go", "func FromMain() { _ = 1 }\n\nfunc AlsoFromMain() {}\n")
	r.check("a function of the default branch that the branch edits", bare, edited, neverAsked(t), false, 1, 0)
	r.check("the same with the merge in the range", r.pushed, edited, knownDefault, false, 3, 1)
	r.check("a branch moved up to the default branch", r.fork, r.defaultHead, knownDefault, true, 0, 0)
	rep, err := docstrings.Check(t.Context(), docstrings.Options{RepoDir: r.dir, BaseRef: r.pushed, HeadRef: r.merged})
	assertDocstringReport(t, "the same range without the merge", rep, err, false, 2, 0)
}

// neverAsked fails the test when a range of new commits asks the remote.
func neverAsked(t *testing.T) func() (docstrings.DefaultRef, error) {
	return func() (docstrings.DefaultRef, error) {
		t.Error("a range of new commits asked for the default branch")
		return docstrings.DefaultRef{}, errors.New("asked")
	}
}

// TestLandedMerge_Boundary_CrossedMerges: crossed merges give several merge bases, and every one of them is a side of the comparison.
// A range whose old head holds all of them has no merge of the default branch.
func TestLandedMerge_Boundary_CrossedMerges(t *testing.T) {
	r := newLandedRepo(t)
	runGitCmd(t, r.dir, "checkout", "-q", "--detach", r.defaultHead)
	runGitCmd(t, r.dir, "merge", "-q", "--no-edit", r.pushed)
	r.commit("pkg/later.go", "func Later() {}\n")
	runGitCmd(t, r.dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	runGitCmd(t, r.dir, "checkout", "-q", "topic")
	head := r.commit("pkg/c.go", "func C() {}\n")
	landed, note := docstrings.LandedMerge(t.Context(), r.dir, "origin", r.pushed, head, knownDefault)
	want := []string{r.pushed, r.defaultHead}
	slices.Sort(want)
	slices.Sort(landed.Defaults)
	if note != "" || landed.Old != r.pushed || !slices.Equal(landed.Defaults, want) {
		t.Fatalf("crossed merges: got %+v note %q, want %v", landed, note, want)
	}
	r.check("crossed merges", r.pushed, head, knownDefault, false, 1, 0)
	held, note := docstrings.LandedMerge(t.Context(), r.dir, "origin", head, head, knownDefault)
	if note != "" || held.Old != "" {
		t.Fatalf("an old head that holds the merge bases: got %+v note %q, want none", held, note)
	}
}

// TestLandedMerge_Boundary_MergeOfAnotherBranch: a range that merged another branch of origin, and nothing of the default branch that the
// old head lacks, keeps the changed lines: what that branch brought counts.
func TestLandedMerge_Boundary_MergeOfAnotherBranch(t *testing.T) {
	r := newLandedRepo(t)
	runGitCmd(t, r.dir, "checkout", "-q", "--detach", r.fork)
	other := r.commit("pkg/other.go", "func FromOther() {}\n")
	runGitCmd(t, r.dir, "update-ref", "refs/remotes/origin/other", other)
	runGitCmd(t, r.dir, "checkout", "-q", "--detach", r.pushed)
	runGitCmd(t, r.dir, "merge", "-q", "--no-edit", other)
	head := runGitOut(t, r.dir, "rev-parse", "HEAD")
	landed, note := docstrings.LandedMerge(t.Context(), r.dir, "origin", r.pushed, head, knownDefault)
	if note != "" || landed.Old != "" {
		t.Fatalf("another branch: got %+v note %q, want no merge of the default branch", landed, note)
	}
	r.check("another branch", r.pushed, head, knownDefault, false, 1, 0)
}

// TestLandedMerge_Negative_UnknownIsSaid: without a default branch or a range there is nothing to compare with, and the reason is named.
func TestLandedMerge_Negative_UnknownIsSaid(t *testing.T) {
	r := newLandedRepo(t)
	runGitCmd(t, r.dir, "checkout", "-q", "--orphan", "island")
	unrelated := r.commit("pkg/i.go", "func I() {}\n")
	runGitCmd(t, r.dir, "update-ref", "refs/remotes/origin/island", unrelated)
	runGitCmd(t, r.dir, "checkout", "-q", "topic")
	named := func(name string, err error) func() (docstrings.DefaultRef, error) {
		return func() (docstrings.DefaultRef, error) { return docstrings.DefaultRef{Name: name, Source: "remote"}, err }
	}
	local := func() (docstrings.DefaultRef, error) {
		return docstrings.DefaultRef{Name: "origin/main", Source: "local"}, nil
	}
	for _, tc := range []struct {
		name, base, want string
		defaultRef       func() (docstrings.DefaultRef, error)
	}{
		{"default branch unknown", r.pushed, "no answer", named("", errors.New("no answer"))},
		{"default branch from the local copies alone", r.pushed, "origin did not name its default branch", local},
		{"default branch not fetched", r.pushed, "no merge base with origin/trunk", named("origin/trunk", nil)},
		{"no common history", r.pushed, "no merge base with origin/island", named("origin/island", nil)},
		{"base missing here", strings.Repeat("d", 40), "commits of the range unknown", neverAsked(t)},
	} {
		landed, note := docstrings.LandedMerge(t.Context(), r.dir, "origin", tc.base, r.merged, tc.defaultRef)
		if landed.Old != "" || !strings.Contains(note, tc.want) {
			t.Errorf("%s: got %+v note %q, want a note with %q", tc.name, landed, note, tc.want)
		}
	}
}

// TestLandedMerge_Negative_AncestryUnread: a failed read of whether the old head holds a merge base is named and is no "it does not".
// The old head is a ref that goes away while the default branch is asked for, so the reads before it succeed.
func TestLandedMerge_Negative_AncestryUnread(t *testing.T) {
	r := newLandedRepo(t)
	const old = "refs/heads/old-head"
	runGitCmd(t, r.dir, "update-ref", old, r.pushed)
	vanishing := func() (docstrings.DefaultRef, error) {
		runGitCmd(t, r.dir, "update-ref", "-d", old)
		return knownDefault()
	}
	landed, note := docstrings.LandedMerge(t.Context(), r.dir, "origin", old, r.merged, vanishing)
	if landed.Old != "" || landed.Defaults != nil || !strings.Contains(note, "whether "+r.defaultHead+" is in "+old+" not read") {
		t.Fatalf("got %+v note %q, want no landed merge and a note that names the read", landed, note)
	}
}

// TestCheck_Negative_MergeThatCannotBeCompared: a side that cannot be read is named in the report, and the changed lines are counted. It
// is never read as a side without files.
func TestCheck_Negative_MergeThatCannotBeCompared(t *testing.T) {
	r := newLandedRepo(t)
	missing := strings.Repeat("d", 40)
	for _, tc := range []struct {
		name   string
		landed docstrings.Landed
	}{
		{"old head not there", docstrings.Landed{Old: missing, Defaults: []string{r.defaultHead}}},
		{"default commit not there", docstrings.Landed{Old: r.pushed, Defaults: []string{missing}}},
		{"a name that reads as an option", docstrings.Landed{Old: "--output=x", Defaults: []string{r.defaultHead}}},
	} {
		rep, err := docstrings.Check(t.Context(), docstrings.Options{RepoDir: r.dir, BaseRef: r.pushed, HeadRef: r.merged,
			LandedMerge: func() docstrings.Landed { return tc.landed }})
		assertDocstringReport(t, tc.name, rep, err, false, 2, 0)
		if rep.Note == "" {
			t.Errorf("%s: the report names no reason: %+v", tc.name, rep)
		}
	}
}

// TestCheck_Negative_ComparisonOutOfTime: a check whose time is up is an error, never a fall back to the changed lines.
func TestCheck_Negative_ComparisonOutOfTime(t *testing.T) {
	r := newLandedRepo(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	rep, err := docstrings.Check(ctx, docstrings.Options{RepoDir: r.dir, BaseRef: r.pushed, HeadRef: r.merged, LandedMerge: func() docstrings.Landed {
		cancel()
		return r.landed()
	}})
	if !errors.Is(err, context.Canceled) || rep != nil {
		t.Fatalf("canceled: got report %+v and error %v, want the error alone", rep, err)
	}
}

// TestCheck_Boundary_ComparisonBounds: past a bound of files or bytes the report names it and counts the changed lines.
func TestCheck_Boundary_ComparisonBounds(t *testing.T) {
	r := newLandedRepo(t)
	head := r.commit("pkg/c.go", "func C() {}\n")
	for _, tc := range []struct {
		name                         string
		files, fileBytes, totalBytes int
		note                         string
		counted                      int
	}{
		{"all files fit", 3, 1 << 20, 1 << 20, "", 1},
		{"a file too many", 2, 1 << 20, 1 << 20, "3 changed files, more than 2", 3},
		{"a file too large", 5, 20, 1 << 20, "more than 20", 3},
		{"the files together too large", 5, 1 << 20, 70, "more than 70 bytes", 3},
	} {
		restore := docstrings.SetIdentityLimitForTest(tc.files, tc.fileBytes, tc.totalBytes)
		rep, err := docstrings.Check(t.Context(), docstrings.Options{RepoDir: r.dir, BaseRef: r.pushed, HeadRef: head,
			LandedMerge: r.landed})
		restore()
		assertDocstringReport(t, tc.name, rep, err, false, tc.counted, 0)
		if tc.note == "" && rep.Note != "" || !strings.Contains(rep.Note, tc.note) {
			t.Errorf("%s: note %q, want %q", tc.name, rep.Note, tc.note)
		}
	}
}

// TestCheck_Boundary_ComparisonBytesPerPath: the byte bound holds for what is compared, not only for what git reads: a file that stands at
// three paths is read once and compared three times.
func TestCheck_Boundary_ComparisonBytesPerPath(t *testing.T) {
	body := goFile("func F() {}\n")
	kept := map[string]string{"keep.txt": "x\n"}
	copies := map[string]string{"keep.txt": "x\n", "a.go": body, "b.go": body, "c.go": body}
	dir := newDocstringTestRepo(t, kept)
	fork := snapshot(t, dir, "fork", kept)
	old := snapshot(t, dir, "old head", kept, fork)
	merged := snapshot(t, dir, "default branch", copies, fork)
	head := snapshot(t, dir, "new head", copies, old, merged)
	for _, tc := range []struct {
		totalBytes, counted int
		note                string
	}{{3 * len(body), 0, ""}, {3*len(body) - 1, 3, "the compared files have more than"}} {
		restore := docstrings.SetIdentityLimitForTest(3, 1<<20, tc.totalBytes)
		rep, err := docstrings.Check(t.Context(), docstrings.Options{RepoDir: dir, BaseRef: old, HeadRef: head,
			LandedMerge: func() docstrings.Landed { return docstrings.Landed{Old: old, Defaults: []string{merged}} }})
		restore()
		if err != nil || rep.Counted != tc.counted || tc.note == "" && rep.Note != "" || !strings.Contains(rep.Note, tc.note) {
			t.Errorf("bound of %d bytes: %v, %+v, want %d counted and the note %q", tc.totalBytes, err, rep, tc.counted, tc.note)
		}
	}
}

// TestLandedMerge_Negative_DefaultRefThatCannotVouch: a tracking branch that is a symbolic ref, or a checkpoint branch, takes nothing out of
// the count. Here each stands for a checkpoint that the topic merged, whose function would pass uncounted.
func TestLandedMerge_Negative_DefaultRefThatCannotVouch(t *testing.T) {
	r := newLandedRepo(t)
	runGitCmd(t, r.dir, "checkout", "-q", "--detach", r.fork)
	wip := r.commit("pkg/wip.go", "func FromCheckpoint() {}\n")
	runGitCmd(t, r.dir, "update-ref", "refs/remotes/origin/checkpoint/wip", wip)
	runGitCmd(t, r.dir, "update-ref", "refs/remotes/origin/checkpoint-notes", wip)
	runGitCmd(t, r.dir, "checkout", "-q", "--detach", r.pushed)
	runGitCmd(t, r.dir, "merge", "-q", "--no-edit", wip)
	head := runGitOut(t, r.dir, "rev-parse", "HEAD")
	runGitCmd(t, r.dir, "symbolic-ref", "refs/remotes/origin/main", "refs/remotes/origin/checkpoint/wip")
	for _, tc := range []struct {
		branch, note string
		counted      int
	}{
		{"origin/main", "refs/remotes/origin/main is a symbolic ref to refs/remotes/origin/checkpoint/wip", 1},
		{"origin/checkpoint/wip", "refs/remotes/origin/checkpoint/wip is a checkpoint branch", 1},
		{"origin/checkpoint-notes", "", 0},
	} {
		named := func() (docstrings.DefaultRef, error) {
			return docstrings.DefaultRef{Name: tc.branch, Source: "remote"}, nil
		}
		landed, note := docstrings.LandedMerge(t.Context(), r.dir, "origin", r.pushed, head, named)
		rep, err := docstrings.Check(t.Context(), docstrings.Options{RepoDir: r.dir, BaseRef: r.pushed, HeadRef: head,
			LandedMerge: func() docstrings.Landed { return landed }})
		if err != nil || rep.Counted != tc.counted || tc.note == "" && note != "" || !strings.Contains(note, tc.note) {
			t.Errorf("%s: %v, %+v, note %q, want %d counted and %q", tc.branch, err, rep, note, tc.counted, tc.note)
		}
	}
}

// TestCheck_Landed_Negative_DeclinedVersion: a version that its scanner declines is not a version without functions: the check names the
// file and counts the changed lines, or the function that the old head holds would count as own. An empty file and one without a function
// are compared.
func TestCheck_Landed_Negative_DeclinedVersion(t *testing.T) {
	const fn = "function f() {\n  return 1;\n}\n"
	onMain := map[string]string{"m.go": goFile("func FromMain() {}\n")}
	for _, tc := range []struct {
		name, old, note, want string
	}{
		{"braces that do not balance", fn + "if (x) {\n", "extract functions from a.ts", "m.go FromMain"},
		{"an empty file", "", "", "a.ts f"},
		{"a file without a function", "const x = 1;\n", "", "a.ts f"},
	} {
		dir := newDocstringTestRepo(t, map[string]string{"keep.txt": "x\n"})
		fork := snapshot(t, dir, "fork", map[string]string{"keep.txt": "x\n"})
		old := snapshot(t, dir, "old head", map[string]string{"a.ts": tc.old}, fork)
		merged := snapshot(t, dir, "default branch", onMain, fork)
		head := snapshot(t, dir, "new head", map[string]string{"a.ts": fn, "m.go": onMain["m.go"]}, old, merged)
		rep, err := docstrings.Check(t.Context(), docstrings.Options{RepoDir: dir, BaseRef: old, HeadRef: head,
			LandedMerge: func() docstrings.Landed { return docstrings.Landed{Old: old, Defaults: []string{merged}} }})
		if err != nil || tc.note == "" && rep.Note != "" || !strings.Contains(rep.Note, tc.note) {
			t.Fatalf("%s: %v, %+v, want the note %q", tc.name, err, rep, tc.note)
		}
		if len(rep.Uncovered) != 1 || rep.Uncovered[0].Path+" "+rep.Uncovered[0].Name != tc.want {
			t.Errorf("%s: %+v, want %q alone", tc.name, rep.Uncovered, tc.want)
		}
	}
}

// TestLandedMerge_Boundary_SlowRemote: a remote that takes longer than one read may take leaves the reads after it their whole time.
func TestLandedMerge_Boundary_SlowRemote(t *testing.T) {
	r := newLandedRepo(t)
	const limit = 3 * time.Second
	defer docstrings.SetGitReadTimeoutForTest(limit)()
	slow := func() (docstrings.DefaultRef, error) {
		time.Sleep(limit + 100*time.Millisecond)
		return knownDefault()
	}
	landed, note := docstrings.LandedMerge(t.Context(), r.dir, "origin", r.pushed, r.merged, slow)
	if note != "" || !slices.Equal(landed.Defaults, []string{r.defaultHead}) {
		t.Fatalf("slow remote: got %+v note %q, want %s", landed, note, r.defaultHead)
	}
}

// TestCheck_Boundary_LandedMergeOnlyWhenOn: a check that is off asks for nothing, and one that is on asks once.
func TestCheck_Boundary_LandedMergeOnlyWhenOn(t *testing.T) {
	r := newLandedRepo(t)
	for _, tc := range []struct {
		mode string
		want int
	}{{"off", 0}, {"error", 1}} {
		writeTestFile(t, r.dir, ".coderabbit.yaml", "reviews:\n  pre_merge_checks:\n    docstrings:\n      mode: "+tc.mode+"\n      threshold: 80\n")
		asked := 0
		_, err := docstrings.Check(t.Context(), docstrings.Options{RepoDir: r.dir, BaseRef: r.pushed, HeadRef: r.merged, LandedMerge: func() docstrings.Landed {
			asked++
			return docstrings.Landed{}
		}})
		if err != nil || asked != tc.want {
			t.Errorf("mode %s: asked %d times (%v), want %d", tc.mode, asked, err, tc.want)
		}
	}
}
