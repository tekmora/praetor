package agenthook

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/util"
)

// branchedStopReviews names a head branch on every snapshot of the shared delayed reader (#2319).
type branchedStopReviews struct {
	*delayedStopReviews
	branch string
	open   map[int]string // further pull requests with an open thread, by their head branch
}

// ReadBatch adds the planted head branch to the snapshots of the delayed reader.
func (f branchedStopReviews) ReadBatch(ctx context.Context, repo string, numbers []int) (map[int]forge.ReviewSnapshot, error) {
	snapshots, err := f.delayedStopReviews.ReadBatch(ctx, repo, numbers)
	for number, snapshot := range snapshots {
		snapshot.HeadRefName = f.branch
		if branch := f.open[number]; branch != "" {
			snapshot.HeadRefName = branch
			snapshot.Threads = []forge.ReviewThread{{ID: "open", Path: "open.go", Line: 3, CreatedAt: time.Now()}}
		}
		snapshots[number] = snapshot
	}
	return snapshots, err
}

// ownerStopRoot installs an open thread on #7 with head branch and, with git set, a repository holding main and fix/own.
func ownerStopRoot(t *testing.T, branch string, git bool, fixture *delayedStopReviews) string {
	t.Helper()
	root := installDelayedStopReviews(t, fixture)
	stopReviewReader = func(string) forge.ReviewReader { return branchedStopReviews{fixture, branch, nil} }
	if !git {
		return root
	}
	initAdmissionRepo(t, root, "main", "")
	if _, err := util.RunGit(t.Context(), root, "branch", "fix/own"); err != nil {
		t.Fatal(err)
	}
	return root
}

// TestStopReviewOwner_Positive_OwnBranchStaysDenied keeps the denial for a branch of the checkout, in a worker session too.
func TestStopReviewOwner_Positive_OwnBranchStaysDenied(t *testing.T) {
	root := ownerStopRoot(t, "fix/own", true, &delayedStopReviews{numbers: []int{1, 7}, deny: 7})
	for _, role := range []string{"", workerSessionRole} {
		in := Invocation{Getenv: roleEnv(map[string]string{SessionRoleEnv: role})}
		verdict := dispatch(t.Context(), stopRow(t, "agy"), Canonical{Event: EventStop}, root, in)
		if verdict.Outcome != Deny || !strings.Contains(verdict.Reason, "#7 has 1 unresolved") ||
			!strings.Contains(verdict.Reason, stopReviewInstruction) || strings.Contains(verdict.Reason, "Ownership not checked") {
			t.Errorf("role %q: %+v", role, verdict)
		}
	}
}

// TestStopReviewOwner_Negative_ForeignBranchIsNotice names the thread without blocking, and reads it again next time.
func TestStopReviewOwner_Negative_ForeignBranchIsNotice(t *testing.T) {
	fixture := &delayedStopReviews{numbers: []int{1, 7}, deny: 7}
	root := ownerStopRoot(t, "fix/elsewhere", true, fixture)
	for pass := int32(1); pass <= 2; pass++ {
		verdict := evaluateStopReviewThreads(t.Context(), root)
		if verdict.Outcome != Allow || !strings.Contains(verdict.Notice, "#7 has 1 unresolved") ||
			!strings.Contains(verdict.Notice, "late.go:9") || !strings.Contains(verdict.Notice, stopReviewForeignInstruction) ||
			strings.Contains(verdict.Notice, stopReviewInstruction) || fixture.batches.Load() != pass {
			t.Fatalf("pass %d, batches %d: %+v", pass, fixture.batches.Load(), verdict)
		}
	}
}

// TestStopReviewOwner_Negative_UnreadableBranchListStaysDenied plants a root without a repository.
func TestStopReviewOwner_Negative_UnreadableBranchListStaysDenied(t *testing.T) {
	root := ownerStopRoot(t, "fix/elsewhere", false, &delayedStopReviews{numbers: []int{7}, deny: 7})
	verdict := evaluateStopReviewThreads(t.Context(), root)
	if verdict.Outcome != Deny || !strings.Contains(verdict.Reason, "#7 has 1 unresolved") ||
		strings.Count(verdict.Reason, "Ownership not checked") != 1 {
		t.Fatalf("unreadable branch list: %+v", verdict)
	}
}

// TestStopReviewOwner_Boundary_UnreadForeignPullStaysDenied keeps a failed read blocking: its branch is unknown.
func TestStopReviewOwner_Boundary_UnreadForeignPullStaysDenied(t *testing.T) {
	root := ownerStopRoot(t, "fix/elsewhere", true, &delayedStopReviews{numbers: []int{5, 7}, fail: 5, deny: 7})
	verdict := evaluateStopReviewThreads(t.Context(), root)
	if verdict.Outcome != Deny || !strings.Contains(verdict.Reason, "not read for #5") ||
		strings.Contains(verdict.Reason, "#7 has 1 unresolved") || !strings.Contains(verdict.Notice, "#7 has 1 unresolved") {
		t.Fatalf("unread pull request: %+v", verdict)
	}
}

// TestStopReviewOwner_Boundary_Foreign pins the ownership rule itself, the foreign repository included.
func TestStopReviewOwner_Boundary_Foreign(t *testing.T) {
	known := stopReviewOwner{repository: "example/widget", branches: map[string]bool{"fix/own": true}}
	for _, tc := range []struct {
		name, repo, branch string
		owner              stopReviewOwner
		want               bool
	}{
		{"own branch", "example/widget", "fix/own", known, false},
		{"repository case", "Example/Widget", "fix/own", known, false},
		{"foreign repository", "example/other", "fix/own", known, true},
		{"foreign branch", "example/widget", "fix/elsewhere", known, true},
		{"unnamed branch", "example/widget", "", known, false},
		{"no local branch", "example/widget", "fix/own", stopReviewOwner{repository: "example/widget"}, true},
		{"zero owner", "example/other", "fix/elsewhere", stopReviewOwner{}, false},
		{"unreadable", "example/widget", "fix/elsewhere", stopReviewOwner{repository: "example/widget", err: context.Canceled}, false},
	} {
		snapshot := forge.ReviewSnapshot{Number: 7, State: "OPEN", HeadRefName: tc.branch, Threads: []forge.ReviewThread{{Path: "a.go", CreatedAt: time.Now()}}}
		if got := tc.owner.foreign(tc.repo, snapshot); got != tc.want {
			t.Errorf("%s: foreign=%t, want %t", tc.name, got, tc.want)
		}
		if got := tc.owner.verdict(tc.repo, snapshot, time.Now()); (got.Outcome == Deny) == tc.want {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
}

// TestStopReviewOwner_Positive_OtherNamesOfOwnWork owns a pull request by the branch a local one tracks and by the checked out commit.
func TestStopReviewOwner_Positive_OtherNamesOfOwnWork(t *testing.T) {
	root := t.TempDir()
	initAdmissionRepo(t, root, "main", "")
	for _, args := range [][]string{
		{"branch", "local-name"},
		{"remote", "add", "origin", "https://github.com/example/widget.git"},
		{"config", "branch.local-name.remote", "origin"},
		{"config", "branch.local-name.merge", "refs/heads/fix/own"},
	} {
		if _, err := util.RunGit(t.Context(), root, args...); err != nil {
			t.Fatal(err)
		}
	}
	owner := readStopReviewOwner(t.Context(), root, "example/widget", "aaaa")
	if owner.err != nil {
		t.Fatal(owner.err)
	}
	for _, tc := range []struct {
		name, branch, oid string
		want              bool
	}{
		{"tracked name", "fix/own", "bbbb", false},
		{"local name", "local-name", "bbbb", false},
		{"commit of a detached HEAD", "fix/elsewhere", "aaaa", false},
		{"other branch and commit", "fix/elsewhere", "bbbb", true},
		{"no commit named", "fix/elsewhere", "", true},
	} {
		if got := owner.foreign("example/widget", forge.ReviewSnapshot{HeadRefName: tc.branch, HeadRefOID: tc.oid}); got != tc.want {
			t.Errorf("%s: foreign=%t, want %t", tc.name, got, tc.want)
		}
	}
	if (stopReviewOwner{repository: "example/widget"}).foreign("example/widget", forge.ReviewSnapshot{HeadRefName: "fix/own"}) != true {
		t.Error("an unread checkout commit matched a snapshot without one")
	}
}

// foreignStopFallback completes one read in root that passes open threads on two foreign pull requests, #7 of fix/elsewhere and
// #8 of fix/other. passed tells whether a verdict allows the stop and names them as often as given.
func foreignStopFallback(t *testing.T) (fixture *delayedStopReviews, root string, passed func(verdict Verdict, seventh, eighth int) bool) {
	t.Helper()
	fixture = &delayedStopReviews{numbers: []int{5, 7, 8}, deny: 7}
	root = ownerStopRoot(t, "fix/elsewhere", true, fixture)
	stopReviewReader = func(string) forge.ReviewReader {
		return branchedStopReviews{fixture, "fix/elsewhere", map[int]string{8: "fix/other"}}
	}
	passed = func(verdict Verdict, seventh, eighth int) bool {
		return verdict.Outcome == Allow && strings.Count(verdict.Notice, "#7 has 1 unresolved") == seventh && strings.Count(verdict.Notice, "#8 has 1 unresolved") == eighth
	}
	if verdict := evaluateStopReviewThreads(t.Context(), root); !passed(verdict, 1, 1) {
		t.Fatalf("completed read: %+v", verdict)
	}
	return fixture, root, passed
}

// TestStopReviewOwner_Boundary_ForeignNoticeKeepsTheFallback falls back to a completed read that passed foreign threads,
// names those of the live read alone, and stops once a branch made here owns one of them.
func TestStopReviewOwner_Boundary_ForeignNoticeKeepsTheFallback(t *testing.T) {
	fixture, root, passed := foreignStopFallback(t)
	fixture.fail = 8
	if verdict := evaluateStopReviewThreads(t.Context(), root); !passed(verdict, 1, 0) || !strings.Contains(verdict.Notice, "using newest completed read") {
		t.Fatalf("fallback beside a foreign notice: %+v", verdict)
	}
	if _, err := util.RunGit(t.Context(), root, "branch", "fix/other"); err != nil {
		t.Fatal(err)
	}
	if verdict := evaluateStopReviewThreads(t.Context(), root); verdict.Outcome != Deny || strings.Contains(verdict.Notice, "using newest completed read") {
		t.Fatalf("fallback after the branch was made here: %+v", verdict)
	}
}

// TestStopReviewOwner_Boundary_FallbackNeedsItsBranches takes the completed read without a live inventory, and not once the
// local branches cannot be read: that is another state than a checkout without branches.
func TestStopReviewOwner_Boundary_FallbackNeedsItsBranches(t *testing.T) {
	_, root, passed := foreignStopFallback(t)
	path, live := filepath.Join(root, "praetor-stop-reviews.json"), Verdict{Outcome: Deny, Reason: "live"}
	owner := readStopReviewOwner(t.Context(), root, "example/widget", "fixture-head")
	owner.account = fixtureStopReviewAccount
	if verdict := stopReviewFallback(t.Context(), path, owner, stopReviewNow(), live, context.DeadlineExceeded); !passed(verdict, 0, 0) {
		t.Errorf("fallback without a live inventory: %+v", verdict)
	}
	unread := stopReviewOwner{repository: "example/widget", account: fixtureStopReviewAccount, head: "fixture-head", err: context.Canceled}
	if unread.mark() != "" || (stopReviewOwner{}).mark() == "" {
		t.Error("unread branches count like no branches")
	}
	verdict := stopReviewFallback(t.Context(), path, unread, stopReviewNow(), live, context.DeadlineExceeded)
	if verdict.Outcome != live.Outcome || verdict.Reason != live.Reason || verdict.Notice != "" {
		t.Errorf("fallback with unread branches: %+v", verdict)
	}
}

// blockStopReviewCache puts a folder where the cache file of root belongs, so the cache cannot be written.
func blockStopReviewCache(t *testing.T, root string) {
	t.Helper()
	path := filepath.Join(root, "praetor-stop-reviews.json")
	if err := errors.Join(os.RemoveAll(path), os.Mkdir(path, 0o600)); err != nil {
		t.Fatal(err)
	}
}

// TestStopReviewOwner_Boundary_OwnAndForeignInOneBatch denies for the own thread alone, also when the cache cannot be written.
func TestStopReviewOwner_Boundary_OwnAndForeignInOneBatch(t *testing.T) {
	fixture := &delayedStopReviews{numbers: []int{5, 7}, deny: 7}
	root := ownerStopRoot(t, "fix/elsewhere", true, fixture)
	stopReviewReader = func(string) forge.ReviewReader {
		return branchedStopReviews{fixture, "fix/elsewhere", map[int]string{5: "fix/own"}}
	}
	check := func(blocked bool) {
		t.Helper()
		verdict := evaluateStopReviewThreads(t.Context(), root)
		own := verdict.Outcome == Deny && strings.Contains(verdict.Reason, "#5 has 1 unresolved") && !strings.Contains(verdict.Reason, "#7")
		foreign := strings.Contains(verdict.Notice, "#7 has 1 unresolved") && !strings.Contains(verdict.Notice, "#5")
		if !own || !foreign || strings.Contains(verdict.Reason, "write review cache") != blocked {
			t.Fatalf("cache blocked %t: %+v", blocked, verdict)
		}
	}
	check(false)
	blockStopReviewCache(t, root)
	check(true)
}

// TestStopReviewOwner_Negative_CacheFailureKeepsTheNotice names the foreign thread although the cache cannot be written.
func TestStopReviewOwner_Negative_CacheFailureKeepsTheNotice(t *testing.T) {
	root := ownerStopRoot(t, "fix/elsewhere", true, &delayedStopReviews{numbers: []int{7}, deny: 7})
	blockStopReviewCache(t, root)
	verdict := evaluateStopReviewThreads(t.Context(), root)
	if verdict.Outcome != Skip || !strings.Contains(verdict.Reason, "write review cache") || !strings.Contains(verdict.Notice, "#7 has 1 unresolved") {
		t.Fatalf("cache failure: %+v", verdict)
	}
}
