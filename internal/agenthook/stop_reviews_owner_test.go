package agenthook

import (
	"context"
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
}

// ReadBatch adds the planted head branch to the snapshots of the delayed reader.
func (f branchedStopReviews) ReadBatch(ctx context.Context, repo string, numbers []int) (map[int]forge.ReviewSnapshot, error) {
	snapshots, err := f.delayedStopReviews.ReadBatch(ctx, repo, numbers)
	for number, snapshot := range snapshots {
		snapshot.HeadRefName = f.branch
		snapshots[number] = snapshot
	}
	return snapshots, err
}

// ownerStopRoot installs an open thread on #7 with head branch and, with git set, a repository holding main and fix/own.
func ownerStopRoot(t *testing.T, branch string, git bool, fixture *delayedStopReviews) string {
	t.Helper()
	root := installDelayedStopReviews(t, fixture)
	stopReviewReader = func(string) forge.ReviewReader { return branchedStopReviews{fixture, branch} }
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
