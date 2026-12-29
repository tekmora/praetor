package agenthook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/forge"
)

// pacedStopReviewError is the shared reader's error for one gh_guard pacing line on exit 75.
func pacedStopReviewError(line string) error {
	return &forge.ErrRateLimited{Paced: true, Cause: fmt.Errorf("%w: %s", stopReviewExit(75), line)}
}

// pacedStopReviews installs a reader that pacing stops at one phase, with a synthetic clock and a cache path.
func pacedStopReviews(t *testing.T, inventory bool) (*rateLimitedStopReviews, *time.Time, string, string) {
	t.Helper()
	now, _ := installStopReviewRetryClock(t)
	fixture := &rateLimitedStopReviews{stopReviewFixture: reviewFixture()}
	if inventory {
		fixture.ownErr = pacedStopReviewError(localCapMessage)
	} else {
		fixture.err = pacedStopReviewError(localCapMessage)
	}
	root, path := installRateLimitedStopReviews(t, fixture)
	return fixture, now, root, path
}

// storedStopReviewCache reads the cache file as written, valid or not.
func storedStopReviewCache(t *testing.T, path string) stopReviewCache {
	t.Helper()
	data, err := contextopt.ReadSnapshot(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	var cache stopReviewCache
	if err := json.Unmarshal(data, &cache); err != nil {
		t.Fatal(err)
	}
	return cache
}

// assertStopReviewDeferred requires a passing stop that names gh_guard's line.
func assertStopReviewDeferred(t *testing.T, got Verdict) {
	t.Helper()
	if got.Outcome != Allow || got.Reason != "" || !strings.HasPrefix(got.Notice, "review inventory deferred: ") ||
		!strings.Contains(got.Notice, localCapMessage) {
		t.Fatalf("pacing alone did not defer: %+v", got)
	}
}

// TestStopReviewPacedDefers passes the stop at either phase, keeps no completed read and reads again next time.
func TestStopReviewPacedDefers(t *testing.T) {
	for _, inventory := range []bool{false, true} {
		t.Run(fmt.Sprintf("inventory=%t", inventory), func(t *testing.T) {
			fixture, now, root, path := pacedStopReviews(t, inventory)
			for range 2 {
				assertStopReviewDeferred(t, evaluateStopReviewThreads(t.Context(), root))
			}
			cache := storedStopReviewCache(t, path)
			_, valid := readStopReviewCache(t.Context(), path, "example/widget", *now, stopReviewCacheStalenessCap)
			if valid || cache.Complete || cache.DeferredSince.IsZero() {
				t.Fatalf("deferral record serves as a completed read: %+v", cache)
			}
			fixture.ownErr, fixture.err = nil, nil
			if got := evaluateStopReviewThreads(t.Context(), root); got.Outcome != Deny {
				t.Fatalf("unpaced open thread passed: %+v", got)
			}
			if cache := storedStopReviewCache(t, path); !cache.Complete || !cache.DeferredSince.IsZero() {
				t.Fatalf("completed read kept the deferral run: %+v", cache)
			}
		})
	}
}

// TestStopReviewPacedCompletedRead lets a completed read of the repository younger than 30 min decide, at any HEAD.
func TestStopReviewPacedCompletedRead(t *testing.T) {
	const known = "Own pull request example/widget#7: main.go:9 by review-bot"
	for _, tc := range []struct {
		name, repository, head string
		age                    time.Duration
		outcome                Outcome
		decides                bool
	}{
		{"allow", "example/widget", "same-head", 5 * time.Minute, Allow, true},
		{"allow-other-head", "example/widget", "other-head", 5 * time.Minute, Allow, true},
		{"known-thread", "example/widget", "other-head", 5 * time.Minute, Deny, true},
		{"under-cap", "example/widget", "same-head", stopReviewCacheStalenessCap - time.Minute, Deny, true},
		{"at-cap", "example/widget", "same-head", stopReviewCacheStalenessCap, Deny, false},
		{"other-repository", "other/repository", "same-head", 5 * time.Minute, Deny, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, now, root, path := pacedStopReviews(t, true)
			verdict := Verdict{Outcome: tc.outcome}
			if tc.outcome == Deny {
				verdict.Reason = known
			}
			checked := now.Add(-tc.age)
			writeStopReviewCache(t, path, stopReviewCache{Repository: tc.repository, Head: tc.head,
				CheckedAt: checked, Verdict: verdict})
			got := evaluateStopReviewThreads(t.Context(), root)
			if !tc.decides {
				assertStopReviewDeferred(t, got)
				return
			}
			// The pacing retry advanced the synthetic clock before the age was taken.
			if got.Outcome != tc.outcome || got.Reason != verdict.Reason || !strings.Contains(got.Notice, "newest completed read") ||
				!strings.Contains(got.Notice, forge.ReviewAge(*now, checked)+" old") {
				t.Fatalf("completed read did not decide: %+v", got)
			}
		})
	}
}

// TestStopReviewPacedKeepsLiveThread denies on a thread this read saw: alone, beside an older completed Allow, and
// named beside the 2 h refusal.
func TestStopReviewPacedKeepsLiveThread(t *testing.T) {
	const refused = "without one completed read"
	for _, stored := range []string{"nothing", "completed-allow", "old-deferral"} {
		t.Run(stored, func(t *testing.T) {
			fixture, now, root, path := pacedStopReviews(t, false)
			fixture.numbers = []int{7, 8}
			fixture.batchSnapshots = map[int]forge.ReviewSnapshot{7: fixture.snapshot}
			switch stored {
			case "completed-allow":
				writeStopReviewCache(t, path, stopReviewCache{Repository: "example/widget", Head: "same-head",
					CheckedAt: now.Add(-5 * time.Minute), Verdict: Verdict{Outcome: Allow}})
			case "old-deferral":
				writeStopReviewCache(t, path, stopReviewCache{Repository: "example/widget",
					DeferredSince: now.Add(-3 * time.Hour)})
			}
			got := evaluateStopReviewThreads(t.Context(), root)
			if got.Outcome != Deny || !strings.Contains(got.Reason, "example/widget#7 has 1 unresolved") {
				t.Fatalf("known thread dropped: %+v", got)
			}
			if strings.Contains(got.Reason, refused) != (stored == "old-deferral") {
				t.Fatalf("bound refusal: %+v", got)
			}
		})
	}
}

// TestStopReviewPacedBesideFailures denies when anything but a deferral stands beside pacing, in any try.
func TestStopReviewPacedBesideFailures(t *testing.T) {
	paced := pacedStopReviewError(localCapMessage)
	ordinary := errors.New("planted permission failure")
	budget := &forge.ErrRateLimited{Bucket: "graphql", Remaining: "0", Limit: "100", Cause: stopReviewExit(75)}
	withOrdinary, withUnnamed := errors.Join(paced, ordinary), errors.Join(paced, stopReviewExit(75))
	withBudget := errors.Join(paced, budget)
	slowed := &forge.ErrRateLimited{Bucket: "graphql", Remaining: "1882", Limit: "5000", Paced: true, Cause: stopReviewExit(75)}
	locked := fmt.Errorf("%w: %sunlock it by hand", stopReviewExit(75), keyringLockedPrefix)
	for _, tc := range []struct {
		name    string
		batches []error
		outcome Outcome
		want    string
	}{
		{"ordinary-beside", []error{withOrdinary, withOrdinary, withOrdinary}, Deny, ordinary.Error()},
		{"ordinary-earlier", []error{withOrdinary, paced, paced}, Deny, ordinary.Error()},
		{"unnamed-earlier", []error{stopReviewExit(75), paced, paced}, Deny, "exit status 75"},
		{"unnamed-beside", []error{withUnnamed, withUnnamed, withUnnamed}, Deny, "exit status 75"},
		{"budget-beside", []error{withBudget, withBudget, withBudget}, Allow, "graphql 0 of 100"},
		{"pacing-only", []error{paced, paced, paced}, Allow, localCapMessage},
		{"slowdown-only", []error{slowed}, Allow, "graphql 1882 of 5000"},
		{"throttle-before-slowdown", []error{paced, slowed}, Allow, "graphql 1882 of 5000"},
		{"ordinary-before-slowdown", []error{withOrdinary, slowed}, Deny, ordinary.Error()},
		{"ordinary-beside-slowdown", []error{errors.Join(slowed, ordinary)}, Deny, ordinary.Error()},
		{"keyring-beside-slowdown", []error{errors.Join(slowed, locked)}, Allow, "unlock it by hand"},
		{"slowdown-beside-keyring", []error{errors.Join(locked, slowed)}, Allow, "graphql 1882 of 5000"},
		{"keyring-beside-throttle", []error{errors.Join(paced, locked)}, Allow, localCapMessage},
		{"ordinary-beside-both", []error{errors.Join(slowed, locked, ordinary)}, Deny, ordinary.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now, _ := installStopReviewRetryClock(t)
			ctx, cancel := context.WithDeadline(t.Context(), now.Add(stopReviewBudget))
			defer cancel()
			tries := 0
			_, result := retryStopReviewRead(ctx, stopReviewBatchPrefix, func(context.Context) (int, error) {
				tries++
				return 0, tc.batches[tries-1]
			})
			got := result.diagnostic
			if got.Outcome != tc.outcome || tries != len(tc.batches) || !strings.Contains(got.Reason+got.Notice, tc.want) ||
				(result.class == reviewPaced) != (tc.outcome == Allow) {
				t.Fatalf("tries=%d class=%d verdict=%+v", tries, result.class, got)
			}
		})
	}
}

// TestStopReviewDeferralBound refuses once deferrals outlast 2 h without a completed read, which restarts the run.
func TestStopReviewDeferralBound(t *testing.T) {
	fixture, now, root, path := pacedStopReviews(t, true)
	start := *now
	assertStopReviewDeferred(t, evaluateStopReviewThreads(t.Context(), root))
	// The pacing retries of a stop advance the synthetic clock by seconds, so the steps keep a minute of margin.
	*now = start.Add(stopReviewDeferralCap - time.Minute)
	assertStopReviewDeferred(t, evaluateStopReviewThreads(t.Context(), root))
	*now = start.Add(stopReviewDeferralCap + time.Minute)
	got := evaluateStopReviewThreads(t.Context(), root)
	since := storedStopReviewCache(t, path).DeferredSince
	if !since.Before(start.Add(time.Minute)) {
		t.Fatalf("refusal restarted the run: %s, start %s", since, start)
	}
	want := "deferred for " + forge.ReviewAge(*now, since) + " without one completed read (limit 2h0m0s)"
	const next = "Next step: read the open threads by hand with `praetorctl pr wait --repo example/widget --timeout 2m`"
	if got.Outcome != Deny || !strings.Contains(got.Reason, want) || !strings.Contains(got.Reason, localCapMessage) ||
		!strings.Contains(got.Reason, next) {
		t.Fatalf("endless deferral passed: %+v want %q", got, want)
	}
	fixture.ownErr = nil
	fixture.snapshot.Threads = nil
	if got := evaluateStopReviewThreads(t.Context(), root); got.Outcome != Allow || got.Notice != "" {
		t.Fatalf("completed read refused: %+v", got)
	}
	fixture.ownErr = pacedStopReviewError(localCapMessage)
	*now = now.Add(stopReviewCacheStalenessCap)
	assertStopReviewDeferred(t, evaluateStopReviewThreads(t.Context(), root))
}

// TestStopReviewDeferralRecord pins the exact bound and which stored start counts.
func TestStopReviewDeferralRecord(t *testing.T) {
	now := time.Date(2026, 11, 12, 18, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, repository string
		since, want      time.Time
		outcome          Outcome
	}{
		{"new", "example/widget", time.Time{}, now, Allow},
		{"at-bound", "example/widget", now.Add(-stopReviewDeferralCap), now.Add(-stopReviewDeferralCap), Allow},
		{"past-bound", "example/widget", now.Add(-stopReviewDeferralCap - time.Nanosecond),
			now.Add(-stopReviewDeferralCap - time.Nanosecond), Deny},
		{"future", "example/widget", now.Add(time.Hour), now, Allow},
		{"ahead-by-a-minute", "example/widget", now.Add(time.Minute), now.Add(time.Minute), Allow},
		{"ahead-past-a-minute", "example/widget", now.Add(time.Minute + time.Nanosecond), now, Allow},
		{"other-repository", "other/repository", now.Add(-3 * time.Hour), now, Allow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "praetor-stop-reviews.json")
			completed := stopReviewCache{Repository: tc.repository, Head: "same-head", CheckedAt: now.Add(-time.Hour),
				Verdict: Verdict{Outcome: Allow}, DeferredSince: tc.since}
			writeStopReviewCache(t, path, completed)
			result := stopReviewResult{verdict: Verdict{Outcome: Allow, Notice: "review inventory deferred: planted"},
				read: stopReviewReadResult{class: reviewPaced, err: errors.New("planted pacing")}}
			got := settlePacedStopReview(t.Context(), path, stopReviewOwner{repository: "example/widget", account: fixtureStopReviewAccount}, fixedClock(now), result)
			cache := storedStopReviewCache(t, path)
			if got.Outcome != tc.outcome || !cache.DeferredSince.Equal(tc.want) || cache.Repository != "example/widget" {
				t.Fatalf("verdict=%+v cache=%+v want since %s", got, cache, tc.want)
			}
			if tc.repository == "example/widget" {
				assertStopReviewCacheUnchanged(t, path, completed)
			}
		})
	}
}

// TestStopReviewDeferralFindsCompletedRead takes a completed read that a parallel stop stored just before this stop
// records its deferral: the record holds that read and no start, and the thread it names denies.
func TestStopReviewDeferralFindsCompletedRead(t *testing.T) {
	const known = "Own pull request example/widget#7: main.go:9 by review-bot"
	now := time.Date(2026, 11, 12, 18, 0, 0, 0, time.UTC)
	owner := stopReviewOwner{repository: "example/widget", account: fixtureStopReviewAccount, head: "same-head", branches: map[string]bool{"fix/own": true}}
	for _, tc := range []struct {
		name    string
		cache   stopReviewCache
		answers bool
	}{
		{"thread", stopReviewCache{Verdict: Verdict{Outcome: Deny, Reason: known}}, true},
		{"nothing-open", stopReviewCache{Verdict: Verdict{Outcome: Allow}}, true},
		{"foreign-threads", stopReviewCache{Verdict: Verdict{Outcome: Allow}, Head: "same-head", Branches: owner.mark()}, true},
		{"foreign-before-a-branch", stopReviewCache{Verdict: Verdict{Outcome: Allow}, Head: "same-head", Branches: "other"}, false},
		{"foreign-before-a-checkout", stopReviewCache{Verdict: Verdict{Outcome: Allow}, Head: "other-head", Branches: owner.mark()}, false},
		{"stale", stopReviewCache{Verdict: Verdict{Outcome: Deny, Reason: known}, CheckedAt: now.Add(-stopReviewCacheStalenessCap)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "praetor-stop-reviews.json")
			tc.cache.Repository = owner.repository
			if tc.cache.CheckedAt.IsZero() {
				tc.cache.CheckedAt = now.Add(-time.Second)
			}
			writeStopReviewCache(t, path, tc.cache)
			got, _, err := deferStopReview(t.Context(), path, owner, fixedClock(now))
			stored := storedStopReviewCache(t, path)
			if err != nil || got.answersPaced(owner, now) != tc.answers || stored.DeferredSince.IsZero() != tc.answers {
				t.Fatalf("record %+v stored %+v err %v", got, stored, err)
			}
			result := stopReviewResult{verdict: Verdict{Outcome: Allow, Notice: "review inventory deferred: planted"},
				read: stopReviewReadResult{class: reviewPaced, err: errors.New("planted pacing")}}
			verdict := settlePacedStopReview(t.Context(), path, owner, fixedClock(now), result)
			if tc.answers && (verdict.Outcome != tc.cache.Verdict.Outcome || verdict.Reason != tc.cache.Verdict.Reason) ||
				strings.Contains(verdict.Notice, "newest completed read") != tc.answers {
				t.Fatalf("verdict %+v", verdict)
			}
		})
	}
}

// TestStopReviewDeferralUnrecorded denies when the start of a deferral cannot be kept, as the bound needs it.
func TestStopReviewDeferralUnrecorded(t *testing.T) {
	_, _, root, path := pacedStopReviews(t, true)
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	got := evaluateStopReviewThreads(t.Context(), root)
	if got.Outcome != Deny || !strings.Contains(got.Reason, "cannot be recorded") ||
		!strings.Contains(got.Reason, localCapMessage) {
		t.Fatalf("unbounded deferral passed: %+v", got)
	}
}

// TestStopReviewDeferralUnwritable denies when the start of a deferral cannot be written into a folder that takes no
// new file: a pass would leave the 2 h bound without a start.
func TestStopReviewDeferralUnwritable(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a folder without write permission does not refuse a new file for this user or system")
	}
	_, _, root, path := pacedStopReviews(t, true)
	if err := os.Chmod(root, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the closed folder opens again so that the test folder can be removed
		if err := os.Chmod(root, 0o700); err != nil {
			t.Error(err)
		}
	})
	got := evaluateStopReviewThreads(t.Context(), root)
	if got.Outcome != Deny || !strings.Contains(got.Reason, "cannot be recorded") {
		t.Fatalf("failed write of the deferral start passed: %+v", got)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a start was written after all: %v", err)
	}
}

// TestStopReviewPacedMark takes gh_guard's mark only at the start of a stderr line, through the shared reader.
func TestStopReviewPacedMark(t *testing.T) {
	for _, tc := range []struct {
		name, stderr string
		outcome      Outcome
	}{
		{"first-line", localCapMessage, Allow},
		{"later-line", "gh_guard: gh: budget unknown\n" + localCapMessage, Allow},
		{"other-guard-line", "gh_guard: relay refused the read", Deny},
		{"quoted-in-text", "error: the log holds \"" + localCapMessage + "\"", Deny},
		{"indented", "  " + localCapMessage, Deny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installStopReviewRetryClock(t)
			reader := forge.GHReviewReader{Dir: t.TempDir(), Run: stopReviewThrottleCommand(t, 75, tc.stderr)}
			root, _ := installRateLimitedStopReviews(t, reader)
			got := evaluateStopReviewThreads(t.Context(), root)
			if got.Outcome != tc.outcome || strings.HasPrefix(got.Notice, "review inventory deferred: ") != (tc.outcome == Allow) {
				t.Fatalf("stderr %q: %+v", tc.stderr, got)
			}
		})
	}
}

// TestStopReviewSlowdown gives gh_guard's slowdown refusal, which states budget numbers, the paced rules: a known
// thread of a completed read denies, and the 2 h bound counts.
func TestStopReviewSlowdown(t *testing.T) {
	const known = "Own pull request example/widget#7: main.go:9 by review-bot"
	now, _ := installStopReviewRetryClock(t)
	reader := forge.GHReviewReader{Dir: t.TempDir(), Run: stopReviewThrottleCommand(t, 75, slowdownMessage)}
	root, path := installRateLimitedStopReviews(t, reader)
	got := evaluateStopReviewThreads(t.Context(), root)
	if got.Outcome != Allow || got.Notice != "review inventory deferred: graphql 1882 of 5000, reset unknown" {
		t.Fatalf("slowdown did not defer: %+v", got)
	}
	start := storedStopReviewCache(t, path).DeferredSince
	if start.IsZero() {
		t.Fatal("slowdown deferral has no start")
	}
	*now = start.Add(stopReviewDeferralCap + time.Minute)
	if got := evaluateStopReviewThreads(t.Context(), root); got.Outcome != Deny ||
		!strings.Contains(got.Reason, "without one completed read") {
		t.Fatalf("slowdown has no bound: %+v", got)
	}
	writeStopReviewCache(t, path, stopReviewCache{Repository: "example/widget", Head: "other-head",
		CheckedAt: now.Add(-5 * time.Minute), Verdict: Verdict{Outcome: Deny, Reason: known}})
	if got := evaluateStopReviewThreads(t.Context(), root); got.Outcome != Deny || got.Reason != known {
		t.Fatalf("slowdown dropped a known thread: %+v", got)
	}
}

// idleStopReview records one paced deferral, ends its run with a completed read when asked, and lets 20 h pass
// before the next paced read. It returns that stop's verdict and when it began.
func idleStopReview(t *testing.T, completed bool) (Verdict, time.Time, string) {
	t.Helper()
	fixture, now, root, path := pacedStopReviews(t, true)
	assertStopReviewDeferred(t, evaluateStopReviewThreads(t.Context(), root))
	if completed {
		fixture.ownErr, fixture.snapshot.Threads = nil, nil
		if got := evaluateStopReviewThreads(t.Context(), root); got.Outcome != Allow {
			t.Fatalf("completed read: %+v", got)
		}
		fixture.ownErr = pacedStopReviewError(localCapMessage)
	}
	*now = now.Add(20 * time.Hour)
	woke := *now
	return evaluateStopReviewThreads(t.Context(), root), woke, path
}

// TestStopReviewDeferralAfterIdle starts a new run after a long idle time when a completed read ended the last one.
func TestStopReviewDeferralAfterIdle(t *testing.T) {
	got, woke, path := idleStopReview(t, true)
	assertStopReviewDeferred(t, got)
	if since := storedStopReviewCache(t, path).DeferredSince; since.Before(woke) {
		t.Fatalf("run not restarted: since %s, woke %s", since, woke)
	}
}

// TestStopReviewDeferralOpenOverIdle keeps the start of a run that no completed read ended, so the stop is denied.
func TestStopReviewDeferralOpenOverIdle(t *testing.T) {
	got, _, _ := idleStopReview(t, false)
	if got.Outcome != Deny || !strings.Contains(got.Reason, "deferred for 20h0m") {
		t.Fatalf("open run lost its start over idle time: %+v", got)
	}
}

// TestStopReviewParallelFirstDeferral lets eight stops record a first deferral at once: one start wins and no stop is
// denied. Their clocks differ by milliseconds, so the winner's start can be ahead of another's now.
func TestStopReviewParallelFirstDeferral(t *testing.T) {
	const stops, rounds = 8, 10
	now := time.Date(2026, 11, 12, 18, 0, 0, 0, time.UTC)
	result := stopReviewResult{verdict: Verdict{Outcome: Allow, Notice: "review inventory deferred: planted"},
		read: stopReviewReadResult{class: reviewPaced, err: errors.New("planted pacing")}}
	for range rounds {
		path := filepath.Join(t.TempDir(), "praetor-stop-reviews.json")
		verdicts := make([]Verdict, stops)
		gate := make(chan struct{})
		var group sync.WaitGroup
		for i := range stops {
			group.Go(func() {
				<-gate
				at := now.Add(-time.Duration(i) * time.Millisecond)
				verdicts[i] = settlePacedStopReview(t.Context(), path, stopReviewOwner{repository: "example/widget", account: fixtureStopReviewAccount}, fixedClock(at), result)
			})
		}
		close(gate)
		group.Wait()
		for i, got := range verdicts {
			if got.Outcome != Allow {
				t.Fatalf("stop %d denied: %+v", i, got)
			}
		}
		since := storedStopReviewCache(t, path).DeferredSince
		if since.After(now) || since.Before(now.Add(-stops*time.Millisecond)) {
			t.Fatalf("stored start is none of the stops: %s", since)
		}
	}
}

// fixedClock is a clock that stands still.
func fixedClock(now time.Time) func() time.Time { return func() time.Time { return now } }

// writeBehindRecord lets a parallel stop write the record after each of the first count reads of it.
func writeBehindRecord(t *testing.T, count int, write func(path string, n int)) {
	t.Helper()
	observe, reads := observeStopReviewRecord, 0
	observeStopReviewRecord = func(ctx context.Context, path string) ([]byte, bool, error) {
		before, exists, err := observe(ctx, path)
		if reads++; reads <= count {
			write(path, reads)
		}
		return before, exists, err
	}
	t.Cleanup(func() { observeStopReviewRecord = observe })
}

// TestStopReviewCompletedReadOutlastsDeferral stores a completed deny although a paced stop writes its deferral between
// the read of the record and the write, up to the bound of tries; a newer completed read stays.
func TestStopReviewCompletedReadOutlastsDeferral(t *testing.T) {
	now := time.Date(2026, 11, 12, 18, 0, 0, 0, time.UTC)
	owner := stopReviewOwner{repository: "example/widget", account: fixtureStopReviewAccount}
	deny := stopReviewCache{Complete: true, Repository: owner.repository, Account: owner.account, CheckedAt: now, Verdict: Verdict{Outcome: Deny, Reason: "main.go:9 by review-bot"}}
	for _, tc := range []struct {
		name   string
		races  int
		behind stopReviewCache
		want   string
		fails  bool
	}{
		{"one-deferral", 1, stopReviewCache{DeferredSince: now}, deny.Verdict.Reason, false},
		{"a-deferral-at-every-try-but-the-last", stopReviewRecordWrites - 1, stopReviewCache{DeferredSince: now}, deny.Verdict.Reason, false},
		{"a-deferral-at-every-try", stopReviewRecordWrites, stopReviewCache{DeferredSince: now}, "", true},
		{"a-newer-completed-read", 1, stopReviewCache{Complete: true, CheckedAt: now.Add(time.Second), Verdict: Verdict{Outcome: Deny, Reason: "newer"}}, "newer", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "praetor-stop-reviews.json")
			writeBehindRecord(t, tc.races, func(path string, n int) {
				behind := tc.behind
				behind.Repository = owner.repository
				if !behind.DeferredSince.IsZero() {
					behind.DeferredSince = behind.DeferredSince.Add(time.Duration(n) * time.Millisecond)
				}
				writeStopReviewCache(t, path, behind)
			})
			err := deny.publish(t.Context(), path)
			if stored := storedStopReviewCache(t, path); (err != nil) != tc.fails || stored.Verdict.Reason != tc.want {
				t.Fatalf("err %v stored %+v", err, stored)
			}
		})
	}
}

// TestStopReviewDeferralReadsTheClockAfterTheRecord takes a completed read that is younger than this stop's own start:
// a parallel stop checked and stored it meanwhile. A time that is still ahead of the clock decides nothing.
func TestStopReviewDeferralReadsTheClockAfterTheRecord(t *testing.T) {
	start := time.Date(2026, 11, 12, 18, 0, 0, 0, time.UTC)
	owner := stopReviewOwner{repository: "example/widget", account: fixtureStopReviewAccount}
	result := stopReviewResult{verdict: Verdict{Outcome: Allow, Notice: "review inventory deferred: planted"},
		read: stopReviewReadResult{class: reviewPaced, err: errors.New("planted pacing")}}
	for _, tc := range []struct {
		name    string
		checked time.Duration
		want    Outcome
	}{
		{"checked-while-this-stop-ran", 2 * time.Second, Deny},
		{"checked-at-this-moment", 3 * time.Second, Deny},
		{"checked-in-the-future", 3*time.Second + time.Nanosecond, Allow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "praetor-stop-reviews.json")
			writeStopReviewCache(t, path, stopReviewCache{Repository: owner.repository, CheckedAt: start.Add(tc.checked),
				Verdict: Verdict{Outcome: Deny, Reason: "main.go:9 by review-bot"}})
			now := start
			writeBehindRecord(t, 1, func(string, int) { now = start.Add(3 * time.Second) })
			got := settlePacedStopReview(t.Context(), path, owner, func() time.Time { return now }, result)
			if got.Outcome != tc.want {
				t.Fatalf("verdict %+v", got)
			}
		})
	}
}
