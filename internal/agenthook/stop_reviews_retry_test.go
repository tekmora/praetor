package agenthook

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/util"
)

// stopReviewExit supplies a command exit status without starting a subprocess.
type stopReviewExit int

// Error retains the command diagnostic used by stop denials.
func (e stopReviewExit) Error() string { return fmt.Sprintf("exit status %d", e) }

// ExitCode implements the same status interface as exec.ExitError.
func (e stopReviewExit) ExitCode() int { return int(e) }

// throttledStopReviews plants failures at either read boundary and counts every try.
type throttledStopReviews struct {
	*stopReviewFixture
	inventory bool
	failures  int
	failure   error
	tries     int
	batches   []stopReviewRetryBatch
}

// stopReviewRetryBatch supplies one attempt's snapshots and failure.
type stopReviewRetryBatch struct {
	snapshots map[int]forge.ReviewSnapshot
	err       error
}

// OwnOpen counts discovery attempts only when discovery is the planted failing phase.
func (f *throttledStopReviews) OwnOpen(ctx context.Context, repo string) ([]int, error) {
	if f.inventory {
		f.tries++
		if f.tries <= f.failures {
			return nil, f.failure
		}
	}
	return f.stopReviewFixture.OwnOpen(ctx, repo)
}

// ReadBatch counts batch attempts and delegates successful reads to complete offline snapshots.
func (f *throttledStopReviews) ReadBatch(ctx context.Context, repo string, numbers []int) (map[int]forge.ReviewSnapshot, error) {
	if !f.inventory {
		f.tries++
		if f.tries <= len(f.batches) {
			batch := f.batches[f.tries-1]
			return batch.snapshots, batch.err
		}
		if f.tries <= f.failures {
			return nil, f.failure
		}
	}
	return f.stopReviewFixture.ReadBatch(ctx, repo, numbers)
}

// installStopReviewRetryClock advances only synthetic time and restores the shared clock and sleeper.
func installStopReviewRetryClock(t *testing.T) (*time.Time, *[]time.Duration) {
	t.Helper()
	now := time.Now()
	var sleeps []time.Duration
	previousNow, previousSleep := stopReviewNow, stopReviewSleep
	stopReviewNow = func() time.Time { return now }
	stopReviewSleep = func(_ context.Context, delay time.Duration) error {
		sleeps = append(sleeps, delay)
		now = now.Add(delay)
		return nil
	}
	t.Cleanup(func() { stopReviewNow, stopReviewSleep = previousNow, previousSleep })
	return &now, &sleeps
}

// TestStopReviewThrottleRecovery requires a real second reader call for clean and unresolved snapshots.
func TestStopReviewThrottleRecovery(t *testing.T) {
	for _, inventory := range []bool{false, true} {
		for _, unresolved := range []bool{false, true} {
			t.Run(fmt.Sprintf("inventory=%t/unresolved=%t", inventory, unresolved), func(t *testing.T) {
				now, sleeps := installStopReviewRetryClock(t)
				reader := &throttledStopReviews{stopReviewFixture: reviewFixture(), inventory: inventory,
					failures: 1, failure: fmt.Errorf("gh review: %w", stopReviewExit(75))}
				reader.snapshot.Threads[0].Resolved = !unresolved
				observed := *now
				got := readStopReviews(t.Context(), reader, "example/widget", *now)
				want := stopReviewVerdict("example/widget", reader.snapshot, observed)
				if got.Outcome != want.Outcome || got.Reason != want.Reason || got.Notice != "" ||
					reader.tries != 2 || len(*sleeps) != 1 || (*sleeps)[0] != time.Second {
					t.Fatalf("verdict=%+v want=%+v tries=%d sleeps=%v", got, want, reader.tries, *sleeps)
				}
			})
		}
	}
}

// TestStopReviewThrottleExhaustion denies an exit 75 that names no pacing, even inside forge rate-limit wrappers.
func TestStopReviewThrottleExhaustion(t *testing.T) {
	for _, inventory := range []bool{false, true} {
		t.Run(fmt.Sprintf("inventory=%t", inventory), func(t *testing.T) {
			now, sleeps := installStopReviewRetryClock(t)
			reader := &throttledStopReviews{stopReviewFixture: reviewFixture(), inventory: inventory, failures: 100,
				failure: &forge.ErrRateLimited{Cause: fmt.Errorf("gh review: %w", stopReviewExit(75))}}
			got := readStopReviews(t.Context(), reader, "example/widget", *now)
			if got.Outcome != Deny || got.Notice != "" || !strings.Contains(got.Reason, "exit status 75") ||
				!strings.Contains(got.Reason, "after 3 tries") || reader.tries != 3 || len(*sleeps) != 2 {
				t.Fatalf("verdict=%+v tries=%d sleeps=%v", got, reader.tries, *sleeps)
			}
		})
	}
}

// TestStopReviewThrottleBudget refuses a retry when the enclosing stop deadline leaves no read reserve.
func TestStopReviewThrottleBudget(t *testing.T) {
	for _, budget := range []time.Duration{time.Second, 2*time.Second - time.Nanosecond} {
		for _, inventory := range []bool{false, true} {
			now, sleeps := installStopReviewRetryClock(t)
			ctx, cancel := context.WithDeadline(t.Context(), now.Add(budget))
			reader := &throttledStopReviews{stopReviewFixture: reviewFixture(), inventory: inventory,
				failures: 100, failure: stopReviewExit(75)}
			got := readStopReviews(ctx, reader, "example/widget", *now)
			cancel()
			if got.Outcome != Deny || !strings.Contains(got.Reason, "after 1 tries") || reader.tries != 1 || len(*sleeps) != 0 {
				t.Fatalf("budget=%s verdict=%+v tries=%d sleeps=%v", budget, got, reader.tries, *sleeps)
			}
		}
	}
}

// TestStopReviewThrottleOtherErrors preserves immediate denial and GitHub's existing deferral.
func TestStopReviewThrottleOtherErrors(t *testing.T) {
	for _, tc := range []struct {
		failure error
		outcome Outcome
		notice  string
	}{
		{errors.New("exit status 75"), Deny, ""},
		{stopReviewExit(1), Deny, ""},
		{context.DeadlineExceeded, Deny, ""},
		{&forge.ErrRateLimited{Cause: errors.New("gh_guard: review paced (graphql 0 of 100), reset 22:45")}, Allow,
			"review inventory deferred: GitHub rate limited: gh_guard: review paced (graphql 0 of 100), reset 22:45"},
	} {
		for _, inventory := range []bool{false, true} {
			now, sleeps := installStopReviewRetryClock(t)
			reader := &throttledStopReviews{stopReviewFixture: reviewFixture(), inventory: inventory, failures: 100, failure: tc.failure}
			got := readStopReviews(t.Context(), reader, "example/widget", *now)
			wantNotice := tc.notice
			if !inventory && wantNotice != "" {
				wantNotice += "; unread: #7"
			}
			if got.Outcome != tc.outcome || got.Notice != wantNotice || reader.tries != 1 || len(*sleeps) != 0 {
				t.Fatalf("failure=%v verdict=%+v tries=%d sleeps=%v", tc.failure, got, reader.tries, *sleeps)
			}
		}
	}
}

// TestStopReviewThrottleRetryLimit pins the scalar limit and exponential schedule independently of phase caps.
func TestStopReviewThrottleRetryLimit(t *testing.T) {
	now, sleeps := installStopReviewRetryClock(t)
	ctx, cancel := context.WithDeadline(t.Context(), now.Add(time.Minute))
	defer cancel()
	tries := 0
	_, result := retryStopReviewRead(ctx, stopReviewBatchPrefix, func(context.Context) (int, error) {
		tries++
		return 0, stopReviewExit(75)
	})
	if tries != 4 || fmt.Sprint(*sleeps) != "[1s 2s 4s]" || result.class != reviewThrottled {
		t.Fatalf("tries=%d sleeps=%v err=%v", tries, *sleeps, result.err)
	}
	if !errors.Is(result.err, stopReviewExit(75)) {
		t.Fatalf("exhaustion lost wrapped failure: %v", result.err)
	}
	got := result.diagnostic
	if got.Outcome != Deny || got.Notice != "" || got.Reason != "Own pull request review batch failed: exit status 75 (after 4 tries)" {
		t.Fatalf("single exhausted failure changed: %+v", got)
	}
}

// TestStopReviewJoinedThrottleExhaustion defers paced PR reads and names each one with its attempt count.
func TestStopReviewJoinedThrottleExhaustion(t *testing.T) {
	now, sleeps := installStopReviewRetryClock(t)
	ctx, cancel := context.WithDeadline(t.Context(), now.Add(stopReviewBatchBudgetCap))
	defer cancel()
	gh := forge.GHReviewReader{Dir: t.TempDir(), Run: stopReviewThrottleCommand(t, 75, localCapMessage)}
	_, commandErr := gh.ReadBatch(ctx, "example/widget", []int{7, 8})
	if commandErr == nil {
		t.Fatal("missing command error")
	}
	reader := &throttledStopReviews{stopReviewFixture: reviewFixture(), failures: 100,
		failure: errors.Join(fmt.Errorf("read example/widget#7: %w", commandErr),
			fmt.Errorf("read example/widget#8: %w", commandErr))}
	_, result := retryStopReviewRead(ctx, stopReviewBatchPrefix, func(ctx context.Context) (map[int]forge.ReviewSnapshot, error) {
		return reader.ReadBatch(ctx, "example/widget", []int{7, 8})
	})
	got := result.diagnostic
	if got.Outcome != Allow || got.Reason != "" || result.class != reviewPaced || reader.tries != 4 || len(*sleeps) != 3 ||
		!strings.HasPrefix(got.Notice, "review inventory deferred: ") {
		t.Fatalf("verdict=%+v tries=%d sleeps=%v", got, reader.tries, *sleeps)
	}
	for _, number := range []int{7, 8} {
		want := fmt.Sprintf("read example/widget#%d: read review batch: gh review read: exit status 75: %s (after 4 tries)", number, localCapMessage)
		if !strings.Contains(got.Notice, want) {
			t.Errorf("named failure lost attempt count: verdict=%+v want=%q", got, want)
		}
	}
	if strings.Count(got.Notice, "(after 4 tries)") != 2 {
		t.Errorf("attempt suffix missing or duplicated: %+v", got)
	}
}

// TestStopReviewRetryMetadata gives nested siblings the same sequence count and omits the earlier error.
func TestStopReviewRetryMetadata(t *testing.T) {
	now, _ := installStopReviewRetryClock(t)
	ctx, cancel := context.WithDeadline(t.Context(), now.Add(time.Minute))
	defer cancel()
	inner := fmt.Errorf("page: %w", errors.Join(errors.New("read #7"), errors.New("read #8")))
	outer := fmt.Errorf("batch: %w", errors.Join(inner, errors.New("read #9")))
	tries := 0
	_, result := retryStopReviewRead(ctx, stopReviewBatchPrefix, func(context.Context) (int, error) {
		tries++
		if tries == 1 {
			return 0, stopReviewExit(75)
		}
		return 0, outer
	})
	got := result.diagnostic
	if got.Outcome != Deny || got.Notice != "" || strings.Contains(got.Reason, "exit status 75") || !errors.Is(result.err, outer) {
		t.Fatalf("verdict=%+v err=%v", got, result.err)
	}
	for _, want := range []string{"read #7 (after 2 tries)", "read #8 (after 2 tries)", "read #9 (after 2 tries)"} {
		if !strings.Contains(got.Reason, want) {
			t.Errorf("retry count lost: verdict=%+v want=%q", got, want)
		}
	}
}

// TestStopReviewRetryLeafSuffix preserves diagnostics with no retry count or an existing suffix.
func TestStopReviewRetryLeafSuffix(t *testing.T) {
	for _, tc := range []struct {
		diagnostic string
		tries      int
		want       string
	}{
		{"read #7", 0, "read #7"},
		{"read #7", 4, "read #7 (after 4 tries)"},
		{"read #7 (after 4 tries)", 4, "read #7 (after 4 tries)"},
	} {
		failure := errors.New(tc.diagnostic)
		got := stopReviewLeafFailure(stopReviewReadError{err: failure, diagnostic: failure, tries: tc.tries}, reviewOrdinary, "batch: ")
		if got.Outcome != Deny || got.Notice != "" || got.Reason != "batch: "+tc.want {
			t.Errorf("verdict=%+v want=%q", got, tc.want)
		}
	}
}

// TestStopReviewJoinedThrottle denies cached allows when an ordinary exit precedes a local throttle.
func TestStopReviewJoinedThrottle(t *testing.T) {
	now, sleeps := installStopReviewRetryClock(t)
	reader := &throttledStopReviews{stopReviewFixture: reviewFixture(), failures: 100,
		failure: errors.Join(stopReviewExit(1), &forge.ErrRateLimited{Cause: stopReviewExit(75)})}
	root, path := installRateLimitedStopReviews(t, reader)
	writeStopReviewCache(t, path, stopReviewCache{Complete: true, Repository: "example/widget", Head: "same-head",
		CheckedAt: now.Add(-5 * time.Minute), Verdict: Verdict{Outcome: Allow}})
	got := evaluateStopReviewThreads(t.Context(), root)
	if got.Outcome != Deny || got.Notice != "" || reader.tries != 3 || len(*sleeps) != 2 ||
		!strings.Contains(got.Reason, "exit status 75") {
		t.Fatalf("joined throttle used cached allow: %+v tries=%d sleeps=%v", got, reader.tries, *sleeps)
	}
}

// TestStopReviewThrottleWalkBound fails closed only when the bounded walk leaves unchecked nodes.
func TestStopReviewThrottleWalkBound(t *testing.T) {
	var failure error = stopReviewExit(1)
	for range maxStopReviewReadErrors - 1 {
		failure = fmt.Errorf("wrapped: %w", failure)
	}
	if describeStopReviewRead(failure, "", 1).class != reviewOrdinary {
		t.Fatal("exact-bound ordinary error treated as throttle")
	}
	if describeStopReviewRead(fmt.Errorf("overflow: %w", failure), "", 1).class != reviewThrottled {
		t.Fatal("unchecked error allowed past walk bound")
	}
	failures := make([]error, maxStopReviewReadErrors+1)
	for i := range failures {
		failures[i] = stopReviewExit(1)
	}
	if describeStopReviewRead(errors.Join(failures...), "", 1).class != reviewThrottled {
		t.Fatal("unchecked joined errors allowed past width bound")
	}
}

// TestStopReviewThrottleSnapshots retains earlier threads across deferrals and overwrites resolved snapshots.
func TestStopReviewThrottleSnapshots(t *testing.T) {
	for _, mode := range []string{"github-limited", "ordinary-failure", "resolved"} {
		t.Run(mode, func(t *testing.T) { testStopReviewThrottleSnapshots(t, mode) })
	}
}

// testStopReviewThrottleSnapshots plants a partial first read followed by an empty failure or resolution.
func testStopReviewThrottleSnapshots(t *testing.T, mode string) {
	t.Helper()
	now, _ := installStopReviewRetryClock(t)
	fixture := reviewFixture()
	fixture.numbers = []int{7, 8}
	later := stopReviewRetryBatch{err: &forge.ErrRateLimited{Bucket: "graphql", Remaining: "0", Limit: "100", Reset: "22:45"}}
	if mode == "ordinary-failure" {
		later.err = errors.New("planted later failure")
	}
	if mode == "resolved" {
		resolved := fixture.snapshot
		resolved.Threads = nil
		later = stopReviewRetryBatch{snapshots: map[int]forge.ReviewSnapshot{7: resolved, 8: {Number: 8, State: "OPEN"}}}
	}
	reader := &throttledStopReviews{stopReviewFixture: fixture, batches: []stopReviewRetryBatch{
		{snapshots: map[int]forge.ReviewSnapshot{7: fixture.snapshot}, err: fmt.Errorf("read example/widget#8: %w", stopReviewExit(75))}, later,
	}}
	root, path := installRateLimitedStopReviews(t, reader)
	writeStopReviewCache(t, path, stopReviewCache{Complete: true, Repository: "example/widget", Head: "same-head",
		CheckedAt: now.Add(-5 * time.Minute), Verdict: Verdict{Outcome: Allow}})
	got := evaluateStopReviewThreads(t.Context(), root)
	if reader.tries != 2 {
		t.Fatalf("tries=%d want=2", reader.tries)
	}
	if mode == "resolved" {
		if got.Outcome != Allow || got.Reason != "" || got.Notice != "" {
			t.Fatalf("resolved thread retained: %+v", got)
		}
		return
	}
	assertStopReviewRetrySnapshotDeny(t, got, mode)
}

// assertStopReviewRetrySnapshotDeny requires a retained thread and any GitHub deferral notice.
func assertStopReviewRetrySnapshotDeny(t *testing.T, got Verdict, mode string) {
	t.Helper()
	if got.Outcome != Deny || !strings.Contains(got.Reason, "example/widget#7 has 1 unresolved") ||
		!strings.Contains(got.Reason, "main.go:9 by review-bot") {
		t.Fatalf("earlier thread lost: %+v", got)
	}
	if mode == "github-limited" && got.Notice != "review inventory deferred: graphql 0 of 100, reset 22:45; unread: #8" {
		t.Fatalf("deferral notice lost: %+v", got)
	}
}

// TestStopReviewThrottlePhaseTries pins the documented attempt counts under real phase budget values.
func TestStopReviewThrottlePhaseTries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		budget time.Duration
		tries  int
		sleeps string
	}{
		{"inventory-with-read-time", stopReviewBudget - time.Nanosecond, 2, "[1s]"},
		{"zero-cost-boundary", stopReviewBudget, 3, "[1s 2s]"},
		{"largest-batch", stopReviewBatchBudget(forge.MaxReviewPullRequests), 4, "[1s 2s 4s]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now, sleeps := installStopReviewRetryClock(t)
			ctx, cancel := context.WithDeadline(t.Context(), now.Add(tc.budget))
			defer cancel()
			tries := 0
			_, result := retryStopReviewRead(ctx, stopReviewBatchPrefix, func(context.Context) (int, error) {
				tries++
				return 0, stopReviewExit(75)
			})
			if tries != tc.tries || fmt.Sprint(*sleeps) != tc.sleeps || result.class != reviewThrottled ||
				!strings.Contains(result.diagnostic.Reason, fmt.Sprintf("after %d tries", tc.tries)) {
				t.Fatalf("tries=%d sleeps=%v err=%v", tries, *sleeps, result.err)
			}
		})
	}
}

// TestStopReviewThrottleCommandFixture emits only a planted pacing diagnostic from a child test process.
func TestStopReviewThrottleCommandFixture(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-3] != "--stop-review-throttle" {
		return
	}
	if len(os.Args) >= 4 && os.Args[len(os.Args)-4] == "--wait-for-deadline" {
		ctx, stop := signal.NotifyContext(t.Context(), syscall.SIGTERM)
		select {
		case <-ctx.Done():
		case <-time.After(stopReviewBudget):
			t.Fatal("command deadline did not send SIGTERM")
		}
		stop()
	}
	if _, err := fmt.Fprint(os.Stderr, os.Args[len(os.Args)-1]); err != nil {
		t.Fatal(err)
	}
	code, err := strconv.Atoi(os.Args[len(os.Args)-2])
	if err != nil {
		t.Fatal(err)
	}
	os.Exit(code)
}

// stopReviewThrottleCommand supplies an offline gh replacement with a real exit status and stderr.
func stopReviewThrottleCommand(t *testing.T, code int, diagnostic string, flags ...string) func(context.Context, string, ...string) ([]byte, error) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args := append([]string{"-test.run=^TestStopReviewThrottleCommandFixture$", "--"}, flags...)
	args = append(args, "--stop-review-throttle", strconv.Itoa(code), diagnostic)
	return func(ctx context.Context, dir string, _ ...string) ([]byte, error) {
		result, err := util.RunCommandBytes(ctx, dir, executable, util.MaxCommandOutputBytes, args...)
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			exit.Stderr = result.Stderr
		}
		return result.Stdout, err
	}
}

// TestStopReviewCommandDeadline keeps a real command exit and its simultaneous deadline separate.
func TestStopReviewCommandDeadline(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("RunCommandBytes terminates the child directly on Windows without SIGTERM")
	}
	const command = "read example/widget#7: read review page: gh review read: exit status "
	const deadline = "batch: context deadline exceeded"
	for _, tc := range []struct {
		name                   string
		code                   int
		stderr, reason, notice string
	}{
		{"keyring", 75, lockedMessage, deadline, "review inventory deferred: " + command + "75: " + lockedMessage},
		{"throttle", 75, localCapMessage, "batch: " + command + "75: " + localCapMessage + " (after 1 tries) Also failing: " + deadline, ""},
		{"ordinary", 1, "access denied", "batch: " + command + "1: access denied Also failing: " + deadline, ""},
		{"secondary-limit", 1, "secondary rate limit", deadline,
			"review inventory deferred: GitHub rate limited: " + command + "1: secondary rate limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gh := forge.GHReviewReader{Dir: t.TempDir(), Run: stopReviewThrottleCommand(t, tc.code, tc.stderr, "--wait-for-deadline")}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			_, err := gh.Read(ctx, "example/widget", 7)
			var exit *exec.ExitError
			if !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &exit) || exit.ExitCode() != tc.code {
				t.Fatalf("expected exit %d joined with deadline, got %v", tc.code, err)
			}
			got := describeStopReviewRead(err, "batch: ", 1).diagnostic
			if got.Outcome != Deny || got.Reason != tc.reason || got.Notice != tc.notice {
				t.Fatalf("got %+v, want reason %q notice %q", got, tc.reason, tc.notice)
			}
		})
	}
}

// TestStopReviewLockedAndThrottledPRs checks both named command paths in the same attempt: two deferrals.
func TestStopReviewLockedAndThrottledPRs(t *testing.T) {
	now, sleeps := installStopReviewRetryClock(t)
	ctx, cancel := context.WithDeadline(t.Context(), now.Add(stopReviewBatchBudgetCap))
	defer cancel()
	locked := forge.GHReviewReader{Dir: t.TempDir(), Run: stopReviewThrottleCommand(t, 75, lockedMessage)}
	throttled := forge.GHReviewReader{Dir: t.TempDir(), Run: stopReviewThrottleCommand(t, 75, localCapMessage)}
	reads := 0
	_, result := retryStopReviewRead(ctx, "batch: ", func(ctx context.Context) (int, error) {
		reads++
		_, first := locked.Read(ctx, "example/widget", 7)
		_, second := throttled.Read(ctx, "example/widget", 8)
		return 0, errors.Join(first, second)
	})
	const command = ": read review page: gh review read: exit status 75: "
	const notice = "review inventory deferred: read example/widget#7" + command + lockedMessage +
		"; review inventory deferred: read example/widget#8" + command + localCapMessage + " (after 1 tries)"
	got := result.diagnostic
	if reads != 1 || len(*sleeps) != 0 || result.class != reviewPaced || got.Outcome != Allow || got.Notice != notice ||
		got.Reason != "" {
		t.Fatalf("reads=%d sleeps=%v got=%+v", reads, *sleeps, got)
	}
}

// TestStopReviewThrottleBudgetMetadata distinguishes GitHub-budget pacing from the local minute cap.
func TestStopReviewThrottleBudgetMetadata(t *testing.T) {
	const listed = "review inventory deferred: list own pull requests in example/widget: gh review read: exit status 75: "
	for _, tc := range []struct {
		name, diagnostic string
		class            stopReviewReadClass
		outcome          Outcome
		tries            int
		notice           string
	}{
		{"github-budget", "gh_guard: review paced (graphql 0 of 100), reset 22:45", reviewBudget, Allow, 1,
			"review inventory deferred: graphql 0 of 100, reset 22:45"},
		{"local-cap", localCapMessage, reviewPaced, Allow, 2, listed + localCapMessage + " (after 2 tries)"},
		{"budget-floor", floorMessage, reviewPaced, Allow, 2, listed + floorMessage + " (after 2 tries)"},
		{"guard-slowdown", slowdownMessage, reviewPaced, Allow, 1, "review inventory deferred: graphql 1882 of 5000, reset unknown"},
		{"guard-budget", "graphql 1882 of 5000 below 40% of the limit", reviewBudget, Allow, 1, "review inventory deferred: graphql 1882 of 5000, reset unknown"},
		{"keyring", lockedMessage, reviewKeyring, Allow, 1, listed + lockedMessage},
		{"unclassified", "", reviewThrottled, Deny, 2, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), stopReviewBudget)
			defer cancel()
			command := stopReviewThrottleCommand(t, 75, tc.diagnostic)
			calls := 0
			reader := forge.GHReviewReader{Dir: t.TempDir(), Run: func(ctx context.Context, dir string, args ...string) ([]byte, error) {
				calls++
				return command(ctx, dir, args...)
			}}
			result := readStopReviewsResult(t.Context(), ctx, reader, stopReviewOwner{}, "example/widget", time.Now())
			got := result.verdict
			if got.Outcome != tc.outcome || got.Notice != tc.notice || calls != tc.tries || result.read.class != tc.class {
				t.Fatalf("verdict=%+v calls=%d class=%d", got, calls, result.read.class)
			}
		})
	}
}

// TestStopReviewThrottleWaitBoundaries permits the exact reserve and rejects failed or late sleeps.
func TestStopReviewThrottleWaitBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		budget time.Duration
		late   time.Duration
		fail   bool
		want   bool
	}{
		{"exact-reserve", 3 * time.Second, 0, false, true},
		{"under-reserve", 3*time.Second - time.Nanosecond, 0, false, false},
		{"late-wakeup", 3 * time.Second, time.Nanosecond, false, false},
		{"sleep-error", 3 * time.Second, 0, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now, _ := installStopReviewRetryClock(t)
			ctx, cancel := context.WithDeadline(t.Context(), now.Add(tc.budget))
			defer cancel()
			stopReviewSleep = func(_ context.Context, delay time.Duration) error {
				*now = now.Add(delay + tc.late)
				if tc.fail {
					return errors.New("planted sleep failure")
				}
				return nil
			}
			if got := waitStopReviewRetry(ctx, 2*time.Second); got != tc.want {
				t.Fatalf("wait=%t want=%t", got, tc.want)
			}
		})
	}
}

// TestStopReviewThrottleWaitCancellation rejects unbounded and canceled waits without sleeping.
func TestStopReviewThrottleWaitCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	cancel()
	if err := stopReviewSleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("sleep ignored cancellation: %v", err)
	}
	if err := stopReviewSleep(t.Context(), 0); err != nil {
		t.Fatalf("completed sleep failed: %v", err)
	}
	_, sleeps := installStopReviewRetryClock(t)
	if waitStopReviewRetry(t.Context(), time.Second) || waitStopReviewRetry(ctx, time.Second) || len(*sleeps) != 0 {
		t.Fatal("unbounded or canceled wait slept")
	}
}

// TestStopReviewRetryCacheFallback allows an ordinary failure to use the cache only without a prior throttle.
func TestStopReviewRetryCacheFallback(t *testing.T) {
	ordinary := stopReviewRetryBatch{err: errors.New("batch connection failed")}
	throttle := stopReviewRetryBatch{err: &forge.ErrRateLimited{Cause: stopReviewExit(75)}}
	for _, tc := range []struct {
		name    string
		batches []stopReviewRetryBatch
		want    Outcome
	}{
		{"ordinary-only", []stopReviewRetryBatch{ordinary}, Allow},
		{"throttle-then-ordinary", []stopReviewRetryBatch{throttle, ordinary}, Deny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now, _ := installStopReviewRetryClock(t)
			reader := &throttledStopReviews{stopReviewFixture: reviewFixture(), batches: tc.batches}
			root, path := installRateLimitedStopReviews(t, reader)
			cache := stopReviewCache{Repository: "example/widget", Head: "same-head",
				CheckedAt: now.Add(-5 * time.Minute), Verdict: Verdict{Outcome: Allow}}
			writeStopReviewCache(t, path, cache)
			got := evaluateStopReviewThreads(t.Context(), root)
			if got.Outcome != tc.want || reader.tries != len(tc.batches) {
				t.Fatalf("verdict=%+v tries=%d, want outcome=%v tries=%d", got, reader.tries, tc.want, len(tc.batches))
			}
			if tc.want == Allow && !strings.Contains(got.Notice, ordinary.err.Error()) {
				t.Errorf("missing cache fallback notice: %+v", got)
			}
			if tc.want == Deny && (got.Notice != "" || !strings.Contains(got.Reason, "batch connection failed (after 2 tries)")) {
				t.Errorf("expected live retry failure: %+v", got)
			}
			assertStopReviewCacheUnchanged(t, path, cache)
		})
	}
}

// TestStopReviewThrottleCacheCannotAllow refuses completed-cache fallback after an exit 75 that names no pacing.
func TestStopReviewThrottleCacheCannotAllow(t *testing.T) {
	now, _ := installStopReviewRetryClock(t)
	fixture := &rateLimitedStopReviews{stopReviewFixture: reviewFixture()}
	root, path := installRateLimitedStopReviews(t, fixture)
	fixture.err = &forge.ErrRateLimited{Cause: stopReviewExit(75)}
	writeStopReviewCache(t, path, stopReviewCache{Complete: true, Repository: "example/widget", Head: "same-head",
		CheckedAt: now.Add(-5 * time.Minute), Verdict: Verdict{Outcome: Allow}})
	got := evaluateStopReviewThreads(t.Context(), root)
	if got.Outcome != Deny || got.Notice != "" || !strings.Contains(got.Reason, "exit status 75") {
		t.Fatalf("local throttle used cached allow: %+v", got)
	}
}

const (
	localCapMessage = "gh_guard: paced gh: uncached calls reached 100/60s across callers (allowed no wait); retry next run"
	floorMessage    = "gh_guard: paced gh: graphql 630 < 800 until 08:20:15 (waits 330 s, allowed no wait)"
	slowdownMessage = "gh_guard: paced gh: graphql 1882 of 5000 below 40% of the limit (waits 5 s, allowed no wait)"
	lockedMessage   = "gh_guard: keyring locked: session locked; the login keyring must be unlocked by the operator"
)

// TestStopReviewCommandDiagnostic requires the operation and stderr across command cleanup's single-child join.
func TestStopReviewCommandDiagnostic(t *testing.T) {
	reader := forge.GHReviewReader{Dir: t.TempDir(), Run: stopReviewThrottleCommand(t, 1, "HTTP 401: Bad credentials")}
	got := readStopReviews(t.Context(), reader, "example/widget", time.Now())
	const want = "Own pull request review inventory not read in example/widget: list own pull requests in example/widget: gh review read: exit status 1: HTTP 401: Bad credentials"
	if got.Outcome != Deny || got.Reason != want || got.Notice != "" {
		t.Fatalf("diagnostic: %+v", got)
	}
}

// TestStopReviewCancelDuringWait simulates a successful timer racing with cancellation.
func TestStopReviewCancelDuringWait(t *testing.T) {
	now, _ := installStopReviewRetryClock(t)
	ctx, cancel := context.WithDeadline(t.Context(), now.Add(time.Minute))
	defer cancel()
	called := false
	stopReviewSleep = func(sleepCtx context.Context, _ time.Duration) error {
		called = true
		cancel()
		if !errors.Is(sleepCtx.Err(), context.Canceled) {
			t.Error("sleep detached from read context")
		}
		return nil
	}
	if waitStopReviewRetry(ctx, time.Second) || !called {
		t.Fatal("expected cancellation on wakeup")
	}
}

// TestStopReviewRetrySequences dispatches every script of one to three reads, including unreachable tails.
func TestStopReviewRetrySequences(t *testing.T) {
	// Each mixed attempt has a reachable retry budget and a success that must stay unread.
	for _, script := range []string{"MS", "NS", "PS", "TMS", "TNS", "TPS"} {
		t.Run(script, func(t *testing.T) { testStopReviewScript(t, script) })
	}
	const alphabet = "STBKO"
	scripts := []string{""}
	for range 3 {
		var next []string
		for _, prefix := range scripts {
			for _, step := range alphabet {
				script := prefix + string(step)
				next = append(next, script)
				t.Run(script, func(t *testing.T) { testStopReviewScript(t, script) })
			}
		}
		scripts = next
	}
}

// testStopReviewScript checks the number of reads and the exact stop text for one script.
func testStopReviewScript(t *testing.T, script string) {
	t.Helper()
	now, sleeps := installStopReviewRetryClock(t)
	steps := map[byte]stopReviewRetryBatch{
		'S': {snapshots: map[int]forge.ReviewSnapshot{7: {Number: 7, State: "OPEN"}}},
		'T': {err: pacedStopReviewError(localCapMessage)},
		'B': {err: &forge.ErrRateLimited{Bucket: "graphql", Remaining: "1882", Limit: "5000", Cause: stopReviewExit(75)}},
		'K': {err: &forge.ErrRateLimited{Cause: fmt.Errorf("%w: %s", stopReviewExit(75), lockedMessage)}},
		'O': {err: errors.New("connection failed")},
	}
	steps['M'] = stopReviewRetryBatch{err: errors.Join(steps['K'].err, steps['T'].err)}
	steps['N'] = stopReviewRetryBatch{err: errors.Join(steps['K'].err, steps['O'].err)}
	steps['P'] = stopReviewRetryBatch{err: errors.Join(steps['K'].err, steps['B'].err)}
	reader := &throttledStopReviews{stopReviewFixture: reviewFixture()}
	for i := range len(script) {
		reader.batches = append(reader.batches, steps[script[i]])
	}
	root, _ := installRateLimitedStopReviews(t, reader)
	budget := []time.Duration{0, time.Second, 3 * time.Second, 4 * time.Second}[len(script)]
	ctx, cancel := context.WithDeadline(t.Context(), now.Add(budget))
	defer cancel()
	ctxStart := *now
	got := dispatch(ctx, stopRow(t, "agy"), Canonical{Event: EventStop}, root, Invocation{Getenv: noEnvironment})
	tries := min(len(script), 1+len(script)-len(strings.TrimLeft(script, "T")))
	assertStopReviewAttempts(t, reader.tries, *sleeps, tries)
	*sleeps = nil
	wantClass, want := wantStopReviewScript(script[tries-1], tries)
	*now = ctxStart
	reader.tries = 0
	result := readStopReviewsResult(ctx, ctx, reader, stopReviewOwner{}, "example/widget", ctxStart).read
	assertStopReviewAttempts(t, reader.tries, *sleeps, tries)
	if result.class != wantClass || !errors.Is(result.err, reader.batches[tries-1].err) {
		t.Fatalf("class=%d want=%d last=%v", result.class, wantClass, result.err)
	}

	// agy always skips the separate prose-question check because it has no final message.
	if want.Outcome == Allow {
		want.Outcome = Skip
	}
	want.Reason = strings.TrimSpace(want.Reason + " agy stop payload carries no final message, prose questions not judged")
	if got.Outcome != want.Outcome || got.Notice != want.Notice || got.Reason != want.Reason {
		t.Fatalf("got=%+v want=%+v", got, want)
	}
}

// assertStopReviewAttempts requires a wait only before a subsequent read.
func assertStopReviewAttempts(t *testing.T, reads int, sleeps []time.Duration, want int) {
	t.Helper()
	if reads != want || len(sleeps) != want-1 {
		t.Fatalf("reads=%d sleeps=%v want %d reads and %d waits", reads, sleeps, want, want-1)
	}
}

// wantStopReviewScript specifies the terminal read independently of error traversal.
func wantStopReviewScript(last byte, tries int) (stopReviewReadClass, Verdict) {
	const denied = "Own pull request review state not read for #7 within the stop budget Also failing: Own pull request review batch failed: "
	const locked = "review inventory deferred: exit status 75: " + lockedMessage + "; unread: #7"
	const budget = "review inventory deferred: graphql 1882 of 5000, reset unknown"
	const paced = "review inventory deferred: exit status 75: " + localCapMessage
	suffix := fmt.Sprintf(" (after %d tries)", tries)
	switch last {
	case 'S':
		return reviewSuccess, Verdict{Outcome: Allow}
	case 'B':
		return reviewBudget, Verdict{Outcome: Allow, Notice: budget + "; unread: #7"}
	case 'K':
		return reviewKeyring, Verdict{Outcome: Allow, Notice: locked}
	case 'M':
		both := strings.TrimSuffix(locked, "; unread: #7") + "; " + paced + suffix + "; unread: #7"
		return reviewPaced, Verdict{Outcome: Allow, Notice: both}
	case 'N':
		if tries > 1 {
			return reviewThrottled, Verdict{Outcome: Deny, Reason: stopReviewBatchPrefix + "connection failed" + suffix, Notice: locked}
		}
		return reviewOrdinary, Verdict{Outcome: Deny, Reason: stopReviewBatchPrefix + "connection failed", Notice: locked}
	case 'P':
		return reviewKeyring, Verdict{Outcome: Allow, Notice: budget + "; " + locked}
	case 'T':
		return reviewPaced, Verdict{Outcome: Allow, Notice: paced + suffix + "; unread: #7"}
	default:
		class := reviewOrdinary
		reason := denied + "connection failed"
		if tries > 1 {
			class = reviewThrottled
			reason += suffix
		}
		return class, Verdict{Outcome: Deny, Reason: reason}
	}
}
