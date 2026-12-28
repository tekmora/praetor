package agenthook

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/forge"
)

// TestStopReviewRetryKeepsUnreadFailure reproduces a partial batch followed by a whole-batch refusal.
func TestStopReviewRetryKeepsUnreadFailure(t *testing.T) {
	now, sleeps := installStopReviewRetryClock(t)
	gh := forge.GHReviewReader{Run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if strings.Contains(strings.Join(args, " "), "number=8") {
			return nil, stopReviewExit(75)
		}
		return []byte(`{"data":{"repository":{"pr8":{"number":8,"state":"OPEN","headRefOid":"head",
			"reviewThreads":{"nodes":[],"pageInfo":{"hasNextPage":true,"endCursor":"next"}}}}}}`), nil
	}}
	numbers := []int{7, 8}
	first, err := gh.ReadBatch(t.Context(), "example/widget", numbers)
	reader := &throttledStopReviews{stopReviewFixture: &stopReviewFixture{numbers: numbers}, batches: []stopReviewRetryBatch{
		{snapshots: first, err: err},
		{err: &forge.ErrRateLimited{Bucket: "graphql", Remaining: "0", Limit: "100"}},
	}}
	got := readStopReviews(t.Context(), reader, "example/widget", *now)
	assertStopReviewAttempts(t, reader.tries, *sleeps, 2)
	if got.Outcome != Deny || !strings.Contains(got.Reason, "read example/widget#7: review batch pull request identity") ||
		strings.Contains(got.Reason, "exit status 75") || !strings.Contains(got.Notice, "graphql 0 of 100") {
		t.Fatalf("ordinary failure lost across refusal: %+v (first batch: %v)", got, err)
	}
}

// TestStopReviewRetryInventoryFailure requires a successful listing to clear an ordinary inventory failure.
func TestStopReviewRetryInventoryFailure(t *testing.T) {
	for _, last := range []error{nil, &forge.ErrRateLimited{Bucket: "core"}} {
		now, _ := installStopReviewRetryClock(t)
		ctx, cancel := context.WithDeadline(t.Context(), now.Add(time.Minute))
		tries := 0
		result := retryStopReviewRead(ctx, "inventory: ", nil, func(context.Context) (map[int]forge.ReviewSnapshot, error) {
			tries++
			if tries == 1 {
				return nil, errors.Join(errors.New("list: refused"), stopReviewExit(75))
			}
			return nil, last
		})
		cancel()
		got := result.diagnostic
		if tries != 2 || (got.Outcome == Deny) != (last != nil) || strings.Contains(got.Reason, "list: refused") != (last != nil) {
			t.Fatalf("last=%v tries=%d verdict=%+v", last, tries, got)
		}
	}
}

// TestStopReviewPartialErrorWalk denies a truncated tree even after visiting a deferrable leaf.
func TestStopReviewPartialErrorWalk(t *testing.T) {
	deep := errors.New("unseen")
	for range maxStopReviewReadErrors {
		deep = fmt.Errorf("wrapped: %w", deep)
	}
	err := errors.Join(&forge.ErrRateLimited{Bucket: "graphql"}, deep)
	got := new(stopReviewFailures).describeStopReviewRead(err, "batch: ", 1).diagnostic
	if got.Outcome != Deny || got.Notice == "" || !strings.Contains(got.Reason, "walk exceeds") {
		t.Fatalf("partially classified error passed: %+v", got)
	}
}

// TestStopReviewExpiredDeferral denies a budget notice returned after the batch deadline.
func TestStopReviewExpiredDeferral(t *testing.T) {
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	reader := &rateLimitedStopReviews{stopReviewFixture: reviewFixture()}
	reader.err = &forge.ErrRateLimited{Bucket: "core"}
	result := readStopReviewsResult(ctx, t.Context(), reader, "example/widget", time.Now())
	if result.complete || result.verdict.Outcome != Deny || result.verdict.Notice == "" ||
		!errors.Is(result.read.err, context.DeadlineExceeded) {
		t.Fatalf("expired deferral allowed: %+v", result)
	}
}

// TestStopReviewCanceledRetry rejects nominal success within the retry loop to keep cache fallback disabled.
func TestStopReviewCanceledRetry(t *testing.T) {
	now, _ := installStopReviewRetryClock(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reader := &cancelRetryReader{stopReviewFixture: reviewFixture(), cancel: cancel}
	result := readStopReviewsResult(ctx, ctx, reader, "example/widget", *now)
	if result.complete || result.read.class != reviewThrottled || result.verdict.Outcome != Deny ||
		!strings.Contains(result.verdict.Reason, "context canceled (after 2 tries)") {
		t.Fatalf("canceled retry lost attempt or fallback policy: %+v", result)
	}
}

type cancelRetryReader struct {
	*stopReviewFixture
	cancel context.CancelFunc
}

// ReadBatch cancels just before returning a clean snapshot on retry.
func (r *cancelRetryReader) ReadBatch(context.Context, string, []int) (map[int]forge.ReviewSnapshot, error) {
	if r.reads.Add(1) == 1 {
		return nil, stopReviewExit(75)
	}
	r.cancel()
	return map[int]forge.ReviewSnapshot{7: {Number: 7, State: "OPEN"}}, nil
}

// TestStopReviewJoinedReadPaths keeps non-exit operations and reports a shared deadline once.
func TestStopReviewJoinedReadPaths(t *testing.T) {
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	gh := forge.GHReviewReader{Run: func(ctx context.Context, _ string, _ ...string) ([]byte, error) {
		return nil, errors.Join(ctx.Err(), ctx.Err())
	}}
	_, a := gh.Read(ctx, "example/widget", 7)
	_, b := gh.Read(ctx, "example/widget", 8)
	got := new(stopReviewFailures).describeStopReviewRead(errors.Join(a, b), "batch: ", 1).diagnostic
	for _, name := range []string{"read example/widget#7", "read example/widget#8"} {
		if got.Outcome != Deny || !strings.Contains(got.Reason, name+": read review page: gh review read") ||
			strings.Count(got.Reason, context.DeadlineExceeded.Error()) != 1 {
			t.Fatalf("lost path or repeated deadline: %+v", got)
		}
	}
}

// TestStopReviewExit75Diagnostics finds stated limits and keyring instructions after long warnings.
func TestStopReviewExit75Diagnostics(t *testing.T) {
	for _, tc := range []struct {
		message string
		class   stopReviewReadClass
	}{
		{"HTTP 403: You have exceeded a secondary rate limit", reviewBudget},
		{"API rate limit already exceeded", reviewBudget},
		{lockedMessage, reviewKeyring},
	} {
		for _, warning := range []string{"", strings.Repeat("warning\n", 50), strings.Repeat("Ⱥ", 150) + "\n"} {
			now, sleeps := installStopReviewRetryClock(t)
			gh := forge.GHReviewReader{Dir: t.TempDir(), Run: stopReviewThrottleCommand(t, 75, warning+tc.message)}
			result := readStopReviewsResult(t.Context(), t.Context(), gh, "example/widget", *now)
			if result.read.class != tc.class || result.verdict.Outcome != Allow || len(*sleeps) != 0 ||
				!strings.Contains(result.verdict.Notice, tc.message) || strings.Contains(result.verdict.Notice, "\n") {
				t.Errorf("message=%q result=%+v sleeps=%v", tc.message, result, *sleeps)
			}
		}
	}
}

// TestStopReviewTwoPRRetryOrders checks all 6^6 scripts, including tails the retry policy must not read.
func TestStopReviewTwoPRRetryOrders(t *testing.T) {
	now, sleeps := installStopReviewRetryClock(t)
	start := *now
	const outcomes = "SOTKBD"
	var pairs []string
	for _, a := range outcomes {
		for _, b := range outcomes {
			pairs = append(pairs, string([]rune{a, b}))
		}
	}
	for _, first := range pairs {
		for _, second := range pairs {
			for _, third := range pairs {
				*now, *sleeps = start, nil
				checkStopReviewOrder(t, start, [3]string{first, second, third})
			}
		}
	}
}

// checkStopReviewOrder models per-PR recovery independently of the reader's error walk.
func checkStopReviewOrder(t *testing.T, now time.Time, script [3]string) {
	t.Helper()
	reader := &throttledStopReviews{stopReviewFixture: &stopReviewFixture{numbers: []int{81, 7}}}
	var open [2]bool
	var tries int
	for _, pair := range script {
		tries++
		reader.batches = append(reader.batches, stopReviewPair(pair, reader.numbers))
		open = updateStopReviewFailures(open, pair)
		if !strings.Contains(pair, "T") || strings.Contains(pair, "K") {
			break
		}
	}
	last := script[tries-1]
	allow := !open[0] && !open[1] && !strings.Contains(last, "T")
	got := readStopReviews(t.Context(), reader, "example/widget", now)
	if reader.tries != tries || (got.Outcome == Allow) != allow || (got.Notice != "") != strings.ContainsAny(last, "KB") {
		t.Fatalf("script=%v tries=%d want=%d open=%v allow=%t got=%+v", script, reader.tries, tries, open, allow, got)
	}
}

// updateStopReviewFailures models success, ordinary failure and deadline for each PR.
func updateStopReviewFailures(open [2]bool, pair string) [2]bool {
	for i, outcome := range pair {
		switch outcome {
		case 'S':
			open[i] = false
		case 'O', 'D':
			open[i] = true
		}
	}
	return open
}

// stopReviewPair mirrors ReadBatch's ordered join of failures for missing snapshots.
func stopReviewPair(pair string, numbers []int) stopReviewRetryBatch {
	failures := map[rune]error{
		'O': errors.New("refused"),
		'T': stopReviewExit(75),
		'K': fmt.Errorf("%w: %s", stopReviewExit(75), lockedMessage),
		'B': &forge.ErrRateLimited{Bucket: "core"},
		'D': context.DeadlineExceeded,
	}
	result := stopReviewRetryBatch{snapshots: make(map[int]forge.ReviewSnapshot)}
	var joined []error
	for i, outcome := range pair {
		number := numbers[i]
		if outcome == 'S' {
			result.snapshots[number] = forge.ReviewSnapshot{Number: number, State: "OPEN"}
			continue
		}
		joined = append(joined, fmt.Errorf("read example/widget#%d: %w", number, failures[outcome]))
	}
	result.err = errors.Join(joined...)
	return result
}

// TestStopReviewBudgetOperation keeps the failed operation alongside a numeric deferral.
func TestStopReviewBudgetOperation(t *testing.T) {
	for _, cause := range []error{stopReviewExit(75), errors.Join(stopReviewExit(75))} {
		limited := &forge.ErrRateLimited{Bucket: "graphql", Remaining: "0", Limit: "100", Cause: cause}
		reader := &throttledStopReviews{stopReviewFixture: reviewFixture(), batches: []stopReviewRetryBatch{
			{err: errors.Join(fmt.Errorf("read example/widget#7: read review page: %w", limited))},
		}}
		got := readStopReviews(t.Context(), reader, "example/widget", time.Now())
		if got.Outcome != Allow || !strings.Contains(got.Notice, "graphql 0 of 100") ||
			!strings.Contains(got.Notice, "read example/widget#7: read review page") {
			t.Fatalf("deferral lost operation: %+v", got)
		}
	}
}

// TestStopReviewRepeatedDirectDeadline covers a reader that returns a deadline without a cleanup join.
func TestStopReviewRepeatedDirectDeadline(t *testing.T) {
	gh := forge.GHReviewReader{Run: func(context.Context, string, ...string) ([]byte, error) {
		return nil, context.DeadlineExceeded
	}}
	_, a := gh.Read(t.Context(), "example/widget", 7)
	_, b := gh.Read(t.Context(), "example/widget", 8)
	got := new(stopReviewFailures).describeStopReviewRead(errors.Join(a, b), "batch: ", 1).diagnostic
	if strings.Count(got.Reason, "context deadline exceeded") != 1 || !strings.Contains(got.Reason, "#7") || !strings.Contains(got.Reason, "#8") {
		t.Fatalf("repeated deadline: %+v", got)
	}
}
