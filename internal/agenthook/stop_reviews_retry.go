package agenthook

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// stopReviewRetryLimit bounds local-throttle reads to one initial try and three retries.
// The 1 s, 2 s, 4 s waits plus a 1 s reserve permit three tries in 4 s inventory and four in 12 s batches, if reads leave time.
const stopReviewRetryLimit = 4

// stopReviewRetryReserve leaves at least one second for the next read within its existing phase budget.
const stopReviewRetryReserve = time.Second

// stopReviewSleep permits offline tests to advance the clock without sleeping.
var stopReviewSleep = sleepStopReviewRetry

// stopReviewRetryExhausted preserves the final failure and the number of completed reads.
type stopReviewRetryExhausted struct {
	err   error
	tries int
}

// Error preserves the existing retry-exhaustion diagnostic.
func (e *stopReviewRetryExhausted) Error() string {
	return fmt.Sprintf("%s (after %d tries)", e.err, e.tries)
}

// Unwrap exposes the final read failure without losing typed attempt metadata.
func (e *stopReviewRetryExhausted) Unwrap() error { return e.err }

// stopReviewLocallyThrottled recognizes gh_guard's command status through wrapped and joined errors.
func stopReviewLocallyThrottled(err error) bool {
	throttled := false
	complete := walkStopReviewReadErrors(err, func(read stopReviewReadError) {
		throttled = throttled || stopReviewLocalThrottle(read)
	})
	return throttled || !complete
}

// stopReviewLocalThrottle recognizes exit 75 without parsed GitHub budget metadata on that leaf's path.
func stopReviewLocalThrottle(read stopReviewReadError) bool {
	exit, ok := read.err.(interface{ ExitCode() int })
	return ok && exit.ExitCode() == 75 && (read.limited == nil || read.limited.Bucket == "")
}

// retryStopReviewRead retries local throttles within the original deadline.
// A later failure retains the last throttle so cache fallback cannot mask it.
func retryStopReviewRead[T any](ctx context.Context, read func(context.Context) (T, error)) (T, error) {
	var value T
	var err, lastThrottle error
	var tries int
	for tries = 1; tries <= stopReviewRetryLimit; tries++ {
		value, err = read(ctx)
		if !stopReviewLocallyThrottled(err) {
			if err == nil || lastThrottle == nil {
				return value, err
			}
			err = errors.Join(err, lastThrottle)
			break
		}
		lastThrottle = err
		if tries == stopReviewRetryLimit || !waitStopReviewRetry(ctx, time.Second<<(tries-1)) {
			break
		}
	}
	return value, &stopReviewRetryExhausted{err: err, tries: tries}
}

// waitStopReviewRetry reserves read time before waiting and checks it again after a possibly late wakeup.
func waitStopReviewRetry(ctx context.Context, delay time.Duration) bool {
	deadline, bounded := ctx.Deadline()
	if !bounded || ctx.Err() != nil || stopReviewNow().Add(delay+stopReviewRetryReserve).After(deadline) {
		return false
	}
	if err := stopReviewSleep(ctx, delay); err != nil {
		return false
	}
	return ctx.Err() == nil && !stopReviewNow().Add(stopReviewRetryReserve).After(deadline)
}

// sleepStopReviewRetry waits for backoff or cancellation without extending the stop deadline.
func sleepStopReviewRetry(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
