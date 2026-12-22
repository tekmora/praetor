package agenthook

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/admission"
)

// stopReviewRetryLimit bounds local-throttle reads to one initial try and three retries.
// With a 1 s reserve, 4 s discovery fits two real reads. A 12 s batch can fit
// four reads after 1 s, 2 s and 4 s waits if the reads leave enough time.
const stopReviewRetryLimit = 4

// stopReviewRetryReserve leaves at least one second for the next read within its existing phase budget.
const stopReviewRetryReserve = time.Second

// stopReviewSleep permits offline tests to advance the clock without sleeping.
var stopReviewSleep = admission.SleepContext

// stopReviewReadClass orders simultaneous failures by precedence within one attempt.
type stopReviewReadClass uint8

const (
	reviewSuccess stopReviewReadClass = iota
	reviewBudget
	reviewKeyring
	reviewOrdinary
	reviewThrottled
)

// stopReviewReadResult keeps the last command error separate from the decision and its full text.
type stopReviewReadResult struct {
	class         stopReviewReadClass
	keyringLocked bool
	err           error
	diagnostic    Verdict
}

// classify separates the guard's locked-keyring refusal from retryable local pacing.
func (read stopReviewReadError) classify() stopReviewReadClass {
	exit, ok := read.err.(interface{ ExitCode() int })
	if ok && exit.ExitCode() == 75 && (read.limited == nil || read.limited.Bucket == "") {
		if strings.Contains(read.diagnostic.Error(), keyringLockedPrefix) {
			return reviewKeyring
		}
		return reviewThrottled
	}
	if read.limited != nil {
		return reviewBudget
	}
	return reviewOrdinary
}

const keyringLockedPrefix = "gh_guard: keyring locked: "

// retryStopReviewRead retries only local throttles. Only a later ordinary error
// inherits the earlier throttle's prohibition on cache fallback.
func retryStopReviewRead[T any](ctx context.Context, prefix string, read func(context.Context) (T, error)) (T, stopReviewReadResult) {
	var value T
	var result stopReviewReadResult
	for tries := 1; tries <= stopReviewRetryLimit; tries++ {
		var err error
		value, err = read(ctx)
		result = describeStopReviewRead(err, prefix, tries)
		if result.class != reviewThrottled || result.keyringLocked {
			if tries > 1 && result.class == reviewOrdinary {
				result.class = reviewThrottled
			}
			break
		}
		if tries == stopReviewRetryLimit || !waitStopReviewRetry(ctx, time.Second<<(tries-1)) {
			break
		}
	}
	return value, result
}

// describeStopReviewRead combines only sibling failures from the same attempt.
func describeStopReviewRead(err error, prefix string, tries int) stopReviewReadResult {
	result := stopReviewReadResult{err: err, diagnostic: Verdict{Outcome: Allow}}
	if err == nil {
		return result
	}
	complete := walkStopReviewReadErrors(err, func(read stopReviewReadError) {
		class := read.classify()
		result.keyringLocked = result.keyringLocked || class == reviewKeyring
		result.class = max(result.class, class)
		if class == reviewThrottled || tries > 1 {
			read.tries = tries
		}
		result.diagnostic = mergeStopChecks(result.diagnostic, stopReviewLeafFailure(read, class, prefix))
	})
	if !complete || result.class == reviewSuccess {
		result.class = reviewThrottled
		result.diagnostic = mergeStopChecks(result.diagnostic, Verdict{Outcome: Deny, Reason: prefix + fmt.Sprintf("review error walk exceeds %d nodes", maxStopReviewReadErrors)})
	}
	return result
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
