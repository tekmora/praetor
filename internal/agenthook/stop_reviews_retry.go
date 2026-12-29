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
	// reviewPaced ends a read that only gh_guard's pacing stopped, throttled or slowed: no ordinary failure, unread
	// error or unnamed exit 75 beside it. It is a deferral.
	reviewPaced
)

// stopReviewReadResult keeps the last command error separate from the decision and its full text.
type stopReviewReadResult struct {
	class         stopReviewReadClass
	keyringLocked bool
	refused       bool   // a failure of this try that pacing does not explain
	paced         string // gh_guard's pacing reasons of this try
	slowed        bool   // gh_guard paced this try with budget numbers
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
	var refusal Verdict // the last earlier try that held more than pacing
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
		if result.refused {
			refusal = result.diagnostic
		}
	}
	return value, result.settlePacing(refusal)
}

// settlePacing turns a read that pacing alone explains into gh_guard's named deferral: a local throttle, or a
// slowdown refusal with budget numbers. Keyring and budget notices of the same try stay, and a locked keyring beside
// either one does not lift its rules. A refusal of an earlier try still denies beside the last pacing line.
func (result stopReviewReadResult) settlePacing(earlier Verdict) stopReviewReadResult {
	throttled := result.class == reviewThrottled && !result.refused
	slowed := result.slowed && (result.class == reviewBudget || result.class == reviewKeyring)
	if !throttled && !slowed {
		return result
	}
	if earlier.Outcome == Deny {
		result.diagnostic = mergeStopChecks(result.diagnostic, earlier)
		return result
	}
	if throttled {
		result.diagnostic = Verdict{Outcome: Allow,
			Notice: appendLaneNotice(result.diagnostic.Notice, "review inventory deferred: "+result.paced)}
	}
	result.class = reviewPaced
	return result
}

// note sorts one failed leaf: a read gh_guard paced is kept as a deferral, while an ordinary failure or an exit 75
// that pacing does not explain refuses.
func (result *stopReviewReadResult) note(read stopReviewReadError, class stopReviewReadClass) {
	paced := read.limited != nil && read.limited.Paced
	switch {
	case class == reviewThrottled && paced:
		result.paced = appendLaneNotice(result.paced, stopReviewLeafReason(read))
	case class == reviewThrottled, class == reviewOrdinary:
		result.refused = true
	case class == reviewBudget && paced:
		result.slowed = true
	}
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
		result.note(read, class)
		result.diagnostic = mergeStopChecks(result.diagnostic, stopReviewLeafFailure(read, class, prefix))
	})
	if !complete || result.class == reviewSuccess {
		result.class, result.refused = reviewThrottled, true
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
