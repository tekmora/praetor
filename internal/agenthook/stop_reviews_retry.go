package agenthook

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/admission"
	"github.com/cordanaLLM/praetor/internal/forge"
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
		text := read.diagnostic.Error()
		if strings.Contains(text, forge.ReviewKeyringLocked) {
			return reviewKeyring
		}
		if forge.ReviewRateLimitStated(text) {
			return reviewBudget
		}
		return reviewThrottled
	}
	if read.limited != nil {
		return reviewBudget
	}
	return reviewOrdinary
}

// stopReviewFailures retains ordinary leaves by PR number. Zero denotes the inventory or entire batch.
type stopReviewFailures []stopReviewReadError

// retryStopReviewRead retries local throttles within the phase budget. An ordinary
// failure still open after a retry must not use a cached allow.
func retryStopReviewRead(ctx context.Context, prefix string, numbers []int, read func(context.Context) (map[int]forge.ReviewSnapshot, error)) stopReviewReadResult {
	var result stopReviewReadResult
	var pending stopReviewFailures
	for tries := 1; tries <= stopReviewRetryLimit; tries++ {
		latest, err := read(ctx)
		missing := pending.reconcile(numbers, latest, err)
		result = pending.describeStopReviewRead(err, prefix, tries, missing...)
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
	return result
}

// reconcile uses only this attempt's validated snapshots. ReadBatch joins the
// remaining errors in inventory order, independent of pagination worker order.
func (pending *stopReviewFailures) reconcile(numbers []int, latest map[int]forge.ReviewSnapshot, err error) []int {
	var missing []int
	for _, number := range numbers {
		snapshot := latest[number]
		if snapshot.Number != number || !forge.ValidReviewPRState(snapshot.State) {
			missing = append(missing, number)
		}
	}
	*pending = slices.DeleteFunc(*pending, func(read stopReviewReadError) bool {
		if read.number == 0 {
			return err == nil && len(missing) == 0
		}
		return !slices.Contains(missing, read.number)
	})
	return missing
}

// describeStopReviewRead keeps only ordinary errors between attempts. Retry
// decisions and deferral notices come from the current attempt alone.
func (pending *stopReviewFailures) describeStopReviewRead(err error, prefix string, tries int, missing ...int) stopReviewReadResult {
	result := stopReviewReadResult{err: err, diagnostic: Verdict{Outcome: Allow}}
	if err != nil {
		complete := walkStopReviewReadErrors(err, missing, func(read stopReviewReadError) {
			class := read.classify()
			result.keyringLocked = result.keyringLocked || class == reviewKeyring
			result.class = max(result.class, class)
			if class == reviewOrdinary {
				*pending = append(*pending, read)
				return
			}
			read.tries = tries
			result.diagnostic = mergeStopChecks(result.diagnostic, stopReviewLeafFailure(read, class, prefix))
		})
		if !complete || result.class == reviewSuccess {
			result.class = reviewThrottled
			result.diagnostic = mergeStopChecks(result.diagnostic, Verdict{Outcome: Deny, Reason: prefix + fmt.Sprintf("review error walk exceeds %d nodes", maxStopReviewReadErrors)})
		}
	}
	if len(*pending) > 0 {
		result.class = max(result.class, reviewOrdinary)
		result.diagnostic = mergeStopChecks(result.diagnostic, pending.denial(prefix, tries))
	}
	return result
}

// denial lists each operation affected by a shared cause once, in encounter order.
func (pending stopReviewFailures) denial(prefix string, tries int) Verdict {
	var causes []string
	paths := make(map[string][]string)
	for _, read := range pending {
		cause := read.err.Error()
		path, found := strings.CutSuffix(read.diagnostic.Error(), cause)
		if !found {
			cause, path = read.diagnostic.Error(), ""
		}
		if _, seen := paths[cause]; !seen {
			causes = append(causes, cause)
		}
		path = strings.TrimSuffix(path, ": ")
		if !slices.Contains(paths[cause], path) {
			paths[cause] = append(paths[cause], path)
		}
	}
	var denies []Verdict
	for _, cause := range causes {
		message := cause
		if path := strings.Join(paths[cause], ", "); path != "" {
			message = path + ": " + cause
		}
		read := stopReviewReadError{diagnostic: errors.New(message)}
		if tries > 1 {
			read.tries = tries
		}
		denies = append(denies, stopReviewLeafFailure(read, reviewOrdinary, prefix))
	}
	return joinReviewDenies(denies)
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
