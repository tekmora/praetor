package agenthook

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/cordanaLLM/praetor/internal/forge"
)

// stopReviewDeferralCap bounds a run of pacing deferrals that no completed read ends
// (engine-stop-hook-inventory-under-gh-budget-20261103).
const stopReviewDeferralCap = 2 * time.Hour

// stopReviewDeferralSkew accepts a start a moment ahead of this stop's clock: a parallel stop wrote it. A start
// further ahead means the clock stepped back.
const stopReviewDeferralSkew = time.Minute

// settleIncompleteStopReview decides a read that did not finish. Pacing alone takes the deferral rule, an ordinary
// failure may use a recent completed read, and every other result stands as read, so the next stop reads again.
// The notice of another session's thread is no deferral, so it does not keep the last completed read back.
func settleIncompleteStopReview(ctx context.Context, path string, owner stopReviewOwner, clock func() time.Time, result stopReviewResult) Verdict {
	switch {
	case result.read.class == reviewPaced:
		return settlePacedStopReview(ctx, path, owner, clock, result)
	case result.read.class == reviewOrdinary && result.read.diagnostic.Notice == "":
		fallback := stopReviewFallback(ctx, path, owner, clock(), result.verdict, result.read.err)
		if fallback.Notice != result.verdict.Notice {
			return mergeStopChecks(result.known, fallback)
		}
	}
	return result.verdict
}

// settlePacedStopReview decides a read that only gh_guard's pacing stopped. The newest completed read of the
// repository answers while younger than stopReviewCacheStalenessCap, and a thread known to it or to this read still
// denies. Without one the stop passes with the named deferral, until such deferrals outlast stopReviewDeferralCap.
func settlePacedStopReview(ctx context.Context, path string, owner stopReviewOwner, clock func() time.Time, result stopReviewResult) Verdict {
	repo := owner.repository
	cache, now, err := deferStopReview(ctx, path, owner, clock)
	if err == nil && cache.answersPaced(owner, now) {
		return mergeStopChecks(result.known, cache.standIn(repo, now, result.read.err))
	}
	since := cache.DeferredSince
	var refusal string
	switch {
	case err != nil:
		refusal = "the start of the deferral cannot be recorded: " + err.Error()
	case now.Sub(since) > stopReviewDeferralCap:
		refusal = fmt.Sprintf("deferred for %s without one completed read (limit %s)",
			forge.ReviewAge(now, since), stopReviewDeferralCap)
	default:
		return result.verdict
	}
	return mergeStopChecks(result.known, Verdict{Outcome: Deny, Reason: fmt.Sprintf(
		"Own pull request review inventory not read in %s: %s; live failure: %s. Next step: read the open threads by "+
			"hand with `praetorctl pr wait --repo %s --timeout 2m` (exit 10 lists them; exit 2 while the read is still "+
			"refused), answer those of this checkout's branches, then stop again. Only a read that this check completes "+
			"ends the deferral, so the stop denies until pacing lets one through.", repo, refusal, result.read.err, repo)})
}

// answersPaced reports a completed read that decides a paced stop, at any commit of the repository.
func (cache stopReviewCache) answersPaced(owner stopReviewOwner, now time.Time) bool {
	return cache.fresh(owner.repository, now, stopReviewCacheStalenessCap) && cache.ownedAs(owner)
}

// deferStopReview returns the record that decides this stop: a completed read that answers it, or the start of the
// current run of pacing deferrals, which is now when no run is open. now is the clock after the record was read: a
// completed read that a parallel stop stored just before counts, and one from the future does not.
func deferStopReview(ctx context.Context, path string, owner stopReviewOwner, clock func() time.Time) (cache stopReviewCache, now time.Time, err error) {
	err = recordStopReview(ctx, func() (failed error) {
		cache, now, failed = recordStopReviewDeferral(ctx, path, owner, clock)
		return failed
	})
	return cache, now, err
}

// recordStopReviewDeferral reads the record once and writes a start when neither a completed read nor an open run
// is in it. Reading once leaves no gap in which a parallel stop's completed read is stored and not used. A stale
// completed read stays in the file, and the next completed read replaces the record, which ends the run.
func recordStopReviewDeferral(ctx context.Context, path string, owner stopReviewOwner, clock func() time.Time) (stopReviewCache, time.Time, error) {
	before, exists, err := observeStopReviewRecord(ctx, path)
	now := clock()
	if err != nil {
		return stopReviewCache{}, now, err
	}
	var cache stopReviewCache
	if !exists || json.Unmarshal(before, &cache) != nil || cache.Repository != owner.repository {
		cache = stopReviewCache{Repository: owner.repository}
	}
	running := !cache.DeferredSince.IsZero() && cache.DeferredSince.Sub(now) <= stopReviewDeferralSkew
	if running || cache.answersPaced(owner, now) {
		return cache, now, nil
	}
	cache.DeferredSince = now
	return cache, now, cache.write(ctx, path, before, exists)
}

// endStopReviewDeferral ends the run of deferrals after a completed read whose verdict is not stored. The verdict in the
// record stays, for the account it was read for.
func endStopReviewDeferral(ctx context.Context, path, repo string) error {
	return recordStopReview(ctx, func() error {
		before, exists, err := observeStopReviewRecord(ctx, path)
		if err != nil {
			return err
		}
		var cache stopReviewCache
		if exists && json.Unmarshal(before, &cache) == nil && cache.Repository == repo && !cache.DeferredSince.IsZero() {
			cache.DeferredSince = time.Time{}
			return cache.write(ctx, path, before, exists)
		}
		return nil // no run is open
	})
}
