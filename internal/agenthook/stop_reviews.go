package agenthook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/util"
)

// stopReviewBudget keeps identity and inventory discovery within 4 s (#1894).
const stopReviewBudget = 4 * time.Second

// stopReviewPerPRBudget allows batch pagination another 100 ms per own PR (#1894).
const stopReviewPerPRBudget = 100 * time.Millisecond

// stopReviewBatchBudgetCap caps the batch at 12 s, the whole review check at 16 s (#1894).
const stopReviewBatchBudgetCap = 12 * time.Second

// stopReviewCacheStalenessCap permits completed-read fallback only younger than 30 min (#1894).
const stopReviewCacheStalenessCap = 30 * time.Minute

const stopReviewCacheTTL = 2 * time.Minute

// maxStopReviewReadErrors allows bounded wrappers around the entire review inventory.
const maxStopReviewReadErrors = 4 * forge.MaxReviewPullRequests

// The factories are replaced by offline tests; runtime uses only the shared forge reader and git identity.
var stopReviewReader = func(root string) forge.ReviewReader { return forge.GHReviewReader{Dir: root} }
var stopReviewIdentity = resolveStopReviewIdentity

// stopReviewNow permits deterministic cache-age boundary tests for #1894.
var stopReviewNow = time.Now

// observeStopReviewRecord reads the review record before a write; tests let a parallel stop write behind it.
var observeStopReviewRecord = contextopt.ObserveSnapshot

// stopReviewRecordWrites bounds the tries to write the record: a parallel stop can change it between read and write.
const stopReviewRecordWrites = 3

type stopReviewCache struct {
	Complete   bool
	Repository string
	Account    string `json:",omitempty"` // Whose pull requests were read (readStopReviewAccount).
	Head       string
	CheckedAt  time.Time // Observation start; slow completions cannot refresh older state.
	Verdict    Verdict
	// DeferredSince starts the run of pacing deferrals that no completed read has ended yet.
	DeferredSince time.Time `json:",omitzero"`
	Branches      string    `json:",omitempty"` // Mark of the local branches that made open threads foreign, "" when none were (#2319).
}

type stopReviewReadError struct {
	err, diagnostic, joined error
	limited                 *forge.ErrRateLimited
	tries                   int
}

type stopReviewResult struct {
	verdict  Verdict
	known    Verdict
	complete bool
	read     stopReviewReadResult
}

// evaluateStopReviewThreads scales live reads and falls back only to recent completed reads (#1894).
func evaluateStopReviewThreads(ctx context.Context, root string) Verdict {
	ctx, cancel := context.WithTimeout(ctx, stopReviewBudget+stopReviewBatchBudgetCap)
	defer cancel()
	inventoryCtx, inventoryCancel := context.WithTimeout(ctx, stopReviewBudget)
	defer inventoryCancel()
	repo, head, cachePath, err := stopReviewIdentity(inventoryCtx, root)
	if err != nil {
		if inventoryCtx.Err() != nil {
			return Verdict{Outcome: Deny, Reason: "Own pull request review state not read within the stop budget: " + err.Error()}
		}
		return reviewSkip(err)
	}
	now := stopReviewNow()
	account := readStopReviewAccount(root)
	if verdict, hit := loadStopReviewCache(ctx, cachePath, repo, account, head, now); hit {
		return verdict
	}
	owner := readStopReviewOwner(inventoryCtx, root, repo, head)
	owner.account = account
	result := readStopReviewsResult(ctx, inventoryCtx, stopReviewReader(root), owner, repo, now)
	verdict := result.verdict
	if !result.complete {
		return settleIncompleteStopReview(ctx, cachePath, owner, stopReviewNow, result)
	}
	store := result.completed(owner, now).publish
	if !sameStopReviewAccount(account, readStopReviewAccount(root)) {
		// No later stop could use this verdict, and it would replace one that a stop can use.
		store = func(ctx context.Context, path string) error { return endStopReviewDeferral(ctx, path, repo) }
	}
	if err := store(ctx, cachePath); err != nil {
		return reviewCacheNotice(verdict, fmt.Errorf("write review cache: %w", err))
	}
	return verdict
}

// completed is the cache entry of a complete read. A verdict with a notice is no fallback, so the notice on other
// sessions' threads stays out: only a live read names them.
func (result stopReviewResult) completed(owner stopReviewOwner, now time.Time) stopReviewCache {
	cache := stopReviewCache{Complete: true, Repository: owner.repository, Account: owner.account, Head: owner.head, CheckedAt: now, Verdict: result.verdict}
	if foreign := result.known.Notice; foreign != "" && cache.Verdict.Notice == foreign {
		cache.Verdict.Notice, cache.Branches = "", owner.mark()
	}
	return cache
}

// publish stores a completed read. A paced stop can write its deferral between the read of the record and the write,
// so the write is tried again: a completed deny that is lost lets the next paced stop pass.
func (cache stopReviewCache) publish(ctx context.Context, path string) error {
	return recordStopReview(ctx, func() error { return cache.publishOnce(ctx, path) })
}

// recordStopReview repeats a write of the review record within stopReviewRecordWrites. Every try reads the record anew
// and starts from what a parallel stop wrote.
func recordStopReview(ctx context.Context, write func() error) (err error) {
	for range stopReviewRecordWrites {
		if err = write(); err == nil || ctx.Err() != nil {
			return err
		}
	}
	return err
}

// publishOnce retains newer observations of the same account and compares bytes through the shared snapshot lock.
func (cache stopReviewCache) publishOnce(ctx context.Context, path string) error {
	before, exists, err := observeStopReviewRecord(ctx, path)
	if err != nil {
		return err
	}
	var previous stopReviewCache
	if exists && json.Unmarshal(before, &previous) == nil && previous.Repository == cache.Repository &&
		sameStopReviewAccount(previous.Account, cache.Account) && !previous.CheckedAt.Before(cache.CheckedAt) {
		return nil
	}
	return cache.write(ctx, path, before, exists)
}

// write replaces the observed cache bytes with this record.
func (cache stopReviewCache) write(ctx context.Context, path string, before []byte, exists bool) error {
	data, err := json.Marshal(cache)
	if err != nil {
		return fmt.Errorf("encode review cache: %w", err)
	}
	return contextopt.ReplaceSnapshot(ctx, path, data, contextopt.ReplaceOptions{Expected: before, Exists: exists, Mode: 0o600})
}

// resolveStopReviewIdentity resolves the repository, current HEAD commit, and cache file path for review evaluation.
func resolveStopReviewIdentity(ctx context.Context, root string) (string, string, string, error) {
	remote, err := util.ReadOriginRemote(ctx, root)
	if err != nil {
		return "", "", "", fmt.Errorf("resolve review repository: %w", err)
	}
	if !strings.EqualFold(remote.Host, "github.com") {
		return "", "", "", fmt.Errorf("review reader supports github.com; origin host is %s", remote.Host)
	}
	head, err := util.RunGit(ctx, root, "rev-parse", "HEAD")
	if err != nil {
		return "", "", "", fmt.Errorf("resolve review cache head: %w", err)
	}
	gitDir, err := util.RunGit(ctx, root, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return "", "", "", fmt.Errorf("resolve review cache git directory: %w", err)
	}
	return remote.Owner + "/" + remote.Repo, strings.TrimSpace(head),
		filepath.Join(strings.TrimSpace(gitDir), "praetor-stop-reviews.json"), nil
}

// loadStopReviewCache retains the same-HEAD, 2 min Allow fast path independently of fallback (#1894). An entry that
// passed another session's thread is read again, for a branch made since can own it (#2319).
func loadStopReviewCache(ctx context.Context, path, repo, account, head string, now time.Time) (Verdict, bool) {
	cache, valid := readStopReviewCache(ctx, path, repo, now, stopReviewCacheTTL)
	return cache.Verdict, valid && sameStopReviewAccount(cache.Account, account) && cache.Head == head &&
		cache.Verdict.Outcome == Allow && cache.Branches == ""
}

// readStopReviewCache validates completed verdicts and a strict age bound for either cache path (#1894).
func readStopReviewCache(ctx context.Context, path, repo string, now time.Time, maxAge time.Duration) (stopReviewCache, bool) {
	data, err := contextopt.ReadSnapshot(ctx, path)
	if err != nil {
		return stopReviewCache{}, false
	}
	var cache stopReviewCache
	if err := json.Unmarshal(data, &cache); err != nil {
		return stopReviewCache{}, false
	}
	return cache, cache.fresh(repo, now, maxAge)
}

// fresh reports a completed read of repo within a strict age bound.
func (cache stopReviewCache) fresh(repo string, now time.Time, maxAge time.Duration) bool {
	age := now.Sub(cache.CheckedAt)
	complete := cache.Complete && (cache.Verdict.Outcome == Allow || cache.Verdict.Outcome == Deny) && cache.Verdict.Notice == ""
	return complete && cache.Repository == repo && age >= 0 && age < maxAge
}

// ownedAs reports whether the ownership this verdict was judged by still holds: the same account stops, and an Allow
// that calls threads foreign counts only at that commit and with those local branches (#2319).
func (cache stopReviewCache) ownedAs(owner stopReviewOwner) bool {
	return sameStopReviewAccount(cache.Account, owner.account) &&
		(cache.Verdict.Outcome != Allow || cache.Branches == "" || (cache.Head == owner.head && cache.Branches == owner.mark()))
}

// stopReviewFallback preserves recent completed verdicts, including named denials, after a live failure (#1894).
// An Allow that calls threads foreign holds only while the local branches are the ones it was judged by (#2319).
func stopReviewFallback(ctx context.Context, path string, owner stopReviewOwner, now time.Time, live Verdict, failure error) Verdict {
	cache, valid := readStopReviewCache(ctx, path, owner.repository, now, stopReviewCacheStalenessCap)
	if !valid || !cache.ownedAs(owner) || (cache.Verdict.Outcome == Allow && cache.Head != owner.head) {
		return live
	}
	return cache.standIn(owner.repository, now, failure)
}

// standIn answers for a live read with this completed one and states its age and the live failure (#1894).
func (cache stopReviewCache) standIn(repo string, now time.Time, failure error) Verdict {
	verdict := cache.Verdict
	verdict.Notice = fmt.Sprintf("Own pull request review live read overran or failed; using newest completed read for %s, %s old; live failure: %s",
		repo, forge.ReviewAge(now, cache.CheckedAt), failure)
	return verdict
}

// stopReviewBatchBudget scales the batch independently of discovery, saturating before multiplication (#1894).
func stopReviewBatchBudget(count int) time.Duration {
	count = max(0, min(count, int((stopReviewBatchBudgetCap-stopReviewBudget)/stopReviewPerPRBudget)))
	return stopReviewBudget + time.Duration(count)*stopReviewPerPRBudget
}

// readStopReviews retains known denials and rate-limit deferrals under separate discovery and batch budgets (#1894).
func readStopReviews(ctx context.Context, reader forge.ReviewReader, repo string, now time.Time) Verdict {
	inventoryCtx, cancel := context.WithTimeout(ctx, stopReviewBudget)
	defer cancel()
	return readStopReviewsResult(ctx, inventoryCtx, reader, stopReviewOwner{}, repo, now).verdict
}

// readStopReviewsResult marks incomplete reads explicitly so they never replace a completed cache (#1894).
func readStopReviewsResult(ctx, inventoryCtx context.Context, reader forge.ReviewReader, owner stopReviewOwner, repo string, now time.Time) stopReviewResult {
	prefix := fmt.Sprintf("Own pull request review inventory not read in %s: ", repo)
	numbers, inventory := retryStopReviewRead(inventoryCtx, prefix, func(ctx context.Context) ([]int, error) {
		return reader.OwnOpen(ctx, repo)
	})
	if inventory.class != reviewSuccess {
		return stopReviewResult{read: inventory, verdict: inventory.diagnostic}
	}
	if len(numbers) > forge.MaxReviewPullRequests {
		return stopReviewResult{verdict: Verdict{Outcome: Deny, Reason: fmt.Sprintf("Own pull request review inventory in %s exceeds 100", repo)}}
	}
	batchCtx, cancel := context.WithTimeout(ctx, stopReviewBatchBudget(len(numbers)))
	defer cancel()
	snapshots := make(map[int]forge.ReviewSnapshot, len(numbers))
	_, batch := retryStopReviewRead(batchCtx, stopReviewBatchPrefix, func(ctx context.Context) (map[int]forge.ReviewSnapshot, error) {
		latest, err := reader.ReadBatch(ctx, repo, numbers)
		keepStopReviewSnapshots(snapshots, latest)
		if err == nil {
			err = ctx.Err()
		}
		return snapshots, err
	})
	if err := batchCtx.Err(); err != nil && batch.diagnostic.Outcome == Allow {
		batch.diagnostic = mergeStopChecks(batch.diagnostic, Verdict{Outcome: Deny, Reason: stopReviewBatchPrefix + err.Error()})
		batch.class, batch.err = reviewOrdinary, err
	}
	denies, complete, known, deferred := stopReviewBatchFindings(owner, repo, numbers, snapshots, now, batch.diagnostic.Notice != "")
	if len(deferred) > 0 {
		batch.diagnostic.Notice = appendLaneNotice(batch.diagnostic.Notice, "unread: "+strings.Join(deferred, ", "))
	}
	if !complete && batch.class == reviewSuccess {
		batch.class, batch.err = reviewOrdinary, errors.New("review batch incomplete")
	}
	return stopReviewResult{verdict: mergeStopChecks(joinReviewDenies(denies), Verdict{Outcome: Allow, Notice: known.Notice}, batch.diagnostic),
		complete: complete && batch.class == reviewSuccess, read: batch, known: known}
}

// keepStopReviewSnapshots adds the snapshots of one try. A partial one replaces what an earlier try read only when it shows an
// open thread, so neither an earlier complete read nor an open thread on an earlier page is lost to it.
func keepStopReviewSnapshots(known, latest map[int]forge.ReviewSnapshot) {
	for number, snapshot := range latest {
		if _, read := known[number]; read && snapshot.Partial && !hasOpenThread(snapshot) {
			continue
		}
		known[number] = snapshot
	}
}

// hasOpenThread reports an unresolved thread among those that were read.
func hasOpenThread(snapshot forge.ReviewSnapshot) bool {
	return slices.ContainsFunc(snapshot.Threads, func(thread forge.ReviewThread) bool { return !thread.Resolved })
}

const stopReviewBatchPrefix = "Own pull request review batch failed: "

// walkStopReviewReadErrors carries each path's diagnostic and rate metadata to bounded leaves.
// A false result means unchecked nodes remain.
func walkStopReviewReadErrors(err error, visit func(stopReviewReadError)) bool {
	pending := []stopReviewReadError{{err: err}}
	for checked := 0; checked < maxStopReviewReadErrors && len(pending) > 0; checked++ {
		next := pending[0]
		pending = pending[1:]
		if next.err == nil {
			continue
		}
		if joined, ok := next.err.(interface{ Unwrap() []error }); ok {
			var complete bool
			pending, complete = appendStopReviewReadChildren(pending, next, joined.Unwrap())
			if !complete {
				return false
			}
			continue
		}
		next.selectDiagnostic()
		if child := errors.Unwrap(next.err); child != nil {
			next.err = child
			pending = append(pending, next)
			continue
		}
		visit(next)
	}
	return len(pending) == 0
}

// selectDiagnostic keeps the wrapper chain on this branch. Only a command exit
// owns the command wrapper outside cleanup joins. Replace the embedded join with
// that exit so the wrapper's PR name and stderr survive without sibling messages.
func (read *stopReviewReadError) selectDiagnostic() {
	if read.joined != nil {
		if _, exit := read.err.(interface{ ExitCode() int }); exit {
			read.diagnostic = errors.New(strings.Replace(read.diagnostic.Error(), read.joined.Error(), read.err.Error(), 1))
			return
		}
		read.diagnostic, read.joined, read.limited = nil, nil, nil
	}
	if read.diagnostic == nil {
		read.diagnostic = read.err
	}
	if limited, ok := read.err.(*forge.ErrRateLimited); ok { //nolint:errorlint // Inspect this node only, within the walk bound.
		read.limited = limited
	}
}

// appendStopReviewReadChildren preserves path metadata while bounding joined-child expansion.
func appendStopReviewReadChildren(pending []stopReviewReadError, parent stopReviewReadError, children []error) ([]stopReviewReadError, bool) {
	if len(children) > maxStopReviewReadErrors-len(pending) {
		return pending, false
	}
	if parent.diagnostic != nil && parent.joined == nil {
		parent.joined = parent.err
	}
	for _, child := range children {
		next := parent
		next.err = child
		pending = append(pending, next)
	}
	return pending, true
}

// stopReviewLeafFailure classifies a bounded leaf with path metadata and appends any missing retry suffix once.
func stopReviewLeafFailure(read stopReviewReadError, class stopReviewReadClass, prefix string) Verdict {
	if class == reviewKeyring {
		return Verdict{Outcome: Allow, Notice: "review inventory deferred: " + read.diagnostic.Error()}
	}
	if class != reviewBudget {
		return Verdict{Outcome: Deny, Reason: prefix + stopReviewLeafReason(read)}
	}
	limited := read.limited
	var cause error = limited
	if read.joined != nil {
		cause = read.diagnostic
	}
	notice := "review inventory deferred: GitHub rate limited: " + cause.Error()
	if limited.Bucket != "" && limited.Remaining != "" && limited.Limit != "" {
		reset := limited.Reset
		if reset == "" {
			reset = "unknown"
		}
		notice = fmt.Sprintf("review inventory deferred: %s %s of %s, reset %s",
			limited.Bucket, limited.Remaining, limited.Limit, reset)
	}
	return Verdict{Outcome: Allow, Notice: notice}
}

// stopReviewLeafReason is a failed read's diagnostic with any missing retry count appended once.
func stopReviewLeafReason(read stopReviewReadError) string {
	reason := read.diagnostic.Error()
	suffix := fmt.Sprintf(" (after %d tries)", read.tries)
	if read.tries > 0 && !strings.HasSuffix(reason, suffix) {
		reason += suffix
	}
	return reason
}

// stopReviewBatchDenies retains known findings while the shared scanner tracks completeness (#1894).
func stopReviewBatchDenies(repo string, numbers []int, snapshots map[int]forge.ReviewSnapshot, now time.Time, deferUnread bool) []Verdict {
	denies, _, _, _ := stopReviewBatchFindings(stopReviewOwner{}, repo, numbers, snapshots, now, deferUnread)
	return denies
}

// stopReviewBatchFindings reports known threads and unread snapshots without caching partial results (#1894). A partial
// snapshot is unread, and an open thread on the page that was seen denies all the same.
func stopReviewBatchFindings(owner stopReviewOwner, repo string, numbers []int, snapshots map[int]forge.ReviewSnapshot, now time.Time, deferUnread bool) ([]Verdict, bool, Verdict, []string) {
	var denies []Verdict
	var missing stopReviewUnread
	var foreign string
	for _, number := range numbers {
		snapshot, ok := snapshots[number]
		seen := stopReviewSeen(snapshot, number)
		if !seen || snapshot.Partial {
			missing.add(number, deferUnread && (!ok || seen))
		}
		if seen && snapshot.State == "OPEN" {
			verdict := owner.verdict(repo, snapshot, now)
			foreign = appendLaneNotice(foreign, verdict.Notice)
			if verdict.Outcome == Deny {
				denies = append(denies, verdict)
			}
		}
	}
	owner.explain(denies)
	known := joinReviewDenies(denies)
	known.Notice = foreign
	if len(missing.unread) > 0 {
		denies = append(denies, Verdict{Outcome: Deny, Reason: "Own pull request review state not read for " +
			strings.Join(missing.unread, ", ") + " within the stop budget"})
	}
	return denies, len(missing.unread)+len(missing.deferred) == 0, known, missing.deferred
}

// stopReviewSeen reports a snapshot of this pull request in a known state. A missing one is of no pull request.
func stopReviewSeen(snapshot forge.ReviewSnapshot, number int) bool {
	return snapshot.Number == number && forge.ValidReviewPRState(snapshot.State)
}

// stopReviewUnread names the pull requests that were not read to their end: those that deny and those a deferral covers.
type stopReviewUnread struct{ unread, deferred []string }

// add names one pull request in the list it belongs to.
func (missing *stopReviewUnread) add(number int, deferred bool) {
	name := fmt.Sprintf("#%d", number)
	if deferred {
		missing.deferred = append(missing.deferred, name)
		return
	}
	missing.unread = append(missing.unread, name)
}

// stopReviewVerdict inspects a single pull request snapshot and returns a denial verdict if unresolved threads exist.
func stopReviewVerdict(repo string, snapshot forge.ReviewSnapshot, now time.Time) Verdict {
	var threads []string
	oldest := now
	for _, thread := range snapshot.Threads {
		if !thread.Resolved {
			threads = append(threads, fmt.Sprintf("%s:%d by %s", thread.Path, thread.Line, thread.Author))
			if thread.CreatedAt.Before(oldest) {
				oldest = thread.CreatedAt
			}
		}
	}
	if len(threads) == 0 {
		return Verdict{Outcome: Allow}
	}
	return Verdict{Outcome: Deny, Reason: fmt.Sprintf("Own pull request %s#%d has %d unresolved review thread(s), oldest %s (%s): "+
		stopReviewInstruction,
		repo, snapshot.Number, len(threads), forge.ReviewAge(now, oldest), strings.Join(threads, ", "))}
}

// joinReviewDenies merges multiple review denial verdicts into a single compound denial verdict.
func joinReviewDenies(denies []Verdict) Verdict {
	if len(denies) > 0 {
		return joinStopDenies(denies)
	}
	return Verdict{Outcome: Allow}
}

// reviewSkip returns a skip verdict indicating the review check was skipped due to an error.
func reviewSkip(err error) Verdict {
	return Verdict{Outcome: Skip, Reason: "Own pull request review check skipped: " + err.Error()}
}

// reviewCacheNotice appends a cache write or read error notice to an existing verdict or returns a skip verdict.
func reviewCacheNotice(verdict Verdict, err error) Verdict {
	notice := reviewSkip(err)
	if verdict.Outcome == Deny {
		verdict.Reason += " " + notice.Reason
		return verdict
	}
	notice.Notice = verdict.Notice
	return notice
}
