package agenthook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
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

type stopReviewCache struct {
	Complete   bool
	Repository string
	Head       string
	CheckedAt  time.Time // Observation start; slow completions cannot refresh older state.
	Verdict    Verdict
	Branches   string `json:",omitempty"` // Mark of the local branches that made open threads foreign, "" when none were (#2319).
}

type stopReviewReadError struct {
	err, diagnostic, joined error
	limited                 *forge.ErrRateLimited
	tries                   int
	number                  int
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
	if verdict, hit := loadStopReviewCache(ctx, cachePath, repo, head, now); hit {
		return verdict
	}
	owner := readStopReviewOwner(inventoryCtx, root, repo, head)
	result := readStopReviewsResult(ctx, inventoryCtx, stopReviewReader(root), owner, repo, now)
	verdict := result.verdict
	if !result.complete {
		// The notice of another session's thread is no deferral, so it does not keep the last completed read back.
		if result.read.class == reviewOrdinary && result.read.diagnostic.Notice == "" {
			fallback := stopReviewFallback(ctx, cachePath, owner, stopReviewNow(), verdict, result.read.err)
			if fallback.Notice == verdict.Notice {
				return verdict
			}
			return mergeStopChecks(result.known, fallback)
		}
		return verdict // Incomplete reads and rate-limit deferrals must retry.
	}
	if err := result.completed(owner, now).publish(ctx, cachePath); err != nil {
		return reviewCacheNotice(verdict, fmt.Errorf("write review cache: %w", err))
	}
	return verdict
}

// completed is the cache entry of a complete read. A verdict with a notice is no fallback, so the notice on other
// sessions' threads stays out: only a live read names them.
func (result stopReviewResult) completed(owner stopReviewOwner, now time.Time) stopReviewCache {
	cache := stopReviewCache{Complete: true, Repository: owner.repository, Head: owner.head, CheckedAt: now, Verdict: result.verdict}
	if foreign := result.known.Notice; foreign != "" && cache.Verdict.Notice == foreign {
		cache.Verdict.Notice, cache.Branches = "", owner.mark()
	}
	return cache
}

// publish retains newer observations and compares bytes through the shared snapshot lock.
func (cache stopReviewCache) publish(ctx context.Context, path string) error {
	before, exists, err := contextopt.ObserveSnapshot(ctx, path)
	if err != nil {
		return err
	}
	var previous stopReviewCache
	if exists && json.Unmarshal(before, &previous) == nil && previous.Repository == cache.Repository && !previous.CheckedAt.Before(cache.CheckedAt) {
		return nil
	}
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
func loadStopReviewCache(ctx context.Context, path, repo, head string, now time.Time) (Verdict, bool) {
	cache, valid := readStopReviewCache(ctx, path, repo, now, stopReviewCacheTTL)
	return cache.Verdict, valid && cache.Head == head && cache.Verdict.Outcome == Allow && cache.Branches == ""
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
	age := now.Sub(cache.CheckedAt)
	complete := cache.Complete && (cache.Verdict.Outcome == Allow || cache.Verdict.Outcome == Deny) && cache.Verdict.Notice == ""
	return cache, complete && cache.Repository == repo && age >= 0 && age < maxAge
}

// stopReviewFallback preserves recent completed verdicts, including named denials, after a live failure (#1894).
// An Allow that calls threads foreign holds only while the local branches are the ones it was judged by (#2319).
func stopReviewFallback(ctx context.Context, path string, owner stopReviewOwner, now time.Time, live Verdict, failure error) Verdict {
	cache, valid := readStopReviewCache(ctx, path, owner.repository, now, stopReviewCacheStalenessCap)
	if !valid || (cache.Verdict.Outcome == Allow && (cache.Head != owner.head || (cache.Branches != "" && cache.Branches != owner.mark()))) {
		return live
	}
	verdict := cache.Verdict
	verdict.Notice = fmt.Sprintf("Own pull request review live read overran or failed; using newest completed read for %s, %s old; live failure: %s",
		owner.repository, forge.ReviewAge(now, cache.CheckedAt), failure)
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
	var numbers []int
	inventory := retryStopReviewRead(inventoryCtx, prefix, nil, func(ctx context.Context) (map[int]forge.ReviewSnapshot, error) {
		var err error
		numbers, err = reader.OwnOpen(ctx, repo)
		return nil, err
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
	batch := retryStopReviewRead(batchCtx, stopReviewBatchPrefix, numbers, func(ctx context.Context) (map[int]forge.ReviewSnapshot, error) {
		latest, err := reader.ReadBatch(ctx, repo, numbers)
		maps.Copy(snapshots, latest)
		if err == nil {
			err = ctx.Err()
		}
		return latest, err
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

const stopReviewBatchPrefix = "Own pull request review batch failed: "

// walkStopReviewReadErrors carries each path's diagnostic and rate metadata to bounded leaves.
// A false result means unchecked nodes remain.
func walkStopReviewReadErrors(err error, missing []int, visit func(stopReviewReadError)) bool {
	pending := []stopReviewReadError{{err: err}}
	for checked := 0; checked < maxStopReviewReadErrors && len(pending) > 0; checked++ {
		next := pending[0]
		pending = pending[1:]
		if checked > 0 {
			missing = nil // Only the root join corresponds to the inventory.
		}
		if next.err == nil {
			continue
		}
		if joined, ok := next.err.(interface{ Unwrap() []error }); ok {
			var complete bool
			pending, complete = appendStopReviewReadChildren(pending, next, joined.Unwrap(), missing)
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

// selectDiagnostic keeps the operation prefix for every branch of a cleanup
// join. Only the command exit inherits stderr and rate metadata after the join.
func (read *stopReviewReadError) selectDiagnostic() {
	if read.joined != nil {
		if _, exit := read.err.(interface{ ExitCode() int }); exit {
			read.diagnostic = errors.New(strings.Replace(read.diagnostic.Error(), read.joined.Error(), read.err.Error(), 1))
			return
		}
		prefix, _, _ := strings.Cut(read.diagnostic.Error(), read.joined.Error())
		read.diagnostic = errors.New(prefix + read.err.Error())
		read.joined, read.limited = nil, nil
	}
	if read.diagnostic == nil {
		read.diagnostic = read.err
	}
	if limited, ok := read.err.(*forge.ErrRateLimited); ok { //nolint:errorlint // Inspect this node only, within the walk bound.
		read.limited = limited
	}
}

// appendStopReviewReadChildren preserves path metadata while bounding joined-child expansion.
func appendStopReviewReadChildren(pending []stopReviewReadError, parent stopReviewReadError, children []error, missing []int) ([]stopReviewReadError, bool) {
	if len(children) > maxStopReviewReadErrors-len(pending) {
		return pending, false
	}
	if parent.diagnostic != nil && parent.joined == nil {
		parent.joined = parent.err
	}
	for i, child := range children {
		next := parent
		if len(missing) == len(children) {
			next.number = missing[i]
		}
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
		reason := read.diagnostic.Error()
		suffix := fmt.Sprintf(" (after %d tries)", read.tries)
		if read.tries > 0 && !strings.HasSuffix(reason, suffix) {
			reason += suffix
		}
		return Verdict{Outcome: Deny, Reason: prefix + reason}
	}
	return Verdict{Outcome: Allow, Notice: read.budgetNotice()}
}

// budgetNotice retains the affected operation beside the GitHub budget or refusal.
func (read stopReviewReadError) budgetNotice() string {
	limited := read.limited
	const prefix = "review inventory deferred: GitHub rate limited: "
	if limited != nil && limited.Bucket != "" && limited.Remaining != "" && limited.Limit != "" {
		reset := limited.Reset
		if reset == "" {
			reset = "unknown"
		}
		return fmt.Sprintf("review inventory deferred: %s %s of %s, reset %s%s",
			limited.Bucket, limited.Remaining, limited.Limit, reset, read.budgetOperation())
	}
	if limited == nil || read.joined != nil {
		return prefix + read.diagnostic.Error()
	}
	return prefix + limited.Error() + read.budgetOperation()
}

// budgetOperation retains the PR path when the notice replaces a command with budget metadata.
func (read stopReviewReadError) budgetOperation() string {
	if read.number == 0 {
		return ""
	}
	path, _, _ := strings.Cut(read.diagnostic.Error(), ": "+read.err.Error())
	return " (" + path + ")"
}

// stopReviewBatchDenies retains known findings while the shared scanner tracks completeness (#1894).
func stopReviewBatchDenies(repo string, numbers []int, snapshots map[int]forge.ReviewSnapshot, now time.Time, deferUnread bool) []Verdict {
	denies, _, _, _ := stopReviewBatchFindings(stopReviewOwner{}, repo, numbers, snapshots, now, deferUnread)
	return denies
}

// stopReviewBatchFindings reports known threads and unread snapshots without caching partial results (#1894).
func stopReviewBatchFindings(owner stopReviewOwner, repo string, numbers []int, snapshots map[int]forge.ReviewSnapshot, now time.Time, deferUnread bool) ([]Verdict, bool, Verdict, []string) {
	var denies []Verdict
	var unread, deferred []string
	var foreign string
	complete := true
	for _, number := range numbers {
		snapshot, ok := snapshots[number]
		if !ok && deferUnread {
			deferred = append(deferred, fmt.Sprintf("#%d", number))
			complete = false
			continue
		}
		if !ok || snapshot.Number != number || !forge.ValidReviewPRState(snapshot.State) {
			complete = false
			unread = append(unread, fmt.Sprintf("#%d", number))
			continue
		}
		if snapshot.State == "OPEN" {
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
	if len(unread) > 0 {
		denies = append(denies, Verdict{Outcome: Deny, Reason: "Own pull request review state not read for " +
			strings.Join(unread, ", ") + " within the stop budget"})
	}
	return denies, complete, known, deferred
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
