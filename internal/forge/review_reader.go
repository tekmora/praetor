package forge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// MaxReviewPullRequests bounds discovery, explicit selections and per-stop reads.
const MaxReviewPullRequests = 100

// ReviewThread retains the first comment's author and creation time, including bots.
type ReviewThread struct {
	ID, Path, Author string
	Line             int
	Resolved         bool
	CreatedAt        time.Time
}

// PullRequestReview represents any review; no reviewer allow-list is applied.
type PullRequestReview struct {
	ID, Author, State string
	SubmittedAt       time.Time
}

// ReviewSnapshot retains validated review state. Read fills reviews and checks;
// ReadBatch fills complete thread state only, for stop-hook evaluation.
type ReviewSnapshot struct {
	Number           int
	State            string
	HeadRefOID       string
	HeadRefName      string // Empty when the forge did not name the head branch.
	Threads          []ReviewThread
	Reviews          []PullRequestReview
	ChecksTerminal   bool
	ChecksConclusion string
}

// ReviewReader is shared by the background wait and stop evaluator.
// ReadBatch returns complete thread snapshots by number; absent entries are unread.
// Per-PR failures are joined in request order, one child for each absent entry.
// A failure of the batch request itself has no per-PR children.
type ReviewReader interface {
	OwnOpen(context.Context, string) ([]int, error)
	ReadBatch(context.Context, string, []int) (map[int]ReviewSnapshot, error)
	Read(context.Context, string, int) (ReviewSnapshot, error)
}

// GHReviewReader uses the installed gh identity through the existing bounded exec
// boundary. It never obtains tokens or creates another HTTP client. Run is injectable
// for offline fixtures; nil selects util.RunCommandBytes.
type GHReviewReader struct {
	Dir string
	Run func(context.Context, string, ...string) ([]byte, error)
}

const (
	// reviewReadTimeout bounds one review read when the caller gives no short deadline of its own.
	reviewReadTimeout = 10 * time.Second
	// reviewReadBudgetCap is the longest caller deadline a review read adopts instead of reviewReadTimeout: a short
	// batch budget (the stop hook's) governs its reads, a long-lived caller keeps the per-read bound.
	reviewReadBudgetCap = 30 * time.Second
)

// reviewReadContext bounds one review read: a caller deadline within reviewReadBudgetCap is used as is, any other
// caller gets reviewReadTimeout.
func reviewReadContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= reviewReadBudgetCap {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, reviewReadTimeout)
}

// call executes a bounded gh read with pacing sleeps disabled and classifies rate limits.
func (r GHReviewReader) call(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := reviewReadContext(ctx)
	defer cancel()
	ctx, err := util.WithCommandEnvironment(ctx, util.InheritedEnvironment([]string{"PRAETOR_GH_NOWAIT=1"}))
	if err != nil {
		return nil, fmt.Errorf("gh review environment: %w", err)
	}
	var result util.CommandBytes
	if r.Run != nil {
		result.Stdout, err = r.Run(ctx, r.Dir, args...)
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			result.Stderr = exit.Stderr
		}
	} else {
		result, err = util.RunCommandBytes(ctx, r.Dir, "gh", util.MaxCommandOutputBytes, args...)
	}
	if err != nil {
		diagnostic := fmt.Errorf("gh review read: %w", err)
		if preview := reviewErrorPreview(result.Stderr); preview != "" {
			diagnostic = fmt.Errorf("gh review read: %w: %s", err, preview)
		}
		return nil, classifyGHError(diagnostic, result.Stderr)
	}
	return result.Stdout, nil
}

// ReviewKeyringLocked identifies the guard's unlock instructions on exit 75.
const ReviewKeyringLocked = "gh_guard: keyring locked:"

var reviewRateStatement = regexp.MustCompile(`(?i)api rate limit already exceeded|secondary rate limit`)

// ReviewRateLimitStated distinguishes GitHub's explicit refusal from a local exit 75.
func ReviewRateLimitStated(diagnostic string) bool {
	return reviewRateStatement.MatchString(diagnostic)
}

// reviewErrorPreview keeps a refusal visible even after warnings fill the bounded preview.
func reviewErrorPreview(stderr []byte) string {
	if i := bytes.Index(stderr, []byte(ReviewKeyringLocked)); i >= 0 {
		return util.BodyPreview(stderr[i:])
	}
	if match := reviewRateStatement.FindIndex(stderr); match != nil && match[1] > util.MaxErrorBodyPreview {
		start := bytes.LastIndexByte(stderr[:match[0]], '\n') + 1
		if match[1]-start > util.MaxErrorBodyPreview {
			start = match[0]
		}
		return util.BodyPreview(stderr[start:])
	}
	return util.BodyPreview(stderr)
}

// OwnOpen selects the authenticated gh user's open PRs. The extra item detects
// overflow instead of treating a truncated inventory as complete.
func (r GHReviewReader) OwnOpen(ctx context.Context, repo string) ([]int, error) {
	if _, _, err := ParseReviewRepository(repo); err != nil {
		return nil, err
	}
	data, err := r.call(ctx, "pr", "list", "--repo", repo, "--author", "@me", "--state", "open",
		"--limit", strconv.Itoa(MaxReviewPullRequests+1), "--json", "number")
	if err != nil {
		return nil, fmt.Errorf("list own pull requests in %s: %w", repo, err)
	}
	var rows []struct{ Number int }
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, fmt.Errorf("decode own pull requests: %w", err)
	}
	if len(rows) > MaxReviewPullRequests || rows == nil {
		return nil, errors.New("own pull request inventory missing or exceeds 100")
	}
	numbers := make([]int, 0, len(rows))
	for _, row := range rows {
		if row.Number < 1 {
			return nil, errors.New("own pull request inventory contains invalid number")
		}
		numbers = append(numbers, row.Number)
	}
	return numbers, nil
}

// ParseReviewRepository validates one shared owner/name contract before any read.
func ParseReviewRepository(repo string) (string, string, error) {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok {
		return "", "", errors.New("review repository must be owner/name")
	}
	if err := util.ValidateGitHubRepositoryIdentity(owner, name); err != nil {
		return "", "", fmt.Errorf("review repository: %w", err)
	}
	return owner, name, nil
}

// Read requests complete connections within ten pages of 100 items each. Thread
// creation time is the first comment's createdAt: the thread has no such field.
func (r GHReviewReader) Read(ctx context.Context, repo string, number int) (ReviewSnapshot, error) {
	ctx, cancel := reviewReadContext(ctx)
	defer cancel()
	owner, name, err := ParseReviewRepository(repo)
	if err != nil {
		return ReviewSnapshot{}, err
	}
	if number < 1 {
		return ReviewSnapshot{}, errors.New("review pull request number must be positive")
	}
	request := reviewReadRequest{owner: owner, name: name, number: number}
	pull, err := r.reviewPage(ctx, request, "", "")
	if err != nil {
		return ReviewSnapshot{}, fmt.Errorf("read %s#%d: %w", repo, number, err)
	}
	if err := r.completeReviewPages(ctx, request, pull); err != nil {
		return ReviewSnapshot{}, fmt.Errorf("read %s#%d: %w", repo, number, err)
	}
	result, err := pull.snapshot(number)
	if err != nil {
		return ReviewSnapshot{}, fmt.Errorf("read %s#%d: %w", repo, number, err)
	}
	return result, nil
}

const reviewReadQuery = `query($owner:String!,$name:String!,$number:Int!,
 $threadsAfter:String,$reviewsAfter:String,$checksAfter:String,
 $threads:Boolean!=true,$reviews:Boolean!=true,$checks:Boolean!=true){
 repository(owner:$owner,name:$name){pullRequest(number:$number){number state headRefOid headRefName
 reviewThreads(first:100,after:$threadsAfter) @include(if:$threads){pageInfo{hasNextPage endCursor} nodes{id isResolved path line
 comments(first:1){nodes{author{login} createdAt}}}}
 reviews(first:100,after:$reviewsAfter) @include(if:$reviews){pageInfo{hasNextPage endCursor} nodes{id author{login} state submittedAt}}
 commits(last:1){nodes{commit{statusCheckRollup{state contexts(first:100,after:$checksAfter) @include(if:$checks){
 pageInfo{hasNextPage endCursor} nodes{__typename ... on CheckRun{status conclusion}
 ... on StatusContext{state}}}}}}}
 }}}
`
