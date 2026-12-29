package forge

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
)

const reviewBatchConcurrency = 8

// ReadBatch reads the discovered own inventory in one query; only a truncated thread list asks for further pages.
// Missing map entries are unread, even when other entries succeed, and a Partial entry is unread beyond the pages it holds.
// All calls share the caller's deadline.
func (r GHReviewReader) ReadBatch(ctx context.Context, repo string, numbers []int) (map[int]ReviewSnapshot, error) {
	args, err := reviewBatchArgs(repo, numbers)
	if err != nil {
		return nil, err
	}
	if len(numbers) == 0 {
		return map[int]ReviewSnapshot{}, nil
	}
	data, err := r.call(ctx, args...)
	if err != nil {
		return nil, fmt.Errorf("read review batch: %w", err)
	}
	var result struct{ Repository map[string]*reviewPullRaw }
	if err := decodeReviewData(data, &result); err != nil {
		return nil, err
	}
	snapshots := make([]ReviewSnapshot, len(numbers))
	failures := make([]error, len(numbers))
	var group sync.WaitGroup
	for worker := 0; worker < min(reviewBatchConcurrency, len(numbers)); worker++ {
		group.Go(func() {
			for i := worker; i < len(numbers); i += reviewBatchConcurrency {
				pull := result.Repository[fmt.Sprintf("pr%d", numbers[i])]
				snapshots[i], failures[i] = r.batchSnapshot(ctx, repo, numbers[i], pull)
			}
		})
	}
	group.Wait()
	complete := make(map[int]ReviewSnapshot, len(numbers))
	for i, number := range numbers {
		if failures[i] != nil {
			failures[i] = fmt.Errorf("read %s#%d: %w", repo, number, failures[i])
			if !snapshots[i].Partial {
				continue
			}
		}
		complete[number] = snapshots[i]
	}
	return complete, errors.Join(failures...)
}

// reviewBatchArgs binds both non-null variables and selects at most 100 validated PR aliases.
func reviewBatchArgs(repo string, numbers []int) ([]string, error) {
	owner, name, err := ParseReviewRepository(repo)
	if err != nil {
		return nil, err
	}
	if len(numbers) > MaxReviewPullRequests {
		return nil, errors.New("review batch exceeds 100 pull requests")
	}
	var query strings.Builder
	query.WriteString(`query($owner:String!,$name:String!){repository(owner:$owner,name:$name){`)
	seen := make(map[int]bool, len(numbers))
	for _, number := range numbers {
		if number < 1 || seen[number] {
			return nil, errors.New("review batch contains invalid or duplicate number")
		}
		seen[number] = true
		fmt.Fprintf(&query, `pr%d:pullRequest(number:%d){number state headRefOid headRefName
 reviewThreads(first:100){pageInfo{hasNextPage endCursor} nodes{id isResolved path line
 comments(first:1){nodes{author{login} createdAt}}}}}`, number, number)
	}
	query.WriteString(`}}`)
	return []string{"api", "graphql", "-f", "query=" + query.String(), "-f", "owner=" + owner, "-f", "name=" + name}, nil
}

// batchSnapshot refuses incomplete nodes and reads the further pages of a truncated thread list. The first page is read
// already, so a cancelled context stops only the pages behind it.
func (r GHReviewReader) batchSnapshot(ctx context.Context, repo string, number int, pull *reviewPullRaw) (ReviewSnapshot, error) {
	if pull == nil || pull.Number != number || pull.HeadRefOID == "" || !ValidReviewPRState(pull.State) {
		return ReviewSnapshot{}, errors.New("review batch pull request identity, head or state missing or invalid")
	}
	if err := validateReviewConnection(pull.ReviewThreads, reviewPageSize); err != nil {
		return ReviewSnapshot{}, err
	}
	if !pull.ReviewThreads.PageInfo.HasNextPage {
		return pull.threadSnapshot(number)
	}
	return r.furtherThreads(ctx, repo, number, *pull)
}

// furtherThreads goes on from the thread page the batch holds and asks for threads only. When a page cannot be read, the
// threads of all pages before it go with the error as a Partial snapshot, so none that was seen is lost.
func (r GHReviewReader) furtherThreads(ctx context.Context, repo string, number int, pull reviewPullRaw) (ReviewSnapshot, error) {
	owner, name, err := ParseReviewRepository(repo)
	if err != nil {
		return ReviewSnapshot{}, err
	}
	request := reviewReadRequest{owner: owner, name: name, number: number}
	threads, readErr := paginateReviewConnection(ctx, pull.ReviewThreads, "threads", r.furtherPages(request, pull.State, pull.HeadRefOID),
		func(p *reviewPullRaw) reviewConnection[reviewThreadRaw] { return p.ReviewThreads })
	pull.ReviewThreads = reviewConnection[reviewThreadRaw]{Nodes: threads.Nodes, PageInfo: &reviewPageInfo{}}
	snapshot, err := pull.threadSnapshot(number)
	if err != nil {
		return ReviewSnapshot{}, errors.Join(readErr, err)
	}
	snapshot.Partial = readErr != nil
	return snapshot, readErr
}
