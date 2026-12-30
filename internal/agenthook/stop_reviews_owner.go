package agenthook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/util"
)

// stopReviewInstruction directs the session that owns the pull request.
const stopReviewInstruction = "take them as your next unit now: fix through a lane, reply with the evidence, resolve; no controller order is needed."

// stopReviewForeignInstruction replaces it for a pull request another checkout owns (#2319).
const stopReviewForeignInstruction = "not blocking: this checkout has no such head branch, so another session owns it; act on it only when it is assigned here."

// stopReviewOwner decides which open pull requests of the account belong to this checkout (#2319).
// The zero value and an unreadable branch list own every pull request, so the denial stays.
type stopReviewOwner struct {
	repository string
	account    string // whose pull requests gh lists (readStopReviewAccount)
	head       string // commit the checkout is at, which a detached HEAD names without a branch
	branches   map[string]bool
	err        error
}

// readStopReviewOwner lists the local branches that root shares with all its worktrees, each under its
// own name and under the name of the branch it tracks.
func readStopReviewOwner(ctx context.Context, root, repo, head string) stopReviewOwner {
	const prefix = "refs/heads/"
	out, err := util.RunGit(ctx, root, "for-each-ref", "--format=%(refname) %(upstream:remoteref)", prefix)
	if err != nil {
		return stopReviewOwner{repository: repo, head: head, err: fmt.Errorf("list local branches: %w", err)}
	}
	branches := make(map[string]bool)
	for line := range strings.Lines(out) {
		for _, ref := range strings.Fields(line) {
			if name, ok := strings.CutPrefix(ref, prefix); ok {
				branches[name] = true
			}
		}
	}
	return stopReviewOwner{repository: repo, head: head, branches: branches}
}

// mark tells one set of local branches from another, "" when they could not be read.
func (owner stopReviewOwner) mark() string {
	if owner.err != nil {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.Join(slices.Sorted(maps.Keys(owner.branches)), "\n")))
	return hex.EncodeToString(sum[:])
}

// foreign reports a pull request of another repository or of a head branch this checkout lacks.
// A snapshot without a head branch stays owned, and so does one at the commit of this checkout.
func (owner stopReviewOwner) foreign(repo string, snapshot forge.ReviewSnapshot) bool {
	if owner.repository == "" || owner.err != nil {
		return false
	}
	if !strings.EqualFold(owner.repository, repo) {
		return true
	}
	if owner.head != "" && snapshot.HeadRefOID == owner.head {
		return false
	}
	return snapshot.HeadRefName != "" && !owner.branches[snapshot.HeadRefName]
}

// verdict denies for open threads on an owned pull request and only notes those on a foreign one.
func (owner stopReviewOwner) verdict(repo string, snapshot forge.ReviewSnapshot, now time.Time) Verdict {
	verdict := stopReviewVerdict(repo, snapshot, now)
	if verdict.Outcome != Deny || !owner.foreign(repo, snapshot) {
		return verdict
	}
	return Verdict{Outcome: Allow, Notice: strings.Replace(verdict.Reason, stopReviewInstruction, stopReviewForeignInstruction, 1)}
}

// explain states once, in the first thread denial, that ownership could not be checked.
func (owner stopReviewOwner) explain(denies []Verdict) {
	if owner.err != nil && len(denies) > 0 {
		denies[0].Reason += " Ownership not checked, every pull request counts as this session's: " + owner.err.Error()
	}
}
