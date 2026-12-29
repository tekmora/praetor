// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
)

// MergeQueueRecordPath is where sync --remote records, in the checkout, that GitHub carries the merge
// queue praetor wrote. A queue ruleset somebody deletes leaves nothing on GitHub to tell it from one
// that was never written; the record does.
const MergeQueueRecordPath = ".github/rulesets/merge-queue.record.json"

// mergeQueueRecord is the content of MergeQueueRecordPath.
type mergeQueueRecord struct {
	Comment    string `json:"_comment"`
	Repository string `json:"repository"`
	Branch     string `json:"branch"`
	Ruleset    string `json:"ruleset"`
}

// RenderMergeQueueRecord is the record of the queue praetor wrote for branch of repository.
func RenderMergeQueueRecord(repository, branch string) ([]byte, error) {
	data, err := json.MarshalIndent(mergeQueueRecord{
		Comment: "Written by praetorctl sync --remote: GitHub carried the merge queue praetor wrote. Commit this file. " +
			"While it is here, a queue ruleset somebody deletes is not written again.",
		Repository: repository, Branch: branch, Ruleset: MergeQueueRulesetName,
	}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode %s: %w", MergeQueueRecordPath, err)
	}
	return append(data, '\n'), nil
}

// recordsMergeQueue reports whether the record of the checkout at repoPath says praetor wrote the queue
// of branch in repository. A checkout without the file records nothing; one that cannot be read is an
// error, never a missing record.
func recordsMergeQueue(ctx context.Context, repoPath, repository, branch string) (recorded bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, workflowDiscoveryTimeout)
	defer cancel()
	root, err := contextopt.OpenDirectoryIn(ctx, repoPath, filepath.FromSlash(path.Dir(MergeQueueRecordPath)))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read %s: %w", MergeQueueRecordPath, err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	data, err := contextopt.ReadRootSnapshot(ctx, root, path.Base(MergeQueueRecordPath))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read %s: %w", MergeQueueRecordPath, err)
	}
	var record mergeQueueRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return false, fmt.Errorf("parse %s: %w", MergeQueueRecordPath, err)
	}
	return strings.EqualFold(record.Repository, repository) && record.Branch == branch, nil
}

// queueRemoved says how it is known that somebody took away the queue praetor wrote for the branch of
// live, "" when nothing says so: praetor's ruleset without the merge_queue rule it always writes, that
// ruleset retargeted away from the branch, or no such ruleset although the record says there was one.
func queueRemoved(ctx context.Context, repoPath, repository string, live *LiveBranchProtection) (string, error) {
	switch queue := live.QueueRuleset; {
	case live.HasActiveRule(MergeQueueRule):
		return "", nil
	case queue != nil && !queue.Queues:
		return fmt.Sprintf("somebody took the %s rule out of ruleset %q #%d, which praetor writes with it, and praetor leaves it so; "+
			"delete the ruleset and %s, or, to get the queue back, %s", MergeQueueRule, MergeQueueRulesetName, queue.ID,
			MergeQueueRecordPath, DeclareMergeQueue), nil
	case queue != nil && !queue.targets(live.Branch):
		return fmt.Sprintf("somebody retargeted ruleset %q #%d away from %s, and praetor leaves its refs alone; delete the ruleset and %s, "+
			"or, to get the queue back, %s", MergeQueueRulesetName, queue.ID, live.Branch, MergeQueueRecordPath, DeclareMergeQueue), nil
	case queue != nil:
		return "", nil
	}
	recorded, err := recordsMergeQueue(ctx, repoPath, repository, live.Branch)
	if err != nil || !recorded {
		return "", err
	}
	return fmt.Sprintf("%s says praetor wrote the merge queue of %s and GitHub has no ruleset %q now, so somebody deleted it, and "+
		"praetor leaves it so; delete that file, or, to get the queue back, %s", MergeQueueRecordPath, live.Branch, MergeQueueRulesetName,
		DeclareMergeQueue), nil
}
