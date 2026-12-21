// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package secretscan

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/tools/secrets/rules"
)

// verifyObjectWalk checks the same refs as gitleaks, including a detached HEAD.
func verifyObjectWalk(ctx context.Context, dir string) error {
	if _, err := util.RunGit(ctx, dir, rules.ObjectWalkArgs(LogOpts)...); err != nil {
		return fmt.Errorf("git rev-list object walk failed: fetch or repair missing history and retry: %w", err)
	}
	return nil
}

// verifySecretRemovals checks the object store before trusting a commit's reachability.
// Pruning is a separate operation: never add findings or drop unnamed debt with its rationale.
func verifySecretRemovals(ctx context.Context, opts RecordOptions, previous, current []baseline.Infraction) ([]baseline.Infraction, error) {
	if opts.Prune != "" && strings.TrimSpace(opts.Reason) == "" {
		return nil, errors.New("--prune requires a nonempty --reason")
	}
	candidates := removalCandidates(previous, current)
	if len(candidates) == 0 && opts.Prune == "" {
		return current, nil
	}
	if err := verifyObjectWalk(ctx, opts.Dir); err != nil {
		return nil, fmt.Errorf("cannot verify HISS-12 fingerprints %q: %w", pendingKeys(previous, candidates), err)
	}
	if err := verifyScannedCommits(ctx, opts.Dir, candidates); err != nil {
		return nil, err
	}
	if opts.Prune != "" {
		return pruneAllowance(previous, candidates, opts.Prune)
	}
	if len(candidates) != 0 {
		return nil, removalRefusal(previous, candidates)
	}
	return current, nil
}

// removalCandidates maps each disappearing row to its commit, or the empty string for a legacy key.
func removalCandidates(previous, current []baseline.Infraction) map[int]string {
	found := indexBaselineFingerprints(current)
	pending := make(map[int]string)
	for i, inf := range previous {
		_, retained := found[inf.Fingerprint]
		if inf.RuleID != BaselineRuleID || retained {
			continue
		}
		commit, _, ok := strings.Cut(inf.Fingerprint, ":")
		if !ok || !util.ValidGitObjectID(commit) {
			commit = ""
		}
		pending[i] = commit
	}
	return pending
}

// verifyScannedCommits deletes only rows proven reachable from the scanner's refs.
// Never consume partial output, including when RunGit reaches its per-stream cap.
func verifyScannedCommits(ctx context.Context, dir string, pending map[int]string) error {
	args := append([]string{"rev-list"}, strings.Fields(LogOpts)...)
	history, err := util.RunGit(ctx, dir, args...)
	if err != nil {
		return fmt.Errorf("cannot verify commits with git rev-list (%d MiB output limit per stream): %w", util.MaxCommandOutputBytes>>20, err)
	}
	commits := make(map[string][]int)
	for i, commit := range pending {
		if commit != "" {
			commits[commit] = append(commits[commit], i)
		}
	}
	for line := range strings.Lines(history) {
		for _, i := range commits[strings.TrimSpace(line)] {
			delete(pending, i)
		}
	}
	return nil
}

// allowanceKey uses the ratchet's file and line key when the original fingerprint is empty.
func allowanceKey(inf baseline.Infraction) string {
	single := []baseline.Infraction{inf}
	baseline.AssignFingerprints(single)
	return single[0].Fingerprint
}

// removalRefusal names every unverified entry and the command that can retire it.
func removalRefusal(previous []baseline.Infraction, pending map[int]string) error {
	var reasons []string
	for i, inf := range previous {
		commit, missing := pending[i]
		if !missing {
			continue
		}
		why := "outside the scanned history"
		if commit == "" {
			why = "without a commit ID"
		}
		reasons = append(reasons, fmt.Sprintf("HISS-12 fingerprint %q %s", allowanceKey(inf), why))
	}
	return fmt.Errorf("cannot verify %s: restore the missing refs or review each entry and use go run ./tools/secrets/cmd/prune --path=<repository> --prune=<fingerprint> --reason=<why> from a Praetor checkout", strings.Join(reasons, ", "))
}

// pruneAllowance keeps every other secret entry, even one a normal re-record would remove.
func pruneAllowance(previous []baseline.Infraction, pending map[int]string, key string) ([]baseline.Infraction, error) {
	kept := make([]baseline.Infraction, 0, len(previous))
	removed := false
	for i, inf := range previous {
		if inf.RuleID != BaselineRuleID {
			continue
		}
		if allowanceKey(inf) != key {
			kept = append(kept, inf)
			continue
		}
		if removed {
			return nil, fmt.Errorf("ambiguous --prune=%q: multiple entries match", key)
		}
		if _, ok := pending[i]; !ok {
			return nil, fmt.Errorf("--prune=%q is reachable or still reported", key)
		}
		removed = true
	}
	if !removed {
		return nil, fmt.Errorf("--prune=%q names no HISS-12 allowance", key)
	}
	return kept, nil
}

// pendingKeys lists the affected allowances in baseline order on an object walk failure.
func pendingKeys(previous []baseline.Infraction, candidates map[int]string) []string {
	var keys []string
	for i, inf := range previous {
		if _, ok := candidates[i]; ok {
			keys = append(keys, allowanceKey(inf))
		}
	}
	return keys
}
