// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/cordanaLLM/praetor/internal/config"
)

// MergeQueueRulesetName names the Praetor-managed ruleset that carries the merge_queue rule and
// nothing else. The rule lives apart from the main ruleset (RepositoryRulesetName) because that
// one includes the lts-* wildcard, and GitHub documents that "a merge queue cannot be enabled
// with branch protection rules that use wildcard characters (*) in the branch name pattern"
// (https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-a-merge-queue,
// read 2026-10-08). This ruleset targets the default branch alone, so it never holds a wildcard.
const MergeQueueRulesetName = RepositoryRulesetName + " merge queue"

// MergeQueueProperty names the merge queue in a comparison (ProtectionFinding.Property).
const MergeQueueProperty = "Merge queue"

// MergeQueueRulesetRefs returns the refs the merge queue ruleset includes for a repository whose
// default branch is branch: that branch alone.
func MergeQueueRulesetRefs(branch string) []string {
	return []string{"refs/heads/" + branch}
}

// RenderMergeQueueRuleset renders the merge queue ruleset for the default branch branch under
// policy: active, targeting MergeQueueRulesetRefs, with the merge_queue rule alone. sync --remote
// writes it when the policy declares a merge queue.
func RenderMergeQueueRuleset(branch string, policy config.BranchProtectionPolicy) (map[string]any, error) {
	if !config.ValidBranchName(branch) {
		return nil, fmt.Errorf("merge queue ruleset default branch %q is not a branch name", branch)
	}
	return normalizeRuleset(map[string]any{
		"name": MergeQueueRulesetName, "target": "branch", "enforcement": rulesetEnforcementActive,
		"conditions": map[string]any{"ref_name": map[string]any{"include": MergeQueueRulesetRefs(branch), "exclude": []string{}}},
		"rules":      []map[string]any{mergeQueueRuleOf(policy.EnforceLinearHistory)},
	})
}

// ReconcileMergeQueue converges the merge queue ruleset onto the policy, as
// ReconcileProtectionReport converges the main ruleset: created when absent, otherwise merged
// into the live one and updated in place, read back, and returned with the parameters the merge
// lowered. The union merge keeps every ref the live ruleset includes, so a wildcard an operator
// added stays and the audit reports it (MergeQueueRulesetFindings).
func (g *GitHubDriver) ReconcileMergeQueue(ctx context.Context, branch string, policy *config.BranchProtectionPolicy) ([]LoweredParameter, []KeptParameter, error) {
	if err := g.Authenticate(ctx); err != nil {
		return nil, nil, err
	}
	if policy == nil {
		return nil, nil, errors.New("reconcile merge queue: policy cannot be nil")
	}
	desired, err := RenderMergeQueueRuleset(branch, *policy)
	if err != nil {
		return nil, nil, err
	}
	listPath, err := g.repoPath("rulesets")
	if err != nil {
		return nil, nil, fmt.Errorf("reconcile merge queue for %s: %w", branch, err)
	}
	return g.convergeRuleset(ctx, branch, listPath, MergeQueueRulesetName, desired)
}

// LiveQueueRuleset is the merge queue ruleset (MergeQueueRulesetName) as GitHub reports it.
type LiveQueueRuleset struct {
	ID          int
	Enforcement string
	// Includes and Excludes are the ref patterns the ruleset includes and excludes.
	Includes, Excludes []string
	// Queues reports that the ruleset still holds the merge_queue rule praetor writes into it.
	Queues bool
}

// Wildcards returns the includes that are patterns instead of one branch: GitHub does not
// enable a merge queue under them.
func (r *LiveQueueRuleset) Wildcards() []string {
	var wild []string
	for i := 0; i < len(r.Includes) && i < maxRulesetRefs; i++ {
		if strings.ContainsAny(r.Includes[i], "*?[") || r.Includes[i] == "~ALL" {
			wild = append(wild, r.Includes[i])
		}
	}
	return wild
}

// readQueueRuleset reads the repository-owned queue's refs, or returns nil when it is absent.
func (g *GitHubDriver) readQueueRuleset(ctx context.Context, listPath string, list rulesetListing) (*LiveQueueRuleset, error) {
	queue, err := list.ownedRuleset(MergeQueueRulesetName)
	if err != nil {
		return nil, err
	}
	if queue.ID == 0 {
		return nil, nil
	}
	ruleset, err := g.getRuleset(ctx, listPath, queue.ID)
	if err != nil {
		return nil, fmt.Errorf("read ruleset %q: %w", MergeQueueRulesetName, err)
	}
	includes, excludes, err := rulesetRefs(ruleset)
	if err != nil {
		return nil, err
	}
	rules, err := objectList(ruleset["rules"], "rules", maxRulesetRules)
	if err != nil {
		return nil, fmt.Errorf("read ruleset %q: %w", MergeQueueRulesetName, err)
	}
	return &LiveQueueRuleset{ID: queue.ID, Enforcement: queue.Enforcement, Includes: includes, Excludes: excludes,
		Queues: hasRuleType(rules, MergeQueueRule)}, nil
}

// readIdleQueue names a repository-owned ruleset that holds the merge_queue rule for branch and that somebody switched
// off (disabled or evaluate), or returns "". GitHub lists no rule of such a ruleset, so each one is read by its id,
// less the main ruleset (RepositoryRulesetName), whose wildcard rules a queue out.
func (g *GitHubDriver) readIdleQueue(ctx context.Context, listPath string, list rulesetListing, branch string) (string, error) {
	for i := 0; i < len(list.entries) && i < maxListedRulesets; i++ {
		entry := list.entries[i]
		off := entry.Enforcement != "" && entry.Enforcement != rulesetEnforcementActive
		if !off || entry.SourceType != "Repository" || entry.Name == RepositoryRulesetName {
			continue
		}
		ruleset, err := g.getRuleset(ctx, listPath, entry.ID)
		if err != nil {
			return "", fmt.Errorf("read ruleset %q: %w", entry.Name, err)
		}
		queues, err := rulesetQueues(ruleset, branch)
		if err != nil {
			return "", fmt.Errorf("read ruleset %q: %w", entry.Name, err)
		}
		if queues {
			return fmt.Sprintf("ruleset %q #%d (%s)", entry.Name, entry.ID, entry.Enforcement), nil
		}
	}
	return "", nil
}

// rulesetQueues reports whether a ruleset document holds the merge_queue rule and includes branch, the default branch.
func rulesetQueues(ruleset map[string]any, branch string) (bool, error) {
	rules, err := objectList(ruleset["rules"], "rules", maxRulesetRules)
	if err != nil || !hasRuleType(rules, MergeQueueRule) {
		return false, err
	}
	includes, err := rulesetIncludes(ruleset)
	if err != nil {
		return false, err
	}
	return refListed(includes, branch), nil
}

// refListed reports whether a ref pattern of patterns names branch, the default branch.
func refListed(patterns []string, branch string) bool {
	for i := 0; i < len(patterns) && i < maxRulesetRefs; i++ {
		matched, err := path.Match(patterns[i], "refs/heads/"+branch)
		if patterns[i] == "~ALL" || patterns[i] == "~DEFAULT_BRANCH" || err == nil && matched {
			return true
		}
	}
	return false
}

// targets reports whether the ruleset applies to branch: a pattern includes it and none excludes it.
func (r *LiveQueueRuleset) targets(branch string) bool {
	return refListed(r.Includes, branch) && !refListed(r.Excludes, branch)
}

// MergeQueueRulesetFindings compares the live merge queue with a policy that declares one: an
// active merge_queue rule must apply to the branch, and the merge queue ruleset must hold no
// wildcard include. It is empty for a policy without a merge queue: the audit fails an
// undeclared live queue itself (UndeclaredMergeQueueFailure), and sync --remote writes nothing
// for it.
func MergeQueueRulesetFindings(policy config.BranchProtectionPolicy, live *LiveBranchProtection) []ProtectionFinding {
	if !policy.MergeQueue {
		return nil
	}
	var by []string
	for i := 0; i < len(live.Rules) && i < maxBranchRules; i++ {
		if live.Rules[i].Type == MergeQueueRule {
			by = appendMissing(by, []string{live.RulesetLabel(live.Rules[i])})
		}
	}
	findings := []ProtectionFinding{flagFinding(MergeQueueProperty, true, liveFlag{on: len(by) > 0, by: by})}
	if live.QueueRuleset == nil {
		return findings
	}
	wild := live.QueueRuleset.Wildcards()
	finding := ProtectionFinding{Property: "Merge queue ruleset refs", Declared: "no wildcard (GitHub enables no merge queue under one)",
		Live: "no wildcard", Verdict: ProtectionEnforced}
	if len(wild) > 0 {
		finding.Live, finding.Verdict = "wildcard "+strings.Join(wild, ", "), ProtectionDrift
	}
	return append(findings, finding)
}

// UndeclaredQueueRulesetNote says, for a policy that declares no merge queue, that the merge
// queue ruleset is still on GitHub: sync --remote never deletes it.
func UndeclaredQueueRulesetNote(branch string) string {
	return fmt.Sprintf("ruleset %q still exists on GitHub while the policy declares no merge queue; sync --remote never "+
		"removes it, so delete it by hand, or %s (the audit fails %s until then)", MergeQueueRulesetName, DeclareMergeQueue, branch)
}

// rulesetIncludes returns the conditions.ref_name.include patterns of a ruleset document.
func rulesetIncludes(ruleset map[string]any) ([]string, error) {
	includes, _, err := rulesetRefs(ruleset)
	return includes, err
}

// rulesetRefs returns the conditions.ref_name include and exclude patterns of a ruleset document.
func rulesetRefs(ruleset map[string]any) (includes, excludes []string, err error) {
	conditions, err := optionalObject(ruleset["conditions"], "conditions")
	if err != nil {
		return nil, nil, err
	}
	ref, err := optionalObject(conditions["ref_name"], "conditions.ref_name")
	if err != nil {
		return nil, nil, err
	}
	return refPatterns(ref)
}
