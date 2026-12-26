package adopt

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/forge"
)

// AuditBranchProtectionWithPolicy evaluates branch protection ruleset requirements for rootDir
// against the given manifest, recorded adoption decisions, and resolved policy.
//
// policy must be the effective policy (profiles, facets and overrides joined), the one adopt
// and sync render the ruleset from. Built-in defaults plus overrides is not a stand-in: every
// shipped archetype requires signed commits, which the defaults do not, so a ruleset adopt
// wrote for such a profile would be reported as not matching the declared policy.
//
// A present ruleset must be the one the policy renders for the repository's required status
// checks (forge.ValidateRepositoryRuleset). The audit used to check only that the file existed,
// so "{}" and a ruleset with zero approvals and no signature rule were reported verified.
//
// A pass names, one line each, the jobs the required status checks leave out because only a
// workflow run can name them (forge.OnUnresolvedCheck).
func AuditBranchProtectionWithPolicy(ctx context.Context, manifest *config.Manifest, rootDir string, policy *config.ResolvedPolicy) (string, error) {
	if err := auditInputsPresent(ctx, manifest, rootDir, policy); err != nil {
		return "", err
	}

	declined, err := ManifestArtifactDeclined(manifest, "branch-ruleset")
	if err != nil {
		return "", fmt.Errorf("[FAIL] Branch protection ruleset audit failed: %w", err)
	}
	if declined {
		return "[PASS] Branch protection ruleset declined by adoption.decline.", nil
	}

	if !RulesetRequired(policy.BranchProtection) {
		return "[PASS] Branch protection ruleset not required by policy.", nil
	}
	var notes strings.Builder
	leftOut := forge.OnUnresolvedCheck(func(check forge.UnresolvedCheck) { notes.WriteString("\n  [NOTE] " + check.String()) })
	skip, err := auditRulesetContent(ctx, manifest, rootDir, policy.BranchProtection, leftOut)
	if err != nil {
		return "", err
	}
	if skip != "" {
		return skip + notes.String(), nil
	}
	return fmt.Sprintf("[PASS] Branch protection & merge ruleset %s verified.%s", rulesetFile, notes.String()), nil
}

// rulesetSkipPrefix starts the line of a ruleset audit that left required checks uncompared.
const rulesetSkipPrefix = "[SKIP] Branch protection ruleset "

// RulesetSkipLine is the line of a ruleset audit that could not check something because a call was not read, offline or for want of a forge token
// (UnreadCalls.NotCompared), "" when it checked all. A line of its own names the calls whose commit nobody reviewed (UnreadCalls.NotVerified), also
// when every check was compared. The commit hook audits offline; the push hook and the hosted check read the called workflow and compare where they
// have a token.
func RulesetSkipLine(unread *forge.UnreadCalls) string {
	var lines []string
	for _, gap := range [...]string{unread.NotCompared(), unread.NotVerified()} {
		if gap != "" {
			lines = append(lines, rulesetSkipPrefix+rulesetFile+": "+gap)
		}
	}
	return strings.Join(lines, "\n")
}

// RulesetSkipped reports whether line, as an audit gate returns it, is that of RulesetSkipLine: such a gate is not counted as passed.
func RulesetSkipped(line string) bool {
	return strings.HasPrefix(line, rulesetSkipPrefix)
}

// RulesetRequired reports whether policy makes audit compare the committed ruleset with the
// one it renders: only a policy that enforces linear history or signed commits does. It is the
// one rule the audit, its live branch protection comparison, plan and adoption's --force
// contract (scaffold.auditLocked) read.
func RulesetRequired(policy config.BranchProtectionPolicy) bool {
	return policy.EnforceLinearHistory || policy.RequireSignedCommits
}

// auditInputsPresent refuses an audit that has nothing to audit against.
func auditInputsPresent(ctx context.Context, manifest *config.Manifest, rootDir string, policy *config.ResolvedPolicy) error {
	switch {
	case ctx == nil:
		return errors.New("[FAIL] Branch protection ruleset audit failed: context is required")
	case manifest == nil:
		return errors.New("[FAIL] Branch protection ruleset audit failed: manifest is required")
	case rootDir == "":
		return errors.New("[FAIL] Branch protection ruleset audit failed: repository root is required")
	case policy == nil:
		return errors.New("[FAIL] Branch protection ruleset audit failed: policy is required")
	}
	return nil
}

// auditRulesetContent reads the committed ruleset and compares it with the one the policy
// renders for the repository's default branch (forge.RepositoryDefaultBranch, manifest's
// declaration first) and its workflow-derived required status checks: the rendering adoption
// and flavor apply write. Offline or without a forge token, the checks of a call it does not read
// are taken from the file (forge.UnreadCalls), and the returned line names them.
func auditRulesetContent(ctx context.Context, manifest *config.Manifest, rootDir string, policy config.BranchProtectionPolicy, opts ...forge.ContextOption) (string, error) {
	data, exists, err := contextopt.ObserveSnapshot(ctx, filepath.Join(rootDir, filepath.FromSlash(rulesetFile)))
	if err != nil {
		return "", fmt.Errorf("[FAIL] Branch protection ruleset %s could not be read: %w", rulesetFile, err)
	}
	if !exists {
		return "", fmt.Errorf("[FAIL] Branch protection ruleset %s is missing while policy requires linear history or signed commits; run 'praetorctl sync' to reconcile", rulesetFile)
	}
	unread := forge.NewUnreadCalls(data)
	contexts, err := forge.RequiredStatusContexts(ctx, rootDir, append(opts, forge.ForMergeQueue(policy.MergeQueue),
		forge.WithDeclaredStatusContexts(policy.StatusContexts), forge.WithUnreadCalls(unread))...)
	if err != nil {
		return "", fmt.Errorf("[FAIL] Branch protection ruleset audit failed: discover required status checks: %w", err)
	}
	branch, err := forge.RepositoryDefaultBranch(ctx, rootDir, manifest)
	if err != nil {
		return "", fmt.Errorf("[FAIL] Branch protection ruleset audit failed: %w", err)
	}
	if err := auditMergeQueueContexts(ctx, rootDir, data, policy, unread); err != nil {
		return "", err
	}
	if err := unread.Validate(data, branch, policy, contexts); err != nil {
		return "", fmt.Errorf("[FAIL] Branch protection ruleset %s does not match the declared policy: %w; "+
			"'praetorctl sync' writes the declared ruleset when the file is absent", rulesetFile, err)
	}
	return RulesetSkipLine(unread), nil
}

// auditMergeQueueContexts fails a stored ruleset that requires a status check no merge group
// reports (#893): the branch is queue-protected, by the declared policy or by a merge_queue rule
// the file carries, and a workflow that lacks the merge_group trigger owns a required context.
// The failure names the workflow path and the missing trigger, which the generic drift error
// would hide. A ruleset that requires only contexts of merge_group workflows passes here.
func auditMergeQueueContexts(ctx context.Context, rootDir string, ruleset []byte, policy config.BranchProtectionPolicy, unread *forge.UnreadCalls) error {
	required, queued := queueRequiredContexts(ruleset, policy)
	if !queued {
		return nil
	}
	findings, err := forge.MergeQueueFindings(ctx, rootDir, nil, forge.WithUnreadCalls(unread))
	if err != nil {
		return fmt.Errorf("[FAIL] Branch protection ruleset audit failed: read the merge_group triggers: %w", err)
	}
	if text := forge.MergeQueueFailure("Branch protection ruleset "+rulesetFile, forge.RequiredWithoutMergeGroup(findings, required)); text != "" {
		return errors.New("[FAIL] " + text)
	}
	return nil
}

// queueRequiredContexts returns the status contexts ruleset requires and whether the branch is
// queue-protected, by policy or by a merge_queue rule in the file. A file that is not one JSON
// document is no queue ruleset here: the content check that follows
// (forge.ValidateRepositoryRuleset) reports it.
func queueRequiredContexts(ruleset []byte, policy config.BranchProtectionPolicy) (required []string, queued bool) {
	has, hasErr := forge.RulesetHasRule(ruleset, forge.MergeQueueRule)
	contexts, contextsErr := forge.RulesetStatusContexts(ruleset)
	if hasErr != nil || contextsErr != nil {
		return nil, false
	}
	return contexts, policy.MergeQueue || has
}
