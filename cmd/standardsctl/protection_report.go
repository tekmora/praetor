package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
)

// protectionTags is the report tag of each verdict forge.EvaluateBranchProtection returns.
var protectionTags = map[forge.ProtectionVerdict]string{
	forge.ProtectionEnforced:    "[OK]",
	forge.ProtectionNotRequired: "[OK]",
	forge.ProtectionDrift:       "[DRIFT]",
	forge.ProtectionStricter:    "[STRICTER]",
	forge.ProtectionPending:     "[INFO]",
}

// protectionTarget is the branch whose live protection is compared, and what it is compared
// with: the resolved branch protection policy and the status checks the ruleset requires there.
type protectionTarget struct {
	repository string
	branch     string
	policy     config.BranchProtectionPolicy
	contexts   []string
	renames    []forge.StatusContextRename
	// liveOnly judges the merge queue for the checks GitHub requires alone (forge.QueueTarget.LiveOnly).
	liveOnly bool
	// state is what GitHub reports about the branch and its workflows (forge.QueueTarget.Forge).
	state forge.ForgeState
	// queueByDefault reports that policy.MergeQueue is the default and not a declaration (forge.DecideMergeQueue).
	queueByDefault bool
	// queueRefused reports that the audit fails an active queue here: it is neither declared nor on by default, and
	// nothing that would tell is unread.
	queueRefused bool
}

// queued is the target with the merge queue decision turned on or off.
func (t protectionTarget) queued(decision forge.QueueDecision) protectionTarget {
	t.policy.MergeQueue, t.queueByDefault = decision.On, decision.On && !decision.Declared
	t.queueRefused = !decision.On && !decision.Unread
	return t
}

// strayQueue reports praetor's queue ruleset applying its rule where the policy has no queue, which the audit fails
// while it applies.
func (t protectionTarget) strayQueue(live *forge.LiveBranchProtection) bool {
	return t.queueRefused && live.QueueRuleset != nil && live.QueueRuleset.Queues && live.HasActiveRule(forge.MergeQueueRule)
}

// queueTarget is what the merge queue of the target branch is decided for.
func (t protectionTarget) queueTarget() forge.QueueTarget {
	return forge.QueueTarget{Repository: t.repository, Policy: t.policy, Contexts: t.contexts, Renames: t.renames, LiveOnly: t.liveOnly, Forge: t.state}
}

// protectionReader reads what the forge enforces on a branch: forge.GitHubDriver, or a stand-in
// in tests.
type protectionReader interface {
	ReadBranchProtection(ctx context.Context, branch string) (*forge.LiveBranchProtection, error)
}

// repositoryFactsReader reads what decides the merge defaults of a repository: forge.GitHubDriver, or a
// stand-in in tests.
type repositoryFactsReader interface {
	RepositoryFacts(ctx context.Context) (forge.RepositoryFacts, error)
	QueueState(ctx context.Context, branch string) forge.ForgeState
}

// mergeDefaults decides on the merge queue of the target branch (forge.DecideMergeQueue) and renders the
// report lines of both merge defaults against what live enforces.
func mergeDefaults(ctx context.Context, rootDir string, target protectionTarget, live *forge.LiveBranchProtection, facts forge.RepositoryFacts) (forge.QueueDecision, []string, error) {
	decision, err := forge.DecideMergeQueue(ctx, rootDir, target.queueTarget(), live, facts)
	if err != nil {
		return decision, nil, err
	}
	lines, err := forge.MergeDefaultLines(target.queueTarget(), live, facts, decision)
	return decision, lines, err
}

// mergeState is what GitHub reports about both merge defaults of a branch, and what praetor makes of it.
type mergeState struct {
	decision forge.QueueDecision
	live     *forge.LiveBranchProtection
	facts    forge.RepositoryFacts
	lines    []string
}

// print prints the report lines under a sync or plan heading.
func (s mergeState) print() {
	for _, line := range s.lines {
		fmt.Println("  " + line)
	}
	if s.decision.Stall != "" {
		fmt.Println("  [WARN] 'praetorctl sync --remote' stops here and writes nothing: " + s.decision.Stall)
	}
}

// readMergeDefaults reads the branch and the repository from GitHub and judges both merge defaults.
func readMergeDefaults(ctx context.Context, gh *forge.GitHubDriver, rootDir string, target protectionTarget) (mergeState, error) {
	live, err := gh.ReadBranchProtection(ctx, target.branch)
	if err != nil {
		return mergeState{}, &forgeReadError{err: fmt.Errorf("read the live branch protection of %s: %w", target.branch, err)}
	}
	facts, err := gh.RepositoryFacts(ctx)
	if err != nil {
		return mergeState{}, &forgeReadError{err: err}
	}
	target.state = gh.QueueState(ctx, target.branch)
	decision, lines, err := mergeDefaults(ctx, rootDir, target, live, facts)
	return mergeState{decision: decision, live: live, facts: facts, lines: lines}, err
}

// liveProtectionTarget is what the live branch protection of a repository is compared with: its
// default branch (forge.RepositoryDefaultBranch), the declared policy, and the status checks sync
// --remote requires there (remoteStatusContexts). plan --remote and sync --remote compare with it,
// so the preview and audit judge the forge on the declaration the write applies.
func liveProtectionTarget(ctx context.Context, rootDir string, manifest *config.Manifest, policy config.BranchProtectionPolicy) (protectionTarget, error) {
	branch, err := forge.RepositoryDefaultBranch(ctx, rootDir, manifest)
	if err != nil {
		return protectionTarget{}, err
	}
	repository := manifest.Repository.Owner + "/" + manifest.Repository.Name
	contexts, _, err := remoteStatusContexts(ctx, rootDir, repository, policy.MergeQueue, nil, forge.WithDeclaredStatusContexts(policy.StatusContexts))
	if err != nil {
		return protectionTarget{}, err
	}
	if policy, err = remotePinPolicy(ctx, rootDir, policy, contexts); err != nil {
		return protectionTarget{}, fmt.Errorf("compare the branch protection of %s: %w", repository, err)
	}
	return protectionTarget{repository: repository, branch: branch, policy: policy, contexts: contexts}, nil
}

// remotePinPolicy is forge.RemoteBranchPolicy for the contexts a sync --remote requires. Only a
// policy with status_context_apps entries needs the contexts of the committed ruleset beside
// them, so the workflows are read a second time for that one alone.
func remotePinPolicy(ctx context.Context, rootDir string, policy config.BranchProtectionPolicy, remote []string) (config.BranchProtectionPolicy, error) {
	if len(policy.StatusContextApps) == 0 {
		return policy, nil
	}
	local, err := forge.RequiredStatusContexts(ctx, rootDir, forge.ForMergeQueue(policy.MergeQueue), forge.WithDeclaredStatusContexts(policy.StatusContexts))
	if err != nil {
		return config.BranchProtectionPolicy{}, fmt.Errorf("discover the status checks of the committed ruleset: %w", err)
	}
	return forge.RemoteBranchPolicy(policy, remote, local)
}

// forgeReadError marks a compareLiveProtection failure in which the forge did not answer the read,
// apart from a comparison that could not be evaluated: the audit reports the first as a check not
// made and fails on the second. Its text is the wrapped error's.
type forgeReadError struct{ err error }

func (e *forgeReadError) Error() string { return e.err.Error() }

func (e *forgeReadError) Unwrap() error { return e.err }

// compareLiveProtection reads what the forge enforces on the target branch through reader, from
// its rulesets and its legacy protection object alike (forge.GitHubDriver.ReadBranchProtection),
// and compares it with the declared policy property by property (forge.EvaluateBranchProtection).
// A failed read is a *forgeReadError; a failed comparison is not.
func compareLiveProtection(ctx context.Context, reader protectionReader, target protectionTarget) (*forge.LiveBranchProtection, []forge.ProtectionFinding, error) {
	live, err := reader.ReadBranchProtection(ctx, target.branch)
	if err != nil {
		return nil, nil, &forgeReadError{err: fmt.Errorf("read the live branch protection of %s: %w", target.branch, err)}
	}
	findings, err := forge.EvaluateBranchProtectionWithRenames(target.policy, target.contexts, live, target.renames)
	if err != nil {
		return nil, nil, fmt.Errorf("compare the live branch protection of %s: %w", target.branch, err)
	}
	for i := range findings {
		findings[i].ByDefault = target.queueByDefault && findings[i].Property == forge.MergeQueueProperty
	}
	return live, findings, nil
}

// reportLiveProtection compares the live branch protection of the target branch with the
// declared policy (compareLiveProtection), prints it under heading, and returns the declared
// properties the branch does not enforce. driftOnly prints only those, and the mechanisms found.
func reportLiveProtection(ctx context.Context, reader protectionReader, target protectionTarget, heading string, driftOnly bool) ([]string, error) {
	live, findings, err := compareLiveProtection(ctx, reader, target)
	if err != nil {
		return nil, err
	}
	drifted := forge.ProtectionDrifts(findings)
	fmt.Printf("  [INFO] Live branch protection of %s on GitHub for %s, %s: %s\n",
		target.branch, target.repository, heading, describeMechanisms(live))
	stricter := false
	for i := 0; i < len(findings); i++ {
		finding := findings[i]
		stricter = stricter || finding.Verdict == forge.ProtectionStricter
		if !driftOnly || finding.Verdict == forge.ProtectionDrift {
			fmt.Println("    " + formatProtectionFinding(finding))
		}
	}
	if stricter && !driftOnly {
		fmt.Printf("    Settings marked [STRICTER] exceed the declared policy. sync --remote lowers each parameter it renders into ruleset %q "+
			"to the declared value and prints it as [LOWERED]; it leaves a rule it does not render, other rulesets and %s as they are, "+
			"so change those on GitHub by hand if the declared policy is intended\n", forge.RepositoryRulesetName, forge.LegacyProtectionMechanism)
	}
	if target.strayQueue(live) {
		fmt.Println("    [WARN] " + forge.UndeclaredQueueRulesetNote(target.branch))
	}
	return drifted, nil
}

// describeMechanisms names the mechanisms that protect the branch live describes, or says that
// none does, and says so when GitHub has no such branch yet. It names the unread legacy protection
// object when GitHub answered the legacy read with 403 Forbidden.
func describeMechanisms(live *forge.LiveBranchProtection) string {
	mechanisms := live.Mechanisms()
	text := "protected by " + strings.Join(mechanisms, ", ")
	if len(mechanisms) == 0 {
		text = "no active ruleset rule applies to " + live.Branch
		if !live.LegacyUnread {
			text += " and it has no " + forge.LegacyProtectionMechanism + " object"
		}
	}
	if live.Missing {
		text += " (" + live.Branch + " does not exist on GitHub yet; a ruleset that targets it applies once it is pushed)"
	}
	if live.LegacyUnread {
		text += "; " + forge.LegacyProtectionUnreadNote
	}
	return text
}

// printLoweredParameters names each rendered parameter a ruleset write lowered from a stricter
// live value to the declared one (forge.GitHubDriver.ReconcileProtectionReport).
func printLoweredParameters(ruleset string, lowered []forge.LoweredParameter) {
	for i := 0; i < len(lowered); i++ {
		fmt.Printf("  [LOWERED] Ruleset %q rule %s: %s was %v on GitHub, now %v as declared\n",
			ruleset, lowered[i].Rule, lowered[i].Parameter, lowered[i].Live, lowered[i].Declared)
	}
}

// printKeptParameters names each rendered parameter a ruleset write kept from a stricter
// live value instead of overwriting it with the declared one (forge.GitHubDriver.ReconcileProtectionReport).
func printKeptParameters(ruleset string, kept []forge.KeptParameter) {
	for i := 0; i < len(kept); i++ {
		fmt.Printf("  [KEPT] Ruleset %q rule %s: %s stays %v on GitHub, stricter than the declared %v\n",
			ruleset, kept[i].Rule, kept[i].Parameter, kept[i].Live, kept[i].Declared)
	}
}

// formatProtectionFinding renders one compared property as a report line.
func formatProtectionFinding(finding forge.ProtectionFinding) string {
	return protectionTags[finding.Verdict] + " " + describeProtectionFinding(finding)
}

// describeProtectionFinding renders one compared property without its tag: the property, what
// is declared or the default, what is live, and the mechanisms that enforce it.
func describeProtectionFinding(finding forge.ProtectionFinding) string {
	basis := "declared"
	if finding.ByDefault {
		basis = "by default"
	}
	line := fmt.Sprintf("%s: %s %s, live %s", finding.Property, basis, finding.Declared, finding.Live)
	if len(finding.EnforcedBy) > 0 {
		line += " by " + strings.Join(finding.EnforcedBy, ", ")
	}
	return line
}
