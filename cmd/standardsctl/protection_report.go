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
}

// protectionReader reads what the forge enforces on a branch: forge.GitHubDriver, or a stand-in
// in tests.
type protectionReader interface {
	ReadBranchProtection(ctx context.Context, branch string) (*forge.LiveBranchProtection, error)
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
	if !target.policy.MergeQueue && live.QueueRuleset != nil {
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
// is declared, what is live, and the mechanisms that enforce it.
func describeProtectionFinding(finding forge.ProtectionFinding) string {
	line := fmt.Sprintf("%s: declared %s, live %s", finding.Property, finding.Declared, finding.Live)
	if len(finding.EnforcedBy) > 0 {
		line += " by " + strings.Join(finding.EnforcedBy, ", ")
	}
	return line
}
