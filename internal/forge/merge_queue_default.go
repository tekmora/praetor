// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/config"
)

// ownerOrganization is the owner.type GitHub reports for a repository of an organisation.
const ownerOrganization = "Organization"

// squashKeepsTrailers is the squash_merge_commit_message under which a squash carries the messages of
// its commits, and with them their trailers.
const squashKeepsTrailers = "COMMIT_MESSAGES"

// RepositoryFacts is what GitHub reports about a repository that decides its merge defaults.
type RepositoryFacts struct {
	Visibility string
	// OwnerType is "Organization" or "User", and empty when GitHub did not say.
	OwnerType string
	// AllowAutoMerge is nil when GitHub does not show the setting to the token.
	AllowAutoMerge *bool
	// SquashMessage is squash_merge_commit_message, empty when GitHub does not show it.
	SquashMessage string
	// Fork and Archived are false when GitHub did not say.
	Fork, Archived bool
}

// RepositoryFacts reads the repository object.
func (g *GitHubDriver) RepositoryFacts(ctx context.Context) (RepositoryFacts, error) {
	if err := g.Authenticate(ctx); err != nil {
		return RepositoryFacts{}, err
	}
	live, err := g.getRepositoryMetadata(ctx)
	if err != nil {
		return RepositoryFacts{}, err
	}
	return RepositoryFacts{Visibility: live.Visibility, OwnerType: live.Owner.Type,
		AllowAutoMerge: live.AllowAutoMerge,
		SquashMessage:  live.SquashMergeCommitMessage, Fork: live.Fork, Archived: live.Archived}, nil
}

// AllowAutoMerge turns allow_auto_merge on and reads the repository back.
func (g *GitHubDriver) AllowAutoMerge(ctx context.Context) error {
	if err := g.Authenticate(ctx); err != nil {
		return err
	}
	if _, err := g.sendRepositoryPatch(ctx, map[string]bool{"allow_auto_merge": true}); err != nil {
		return fmt.Errorf("allow auto-merge: %w", err)
	}
	facts, err := g.RepositoryFacts(ctx)
	if err != nil {
		return fmt.Errorf("read back allow_auto_merge: %w", err)
	}
	if facts.AllowAutoMerge == nil || !*facts.AllowAutoMerge {
		return errors.New("GitHub accepted allow_auto_merge and still reports it off")
	}
	return nil
}

// QueueDecision says whether the default branch merges through a merge queue, and why.
type QueueDecision struct {
	On bool
	// Declared reports that .standards.yaml decides, by merge_queue or merge_queue_off.
	Declared bool
	// Unread reports that nothing known speaks against the queue, and that something which would tell could not be
	// read. A default stays off then, and a queue that is live is not called wrong.
	Unread bool
	// Reason says why, "" for a declared queue judged in full.
	Reason string
	// Unknown lists, for an unread decision, each required check that is not proven and each other cause.
	Unknown []string
	// Missing are the workflows that keep the default off: they own a required check and lack the
	// merge_group trigger.
	Missing []MergeQueueFinding
	// Stall says why the branch must not stand behind the queue that is active or that the policy declares: a
	// required check gets no result for a merge group. It is "" when no check does that.
	Stall string
}

// DecideMergeQueue decides on the merge queue of the branch live describes, for the checkout at repoPath, and judges the
// required checks for it (judgeQueue). The policy decides when it declares the queue or turns it off. Otherwise the
// queue is on where GitHub offers it, every required check is proven reported for a merge group and its commits keep
// the trailers: a public repository of an organisation, no fork and not archived, with at least one required check, and
// a merge that keeps the messages of the commits. A queue somebody switched off or took away stays off.
func DecideMergeQueue(ctx context.Context, repoPath string, target QueueTarget, live *LiveBranchProtection, facts RepositoryFacts) (QueueDecision, error) {
	judged, err := judgeQueue(ctx, repoPath, target, live)
	if err != nil {
		return QueueDecision{}, err
	}
	var decision QueueDecision
	switch {
	case target.Policy.MergeQueue:
		decision = QueueDecision{On: true, Declared: true, Unread: len(judged.unread) > 0, Reason: strings.Join(judged.unread, "; "), Unknown: judged.unread}
	case target.Policy.MergeQueueOff == config.MergeQueueDeclaredFalse:
		decision = QueueDecision{Declared: true, Reason: "turned off by " + config.MergeQueueDeclaredFalse}
	case target.Policy.MergeQueueOff != "":
		decision = QueueDecision{Declared: true, Reason: "turned off by merge_queue_off: " + target.Policy.MergeQueueOff}
	default:
		removed, err := queueRemoved(ctx, repoPath, target.Repository, live)
		if err != nil {
			return QueueDecision{}, err
		}
		decision = defaultQueue(target.Policy, live, facts, judged, removed)
	}
	if decision.On || live.HasActiveRule(MergeQueueRule) {
		decision.Stall = judged.stall()
	}
	return decision, nil
}

// defaultQueue decides for a policy that says nothing about the queue.
func defaultQueue(policy config.BranchProtectionPolicy, live *LiveBranchProtection, facts RepositoryFacts, judged queueJudgement, removed string) QueueDecision {
	unread := append(judged.unread, queueFactsUnread(facts)...)
	squash := queueCommitsReason(policy, live, facts)
	if facts.SquashMessage == "" && squash != "" {
		unread, squash = append(unread, squash), ""
	}
	switch reason := cmp.Or(queueUnavailable(live, facts), removed); {
	case reason != "":
		return QueueDecision{Reason: reason}
	case len(judged.stalled) > 0:
		return QueueDecision{Reason: judged.reason(), Missing: judged.missing}
	case squash != "":
		return QueueDecision{Reason: squash}
	case len(unread) > 0:
		return QueueDecision{Unread: true, Reason: strings.Join(unread, "; "), Unknown: unread}
	case judged.required == 0:
		return QueueDecision{Reason: "no status check is required, so a queue would merge untested"}
	}
	return QueueDecision{On: true, Reason: fmt.Sprintf("public repository of an organisation, and all %d required checks run for a merge group", judged.required)}
}

// queueUnavailable says what GitHub reports that keeps the default off, "" for nothing.
func queueUnavailable(live *LiveBranchProtection, facts RepositoryFacts) string {
	switch {
	case facts.Archived:
		return "the repository is archived"
	case facts.Fork:
		return "the repository is a fork; to give it a queue of its own, " + DeclareMergeQueue
	case facts.OwnerType != "" && facts.OwnerType != ownerOrganization:
		return "GitHub offers a merge queue to repositories of an organisation, and this one belongs to a " + strings.ToLower(facts.OwnerType)
	case facts.Visibility != "" && !strings.EqualFold(facts.Visibility, "public"):
		return "the repository is " + strings.ToLower(facts.Visibility) + "; where the plan of the organisation offers a queue, " + DeclareMergeQueue
	case live.IdleQueue != "" && !live.HasActiveRule(MergeQueueRule):
		return live.IdleQueue + " holds a merge queue that is switched off, and praetor leaves it so; set the ruleset active on GitHub, or " + DeclareMergeQueue
	}
	return ""
}

// queueFactsUnread names what GitHub did not report about the repository.
func queueFactsUnread(facts RepositoryFacts) []string {
	var unread []string
	if facts.OwnerType == "" {
		unread = append(unread, "GitHub did not report who owns the repository")
	}
	if facts.Visibility == "" {
		unread = append(unread, "GitHub did not report the visibility of the repository")
	}
	return unread
}

// queueCommitsReason says why the commits of a queue would lose the trailers of the commits they squash, or why that is
// not known, "" when they keep them. GitHub adds the sign-off and the co-authors to a squash whatever the setting is
// (read from queue commits of golusoris and vmafx, 2026-12-25); every other trailer is in the message of the commits alone.
func queueCommitsReason(policy config.BranchProtectionPolicy, live *LiveBranchProtection, facts RepositoryFacts) string {
	switch {
	case !live.queueSquashes(policy) || facts.SquashMessage == squashKeepsTrailers:
		return ""
	case facts.SquashMessage == "":
		return "GitHub does not show squash_merge_commit_message to this token, so whether the commits of the queue keep the trailers is not known"
	}
	return fmt.Sprintf("the queue squashes, and with squash_merge_commit_message %s its commits lose the trailers of the commits they squash, "+
		"all but the sign-off and the co-authors GitHub adds; set it to %s in the repository's settings on GitHub", facts.SquashMessage, squashKeepsTrailers)
}

// RequiredChecks lists the status checks GitHub requires on the branch, from every mechanism.
func (l *LiveBranchProtection) RequiredChecks() ([]string, error) {
	enforced, err := collectEnforcement(l)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(enforced.checks))
	for name := range enforced.checks {
		names = append(names, name)
	}
	slices.Sort(names)
	return names, nil
}

// ForeignMergeQueue names the ruleset that puts the branch behind a merge queue when it is not the one
// praetor writes, or returns "". Two rulesets with the rule would give one branch two sets of queue
// parameters.
func (l *LiveBranchProtection) ForeignMergeQueue() string {
	for i := 0; i < len(l.Rules) && i < maxBranchRules; i++ {
		if l.Rules[i].Type == MergeQueueRule && (l.QueueRuleset == nil || l.Rules[i].RulesetID != l.QueueRuleset.ID) {
			return l.RulesetLabel(l.Rules[i])
		}
	}
	return ""
}

// queueSquashes reports whether the live merge queue of the branch merges by squash, or would under
// policy when it has none yet.
func (l *LiveBranchProtection) queueSquashes(policy config.BranchProtectionPolicy) bool {
	method := queueMergeMethod(policy.EnforceLinearHistory)
	for i := 0; i < len(l.Rules) && i < maxBranchRules; i++ {
		var parameters struct {
			MergeMethod string `json:"merge_method"`
		}
		if l.Rules[i].Type == MergeQueueRule && json.Unmarshal(l.Rules[i].Parameters, &parameters) == nil && parameters.MergeMethod != "" {
			method = parameters.MergeMethod
		}
	}
	return method == "SQUASH"
}

// MergeDefaultLines reports the two merge settings praetor turns on by default, as GitHub has them on
// the branch of live: the merge queue under decision, and auto-merge, which needs a required check to
// wait for. A setting that is off although nothing speaks against it is a [WARN] naming the command
// that turns it on.
func MergeDefaultLines(target QueueTarget, live *LiveBranchProtection, facts RepositoryFacts, decision QueueDecision) ([]string, error) {
	checks, err := live.RequiredChecks()
	if err != nil {
		return nil, fmt.Errorf("read the required checks of %s: %w", live.Branch, err)
	}
	lines := append(QueueLines(live.Branch, live.HasActiveRule(MergeQueueRule), decision), autoMergeLine(live, len(checks), len(target.Contexts), facts))
	if reason := queueCommitsReason(target.Policy, live, facts); reason != "" && decision.On {
		tag := "[WARN]"
		if facts.SquashMessage == "" {
			tag = "[SKIP]"
		}
		lines = append(lines, fmt.Sprintf("%s Merge queue of %s: %s", tag, live.Branch, reason))
	}
	return lines, nil
}

// QueueLines reports the merge queue of branch, queued saying whether one is active. An unread decision
// gets one line per cause. A queue the policy declares, on or off, is compared elsewhere.
func QueueLines(branch string, queued bool, decision QueueDecision) []string {
	format := queueOffFormat(decision)
	if decision.On {
		format = queueOnFormat(queued, decision)
	}
	if format == "" {
		return nil
	}
	causes := []string{decision.Reason}
	if decision.Unread && len(decision.Unknown) > 0 {
		causes = decision.Unknown
	}
	lines := make([]string, 0, len(causes))
	for i := 0; i < len(causes) && i <= maxRulesetContexts; i++ {
		lines = append(lines, fmt.Sprintf(format, branch, causes[i]))
	}
	return append(lines, missingTriggerLines(branch, decision.Missing)...)
}

// queueOnFormat is the line of a queue that is on, "" for a declared one judged in full.
func queueOnFormat(queued bool, decision QueueDecision) string {
	switch {
	case decision.Unread:
		return "[SKIP] Merge queue of %s: declared, and not judged in full: %s"
	case decision.Declared:
		return ""
	case !queued:
		return "[WARN] Merge queue of %s: on by default (%s) and missing on GitHub; run 'praetorctl sync --remote'"
	}
	return "[PASS] Merge queue of %s: on by default (%s) and active on GitHub"
}

// queueOffFormat is the line of a queue that is not on.
func queueOffFormat(decision QueueDecision) string {
	switch {
	case decision.Unread:
		return "[SKIP] Merge queue of %s: left as it is: %s"
	case decision.Declared:
		return "[INFO] Merge queue of %s: %s"
	}
	return "[INFO] Merge queue of %s: not on by default: %s"
}

// missingTriggerLines names each workflow whose missing merge_group trigger keeps the queue of branch off.
func missingTriggerLines(branch string, missing []MergeQueueFinding) []string {
	lines := make([]string, 0, len(missing))
	for i := 0; i < len(missing) && i < maxWorkflowFiles; i++ {
		lines = append(lines, "[WARN] "+missing[i].String()+fmt.Sprintf("; add `%s:` there and merge that into %s", mergeGroupEvent, branch))
	}
	return lines
}

// autoMergeLine reports allow_auto_merge against the status checks the branch of live requires, required on GitHub now and
// written by the next sync --remote.
func autoMergeLine(live *LiveBranchProtection, required, written int, facts RepositoryFacts) string {
	branch, state := live.Branch, "not shown to this token"
	if facts.AllowAutoMerge != nil {
		state = map[bool]string{true: "on", false: "off"}[*facts.AllowAutoMerge]
	}
	switch {
	case facts.Archived:
		return "[INFO] Auto-merge: the repository is archived, so praetor leaves allow_auto_merge as it is (" + state + ")"
	case required+written == 0 && live.LegacyUnread:
		return fmt.Sprintf("[SKIP] Auto-merge not compared: GitHub does not show the classic branch protection of %s to this token, so whether it requires a status check is not known", branch)
	case required+written == 0:
		return fmt.Sprintf("[WARN] Auto-merge: %s requires no status check on GitHub, so auto-merge would merge untested; praetor leaves allow_auto_merge as it is (%s)", branch, state)
	case facts.AllowAutoMerge == nil:
		return "[SKIP] Auto-merge not compared: allow_auto_merge is " + state
	case required == 0:
		return fmt.Sprintf("[WARN] Auto-merge: %s on GitHub, and %s requires no status check there yet; 'praetorctl sync --remote' requires %d and turns auto-merge on", state, branch, written)
	case state == "off":
		return fmt.Sprintf("[WARN] Auto-merge: off on GitHub although %s requires %d status checks; run 'praetorctl sync --remote'", branch, required)
	}
	return fmt.Sprintf("[PASS] Auto-merge: on, and %s requires %d status checks", branch, required)
}
