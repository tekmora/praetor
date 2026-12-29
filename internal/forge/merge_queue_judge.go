// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/config"
)

// actionsAppSlug is the GitHub App every workflow job reports as.
const actionsAppSlug = "github-actions"

// QueueTarget is the branch a merge queue is judged for: the repository, its policy, and the status checks
// sync --remote requires there.
type QueueTarget struct {
	Repository string
	Policy     config.BranchProtectionPolicy
	Contexts   []string
	// Renames are the checks the checkout renames. GitHub requires the old name until the rename lands.
	Renames []StatusContextRename
	// LiveOnly judges the checks GitHub requires alone, not those a sync would write: what the audit judges.
	LiveOnly bool
	// Forge is what GitHub reports beside the protection of the branch.
	Forge ForgeState
}

// queueJudgement is how the checks a branch requires stand towards a merge group. It is the one judgement the default,
// a declared queue, sync, plan and the audit share.
type queueJudgement struct {
	// required counts the checks judged, by name.
	required int
	// stalled names each check no merge group gets a result for, with what speaks against it and the way out.
	stalled []string
	// missing are the workflows of the default branch that name a stalled check and lack the merge_group trigger.
	missing []MergeQueueFinding
	// unread says what is not proven, one entry per check or cause. No entry is a reason against a queue.
	unread []string
}

// judgeQueue judges every check the branch of live requires, from any ruleset and the classic protection object, and,
// unless target is LiveOnly, every one target writes. Each is proven reported by a merge group, proven missing, or
// unknown (merge_group_plain.go); a requirement from another GitHub App than the one jobs report as is missing. Under
// a declared queue the checks the policy lists in status_contexts count as reported: there the operator answers for
// them, but not for one that a workflow of this repository names and never runs for a merge group. A queue that is declared or active is judged on the checkout; one that would be turned on, on the default
// branch of the forge remote.
func judgeQueue(ctx context.Context, repoPath string, target QueueTarget, live *LiveBranchProtection) (queueJudgement, error) {
	tree := target.Policy.MergeQueue || live.HasActiveRule(MergeQueueRule)
	required, err := live.requiredWith(target, tree)
	if err != nil {
		return queueJudgement{}, err
	}
	proof, err := readMergeGroupProof(ctx, repoPath, live.Branch, tree, target.Forge)
	if err != nil {
		return queueJudgement{}, fmt.Errorf("read the checks a merge group reports: %w", err)
	}
	if proof.app, err = config.StatusChecksAppIntegrationID(actionsAppSlug); err != nil {
		return queueJudgement{}, err
	}
	if target.Policy.MergeQueue {
		proof.vouched = target.Policy.StatusContexts
	}
	judged := proof.judgeAll(required, target, live.Branch)
	judged.unread = append(judged.unread, live.requiredWorkflows()...)
	if live.LegacyUnread {
		judged.unread = append(judged.unread, "GitHub does not show the classic branch protection to this token, so the checks it requires are not known")
	}
	return judged, nil
}

// requiredWorkflows names each ruleset that requires whole workflows to pass (a rule of type workflows). Whether those
// run for a merge group is not read, so it is not known.
func (l *LiveBranchProtection) requiredWorkflows() []string {
	var unread []string
	for i := 0; i < len(l.Rules) && i < maxBranchRules; i++ {
		if l.Rules[i].Type == "workflows" {
			unread = appendMissing(unread, []string{l.RulesetLabel(l.Rules[i]) + " requires workflows to pass, and whether they run for a merge group is not read"})
		}
	}
	return unread
}

// judgeAll judges each required check, each name counted once.
func (p mergeGroupProof) judgeAll(required []StatusCheckRef, target QueueTarget, branch string) queueJudgement {
	var judged queueJudgement
	var names []string
	for _, check := range required {
		names = appendMissing(names, []string{check.Context})
		switch state, word, without := p.judge(check); state {
		case checkStalled:
			judged.stalled = appendMissing(judged.stalled, []string{p.stalledDetail(check, target, branch, without)})
			judged.addMissing(check.Context, without)
		case checkHidden:
			judged.unread = appendMissing(judged.unread, []string{unknownDetail(check.Context, word, branch)})
		}
	}
	judged.required = len(names)
	return judged
}

// addMissing records check under each workflow of without.
func (j *queueJudgement) addMissing(check string, without []string) {
	for i := 0; i < len(without) && i < maxWorkflowFiles; i++ {
		at := slices.IndexFunc(j.missing, func(finding MergeQueueFinding) bool { return finding.Workflow == without[i] })
		if at < 0 {
			at = len(j.missing)
			j.missing = append(j.missing, MergeQueueFinding{Workflow: without[i]})
		}
		j.missing[at].Contexts = appendMissing(j.missing[at].Contexts, []string{check})
	}
}

// The ways out a line names. TestMergeQueueWayOuts follows each once.
const (
	// DeclareMergeQueue turns a queue on by declaration.
	DeclareMergeQueue = "declare `overrides.branch_protection.merge_queue: true`, delete .github/rulesets/main.json and run " +
		"'praetorctl sync --remote', which renders it again"
	// vouchForCheck answers for a check the files do not prove.
	vouchForCheck = "declare `overrides.branch_protection.merge_queue: true`, list it in `status_contexts`, delete " +
		".github/rulesets/main.json and run 'praetorctl sync --remote', which renders it again"
)

// unknownDetail names a check nothing proves either way, with its word and the way out.
func unknownDetail(check, word, branch string) string {
	out := "where a merge group reports it, " + vouchForCheck
	switch word {
	case wordUnfetched:
		out = fmt.Sprintf("run 'git fetch origin %s', since the proof reads %s", branch, defaultBranchRef(branch))
	case wordStale:
		out = fmt.Sprintf("run 'git fetch origin %s' first, since %s is not the commit GitHub reports for %s", branch, defaultBranchRef(branch), branch)
	case wordHead:
		out = fmt.Sprintf("use a token that can read %s, since GitHub did not report its head commit", branch)
	case wordUnread:
		out = "GitHub does not list the state of its workflow; push the workflow, or use a token that can read Actions"
	case wordDisabled:
		out = "enable its workflow on GitHub"
	}
	return fmt.Sprintf("%s is unknown (%s); %s", check, word, out)
}

// stalledDetail names a check no merge group gets a result for, with what speaks against it and the way out.
func (p mergeGroupProof) stalledDetail(check StatusCheckRef, target QueueTarget, branch string, without []string) string {
	takeOff := fmt.Sprintf("take it off %s on GitHub, or, where a merge group does report it, %s", branch, vouchForCheck)
	if _, own := target.Policy.StatusContextApps[check.Context]; !own && target.Policy.StatusChecksApp != "" {
		app := "the App that reports it"
		if check.IntegrationID != 0 && check.IntegrationID != p.app {
			app = strconv.Itoa(check.IntegrationID)
		}
		takeOff += fmt.Sprintf("; name %s for it in `overrides.branch_protection.status_context_apps` as well, since status_checks_app pins every other listed check to GitHub Actions", app)
	}
	switch {
	case check.IntegrationID != 0 && check.IntegrationID != p.app:
		return fmt.Sprintf("%s (required from the GitHub App %d, and jobs report as %d; %s)", check.Context, check.IntegrationID, p.app, takeOff)
	case len(without) > 0:
		return fmt.Sprintf("%s (no %s trigger in %s %s; add `%s:` there and merge that into %s)", check.Context,
			mergeGroupEvent, strings.Join(without, ", "), p.where, mergeGroupEvent, branch)
	case slices.Contains(target.Contexts, check.Context) && !slices.Contains(target.Policy.StatusContexts, check.Context):
		return fmt.Sprintf("%s (no workflow %s names it; merge its workflow into %s and fetch it)", check.Context, p.where, branch)
	}
	return fmt.Sprintf("%s (no workflow %s names it; %s)", check.Context, p.where, takeOff)
}

// reason names the stalled checks, "" without any.
func (j queueJudgement) reason() string {
	if len(j.stalled) == 0 {
		return ""
	}
	return "no merge group gets a result for the required check " + strings.Join(j.stalled, "; ")
}

// stall says why branch must not stand behind a merge queue as it is, "" when it may.
func (j queueJudgement) stall() string {
	if len(j.stalled) == 0 {
		return ""
	}
	return j.reason() + ". Every group would wait for it until the queue's check timeout, and praetor never removes a check GitHub requires"
}

// written are the checks a sync would add and rename. A judgement of the live ones alone adds none; judged on the
// checkout it still renames, since the checkout holds a renamed check under its new name alone.
func (t QueueTarget) written(tree bool) (contexts []string, renames []StatusContextRename) {
	switch {
	case !t.LiveOnly:
		return t.Contexts, t.Renames
	case tree:
		return nil, t.Renames
	}
	return nil, nil
}

// requiredWith lists the status checks the branch requires once target is written, each once per app it is required
// from: those GitHub requires, a renamed one under its new name, and those of target. The write that declares CodeQL
// default setup under a queue drops its checks (IsDefaultSetupContext) from praetor's own ruleset, so they do not count
// then; one that another ruleset or the classic protection object requires stays required.
func (l *LiveBranchProtection) requiredWith(target QueueTarget, tree bool) ([]StatusCheckRef, error) {
	enforced, err := collectEnforcement(l)
	if err != nil {
		return nil, fmt.Errorf("read the required checks of %s: %w", l.Branch, err)
	}
	pins, err := target.Policy.StatusCheckPins()
	if err != nil {
		return nil, err
	}
	refs, own := slices.Clone(enforced.refs), l.RulesetLabel(LiveBranchRule{RulesetID: l.managedID})
	written, renames := target.written(tree)
	for _, name := range written {
		refs = append(refs, requiredRef{StatusCheckRef{Context: name, IntegrationID: pins.IntegrationID(name)}, own})
	}
	dropped := target.Policy.MergeQueue && target.Policy.CodeQLDefaultSetup
	var required []StatusCheckRef
	for _, source := range refs {
		ref := source.StatusCheckRef
		if dropped && source.by == own && IsDefaultSetupContext(ref.Context) {
			continue
		}
		ref.Context = renamedContext(ref.Context, renames)
		if !slices.Contains(required, ref) {
			required = append(required, ref)
		}
	}
	return required, nil
}

// renamedContext is the name context has once renames are written.
func renamedContext(context string, renames []StatusContextRename) string {
	for _, rename := range renames {
		if context == rename.Old {
			context = rename.New
		}
	}
	return context
}

// checkState is how one required check stands towards a merge group.
type checkState int

const (
	// checkReported is a check a group is proven to get a result for.
	checkReported checkState = iota
	// checkStalled is a check it is proven to get none for.
	checkStalled
	// checkHidden is a check nothing proves either way.
	checkHidden
)
