// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

const (
	// workflowTriggerGate names the HISS-18 workflow trigger check on every line it prints.
	workflowTriggerGate = "Workflow triggers (HISS-18)"
	// workflowTriggerGuide is the document that says how a workflow meets the check.
	workflowTriggerGuide = "docs/guides/workflow-triggers.md"
	// workflowTriggerTimeout bounds one read of the workflows (HISS-02).
	workflowTriggerTimeout = 30 * time.Second
	pushEvent              = "push"
	// pushEveryRef is the problem of a push trigger that names no branch or tag filter.
	pushEveryRef = "runs on every branch and tag: it names no branches or tags filter"
	// notReadyProblem is the problem of a pull_request trigger whose jobs stop on a draft while
	// marking the draft ready starts no run.
	notReadyProblem = "stops a draft in its jobs but does not run on " + ghworkflow.HostedGateReadyType +
		", so marking the draft ready starts no run and the draft's failed check stands until the next push"
	// maxExternalCallees bounds the distinct external reusable workflows resolved (HISS-02).
	maxExternalCallees = 32
)

// WorkflowTriggerOptions is what AuditWorkflowTriggers reads: the repository root, the
// manifest's exceptions list (the check reads the entries of config.ExceptionRuleWorkflowTriggers)
// and the day those entries' expiry is judged against.
// Callees reads external reusable workflows pinned by full commit SHA; CalleesNotRead records
// why external workflows are not read when Callees is nil (order engine-hiss18-cross-repo-reusable-20261027).
type WorkflowTriggerOptions struct {
	Root           string
	Exceptions     []config.Exception
	Today          time.Time
	Callees        ReusableWorkflowReader
	CalleesNotRead string
}

// unreadExternalCall records one job calling an external reusable workflow pinned by SHA
// that was not read, or could not be read, from the forge (order engine-hiss18-cross-repo-reusable-20261027).
type unreadExternalCall struct {
	Workflow string
	Line     int
	Job      string
	Action   string
	SHA      string
	Reason   string
}

// workflowTriggerFinding is one trigger or job of a workflow that starts a run the check counts
// as wasted: Workflow is the repository-relative slash path, Line the document line of the
// trigger or the job, Trigger the event, Job the job ID ("" for the trigger itself) and Problem
// what starts the run.
type workflowTriggerFinding struct {
	Workflow string
	Line     int
	Trigger  string
	Job      string
	Problem  string
	Note     bool
}

// String names the file, the line and the trigger or job, then the problem.
func (f workflowTriggerFinding) String() string {
	subject := f.Trigger
	if f.Job != "" {
		subject += " job " + f.Job
	}
	return fmt.Sprintf("%s:%d: %s %s", auditJobID(f.Workflow), f.Line, subject, f.Problem)
}

// AuditWorkflowTriggers is the HISS-18 workflow trigger check the CLI and MCP audits share
// (#817). It reads every workflow under .github/workflows and reports, naming the file, the line
// and the trigger:
//
//   - a required check whose workflow lets another event displace a pending or running check in the same group;
//   - a push trigger that runs on every branch: no branches or tags filter, only a
//     branches-ignore filter, or a branches pattern of asterisks alone;
//   - a job a pull_request run starts that runs its work on a draft pull request: its first step
//     is not the hosted gate's draft step (ghworkflow.DraftStepFault), and it calls no reusable
//     workflow of this repository whose jobs each begin with that step and need no job held back
//     on a draft;
//   - a job that needs a job held back on a draft, whatever its condition: GitHub skips it there
//     unless the condition runs it after a failed need, which the check does not read, and
//     reports the skip as successful, which a required check accepts. The check decides each job
//     once, after every job it needs (jobDraftDecisions), so the names of the jobs never change
//     a verdict, and jobs whose needs form or follow a cycle are reported undecided;
//   - a job that skips a draft with a job-level condition, or stops a draft and continues on
//     error: GitHub reports either as successful, which a required check accepts, so the hosted
//     gate shape fails a draft in a step instead (ghworkflow.HostedGateDraftStep). The one
//     accepted job condition is the opt-in ghworkflow.HostedGateSkipCondition (#857), and only
//     while a proven aggregate of the same workflow fails on the skip it leaves (DraftSkipFault);
//   - a pull_request trigger whose jobs stop on a draft but that does not run on
//     ready_for_review, so the failed draft check stands until the next push.
//
// A live exceptions entry with rule HISS-18 naming a workflow prints its findings with the
// entry's reason and expiry instead; an expired entry reports them as if it were missing, and an
// entry naming a workflow without findings is stale.
//
// Findings are reported, not enforced: HISS-18's failure action is a CI optimization gate
// (internal/hisscatalog), the one HISS rule whose failure rejects nothing, so the check warns
// and passes. An invalid exceptions entry or a workflow the check cannot read fails, because a
// check that did not run is not a pass. A repository without workflows is skipped, saying so.
func AuditWorkflowTriggers(ctx context.Context, opts WorkflowTriggerOptions) (string, error) {
	if ctx == nil {
		return "", errors.New("[FAIL] " + workflowTriggerGate + ": the check requires a context")
	}
	entries := config.ExceptionsFor(opts.Exceptions, config.ExceptionRuleWorkflowTriggers)
	if err := config.ValidateExceptions(entries, opts.Today); err != nil {
		return "", fmt.Errorf("[FAIL] %s: %w", workflowTriggerGate, err)
	}
	read, findings, unread, err := workflowTriggerFindings(ctx, opts)
	if err != nil {
		return "", fmt.Errorf("[FAIL] %s: cannot read the workflows: %w", workflowTriggerGate, err)
	}
	return judgeWorkflowTriggers(read, findings, entries, opts.Today, unread), nil
}

// triggerWorkflow is one parsed workflow with its repository-relative path and the document line
// of each job ID.
type triggerWorkflow struct {
	path     string
	spec     workflowSpec
	jobLines map[string]int
}

// workflowTriggerFindings reads the workflows of the repository at repoPath and returns how many
// it read, every finding, and unread external calls (order engine-hiss18-cross-repo-reusable-20261027).
func workflowTriggerFindings(ctx context.Context, opts WorkflowTriggerOptions) (int, []workflowTriggerFinding, []unreadExternalCall, error) {
	ctx, cancel := context.WithTimeout(ctx, workflowTriggerTimeout)
	defer cancel()
	files, err := readWorkflowFiles(ctx, opts.Root)
	if err != nil {
		return 0, nil, nil, err
	}
	workflows := make([]triggerWorkflow, 0, len(files))
	for i := 0; i < len(files) && i < maxWorkflowFiles; i++ {
		workflow, err := parseTriggerWorkflow(files[i])
		if err != nil {
			return 0, nil, nil, err
		}
		workflows = append(workflows, workflow)
	}
	callees := make(map[string]*workflowSpec, len(workflows))
	for i := 0; i < len(workflows) && i < maxWorkflowFiles; i++ {
		callees[strings.TrimPrefix(workflows[i].path, plannedWorkflowDir)] = &workflows[i].spec
	}
	unread := resolveExternalCallees(ctx, workflows, callees, opts)
	called := auditCalledWorkflows(ctx, files)
	var findings []workflowTriggerFinding
	for i := 0; i < len(workflows) && i < maxWorkflowFiles; i++ {
		collision := workflows[i].concurrencyFinding(files[i], called, opts.Root)
		findings = append(findings, workflows[i].findings(callees, collision)...)
	}
	return len(workflows), findings, unread, nil
}

// isPinnedCall reports whether uses names an external action pinned by full commit SHA.
// Order: engine-hiss18-cross-repo-reusable-20261027.
func isPinnedCall(uses string) bool {
	pin, ok := util.ParseSHAPin(strings.TrimSpace(uses))
	return ok && IsFullCommitSHA(pin.SHA)
}

// collectExternalUses collects the distinct non-local uses values of the jobs of every workflow
// with a pull_request trigger, in workflow and job name order. A workflow without one is not
// judged on a draft, so the check reads none of its callees (order
// engine-hiss18-cross-repo-reusable-20261027).
func collectExternalUses(workflows []triggerWorkflow) []string {
	var distinct []string
	seen := make(map[string]bool)
	for i := 0; i < len(workflows) && i < maxWorkflowFiles; i++ {
		if _, declared := declaredTrigger(&workflows[i].spec.On, pullRequestEvent); !declared {
			continue
		}
		ids := sortedJobIDs(workflows[i].spec.Jobs)
		for j := 0; j < len(ids) && j < maxJobsPerFile; j++ {
			rawUses := strings.TrimSpace(workflows[i].spec.Jobs[ids[j]].Uses)
			if rawUses != "" && !strings.HasPrefix(rawUses, "./") && !seen[rawUses] {
				seen[rawUses] = true
				distinct = append(distinct, rawUses)
			}
		}
	}
	return distinct
}

// resolveExternalCallees resolves distinct external reusable workflows and returns unread call records.
// Order: engine-hiss18-cross-repo-reusable-20261027.
func resolveExternalCallees(ctx context.Context, workflows []triggerWorkflow, callees map[string]*workflowSpec, opts WorkflowTriggerOptions) []unreadExternalCall {
	distinct := collectExternalUses(workflows)
	unreadReasons := make(map[string]string)
	resolvedCount := 0
	for i := 0; i < len(distinct) && i < maxWorkflowFiles*maxJobsPerFile; i++ {
		uses := distinct[i]
		pin, ok := util.ParseSHAPin(uses)
		if !ok || !IsFullCommitSHA(pin.SHA) {
			continue
		}
		if resolvedCount >= maxExternalCallees {
			callees[uses] = nil
			unreadReasons[uses] = fmt.Sprintf("the workflows call more than %d distinct reusable workflows of other "+
				"repositories, and the check reads the first %d", maxExternalCallees, maxExternalCallees)
			continue
		}
		resolvedCount++
		spec, reason := triggerCallee(ctx, pin, opts)
		if spec != nil {
			callees[uses] = spec
		} else {
			callees[uses] = nil
			unreadReasons[uses] = reason
		}
	}
	return recordUnreadCalls(workflows, unreadReasons)
}

// triggerCallee shares the ruleset audit's verified non-engine calls. The engine mirrors
// omit steps, so the draft check still needs the full document at an engine pin. A commit
// that audit refuses, such as one outside the default branch, is read like any other
// external call when the check has a reader: it only warns, and takes no required check
// from the file.
func triggerCallee(ctx context.Context, pin util.PinnedAction, opts WorkflowTriggerOptions) (*workflowSpec, string) {
	if entry, known := knownPinnedExternalWorkflows[pin.Action]; known && pin.SHA != entry.sha {
		if audit, ok := ctx.Value(workflowAuditKey{}).(*workflowAudit); ok {
			if spec, reason := audit.resolve(ctx, pin); spec != nil || opts.Callees == nil {
				return spec, reason
			}
		}
	}
	return fetchExternalCallee(ctx, pin, opts)
}

// externalCoordinates validates the owner, repository and workflow path before forge reads.
func externalCoordinates(pin util.PinnedAction) (owner, repo, path string, err error) {
	parts := strings.Split(pin.Action, "/")
	if len(parts) < 3 {
		return "", "", "", fmt.Errorf("action %q has fewer than 3 path segments", pin.Action)
	}
	owner, repo = parts[0], parts[1]
	path = strings.Join(parts[2:], "/")
	if !strings.HasPrefix(path, plannedWorkflowDir) {
		return "", "", "", fmt.Errorf("reusable workflow path %q outside %s", path, plannedWorkflowDir)
	}
	if err := util.ValidateGitHubRepositoryIdentity(owner, repo); err != nil {
		return "", "", "", err
	}
	return owner, repo, path, nil
}

// fetchExternalCallee fetches and parses one external reusable workflow document.
// Order: engine-hiss18-cross-repo-reusable-20261027.
func fetchExternalCallee(ctx context.Context, pin util.PinnedAction, opts WorkflowTriggerOptions) (*workflowSpec, string) {
	if opts.Callees == nil {
		reason := opts.CalleesNotRead
		if reason == "" {
			reason = "no reusable workflow reader configured"
		}
		return nil, reason
	}
	owner, repo, path, err := externalCoordinates(pin)
	if err != nil {
		return nil, err.Error()
	}
	data, err := opts.Callees.ReusableWorkflowAt(ctx, owner, repo, path, pin.SHA)
	if err != nil {
		return nil, err.Error()
	}
	return parseExternalCallee(data, pin)
}

// parseExternalCallee validates the same document shape for trigger and ruleset audits.
func parseExternalCallee(data []byte, pin util.PinnedAction) (*workflowSpec, string) {
	spec, err := ghworkflow.Parse(data)
	if err != nil {
		return nil, fmt.Sprintf("parse reusable workflow: %v", err)
	}
	if reason := invalidCallee(&spec); reason != "" {
		return nil, fmt.Sprintf("callee %s@%s %s", pin.Action, pin.SHA, reason)
	}
	return &spec, ""
}

// invalidCallee rejects documents that cannot describe the jobs of a reusable workflow.
func invalidCallee(spec *workflowSpec) string {
	if _, reusable := eventTrigger(&spec.On, workflowCallEvent); !reusable {
		return "declares no " + workflowCallEvent + " trigger"
	}
	if len(spec.Jobs) == 0 {
		return "declares no jobs; add a job to the called workflow"
	}
	return ""
}

// recordUnreadCalls maps unread external uses reasons to the job call sites that declare them.
// Order: engine-hiss18-cross-repo-reusable-20261027.
func recordUnreadCalls(workflows []triggerWorkflow, unreadReasons map[string]string) []unreadExternalCall {
	if len(unreadReasons) == 0 {
		return nil
	}
	var unread []unreadExternalCall
	for i := 0; i < len(workflows) && i < maxWorkflowFiles; i++ {
		w := &workflows[i]
		ids := sortedJobIDs(w.spec.Jobs)
		for j := 0; j < len(ids) && j < maxJobsPerFile; j++ {
			jobID := ids[j]
			uses := strings.TrimSpace(w.spec.Jobs[jobID].Uses)
			reason, failed := unreadReasons[uses]
			if !failed {
				continue
			}
			pin, _ := util.ParseSHAPin(uses)
			unread = append(unread, unreadExternalCall{
				Workflow: w.path,
				Line:     w.jobLines[jobID],
				Job:      jobID,
				Action:   pin.Action,
				SHA:      pin.SHA,
				Reason:   reason,
			})
		}
	}
	return unread
}

// parseTriggerWorkflow decodes one workflow document and records the line of each job ID.
func parseTriggerWorkflow(file workflowFile) (triggerWorkflow, error) {
	spec, err := ghworkflow.Parse(file.Data)
	if err != nil {
		return triggerWorkflow{}, fmt.Errorf("workflow %s: %w", file.Name, err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(file.Data, &document); err != nil {
		return triggerWorkflow{}, fmt.Errorf("workflow %s: parse: %w", file.Name, err)
	}
	return triggerWorkflow{path: plannedWorkflowDir + file.Name, spec: spec, jobLines: jobKeyLines(&document)}, nil
}

// jobKeyLines maps each job ID of a workflow document to the line it stands on.
func jobKeyLines(document *yaml.Node) map[string]int {
	lines := make(map[string]int)
	if document.Kind != yaml.DocumentNode || len(document.Content) == 0 {
		return lines
	}
	jobs := util.YAMLMappingValue(document.Content[0], "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return lines
	}
	for i := 0; i+1 < len(jobs.Content) && i < 2*maxJobsPerFile; i += 2 {
		lines[jobs.Content[i].Value] = jobs.Content[i].Line
	}
	return lines
}

// findings lists what the push and pull_request triggers of w start that the check counts as
// wasted, in line order. callees holds every workflow of the repository by file name.
func (w *triggerWorkflow) findings(callees map[string]*workflowSpec, collision *workflowTriggerFinding) []workflowTriggerFinding {
	var findings []workflowTriggerFinding
	if collision != nil {
		findings = append(findings, *collision)
	}
	if push, declared := declaredTrigger(&w.spec.On, pushEvent); declared {
		if problem := pushProblem(push.value); problem != "" {
			findings = append(findings, workflowTriggerFinding{Workflow: w.path, Line: push.line, Trigger: pushEvent, Problem: problem})
		}
	}
	if pullRequest, declared := declaredTrigger(&w.spec.On, pullRequestEvent); declared {
		findings = append(findings, w.pullRequestFindings(pullRequest, callees)...)
	}
	findings = append(findings, fullTreeFindings(w)...)
	slices.SortStableFunc(findings, func(a, b workflowTriggerFinding) int { return cmp.Compare(a.Line, b.Line) })
	return findings
}

// pushProblem says why a push trigger's value runs on every branch, or returns "". A trigger
// with no mapping value, or a mapping without branches, branches-ignore, tags or tags-ignore,
// runs on every branch and tag; one with branches-ignore alone runs on every branch it does not
// name; and a branches pattern of asterisks alone matches every branch name (everyBranchProblem).
// A tags filter without a branches filter runs on no branch push.
func pushProblem(value *yaml.Node) string {
	if value == nil || value.Kind != yaml.MappingNode {
		return pushEveryRef
	}
	if branches := util.YAMLMappingValue(value, "branches"); branches != nil {
		if pattern, every := everyBranchPattern(ghworkflow.StringList(branches)); every {
			return everyBranchProblem(pattern)
		}
		return ""
	}
	if util.YAMLMappingValue(value, "branches-ignore") != nil {
		return "runs on every branch its branches-ignore filter does not name; name the branches it runs on in a branches filter instead"
	}
	if util.YAMLMappingValue(value, "tags") != nil || util.YAMLMappingValue(value, "tags-ignore") != nil {
		return ""
	}
	return pushEveryRef
}

// everyBranchProblem says what a branches pattern of asterisks alone runs on. In GitHub's filter
// patterns ** matches any character and * any but a slash, so * alone skips feature/x.
func everyBranchProblem(pattern string) string {
	if strings.Contains(pattern, "**") {
		return fmt.Sprintf("runs on every branch: its branches filter %q matches every branch name", pattern)
	}
	return fmt.Sprintf("runs on every branch without a slash in its name: its branches filter %q matches every "+
		"branch name without a slash", pattern)
}

// everyBranchPattern returns the first of patterns made of asterisks alone, which matches every
// branch name or every one without a slash, and whether there is one.
func everyBranchPattern(patterns []string) (string, bool) {
	for i := 0; i < len(patterns) && i < ghworkflow.MaxStepsPerJob; i++ {
		if patterns[i] != "" && strings.Trim(patterns[i], "*") == "" {
			return patterns[i], true
		}
	}
	return "", false
}

// pullRequestFindings lists every job a pull_request run of w starts that runs its work on a
// draft or passes a draft without running it (draftProblem), the jobs whose needs cannot be
// ordered (cycleFinding), and the trigger itself when a job stops on a draft but the trigger does
// not run on ready_for_review.
func (w *triggerWorkflow) pullRequestFindings(trigger workflowTrigger, callees map[string]*workflowSpec) []workflowTriggerFinding {
	decided, cycle := w.draftDecisions(callees)
	ids := sortedJobIDs(w.spec.Jobs)
	var findings []workflowTriggerFinding
	stops := false
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		decision, known := decided[ids[i]]
		if !known {
			continue
		}
		job := w.spec.Jobs[ids[i]]
		stops = stops || decision.handling == draftStops
		if problem := draftProblem(decision, &job); problem != "" {
			findings = append(findings, workflowTriggerFinding{
				Workflow: w.path, Line: w.jobLines[ids[i]], Trigger: pullRequestEvent, Job: ids[i], Problem: problem})
		}
	}
	if len(cycle) > 0 {
		findings = append(findings, w.cycleFinding(cycle))
	}
	types := ghworkflow.StringList(util.YAMLMappingValue(trigger.value, "types"))
	if stops && !slices.Contains(types, ghworkflow.HostedGateReadyType) {
		findings = append(findings, workflowTriggerFinding{Workflow: w.path, Line: trigger.line, Trigger: pullRequestEvent, Problem: notReadyProblem})
	}
	return findings
}

// cycleFinding reports the jobs of w the needs order leaves out (jobDraftDecisions): each is on a
// needs cycle or needs a job that is, so no order runs them and the check decides none of them.
// The finding stands on the line of the first of them in the file.
func (w *triggerWorkflow) cycleFinding(cycle []string) workflowTriggerFinding {
	line := 0
	for i := 0; i < len(cycle) && i < maxJobsPerFile; i++ {
		if at := w.jobLines[cycle[i]]; line == 0 || at < line {
			line = at
		}
	}
	return workflowTriggerFinding{Workflow: w.path, Line: line, Trigger: pullRequestEvent, Problem: fmt.Sprintf(
		"jobs %s form or follow a needs cycle, so no order runs them and the check judges none of them on a draft; "+
			"break the cycle", strings.Join(cycle, ", "))}
}

// draftHandling is what a job of a pull_request workflow does on a draft pull request.
type draftHandling int

const (
	// draftUnreached: the job's condition keeps a pull_request run from starting it, or it has no
	// condition and needs such a job, which skips it on every pull request (decideJob).
	draftUnreached draftHandling = iota
	// draftStops: the job fails a draft before its work, in its own first step or in the reusable
	// workflow of this repository it calls (calleeWork).
	draftStops
	// draftNeedSkip: the job needs a job held back on a draft (heldOnDraft), so GitHub skips it on
	// a draft and reports the skip as successful unless its condition runs it after a failed
	// need, which the check does not read (decideJob), whatever its own first step is.
	draftNeedSkip
	// draftConditionSkip: the job's condition reads the draft flag.
	draftConditionSkip
	// draftAdvisoryStop: the job fails a draft in its first step but continues on error.
	draftAdvisoryStop
	// draftRuns: the job runs its work on a draft.
	draftRuns
	// draftCallsIdle: the job calls a reusable workflow of this repository none of whose jobs a
	// pull_request run starts, so nothing runs on a draft. The check does not read how GitHub
	// reports such a calling job, so it holds back no job that needs it.
	draftCallsIdle
	// draftProvenSkip: the job is a gate job that skips a draft with the opt-in job condition,
	// the aggregate that fails on that skip, or a dependent covered by that aggregate
	// (provenDraftSkips). It is a work marker only (decideJob decides draftStops from it):
	// the aggregate keeps the required check failing on
	// the draft, so the skipped gate job does not let it pass.
	draftProvenSkip
	// draftExternalUnread: the job calls an external reusable workflow pinned by full commit SHA
	// that was not read, or could not be read, from the forge (order engine-hiss18-cross-repo-reusable-20261027).
	draftExternalUnread
)

// jobDecision is what one job does on a draft (handling) and, for a job its needs decide, the need
// that does (need), which the job's finding names.
type jobDecision struct {
	handling draftHandling
	need     string
}

// heldOnDraft reports whether a job with handling h fails or is skipped on a draft pull request
// alone and so holds back every job that needs it there: GitHub skips a job whose need failed or
// was skipped. A job a pull_request run never starts holds its dependents back on every pull
// request instead (needDecision).
func heldOnDraft(h draftHandling) bool {
	return h == draftStops || h == draftNeedSkip || h == draftConditionSkip
}

// draftDecisions decides each job of w (jobDraftDecisions) and returns the jobs it cannot order.
// callees holds every workflow of the repository by file name, for a job that calls one
// (workOnDraft).
func (w *triggerWorkflow) draftDecisions(callees map[string]*workflowSpec) (map[string]jobDecision, []string) {
	spec := codeCheckJobs(&w.spec)
	ids := sortedJobIDs(spec.Jobs)
	work := make(map[string]draftHandling, len(ids))
	proven := provenDraftSkips(spec)
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		job := spec.Jobs[ids[i]]
		work[ids[i]] = workOnDraft(&job, callees)
		if proven[ids[i]] {
			work[ids[i]] = draftProvenSkip
		}
	}
	return jobDraftDecisions(spec.Jobs, ids, work)
}

// jobDraftDecisions decides each of jobs, whose IDs ids lists in name order, once: in needs order
// (util.DependencyOrder, Kahn's algorithm, bounded by the job count), so every job is decided after
// each job it needs, from its own handling and theirs (decideJob). work says what each job's own
// steps or callee do on a draft (workOnDraft). Since a job reads only decisions already made, the
// names of the jobs cannot change a decision. cycle lists, in name order, the jobs the order cannot
// hold, each on a needs cycle or behind one; they stay undecided.
func jobDraftDecisions(jobs map[string]workflowJob, ids []string, work map[string]draftHandling) (map[string]jobDecision, []string) {
	order, cycle := util.DependencyOrder(ids, func(id string) []string {
		job := jobs[id]
		return job.NeedIDs()
	})
	decided := make(map[string]jobDecision, len(order))
	for i := 0; i < len(order) && i < maxJobsPerFile; i++ {
		job := jobs[order[i]]
		decided[order[i]] = decideJob(&job, work[order[i]], decided)
	}
	return decided, cycle
}

// ownDraftHandling decides what job does on a draft from the job alone; work says what its own
// steps or the reusable workflow it calls do there (workOnDraft).
func ownDraftHandling(job *workflowJob, work draftHandling) draftHandling {
	switch {
	case len(reachingEvents(job.If, []string{pullRequestEvent})) == 0:
		return draftUnreached
	case strings.Contains(job.If, ghworkflow.PullRequestDraftField):
		return draftConditionSkip
	case work != draftStops:
		return work
	case advisoryJob(job.ContinueOnError):
		return draftAdvisoryStop
	}
	return draftStops
}

// decideJob decides what job does on a draft from its own handling (ownDraftHandling) and the
// decisions of its needs, each made before it (jobDraftDecisions). A job its condition keeps from
// a pull_request run, skips on a draft, or that calls a reusable workflow starting no job there
// keeps its own handling. Every other job is judged with its needs (needDecision), whatever its
// condition and its own first step: GitHub skips a job whose need failed or was skipped unless
// its condition runs it after one, and a condition can mention a status function without doing
// so (`!failure() && !cancelled()`, `always() && needs.plan.result == 'success'`), so the check
// protects by default and reads none.
//
// Two exceptions bypass the conservative need judgement:
//  1. The proven opt-in draft skip, its always() aggregate and covered dependents, which the
//     caller settles first (draftProvenSkip, docs/guides/workflow-triggers.md).
//  2. A job that begins with the draft step and has !cancelled() in its condition: the cancel
//     guard keeps it running after a held need, and the draft step catches the draft (the
//     gate-job pattern, order fleet-ci-tier-after-bot-review-20261101).
//
// Any other such workflow is declared in the exceptions list (Limits).
func decideJob(job *workflowJob, work draftHandling, decided map[string]jobDecision) jobDecision {
	if work == draftProvenSkip {
		return jobDecision{handling: draftStops}
	}
	own := ownDraftHandling(job, work)
	if own == draftUnreached || own == draftConditionSkip || own == draftCallsIdle {
		return jobDecision{handling: own}
	}
	if byNeed, held := needDecision(job.NeedIDs(), decided, strings.TrimSpace(job.If) == ""); held {
		if byNeed.handling == draftNeedSkip && own == draftStops && hasLeadingCancelGuard(job.If) {
			return jobDecision{handling: draftStops}
		}
		return byNeed
	}
	return jobDecision{handling: own}
}

// needDecision says how the decided needs of a job hold it back, naming the need that does. A job
// without a condition of its own (plain) that needs a job a pull_request run never starts is
// skipped on every pull request, not only on a draft: draftUnreached, which the required-checks
// audit owns. A job that needs a job held back on a draft (heldOnDraft) is draftNeedSkip, naming
// the first such need. A job with a condition behind a need that never starts is judged alone,
// since a condition such as always() runs it after the skipped need. A need naming no job of the
// workflow is not decided and holds nothing back. held is false when no need holds the job back.
func needDecision(needs []string, decided map[string]jobDecision, plain bool) (jobDecision, bool) {
	skip, held := jobDecision{}, false
	for j := 0; j < len(needs) && j < maxJobsPerFile; j++ {
		need, known := decided[needs[j]]
		switch {
		case !known:
			continue
		case need.handling == draftUnreached && plain:
			return jobDecision{handling: draftUnreached, need: needs[j]}, true
		case heldOnDraft(need.handling) && !held:
			skip, held = jobDecision{handling: draftNeedSkip, need: needs[j]}, true
		}
	}
	return skip, held
}

// beginsWithDraftStep reports whether the first step of job is the hosted gate's draft step. A
// job calling a reusable workflow has no steps of its own.
func beginsWithDraftStep(job *workflowJob) bool {
	return len(job.Steps) > 0 && ghworkflow.DraftStepFault(&job.Steps[0]) == nil
}

// stepWork says what the steps of job do on a draft: draftStops when its first step is the draft
// step, draftRuns otherwise.
func stepWork(job *workflowJob) draftHandling {
	if beginsWithDraftStep(job) {
		return draftStops
	}
	return draftRuns
}

// workOnDraft says what job does on a draft before its condition and needs are read: its own
// steps (stepWork), or the reusable workflow of this repository or an external pinned callee
// it calls (calleeWork). Order: engine-hiss18-cross-repo-reusable-20261027.
func workOnDraft(job *workflowJob, callees map[string]*workflowSpec) draftHandling {
	if job.Uses == "" {
		return stepWork(job)
	}
	name, local := strings.CutPrefix(job.Uses, "./"+plannedWorkflowDir)
	if local {
		callee := callees[name]
		if callee == nil {
			return draftRuns
		}
		return calleeWork(callee.Jobs)
	}
	// External callee lookup (order engine-hiss18-cross-repo-reusable-20261027).
	trimmed := strings.TrimSpace(job.Uses)
	if callee, ok := callees[trimmed]; ok {
		if callee != nil {
			return calleeWork(callee.Jobs)
		}
		return draftExternalUnread
	}
	return draftRuns
}

// calleeWork says what a reusable workflow with jobs does on a draft, its jobs judged with their
// needs like a caller's (jobDraftDecisions): draftStops when each stops a draft (draftStops) or
// never starts on a pull request and at least one stops it, draftCallsIdle when none starts on a
// pull request, and draftRuns otherwise. A job that needs a job held back on a draft is skipped
// there and reported as successful, so it does not stop the draft; neither does a job calling a
// further reusable workflow, which is not read (stepWork), nor a set of jobs the needs order
// cannot hold.
func calleeWork(jobs map[string]workflowJob) draftHandling {
	ids := sortedJobIDs(jobs)
	work := make(map[string]draftHandling, len(ids))
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		job := jobs[ids[i]]
		work[ids[i]] = stepWork(&job)
	}
	decided, cycle := jobDraftDecisions(jobs, ids, work)
	if len(cycle) > 0 {
		return draftRuns
	}
	result := draftCallsIdle
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		switch decided[ids[i]].handling {
		case draftStops:
			result = draftStops
		case draftUnreached:
		default:
			return draftRuns
		}
	}
	return result
}

// hasLeadingCancelGuard reports whether condition carries a leading !cancelled() guard after
// stripping the renovate branch skip. A leading !cancelled() keeps a job running after a held or
// skipped need, unlike !failure()&&!cancelled() which prevents running on a failed need.
// A remainder that checks needs.<name>.result == 'success' rejects: that condition does not run
// when the need is skipped, so it is not a pure cancel guard.
func hasLeadingCancelGuard(condition string) bool {
	trimmed := strings.TrimSpace(condition)
	if trimmed == "!cancelled()" {
		return true
	}
	rest, found := strings.CutPrefix(trimmed, renovateBranchSkip+" && ")
	if !found {
		rest = trimmed
	}
	rest = strings.TrimSpace(rest)
	if rest == "!cancelled()" {
		return true
	}
	stripped := withoutLeadingCancelGuard(rest)
	if stripped == rest {
		return false
	}
	if needsResultCheck.MatchString(stripped) {
		return false
	}
	return true
}

var needsResultCheck = regexp.MustCompile(`needs\.[\w-]+\.result\s*[!=]=`)

// reportsSuccessOnDraft reports whether a job with handling h reports success on a draft without
// running its work there: a failed first step forgiven by continue-on-error, a condition skip or a
// skip by a held need.
func reportsSuccessOnDraft(h draftHandling) bool {
	return h == draftAdvisoryStop || h == draftConditionSkip || h == draftNeedSkip
}

// draftProblem says what a job with decision d does wrong on a draft, or returns "" for a job
// that is held back on a draft without passing it or runs nothing there.
func draftProblem(d jobDecision, job *workflowJob) string {
	if advisoryJob(job.ContinueOnError) && reportsSuccessOnDraft(d.handling) {
		// An optional job reports no required check: continue-on-error keeps it out of the required
		// contexts (requiredJob), so its success on a draft lets nothing merge. Stopping or skipping the
		// draft is then the shape that runs no work there (Aegis-OS #351); running it still counts.
		return ""
	}
	switch d.handling {
	case draftNeedSkip:
		return fmt.Sprintf("may be skipped on a draft because it needs %s, which is held back on one: unless the job's "+
			"condition runs it after a failed need, which this check does not read, GitHub skips it and reports the skip "+
			"as successful, which a required check accepts; drop the need and begin the job with the draft step %q, or "+
			"declare a workflow whose aggregate job needs the others in the exceptions list", d.need, ghworkflow.HostedGateDraftStepName)
	case draftConditionSkip:
		return fmt.Sprintf("skips a draft with the job condition %q: GitHub reports a job its condition skipped as "+
			"successful, which a required check accepts; fail the draft in a first step %q instead",
			strings.TrimSpace(job.If), ghworkflow.HostedGateDraftStepName)
	case draftAdvisoryStop:
		return "stops a draft in its first step but continues on error, so the failed draft reports success, " +
			"which a required check accepts"
	case draftRuns:
		if job.Uses != "" {
			if !strings.HasPrefix(job.Uses, "./") && !isPinnedCall(job.Uses) {
				return fmt.Sprintf("runs on a draft pull request: it calls %s, a reusable workflow of another repository "+
					"at a ref that is not a full commit SHA, so the jobs it runs can change without a change here and "+
					"the check reads none of them; pin the call to a full commit SHA", job.Uses)
			}
			return fmt.Sprintf("runs on a draft pull request: it calls %s, whose jobs this repository does not show "+
				"each beginning with the draft step %q and needing no job held back on a draft", job.Uses, ghworkflow.HostedGateDraftStepName)
		}
		return fmt.Sprintf("runs on a draft pull request: its first step is not the draft step %q", ghworkflow.HostedGateDraftStepName)
	}
	return ""
}

// judgeWorkflowTriggers renders the check's lines from the findings of read workflows, unread external calls,
// and the HISS-18 entries: each unread external call, each excepted workflow, each reported finding, each stale
// entry, then the verdict (order engine-hiss18-cross-repo-reusable-20261027).
func judgeWorkflowTriggers(read int, findings []workflowTriggerFinding, entries []config.Exception, today time.Time, unread []unreadExternalCall) string {
	used := make([]bool, len(entries))
	var lines []string
	for i := 0; i < len(unread) && i < maxWorkflowFiles*maxJobsPerFile; i++ {
		lines = append(lines, fmt.Sprintf("[SKIP] %s: %s:%d: job %s calls the reusable workflow %s of another "+
			"repository at the pinned commit %s, which was not read (%s), so what the job does on a draft is not judged.",
			workflowTriggerGate, unread[i].Workflow, unread[i].Line, unread[i].Job, unread[i].Action, unread[i].SHA, unread[i].Reason))
	}
	findings = slices.DeleteFunc(findings, func(f workflowTriggerFinding) bool {
		if f.Note {
			lines = append(lines, "[NOTE] "+workflowTriggerGate+": "+f.String()+".")
		}
		return f.Note
	})
	groups := findingsByWorkflow(findings)
	reported, reportedWorkflows, excepted := 0, 0, 0
	for i := 0; i < len(groups) && i < maxWorkflowFiles; i++ {
		live, expired := config.ExceptionFor(entries, groups[i][0].Workflow, today, used)
		if live != nil {
			lines = append(lines, exceptedWorkflowTriggers(groups[i], *live))
			excepted++
			continue
		}
		lines = append(lines, reportedWorkflowTriggers(groups[i], expired)...)
		reported, reportedWorkflows = reported+len(groups[i]), reportedWorkflows+1
	}
	for i := 0; i < len(entries) && i < config.MaxExceptions; i++ {
		if !used[i] {
			lines = append(lines, fmt.Sprintf("[WARN] %s: the exceptions entry (rule %s, %s) excuses no finding, "+
				"because the workflow it names has none; remove it.", workflowTriggerGate, entries[i].Rule, entries[i].Target()))
		}
	}
	return strings.Join(append(lines, workflowTriggerVerdict(read, reported, reportedWorkflows, excepted, len(unread))), "\n")
}

// findingsByWorkflow groups findings, which arrive workflow by workflow, into one slice per
// workflow in that order.
func findingsByWorkflow(findings []workflowTriggerFinding) [][]workflowTriggerFinding {
	var groups [][]workflowTriggerFinding
	for i := 0; i < len(findings) && i < maxWorkflowFiles*2*maxJobsPerFile; i++ {
		last := len(groups) - 1
		if last >= 0 && groups[last][0].Workflow == findings[i].Workflow {
			groups[last] = append(groups[last], findings[i])
			continue
		}
		groups = append(groups, []workflowTriggerFinding{findings[i]})
	}
	return groups
}

// exceptedWorkflowTriggers is the [PASS] line of a workflow a live entry excepts, with the
// entry's expiry and reason and each finding it keeps from being reported.
func exceptedWorkflowTriggers(group []workflowTriggerFinding, entry config.Exception) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[PASS] %s: %s excepted until %s by the exceptions entry (rule %s, %s): %s",
		workflowTriggerGate, group[0].Workflow, entry.Expires, entry.Rule, entry.Target(), entry.Reason)
	for i := 0; i < len(group) && i < 2*maxJobsPerFile; i++ {
		b.WriteString("\n  - " + group[i].String())
	}
	return b.String()
}

// reportedWorkflowTriggers is one [WARN] line per finding of a workflow no live entry excepts,
// led by a line naming its expired entry when it has one.
func reportedWorkflowTriggers(group []workflowTriggerFinding, expired *config.Exception) []string {
	lines := make([]string, 0, len(group)+1)
	if expired != nil {
		lines = append(lines, fmt.Sprintf("[WARN] %s: the exceptions entry (rule %s, %s) expired on %s, so the findings "+
			"below are reported as if it were not declared; apply the listed repairs, or renew the entry "+
			"with a new reason and expiry.", workflowTriggerGate, expired.Rule, expired.Target(), expired.Expires))
	}
	for i := 0; i < len(group) && i < 2*maxJobsPerFile; i++ {
		lines = append(lines, "[WARN] "+workflowTriggerGate+": "+group[i].String()+".")
	}
	return lines
}

// workflowTriggerVerdict is the check's last line: a skip without workflows, a warning that
// counts the reported findings and names both ways out, or a pass.
// Order: engine-hiss18-cross-repo-reusable-20261027.
func workflowTriggerVerdict(read, reported, reportedWorkflows, excepted, unreadExternal int) string {
	switch {
	case read == 0:
		return fmt.Sprintf("[SKIP] %s: the repository holds no workflow under %s, so no trigger was judged.",
			workflowTriggerGate, ghworkflow.Dir)
	case reported > 0:
		return fmt.Sprintf("[WARN] %s: %d of %d workflows start runs this check counts as wasted (findings: %d); "+
			"reported, not enforced, because HISS-18's failure action is a CI optimization gate. Apply the listed "+
			"repairs (%s), or document an intentional trigger policy in the exceptions list "+
			"of .standards.yaml (rule %s, its path, a reason, and an expiry at most %d days ahead).", workflowTriggerGate,
			reportedWorkflows, read, reported, workflowTriggerGuide, config.ExceptionRuleWorkflowTriggers, config.MaxExceptionDays)
	}
	scope := ""
	if excepted > 0 {
		scope = fmt.Sprintf(" outside the excepted workflows above (%d)", excepted)
	}
	unreadNote := ""
	if unreadExternal > 0 {
		unreadNote = fmt.Sprintf(", outside the calls to reusable workflows of other repositories not read above (%d)", unreadExternal)
	}
	return fmt.Sprintf("[PASS] %s: workflows read: %d; no push trigger runs on every branch and no job a pull request "+
		"starts runs its work on a draft%s%s.", workflowTriggerGate, read, scope, unreadNote)
}
