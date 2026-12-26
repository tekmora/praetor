package forge

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// maxReusableLevels is GitHub's nesting limit for reusable workflows: "You can connect up
	// to ten levels of workflows" (docs.github.com, Reusing workflow configurations, read
	// 2026-10-13), the calling workflow and nine called below it. A call deeper than that is
	// refused, as GitHub refuses to run it.
	maxReusableLevels = 10
	// maxReusableCalls bounds the calls one job's expansion follows, nested ones included:
	// GitHub allows "a maximum of 50 unique reusable workflows from a single workflow file"
	// (same page), and one workflow may be called by several of its jobs (HISS-02).
	maxReusableCalls = 50 * maxJobsPerFile
	// maxReusableContexts bounds the contexts one calling job expands to (HISS-02).
	maxReusableContexts = maxJobsPerFile * maxMatrixLegs
	// reusableContextSeparator joins the calling job's context and the called job's: the forge
	// reports one check per job of the called workflow, named "<caller> / <called job>"
	// (#1212, check runs of plurano/shared-ci pull request 5: "Licence / REUSE lint").
	reusableContextSeparator = " / "
	maxExprTokens            = 64
	maxExprStack             = 32
	// PluranoHoristesPinBranch labels a pinned call of a plurano/horistes workflow: the branch its commit
	// comes from. Renovate looks the label up as a tag or a branch; a date gave it a failed lookup.
	PluranoHoristesPinBranch = "main"
	// PluranoHoristesLicenceAction is the reusable workflow path called in plurano-owned repositories.
	PluranoHoristesLicenceAction = "plurano/horistes/.github/workflows/licence.yml"
	// PluranoHoristesLicenceWorkflowSHA is the commit SHA of plurano/horistes .github/workflows/licence.yml
	// pinned in the hosted REUSE gate for plurano-owned repositories (read 2026-12-26).
	PluranoHoristesLicenceWorkflowSHA = "e429c986e0a0b9db975894f63936cb8e72fc2eed"
	// PluranoHoristesSecretScanAction is the reusable workflow path called for secret scanning in plurano-owned repositories.
	PluranoHoristesSecretScanAction = "plurano/horistes/.github/workflows/secret-scan.yml" // #nosec G101 -- a workflow path; "Secret" names the scan, no credential
	// PluranoHoristesSecretScanWorkflowSHA is the commit SHA of plurano/horistes .github/workflows/secret-scan.yml
	// pinned for secret scanning (read 2026-10-26).
	PluranoHoristesSecretScanWorkflowSHA = "c736fac69552061fb795ac49951c5284a3f5d041" // #nosec G101 -- a public commit id, no credential
	// PluranoHoristesReleasePleaseAction is the reusable workflow path called for release pull requests and releases in plurano-owned repositories.
	PluranoHoristesReleasePleaseAction = "plurano/horistes/.github/workflows/release-please.yml"
	// PluranoHoristesReleasePleaseWorkflowSHA is the commit SHA of plurano/horistes .github/workflows/release-please.yml
	// pinned for release management (read 2026-10-26).
	PluranoHoristesReleasePleaseWorkflowSHA = "c9632c6f9a06ccd560ffe4e1637649bcf19221db"
	// PluranoHoristesHookCopyAction is the reusable workflow path called for hook copy drift checks in plurano-owned repositories.
	PluranoHoristesHookCopyAction = "plurano/horistes/.github/workflows/hook-copy.yml"
	// PluranoHoristesHookCopyWorkflowSHA is the commit SHA of plurano/horistes .github/workflows/hook-copy.yml
	// pinned for hook copy drift verification (read 2026-10-26).
	PluranoHoristesHookCopyWorkflowSHA = "c9632c6f9a06ccd560ffe4e1637649bcf19221db"
	// PluranoHoristesWorkflowCheckAction is the reusable workflow path called for workflow checks in plurano-owned repositories.
	PluranoHoristesWorkflowCheckAction = "plurano/horistes/.github/workflows/workflow-check.yml"
	// PluranoHoristesWorkflowCheckWorkflowSHA is the commit SHA of plurano/horistes .github/workflows/workflow-check.yml
	// pinned for workflow checks (read 2026-10-27).
	PluranoHoristesWorkflowCheckWorkflowSHA = "0cf1751b0a80090b6385098500fdacf377b3cdef"
)

// pinnedReusableWorkflow is a known external reusable workflow the engine pins.
type pinnedReusableWorkflow struct {
	sha     string
	pinName string
	yaml    string
}

// horistesLicenceWorkflowYAML mirrors plurano/horistes .github/workflows/licence.yml at
// PluranoHoristesLicenceWorkflowSHA (read 2026-12-26), limited to inputs and the job name
// needed to compute check contexts.
const horistesLicenceWorkflowYAML = `on:
  workflow_call:
    inputs:
      runner:
        type: string
        default: ubuntu-26.04
      root:
        type: string
        default: .
jobs:
  reuse:
    name: ${{ inputs.root == '.' && 'REUSE lint' || format('REUSE lint ({0})', inputs.root) }}
`

// horistesSecretScanWorkflowYAML mirrors plurano/horistes .github/workflows/secret-scan.yml at
// PluranoHoristesSecretScanWorkflowSHA (read 2026-10-26), limited to inputs and the job name
// needed to compute check contexts.
// #nosec G101 -- a public workflow mirror (inputs and the job name), no credential
const horistesSecretScanWorkflowYAML = `on:
  workflow_call:
    inputs:
      runner:
        type: string
        default: ubuntu-26.04
jobs:
  scan:
    name: Secret scan
`

// horistesReleasePleaseWorkflowYAML mirrors plurano/horistes .github/workflows/release-please.yml at
// PluranoHoristesReleasePleaseWorkflowSHA (read 2026-10-26), limited to inputs and the job name
// needed to compute check contexts.
const horistesReleasePleaseWorkflowYAML = `on:
  workflow_call:
    inputs:
      runner:
        type: string
        required: false
        default: ubuntu-26.04
      app_client_id:
        type: string
        required: true
      config_file:
        type: string
        required: false
        default: release-please-config.json
      manifest_file:
        type: string
        required: false
        default: .release-please-manifest.json
jobs:
  release-please:
    name: Release please
`

// horistesHookCopyWorkflowYAML mirrors plurano/horistes .github/workflows/hook-copy.yml at
// PluranoHoristesHookCopyWorkflowSHA (read 2026-10-26), limited to inputs and the job name
// needed to compute check contexts.
const horistesHookCopyWorkflowYAML = `on:
  workflow_call:
    inputs:
      runner:
        type: string
        required: false
        default: ubuntu-26.04
      hooks_path:
        type: string
        required: false
        default: .config/hooks
jobs:
  check:
    name: Hook copy
`

// horistesWorkflowCheckWorkflowYAML mirrors plurano/horistes .github/workflows/workflow-check.yml at
// PluranoHoristesWorkflowCheckWorkflowSHA (read 2026-10-27), limited to inputs and the job name
// needed to compute check contexts.
const horistesWorkflowCheckWorkflowYAML = `on:
  workflow_call:
    inputs:
      runner:
        type: string
        default: ubuntu-26.04
jobs:
  check:
    name: Workflow check
`

// knownPinnedExternalWorkflows maps external workflow action paths to their pinned specification.
var knownPinnedExternalWorkflows = map[string]pinnedReusableWorkflow{
	PluranoHoristesLicenceAction: {
		sha:     PluranoHoristesLicenceWorkflowSHA,
		pinName: "forge.PluranoHoristesLicenceWorkflowSHA",
		yaml:    horistesLicenceWorkflowYAML,
	},
	PluranoHoristesSecretScanAction: {
		sha:     PluranoHoristesSecretScanWorkflowSHA,
		pinName: "forge.PluranoHoristesSecretScanWorkflowSHA",
		yaml:    horistesSecretScanWorkflowYAML,
	},
	PluranoHoristesReleasePleaseAction: {
		sha:     PluranoHoristesReleasePleaseWorkflowSHA,
		pinName: "forge.PluranoHoristesReleasePleaseWorkflowSHA",
		yaml:    horistesReleasePleaseWorkflowYAML,
	},
	PluranoHoristesHookCopyAction: {
		sha:     PluranoHoristesHookCopyWorkflowSHA,
		pinName: "forge.PluranoHoristesHookCopyWorkflowSHA",
		yaml:    horistesHookCopyWorkflowYAML,
	},
	PluranoHoristesWorkflowCheckAction: {
		sha:     PluranoHoristesWorkflowCheckWorkflowSHA,
		pinName: "forge.PluranoHoristesWorkflowCheckWorkflowSHA",
		yaml:    horistesWorkflowCheckWorkflowYAML,
	},
}

// calledWorkflows holds the repository's workflow documents by file name, so a job that calls
// a reusable workflow of this repository (localWorkflowPrefix) reads the jobs it runs. Each
// document is parsed once, on its first call.
type calledWorkflows struct {
	data    map[string][]byte
	parsed  map[string]*resolvedWorkflow
	resolve func(util.PinnedAction) (*workflowSpec, string)
	offline bool         // the audit may not ask the forge
	unread  *UnreadCalls // where the checks of a call refused offline come from; nil refuses them
}

// newCalledWorkflows indexes files by name. A caller that selects some workflows indexes all of
// them, so a selected workflow can call one that is not selected.
func newCalledWorkflows(files []workflowFile) calledWorkflows {
	called := calledWorkflows{data: make(map[string][]byte, len(files)), parsed: map[string]*resolvedWorkflow{}}
	for i := 0; i < len(files) && i < maxWorkflowFiles; i++ {
		called.data[files[i].Name] = files[i].Data
	}
	return called
}

// resolvedWorkflow records the file whose jobs are being expanded. A zero origin
// means the caller's tree, including planned writes or the selected local commit.
type resolvedWorkflow struct {
	*workflowSpec
	origin util.PinnedAction
}

// spec resolves ./ relative to the file containing the call, including at a foreign commit.
func (c calledWorkflows) spec(call reusableCall) (*resolvedWorkflow, error) {
	uses := strings.TrimSpace(call.uses)
	name, local := strings.CutPrefix(uses, localWorkflowPrefix)
	if !local {
		return c.externalSpec(call.job, uses)
	}
	if call.origin.Action != "" {
		return c.foreignSibling(call, name)
	}
	if spec, ok := c.parsed[name]; ok {
		return spec, nil
	}
	data, ok := c.data[name]
	if !ok {
		return nil, fmt.Errorf("job %q calls %s, which is no workflow in %s", call.job, uses, plannedWorkflowDir)
	}
	spec, err := ghworkflow.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("job %q calls %s: %w", call.job, uses, err)
	}
	if reason := invalidCallee(&spec); reason != "" {
		return nil, fmt.Errorf("job %q calls %s, which %s", call.job, uses, reason)
	}
	c.parsed[name] = &resolvedWorkflow{workflowSpec: &spec}
	return c.parsed[name], nil
}

// foreignSibling inherits only the verified repository and commit. The filename
// must still name a workflow directly under .github/workflows.
func (c calledWorkflows) foreignSibling(call reusableCall, name string) (*resolvedWorkflow, error) {
	path := plannedWorkflowDir + name
	if _, ok := plannedWorkflowName(path); !ok || strings.ContainsAny(name, "@\\") || strconv.Quote(name) != `"`+name+`"` {
		return nil, fmt.Errorf("job %q in %s calls invalid workflow path %q", call.job, call.origin.Action, call.uses)
	}
	owner, repo, _, err := externalCoordinates(call.origin)
	if err != nil {
		return nil, err
	}
	pin := util.PinnedAction{Action: owner + "/" + repo + "/" + path, SHA: call.origin.SHA}
	return c.verifiedSpec(call.job, pin)
}

// externalSpec admits only known external workflows. Embedded job definitions
// describe one file and cannot establish the contents of another file.
func (c calledWorkflows) externalSpec(job, uses string) (*resolvedWorkflow, error) {
	pin, pinned := util.ParseSHAPin(uses)
	entry, known := knownPinnedExternalWorkflows[pin.Action]
	if !pinned || !known {
		return nil, unsupportedWorkflow(job, uses)
	}
	if pin.SHA != entry.sha {
		return c.verifiedSpec(job, pin)
	}
	if spec, ok := c.parsed[uses]; ok {
		return spec, nil
	}
	spec, reason := parseExternalCallee([]byte(entry.yaml), pin)
	if spec == nil {
		return nil, fmt.Errorf("embedded workflow %s: %q", uses, reason)
	}
	ids := sortedJobIDs(spec.Jobs)
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		id := ids[i]
		if nested := spec.Jobs[id].Uses; nested != "" {
			return nil, fmt.Errorf("embedded workflow %s job %q calls %q: nested calls require a complete workflow", uses, id, nested)
		}
	}
	c.parsed[uses] = &resolvedWorkflow{spec, pin}
	return c.parsed[uses], nil
}

// unsupportedWorkflow keeps untrusted references on one line and gives a repair for the actual caller.
func unsupportedWorkflow(job, uses string) error {
	action, _, _ := strings.Cut(uses, "@")
	repair := "unknown workflow; move the reusable workflow into this repository and call it with ./.github/workflows/<file>"
	if _, known := knownPinnedExternalWorkflows[action]; known {
		repair = "invalid pin; pin this workflow to a full commit SHA on its default branch"
	}
	ref := strconv.Quote(uses)
	return fmt.Errorf("job %q calls the reusable workflow %s of another repository: %s", job, ref[1:len(ref)-1], repair)
}

// verifiedSpec shares the per-command cache for direct and nested foreign reads.
func (c calledWorkflows) verifiedSpec(job string, pin util.PinnedAction) (*resolvedWorkflow, error) {
	if c.resolve == nil {
		return nil, fmt.Errorf("job %q calls %s@%s: %s", job, pin.Action, pin.SHA, offlineWorkflowReason(pin, "no reusable workflow reader configured"))
	}
	spec, reason := c.resolve(pin)
	if spec == nil {
		return nil, c.unreadRefusal(job, pin, reason)
	}
	return &resolvedWorkflow{spec, pin}, nil
}

// unreadRefusal says why a call was not read. Offline, or without a forge token at a reviewed commit, an audit of a committed ruleset may take the
// checks of the call from the ruleset (WorkflowOfflineError). Without a token a call at any other commit is refused: a commit of a fork looks alike.
func (c calledWorkflows) unreadRefusal(job string, pin util.PinnedAction, reason string) error {
	call := fmt.Sprintf("job %q calls %s@%s", job, pin.Action, pin.SHA)
	refusal := fmt.Sprintf("%s: %q", call, reason)
	reviewed, noToken := reviewedWorkflowCommit(pin), reason == noForgeLogin
	switch {
	case noToken && !reviewed:
		return errors.New(refusal + "; " + commitNotVerified)
	case c.offline && !reviewed:
		return &WorkflowOfflineError{Detail: refusal, unverified: call}
	case c.offline || noToken:
		return &WorkflowOfflineError{Detail: refusal, noToken: noToken}
	default:
		return errors.New(refusal)
	}
}

// reusableCall is one call still to expand: the contexts of the job that makes it, the
// workflow it calls, the calling job's id for messages, the level the called workflow
// runs at (the workflow a trigger starts is level 1), and the with inputs passed by the caller.
type reusableCall struct {
	origin   util.PinnedAction
	prefixes []string
	uses     string
	job      string
	level    int
	with     map[string]any
	// caller is the job of the workflow being selected that the chain of calls starts at.
	caller string
}

// reusableCallContexts returns the check contexts a job that calls a reusable workflow reports
// inside the repository named identity (#1212). The forge reports none under the calling job's
// own name: it reports one check per job of the called workflow, "<caller> / <called job>". So
// the caller's contexts (jobCheckContexts: its name, its id, or one per matrix leg) are joined
// with those of every job of the called workflow that is itself required there (requiredJob,
// less what a proven aggregate covers, as for a workflow a trigger starts), each named the same
// way, matrix legs included. A called job that calls another workflow is followed through a
// work list, never by recursion (HISS-01), down to GitHub's limit of maxReusableLevels. A called
// job only a run can name is passed to omit and the others stay; a nil omit fails the call.
func reusableCallContexts(id string, job workflowJob, called calledWorkflows, identity string, omit func(UnresolvedCheck)) ([]string, error) {
	callers, err := jobCheckContexts(id, job)
	if err != nil {
		return nil, err
	}
	queue := []reusableCall{{prefixes: callers, uses: job.Uses, job: id, level: 2, with: job.With, caller: id}}
	var contexts []string
	for next := 0; next < len(queue); next++ {
		if next >= maxReusableCalls {
			return nil, fmt.Errorf("job %q: its reusable workflow calls exceed %d", id, maxReusableCalls)
		}
		found, calls, err := expandReusableCall(queue[next], called, identity, omit)
		if err != nil {
			if found, err = called.unread.take(queue[next].prefixes, err); err != nil {
				return nil, err
			}
		}
		contexts = append(contexts, found...)
		if len(contexts) > maxReusableContexts {
			return nil, fmt.Errorf("job %q: its reusable workflow calls report more than %d contexts", id, maxReusableContexts)
		}
		queue = append(queue, calls...)
	}
	return contexts, nil
}

// expandReusableCall returns the contexts the jobs of one called workflow report and the calls
// its jobs make in turn, one level deeper.
func expandReusableCall(call reusableCall, called calledWorkflows, identity string, omit func(UnresolvedCheck)) ([]string, []reusableCall, error) {
	spec, err := called.spec(call)
	if err != nil {
		return nil, nil, err
	}
	ids := sortedJobIDs(spec.Jobs)
	covered := aggregateCoveredJobs(spec.workflowSpec, ids, func(id string, job workflowJob) ([]string, error) {
		return calledJobContexts(id, job, spec.workflowSpec, call.with)
	})
	var contexts []string
	var calls []reusableCall
	for i := 0; i < len(ids) && i < maxJobsPerFile; i++ {
		job := spec.Jobs[ids[i]]
		if covered[ids[i]] || !requiredJob(&job, identity) {
			continue
		}
		names, err := calledNames(ids[i], job, spec, call, omit)
		if err != nil {
			return nil, nil, err
		}
		if len(names) == 0 {
			continue
		}
		joined := joinReusableContexts(call.prefixes, names)
		if strings.TrimSpace(job.Uses) == "" {
			contexts = append(contexts, joined...)
			continue
		}
		if call.level+1 > maxReusableLevels {
			return nil, nil, fmt.Errorf("%s: job %q calls %s at level %d, deeper than the %d levels GitHub runs",
				call.uses, ids[i], job.Uses, call.level+1, maxReusableLevels)
		}
		calls = append(calls, reusableCall{origin: spec.origin, prefixes: joined, uses: job.Uses, job: ids[i], level: call.level + 1, with: job.With, caller: call.caller})
	}
	return contexts, calls, nil
}

// calledNames returns the contexts of one job of a called workflow, or none when only a run can
// name it and omit takes it. A workflow read from another repository is named there, with its commit.
func calledNames(id string, job workflowJob, spec *resolvedWorkflow, call reusableCall, omit func(UnresolvedCheck)) ([]string, error) {
	names, err := calledJobContexts(id, job, spec.workflowSpec, call.with)
	if err == nil {
		return names, nil
	}
	if omit == nil || !isUnshownName(err) {
		return nil, fmt.Errorf("%s: %w", call.uses, err)
	}
	workflow := strings.TrimPrefix(strings.TrimSpace(call.uses), "./")
	if spec.origin.Action != "" {
		workflow = spec.origin.Action + "@" + spec.origin.SHA
	}
	omit(UnresolvedCheck{Workflow: workflow, Job: id, CallerJob: call.caller, Reason: err})
	return nil, nil
}

// calledJobContexts resolves a job's name expression before computing its check contexts.
func calledJobContexts(id string, job workflowJob, spec *workflowSpec, with map[string]any) ([]string, error) {
	if strings.Contains(job.Name, expressionOpen) && job.Strategy.Matrix.ShortTag() == "!!null" {
		if resolved, ok := resolveCalledJobName(job.Name, spec, with); ok {
			job.Name = resolved
		}
	}
	return jobCheckContexts(id, job)
}

// joinReusableContexts names every called job context under every calling one.
func joinReusableContexts(callers, names []string) []string {
	joined := make([]string, 0, len(callers)*len(names))
	for i := 0; i < len(callers) && i < maxMatrixLegs; i++ {
		for j := 0; j < len(names) && j < maxMatrixLegs; j++ {
			joined = append(joined, callers[i]+reusableContextSeparator+names[j])
		}
	}
	return joined
}
