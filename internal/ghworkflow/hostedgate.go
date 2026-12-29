// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package ghworkflow

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

// The hosted gate shape is the trigger and draft handling of every hosted gate Praetor emits
// (tools/apicompat, tools/markdownlint), defined once here (HISS-19): the gates render their text
// from these constants, and HostedGateFault checks a parsed workflow against the same shape, so
// an audit of a gate (#817) and the emitter cannot drift apart.
//
// A gate runs on every pull request activity that can change what merges (opened, synchronize,
// reopened, ready_for_review) and on a push to the default branch only (#815). Its job has no
// condition: GitHub reports a job its condition skipped as successful, and a required check
// accepts that, so a skipped draft run could pass the check once the draft is marked ready and
// before the ready_for_review run reports. The job therefore fails on a draft by design: its first
// step (HostedGateDraftStep) runs on a draft only, prints an error annotation and a step summary
// line saying that the gate did not run and runs when the pull request is marked ready, and
// exits 1; every other step carries HostedGateNotDraft. The red check blocks a merge until the
// ready_for_review run reports the same context on the same head commit; its result, the newest
// check of that name, replaces the failure.
//
// The draft step names its shell (HostedGateDraftShell) instead of taking the default StepShell
// resolves: pwsh on a Windows runner, or whatever a job's or workflow's defaults.run.shell names.
// PowerShell refuses the script before running a line of it, because it reads "$TITLE:" in a
// double-quoted string as a scope qualifier (about_Quoting_Rules), and $TITLE is no environment
// variable there in any case. The step would still exit non-zero, but without the annotation, so
// the checkpoint planner would read the check as failed instead of draft pending. GitHub runs
// shell: bash on a Windows runner with the bash of Git for Windows, so the step prints the same
// annotation on every hosted runner.
const (
	// HostedGateDefaultBranch is the default branch the emitted gate texts name; adoption renders
	// them for the repository's own (managedasset.Family.ForBranch).
	HostedGateDefaultBranch = "main"
	// HostedGatePushBranchesPrefix opens the one line of a gate's push trigger that names the
	// default branch, at the indentation of a key under 'on': push:. The branch is single-quoted,
	// so a branch name YAML would read as a number or a boolean stays a string.
	HostedGatePushBranchesPrefix = "\n    branches: ['"
	// HostedGateReadyType is the pull_request activity type GitHub raises when a draft is marked
	// ready for review: the run it starts replaces the draft step's failure, so a workflow whose
	// jobs stop on a draft must run on it.
	HostedGateReadyType = "ready_for_review"
	// hostedGateTypes are the pull_request activity types a gate runs on, in their order.
	hostedGateTypes = "opened, synchronize, reopened, " + HostedGateReadyType
	// HostedGateMergeGroup is the event GitHub raises for a merge group, the temporary branch a
	// merge queue builds before it merges. A required check reports for a group only when its
	// workflow triggers on it, so a gate that can be a required context declares it (#893).
	HostedGateMergeGroup = "merge_group"
	// HostedGateMergeGroupTrigger is the gate's merge_group line of its 'on' block. It names no
	// activity type, so it runs on the one GitHub defines, checks_requested. The job's draft step
	// reads github.event.pull_request, which a group run lacks, so it skips there and the gate
	// runs.
	HostedGateMergeGroupTrigger = "  " + HostedGateMergeGroup + ":\n"
	// PullRequestBaseField and MergeGroupBaseField are the event payload fields that name the commit
	// a run compares with: each is empty on the other event, and both are on a push.
	PullRequestBaseField = "github.event.pull_request.base.sha"
	MergeGroupBaseField  = "github.event.merge_group.base_sha"
	// HostedGateNoBase stands in for a base commit the event of a pull request or a merge group does
	// not name. It is no revision, so the gate fails on it or reads the whole tree, and never passes
	// having compared nothing.
	HostedGateNoBase = "no-base-commit"
	// HostedGateBase is the env value that names the base commit of a gate which compares with one,
	// after "NAME: " at an env entry's indentation. It is empty on a push alone. The folded lines keep
	// it within 80 columns; YAML joins them with one space.
	HostedGateBase = ">-\n            ${{ " + PullRequestBaseField + " ||\n            " + MergeGroupBaseField +
		" ||\n            " + hostedGateBaseFallback + " || '' }}"
	hostedGateBaseFallback = "github.event_name != 'push' && '" + HostedGateNoBase + "'"
	// HostedGateOn is a gate's whole 'on' block, rendered for HostedGateDefaultBranch.
	HostedGateOn = "'on':\n  pull_request:\n    types: [" + hostedGateTypes + "]\n  push:" +
		HostedGatePushBranchesPrefix + HostedGateDefaultBranch + "']\n" + HostedGateMergeGroupTrigger
	// HostedGateConcurrency groups pull request runs by workflow and pull request number, so a
	// newer run replaces an older one. Every other event gets its unique run id and cannot cancel
	// or replace another push, merge-group, schedule, or dispatch run.
	HostedGateConcurrency = "concurrency:\n  group: >-\n    " + hostedGateConcurrencyGroupPR +
		"\n    " + hostedGateConcurrencyGroupRun +
		"\n  cancel-in-progress: " + HostedGateConcurrencyCancel + "\n"
	// The two group fragments keep the rendered YAML within 80 columns; folding restores
	// the single space between the OR operator and its fallback.
	hostedGateConcurrencyGroupPR  = "${{ github.workflow }}-${{ github.event.pull_request.number ||"
	hostedGateConcurrencyGroupRun = "github.run_id }}"
	// HostedGateConcurrencyGroup reads the nested pull request number shared by pull_request,
	// pull_request_review and pull_request_review_comment payloads; other events use the run id.
	HostedGateConcurrencyGroup = hostedGateConcurrencyGroupPR + " " + hostedGateConcurrencyGroupRun
	// HostedGateConcurrencyCancel cancels an in-progress run only on pull request events.
	HostedGateConcurrencyCancel = "${{ github.event_name == 'pull_request' }}"
	// CheckoutActionPrefix starts the uses: value of every actions/checkout step.
	CheckoutActionPrefix = "actions/checkout@"
	// CheckoutPersistInput is the checkout input that, left at its default true, writes the job
	// token into .git/config for every later step (zizmor artipacked).
	CheckoutPersistInput = "persist-credentials"
	// HostedGateScheduleCron is the daily UTC schedule of security gates: advisory databases can
	// change without a repository event, so a pull request and push gate alone is insufficient.
	HostedGateScheduleCron = "0 4 * * *"
	// HostedGateScheduledOn is HostedGateOn plus the security gate's schedule. Security workflow
	// templates render it as one unit rather than restating the hosted trigger shape.
	HostedGateScheduledOn = HostedGateOn + "  schedule:\n    - cron: '" + HostedGateScheduleCron + "'\n"
	// PullRequestDraftField is the event payload field that is true on a draft pull request; a
	// condition that reads it decides on drafts.
	PullRequestDraftField = "github.event.pull_request.draft"
	// HostedGateDraft is the condition of the draft step: it holds on a draft pull request only.
	// On a push run github.event.pull_request is absent, which GitHub's loose comparison reads
	// as 0, not true (1).
	HostedGateDraft = PullRequestDraftField + " == true"
	// HostedGateNotDraft is the condition every gate step after the draft step carries: it holds
	// on a push and on a pull request that is not a draft.
	HostedGateNotDraft = PullRequestDraftField + " != true"
	// HostedGateStepIf is the HostedGateNotDraft line at a gate step's indentation, led by its
	// line break: a gate text appends it to the step's name line, so every uses: line stays a
	// line of its own in the Go source, where Renovate's line-based extractor finds it.
	HostedGateStepIf = "\n        if: " + HostedGateNotDraft
	// HostedGateManifestPresent is the output condition toolchain steps use after a root manifest
	// probe. The probe itself runs on non-draft gate runs and records false with a notice when a
	// newly scaffolded repository has not landed that manifest yet.
	HostedGateManifestPresent = "steps.manifest.outputs.present == 'true'"
	// HostedGateManifestStepCondition combines the ordinary gate condition with manifest presence.
	HostedGateManifestStepCondition = HostedGateNotDraft + " && " + HostedGateManifestPresent
	// HostedGateManifestStepIf is HostedGateManifestStepCondition at a gate step's indentation, led by its
	// line break and folded over two lines: on one it runs past yamllint's 80 columns. YAML folds it
	// back to HostedGateManifestStepCondition exactly, the string the workflow checks compare.
	HostedGateManifestStepIf = "\n        if: >-\n          " + HostedGateNotDraft + " &&\n          " + HostedGateManifestPresent
	// HostedGateDraftStepName names the draft step.
	HostedGateDraftStepName = "Stop on a draft pull request"
	// HostedGateDraftShell is the shell the draft step names, so neither the runner's default
	// shell nor a defaults.run.shell of its job or workflow decides how its script is read.
	HostedGateDraftShell = "bash"
	// HostedGateDraftTitle is the title of the error annotation the draft step prints. A
	// workflow command property cannot carry ':' or ',' unescaped, and this one carries neither.
	HostedGateDraftTitle = "Gate not run on a draft"
	// hostedGateDraftReason and hostedGateDraftReady are the two halves of the annotation
	// message, one per line of the folded env value.
	hostedGateDraftReason = "The gate did not run because the pull request is a draft."
	hostedGateDraftReady  = "It runs when the pull request is marked ready for review."
	// HostedGateDraftMessage is the message of the draft step's error annotation and its step
	// summary line. The checkpoint planner reads a failed check carrying exactly this title and
	// message on a draft as draft pending (.config/lefthook/scripts/checkpoint_publication.py).
	HostedGateDraftMessage = hostedGateDraftReason + " " + hostedGateDraftReady
	// The three lines of the draft step's script.
	hostedGateDraftAnnotate = `echo "::error title=$TITLE::$MESSAGE"`
	hostedGateDraftSummary  = `echo "$MESSAGE" >> "$GITHUB_STEP_SUMMARY"`
	hostedGateDraftExit     = "exit 1"
	// hostedGateDraftScript is the draft step's run: value as a literal block scalar reads it.
	hostedGateDraftScript = hostedGateDraftAnnotate + "\n" + hostedGateDraftSummary + "\n" + hostedGateDraftExit + "\n"
	// HostedGateDraftStep is a gate job's first step, at step indentation.
	HostedGateDraftStep = "      - name: " + HostedGateDraftStepName + "\n" +
		"        if: " + HostedGateDraft + "\n" +
		"        shell: " + HostedGateDraftShell + "\n" +
		"        env:\n" +
		"          TITLE: " + HostedGateDraftTitle + "\n" +
		"          MESSAGE: >-\n" +
		"            " + hostedGateDraftReason + "\n" +
		"            " + hostedGateDraftReady + "\n" +
		"        run: |\n" +
		"          " + hostedGateDraftAnnotate + "\n" +
		"          " + hostedGateDraftSummary + "\n" +
		"          " + hostedGateDraftExit + "\n"
)

// UnwrapExpression returns condition trimmed, with one ${{ }} wrapper around the whole of it
// removed and the inside trimmed, so a bare condition and the same condition as one expression
// read alike. closed is false for an unclosed wrapper, which is returned trimmed as it stands.
func UnwrapExpression(condition string) (expression string, closed bool) {
	expression = strings.TrimSpace(condition)
	inner, wrapped := strings.CutPrefix(expression, expressionOpen)
	if !wrapped {
		return expression, true
	}
	body, closed := strings.CutSuffix(inner, "}}")
	if !closed {
		return expression, false
	}
	return strings.TrimSpace(body), true
}

// HostedGateFault reports how the job jobID of spec departs from the hosted gate shape rendered
// for the default branch branch, or nil when it holds. Only the exact shape passes: the trigger
// is pull_request with exactly the gate's types and push with exactly branch; the job has no
// condition and is not advisory; its first step is HostedGateDraftStep; every later step carries
// HostedGateNotDraft, bare or as one expression, and none continues on error.
func HostedGateFault(spec *Spec, jobID, branch string) error {
	if err := hostedGateTriggerFault(&spec.On, branch); err != nil {
		return err
	}
	if err := hostedGateConcurrencyFault(&spec.Concurrency); err != nil {
		return err
	}
	job, found := spec.Jobs[jobID]
	switch {
	case !found:
		return fmt.Errorf("the hosted gate has no job %q", jobID)
	case strings.TrimSpace(job.If) != "":
		return fmt.Errorf("job %s carries the condition %q: a job its condition skips reports success, which a required check accepts", jobID, job.If)
	case strings.TrimSpace(job.ContinueOnError) != "":
		return fmt.Errorf("job %s continues on error, so its check passes whatever the gate finds", jobID)
	}
	return hostedGateStepsFault(jobID, job.Steps)
}

// hostedGateConcurrencyFault reports when a hosted workflow does not carry the exact concurrency
// group that replaces only an older run of the same pull request.
func hostedGateConcurrencyFault(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode || len(node.Content) != 4 {
		return fmt.Errorf("the hosted gate lacks the exact concurrency group")
	}
	group := util.YAMLMappingValue(node, "group")
	cancel := util.YAMLMappingValue(node, "cancel-in-progress")
	if group == nil || group.Kind != yaml.ScalarNode || group.Value != HostedGateConcurrencyGroup {
		return fmt.Errorf("the hosted gate's concurrency group must use the workflow and pull request number or run id")
	}
	if cancel == nil || cancel.Kind != yaml.ScalarNode || cancel.Value != HostedGateConcurrencyCancel {
		return fmt.Errorf("the hosted gate must cancel only superseded pull request runs")
	}
	return nil
}

// hostedGateTriggerFault reports how an 'on' node departs from HostedGateOn rendered for branch.
func hostedGateTriggerFault(on *yaml.Node, branch string) error {
	if on.Kind != yaml.MappingNode || len(on.Content) != 6 {
		return errors.New("the hosted gate's trigger is not exactly pull_request, push and merge_group")
	}
	if group := util.YAMLMappingValue(on, HostedGateMergeGroup); group == nil || group.Kind != yaml.ScalarNode || group.ShortTag() != "!!null" {
		return errors.New("the hosted gate's merge_group trigger is missing or names a filter or activity type: " +
			"a merge queue needs the gate to report for every group")
	}
	types := sequenceValues(onlyKey(util.YAMLMappingValue(on, "pull_request"), "types"))
	if !slices.Equal(types, strings.Split(hostedGateTypes, ", ")) {
		return fmt.Errorf("the hosted gate's pull_request trigger does not run on exactly the types [%s]", hostedGateTypes)
	}
	branches := sequenceValues(onlyKey(util.YAMLMappingValue(on, "push"), "branches"))
	if !slices.Equal(branches, []string{branch}) {
		return fmt.Errorf("the hosted gate's push trigger does not run on exactly the default branch %s", branch)
	}
	return nil
}

// onlyKey returns the value of key in node when node is a mapping holding key alone, and nil
// for any other node.
func onlyKey(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode || len(node.Content) != 2 || node.Content[0].Value != key {
		return nil
	}
	return node.Content[1]
}

// sequenceValues returns the scalar entries of a sequence node of at most MaxStepsPerJob
// entries, and nil for any other node.
func sequenceValues(node *yaml.Node) []string {
	if node == nil || node.Kind != yaml.SequenceNode || len(node.Content) > MaxStepsPerJob {
		return nil
	}
	values := make([]string, 0, len(node.Content))
	for i := 0; i < len(node.Content) && i < MaxStepsPerJob; i++ {
		if node.Content[i].Kind != yaml.ScalarNode {
			return nil
		}
		values = append(values, node.Content[i].Value)
	}
	return values
}

// StringList returns the values of a workflow key that takes one string or a list of them, such
// as a job's needs or a trigger's types and branches filters: the scalar alone, or the scalar
// entries of a sequence of at most MaxStepsPerJob entries. Any other node, a sequence holding a
// non-scalar entry included, yields nil.
func StringList(node *yaml.Node) []string {
	if node != nil && node.Kind == yaml.ScalarNode && node.ShortTag() != "!!null" {
		return []string{node.Value}
	}
	return sequenceValues(node)
}

// hostedGateStepsFault reports how a gate job's steps depart from the draft step followed by
// gate steps that carry the hosted condition, or the manifest condition after its probe.
func hostedGateStepsFault(jobID string, steps []Step) error {
	if len(steps) < 2 || len(steps) > MaxStepsPerJob {
		return fmt.Errorf("job %s does not run the draft step and at least one gate step", jobID)
	}
	if err := DraftStepFault(&steps[0]); err != nil {
		return fmt.Errorf("job %s: %w", jobID, err)
	}
	manifestSeen := false
	for i := 1; i < len(steps) && i < MaxStepsPerJob; i++ {
		if !hostedGateLaterStepConditionValid(steps[i], manifestSeen) {
			return fmt.Errorf("job %s step %d (%s) does not run only when the pull request is not a draft (%s)",
				jobID, i+1, steps[i].Name, HostedGateNotDraft)
		}
		if CheckoutPersistsCredentials(steps[i]) {
			return fmt.Errorf("job %s step %d (%s) checks out without %s: false, so the job token stays in .git/config",
				jobID, i+1, steps[i].Name, CheckoutPersistInput)
		}
		manifestSeen = manifestSeen || steps[i].ID == "manifest"
	}
	return nil
}

// CheckoutPersistsCredentials reports an actions/checkout step that does not set
// persist-credentials to false. A gate reads the repository and pushes nothing, so the token
// the checkout would keep only widens what a compromised later step can reach.
func CheckoutPersistsCredentials(step Step) bool {
	if !strings.HasPrefix(strings.TrimSpace(step.Uses), CheckoutActionPrefix) {
		return false
	}
	persist, ok := step.With[CheckoutPersistInput].(bool)
	return !ok || persist
}

func hostedGateLaterStepConditionValid(step Step, manifestSeen bool) bool {
	condition, closed := UnwrapExpression(step.If)
	return closed && strings.TrimSpace(step.ContinueOnError) == "" &&
		(condition == HostedGateNotDraft || manifestSeen && condition == HostedGateManifestStepCondition) &&
		(step.ID != "manifest" || condition == HostedGateNotDraft)
}

// DraftStepFault reports how step departs from HostedGateDraftStep, or nil when it is that step:
// it runs on a draft alone, runs exactly the draft step's script under HostedGateDraftShell
// without continue-on-error, and carries the annotation's title and message. A job whose first step
// passes stops on a draft pull request with a failed check. A nil step is no draft step.
func DraftStepFault(step *Step) error {
	if step == nil {
		return errors.New("there is no first step")
	}
	if condition, closed := UnwrapExpression(step.If); !closed || condition != HostedGateDraft {
		return fmt.Errorf("the first step does not run on a draft alone (%s)", HostedGateDraft)
	}
	if strings.TrimSpace(step.Shell) != HostedGateDraftShell {
		return fmt.Errorf("the first step does not name the shell %s: a step without one runs under pwsh on a Windows runner "+
			"or under the job's defaults.run.shell, which cannot read the draft step's script", HostedGateDraftShell)
	}
	if !runsDraftScript(step) {
		return errors.New("the first step does not run the draft step's script")
	}
	if !carriesDraftMarker(&step.Env) {
		return errors.New("the first step does not carry the draft annotation's title and message")
	}
	return nil
}

// runsDraftScript reports whether step is the named draft step running exactly its script,
// without continue-on-error, which would let the refused job pass.
func runsDraftScript(step *Step) bool {
	return step.Name == HostedGateDraftStepName && step.Uses == "" &&
		step.Run == hostedGateDraftScript && strings.TrimSpace(step.ContinueOnError) == ""
}

// carriesDraftMarker reports whether env holds exactly TITLE and MESSAGE with the draft
// annotation's title and message.
func carriesDraftMarker(env *yaml.Node) bool {
	return len(env.Content) == 4 && scalarValue(env, "TITLE") == HostedGateDraftTitle &&
		scalarValue(env, "MESSAGE") == HostedGateDraftMessage
}

// scalarValue returns the scalar value of key in a mapping node, and "" for anything else.
func scalarValue(node *yaml.Node, key string) string {
	value := util.YAMLMappingValue(node, key)
	if value == nil || value.Kind != yaml.ScalarNode {
		return ""
	}
	return value.Value
}
