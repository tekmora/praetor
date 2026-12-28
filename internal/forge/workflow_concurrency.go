// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

const concurrencyRepair = "Include github.event_name in the group or separate the triggers"

// concurrencyNode follows the same bounded alias chains as matrix expansion.
// Preserve an unread alias as an unknown expression instead of dropping it.
func concurrencyNode(node *yaml.Node) *yaml.Node {
	if node == nil {
		return nil
	}
	resolved, err := resolveAlias(node)
	if err != nil {
		return node
	}
	return resolved
}

// concurrencyGroup accepts shorthand and mapping forms. A multi-run queue does
// not replace the previous pending run when a second event arrives.
func concurrencyGroup(policy *yaml.Node) *yaml.Node {
	if policy != nil && policy.Kind == yaml.MappingNode {
		queue := concurrencyNode(util.YAMLMappingValue(policy, "queue"))
		if queue != nil && queue.Value == "max" {
			return nil
		}
		policy = concurrencyNode(util.YAMLMappingValue(policy, "group"))
	}
	if policy == nil || policy.Kind == 0 || policy.Tag == "!!null" {
		return nil
	}
	if policy.Kind == yaml.ScalarNode && strings.TrimSpace(policy.Value) == "" {
		return nil
	}
	return policy
}

// concurrencyFinding checks workflow-level run loss only where the ruleset
// selector finds required contexts. Resolve guarded jobs against the same manifest.
func (w *triggerWorkflow) concurrencyFinding(file workflowFile, called calledWorkflows, root string) *workflowTriggerFinding {
	if !triggersOnEveryPullRequest(&w.spec.On) {
		return nil
	}
	policy := concurrencyNode(&w.spec.Concurrency)
	group := concurrencyGroup(policy)
	if group == nil {
		return nil
	}
	cancel := concurrencyNode(util.YAMLMappingValue(policy, "cancel-in-progress"))
	finding := w.cancellingPair(group, cancel)
	if finding == nil {
		return nil
	}
	identity, identityErr := guardIdentity([]workflowFile{file}, root)
	jobs, err := provenContextJobs(&w.spec, identity, called, nil)
	if len(jobs) > 0 {
		return finding
	}
	if identityErr != nil {
		err = identityErr
	}
	if err == nil {
		return nil
	}
	finding.Note = true
	finding.Problem = fmt.Sprintf("cannot determine required checks for concurrency group %q (%q). %s",
		util.TruncateExcerpt(group.Value, util.MaxErrorBodyPreview), err, concurrencyRepair)
	return finding
}

// cancellingPair prefers a proven collision to an undecided expression. A
// single example is enough to identify the workflow and the shared group.
func (w *triggerWorkflow) cancellingPair(group, cancel *yaml.Node) *workflowTriggerFinding {
	display := util.TruncateExcerpt(group.Value, util.MaxErrorBodyPreview)
	var note *workflowTriggerFinding
	events := workflowTriggers(&w.spec.On)
	for i := 0; i < len(events) && i < maxJobsPerFile; i++ {
		event := events[i]
		if event.name == pullRequestEvent || event.name == workflowCallEvent {
			continue
		}
		shared, groupKnown := sharedPRGroup(group, event.name)
		f := workflowTriggerFinding{Workflow: w.path, Line: event.line, Trigger: pullRequestEvent + " and " + auditJobID(event.name)}
		switch {
		case !groupKnown:
			f.Note = true
			f.Problem = fmt.Sprintf("cannot determine whether events share concurrency group %q. %s", display, concurrencyRepair)
			note = &f
		case shared:
			f.Problem = fmt.Sprintf("share concurrency group %q where %s. %s", display, runLoss(cancel, event.name), concurrencyRepair)
			return &f
		}
	}
	return note
}

// runLoss names the proven risk even when the in-progress policy is dynamic.
func runLoss(cancel *yaml.Node, event string) string {
	if cancel != nil && pairCancellation(cancel, event) {
		return "one event can cancel the other's required checks in progress or replace a pending run"
	}
	return "one event can replace a pending run with required checks"
}

// Only these substitutions have known values across the two payloads. In
// particular, a fallback run_id is never reached on either review payload.
var groupField = regexp.MustCompile(`\$\{\{\s*github\.(workflow|event_name|run_id|ref|sha|event\.pull_request\.(?:number|head\.sha)(?:\s*\|\|\s*github\.run_id)?)\s*\}\}`)

// sharedPRGroup reports whether an event can share the PR group and whether
// every interpolation was understood. Literal prefixes and suffixes are fixed.
func sharedPRGroup(group *yaml.Node, event string) (shared, known bool) {
	if group.Kind != yaml.ScalarNode || group.Value == "" || len(group.Value) > maxConditionLength {
		return false, false
	}
	shared, known = true, true
	// The extra text prefix only splits PR edits into a separate group.
	value := group.Value
	if value == ghworkflow.TextEditConcurrencyGroup {
		value = ghworkflow.HostedGateConcurrencyGroup
	}
	rest := groupField.ReplaceAllStringFunc(value, func(field string) string {
		expr, _ := ghworkflow.UnwrapExpression(field)
		same, understood := sharedGroupField(expr, event)
		shared = shared && same
		known = known && understood
		return ""
	})
	return shared, known && !strings.Contains(rest, expressionOpen)
}

// sharedGroupField compares one allow-listed substitution across events.
func sharedGroupField(expr, event string) (shared, known bool) {
	review := event == "pull_request_review" || event == "pull_request_review_comment"
	switch expr {
	case "github.workflow":
		return true, true
	case eventNameExpression, "github.run_id":
		return false, true
	case "github.ref":
		return review, review || event == pushEvent
	case "github.sha":
		return review, review
	default:
		// The remaining allowed fields are nested under github.event.pull_request.
		return review || event == pullRequestTargetEvent, true
	}
}

// Allow only an event comparison or a disjunction of two such comparisons.
var cancelEvents = regexp.MustCompile(`^github\.event_name\s*(?:==|!=)\s*'[a-z_]+'(?:\s*\|\|\s*github\.event_name\s*(?:==|!=)\s*'[a-z_]+')?$`)

// pairCancellation checks both directions because the incoming run decides
// whether to cancel the run already in progress.
func pairCancellation(cancel *yaml.Node, event string) bool {
	expr, closed := ghworkflow.UnwrapExpression(cancel.Value)
	if !closed || cancel.Kind != yaml.ScalarNode || len(expr) > maxConditionLength {
		return false
	}
	switch expr {
	case "true", "false":
		return expr == "true"
	}
	if !strings.HasPrefix(strings.TrimSpace(cancel.Value), expressionOpen) || !cancelEvents.MatchString(expr) {
		return false
	}
	return !excludesEvent(expr, pullRequestEvent) || !excludesEvent(expr, event)
}
