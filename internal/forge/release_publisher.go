// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
)

// MeasureReleasePublishers lists workflows that create, upload or publish GitHub releases.
// It shares the bounded workflow and shell readers used by the other release measurements.
func MeasureReleasePublishers(ctx context.Context, repoPath string) ([]string, error) {
	matching, _, err := MeasureReleasePublishersForPrefix(ctx, repoPath, "")
	return matching, err
}

// MeasureReleasePublishersForPrefix partitions publishers by whether they can publish
// the given tag prefix. Without a positive proof of separation a publisher matches.
func MeasureReleasePublishersForPrefix(ctx context.Context, repoPath, prefix string) ([]string, []string, error) {
	if ctx == nil {
		return nil, nil, errors.New("release publisher measurement requires a context")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	files, err := readWorkflowFiles(ctx, repoPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read release publishers: %w", err)
	}
	var publishers, separate []string
	scope := publisherScope{prefix: prefix}
	for i := 0; i < len(files) && i < ghworkflow.MaxFiles; i++ {
		scope.disjoint = false
		publishes, err := scope.workflowPublishesRelease(files[i].Data)
		if err != nil {
			return nil, nil, fmt.Errorf("workflow %s/%s: %w", ghworkflow.Dir, files[i].Name, err)
		}
		if publishes {
			publishers = append(publishers, ghworkflow.Dir+"/"+files[i].Name)
		} else if scope.disjoint {
			separate = append(separate, ghworkflow.Dir+"/"+files[i].Name)
		}
	}
	if !scope.rootSelected || scope.ambiguous {
		return append(publishers, separate...), nil, nil
	}
	return publishers, separate, nil
}

// UncalledReusableWorkflows returns the workflows of paths that run only for other repositories: workflow_call is their
// one trigger and no job here calls them. A call counts in either form of this repository (ghworkflow.LocalCall) and as
// <owner>/<repo>/.github/workflows/<file>@<ref> with the owner and name in the address of the origin remote. Without a
// readable origin any owner and name count, so a caller is never missed.
func UncalledReusableWorkflows(ctx context.Context, repoPath string, paths []string) ([]string, error) {
	if ctx == nil {
		return nil, errors.New("reusable workflow measurement requires a context")
	}
	if len(paths) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	files, err := readWorkflowFiles(ctx, repoPath)
	if err != nil {
		return nil, fmt.Errorf("read reusable workflows: %w", err)
	}
	owner, repo, err := util.ResolveRemoteIdentity(ctx, repoPath)
	if err != nil {
		owner, repo = "", ""
	}
	calls := localCalls{owner: owner, repo: repo, reusable: map[string]bool{}, called: map[string]bool{}}
	for i := 0; i < len(files) && i < ghworkflow.MaxFiles; i++ {
		if err := calls.read(files[i]); err != nil {
			return nil, err
		}
	}
	return slices.DeleteFunc(slices.Clone(paths), func(path string) bool { return !calls.reusable[path] || calls.called[path] }), nil
}

// localCalls records, by path, the workflows a call alone starts and those a job of this repository calls.
type localCalls struct {
	owner, repo      string
	reusable, called map[string]bool
}

// read adds the triggers and the calls of one workflow file.
func (c localCalls) read(file workflowFile) error {
	spec, err := ghworkflow.Parse(file.Data)
	if err != nil {
		return fmt.Errorf("workflow %s/%s: %w", ghworkflow.Dir, file.Name, err)
	}
	c.reusable[ghworkflow.Dir+"/"+file.Name] = startedByCallAlone(&spec.On)
	for _, id := range ghworkflow.SortedJobIDs(spec.Jobs) {
		if path := c.localPath(spec.Jobs[id].Uses); path != "" {
			c.called[path] = true
		}
	}
	return nil
}

// localPath is the path of the workflow of this repository a job's uses: calls, "" for any other value.
func (c localCalls) localPath(uses string) string {
	if name, local := ghworkflow.LocalCall(uses); local {
		return ghworkflow.Dir + "/" + name
	}
	target, _, _ := strings.Cut(strings.TrimSpace(uses), "@")
	parts := strings.SplitN(target, "/", 3)
	if len(parts) != 3 || !strings.HasPrefix(parts[2], ghworkflow.Dir+"/") {
		return ""
	}
	if c.owner != "" && (!strings.EqualFold(parts[0], c.owner) || !strings.EqualFold(parts[1], c.repo)) {
		return ""
	}
	return parts[2]
}

// startedByCallAlone reports whether workflow_call is the one trigger an "on" node declares.
func startedByCallAlone(on *yaml.Node) bool {
	return slices.Equal(triggerNames(on), []string{workflowCallEvent})
}

type publisherScope struct {
	prefix       string
	disjoint     bool
	rootSelected bool
	ambiguous    bool
}

// workflowPublishesRelease checks executable steps rather than names, comments or printed text.
func (scope *publisherScope) workflowPublishesRelease(data []byte) (bool, error) {
	spec, err := ghworkflow.Parse(data)
	if err != nil {
		return false, fmt.Errorf("read release publisher: %w", err)
	}
	ids := ghworkflow.SortedJobIDs(spec.Jobs)
	found := false
	for i := 0; i < len(ids) && i < ghworkflow.MaxJobsPerFile; i++ {
		publishes, err := scope.jobPublishesRelease(spec.Jobs[ids[i]])
		if err != nil {
			return false, fmt.Errorf("job %s: %w", ids[i], err)
		}
		found = found || publishes
	}
	return found, nil
}

// jobPublishesRelease refuses oversized jobs and ignores steps that can never execute.
func (scope *publisherScope) jobPublishesRelease(job ghworkflow.Job) (bool, error) {
	if len(job.Steps) > ghworkflow.MaxStepsPerJob {
		return false, fmt.Errorf("release publisher job exceeds %d steps", ghworkflow.MaxStepsPerJob)
	}
	if ghworkflow.NeverRuns(job.If) {
		return false, nil
	}
	for i := 0; i < len(job.Steps) && i < ghworkflow.MaxStepsPerJob; i++ {
		step := job.Steps[i]
		if ghworkflow.NeverRuns(step.If) {
			continue
		}
		publishes, err := scope.stepPublishesRelease(job.If, step)
		if err != nil {
			return false, fmt.Errorf("step %d: %w", i+1, err)
		}
		if publishes {
			return true, nil
		}
	}
	return false, nil
}

// stepPublishesRelease checks scripts even after ruling out an action with a disjoint tag.
func (scope *publisherScope) stepPublishesRelease(condition string, step ghworkflow.Step) (bool, error) {
	if scope.prefix != "" && isReleasePleaseStep(strings.ToLower(step.Uses)) {
		scope.ambiguous = scope.ambiguous || scope.rootSelected || !selectsRootReleaseConfig(step)
		scope.rootSelected = true
	}
	publishes, err := actionPublishesRelease(step)
	if err != nil {
		return false, err
	}
	if publishes {
		if !scope.separateTag(condition, step) {
			return true, nil
		}
		scope.disjoint = true
	}
	return scriptPublishesRelease(step.Run)
}

// selectsRootReleaseConfig ties the component proof to the configuration the action reads.
func selectsRootReleaseConfig(step ghworkflow.Step) bool {
	action, pin, _ := strings.Cut(step.Uses, "@")
	if action != "googleapis/release-please-action" || !fullCommitSHA.MatchString(pin) ||
		step.With["config-file"] != "release-please-config.json" ||
		step.With["manifest-file"] != ".release-please-manifest.json" {
		return false
	}
	for key := range step.With {
		switch key {
		case "token", "config-file", "manifest-file":
		default:
			return false
		}
	}
	return true
}

var (
	tagOutput = regexp.MustCompile(`^needs\.[a-zA-Z_][a-zA-Z0-9_-]*\.outputs\.[a-zA-Z_][a-zA-Z0-9_-]*$`)
	tagGuard  = regexp.MustCompile(`^startsWith\(([^,]+), *'([a-zA-Z0-9_-]+)'\)$`)
)

// separateTag requires a job guard on the exact output passed to the publishing
// action. A trigger filter alone cannot constrain dispatches or an explicit tag_name.
func (scope publisherScope) separateTag(condition string, step ghworkflow.Step) bool {
	action, pin, _ := strings.Cut(step.Uses, "@")
	if scope.prefix == "" || action != "softprops/action-gh-release" || !fullCommitSHA.MatchString(pin) {
		return false
	}
	return guardedOutput(scope.prefix, condition, step.With["tag_name"])
}

// guardedOutput accepts only the exact job output checked by the job condition.
func guardedOutput(prefix, condition string, input any) bool {
	raw, isString := input.(string)
	if !isString {
		return false
	}
	value, ok := ghworkflow.UnwrapExpression(raw)
	if !ok || !strings.HasPrefix(raw, "${{") || !tagOutput.MatchString(value) {
		return false
	}
	expr, ok := ghworkflow.ConditionExpression(condition)
	match := tagGuard.FindStringSubmatch(expr)
	if !ok || match == nil || match[1] != value {
		return false
	}
	return disjointPrefixes(prefix, match[2])
}

// disjointPrefixes compares both prefix directions because Actions string comparisons ignore case.
func disjointPrefixes(a, b string) bool {
	left, right := strings.ToLower(a), strings.ToLower(b)
	return !strings.HasPrefix(left, right) && !strings.HasPrefix(right, left)
}
