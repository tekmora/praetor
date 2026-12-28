// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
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
	expr, ok := ghworkflow.UnwrapExpression(condition)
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
