// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package lefthookconfig

import (
	"errors"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// lefthookCmdPlaceholder is the template Lefthook replaces when an override wraps an inherited run command.
	lefthookCmdPlaceholder = "{cmd}"
	// maxMergeOperations bounds iterative map and job-slice merge steps (HISS-02).
	maxMergeOperations = 4096
)

type mapMergePair struct {
	src  map[string]any
	dest map[string]any
}

type jobsMergeTask struct {
	src    []any
	holder map[string]any
	key    string
}

// mergeConfigMaps merges src onto dest following Lefthook v2.2.2 loader semantics without recursion (HISS-01).
func mergeConfigMaps(src, dest map[string]any) error {
	nonHookSrc := make(map[string]any, len(src))
	count := 0
	for k, srcVal := range src {
		if count >= maxMergeOperations {
			return errors.New("lefthookconfig: configuration key count exceeds merge bound")
		}
		count++
		srcHook, srcIsMap := srcVal.(map[string]any)
		destHook, destIsMap := dest[k].(map[string]any)
		if srcIsMap && destIsMap {
			if err := mergeHookSection(srcHook, destHook); err != nil {
				return err
			}
			continue
		}
		nonHookSrc[k] = srcVal
	}
	return deepMergeMapsIterative(nonHookSrc, dest)
}

// mergeHookSection merges one hook mapping (commands {cmd} templates, jobs by name, setup concatenation).
func mergeHookSection(srcHook, destHook map[string]any) error {
	prevRuns := snapshotCommandRuns(destHook["commands"])
	srcJobs, srcHasJobs := srcHook["jobs"].([]any)
	destJobs, destHasJobs := destHook["jobs"].([]any)
	var mergedJobs []any
	if srcHasJobs && destHasJobs {
		var err error
		mergedJobs, err = mergeJobsSliceIterative(srcJobs, destJobs)
		if err != nil {
			return err
		}
	}
	srcSetup, srcHasSetup := srcHook["setup"].([]any)
	destSetup, destHasSetup := destHook["setup"].([]any)

	srcCmdRuns := snapshotCommandRuns(srcHook["commands"])
	if err := deepMergeMapsIterative(srcHook, destHook); err != nil {
		return err
	}
	applyCommandRunTemplates(destHook["commands"], srcCmdRuns, prevRuns)
	if srcHasJobs && destHasJobs {
		destHook["jobs"] = mergedJobs
	}
	if srcHasSetup && destHasSetup {
		destHook["setup"] = slices.Concat(destSetup, srcSetup)
	}
	return nil
}

// snapshotCommandRuns records existing string run lines by command name prior to map merge.
func snapshotCommandRuns(commandsAny any) map[string]string {
	cmds, ok := commandsAny.(map[string]any)
	if !ok || len(cmds) == 0 {
		return nil
	}
	runs := make(map[string]string, len(cmds))
	count := 0
	for name, raw := range cmds {
		if count >= MaxJobs {
			break
		}
		count++
		if run := Field(asMap(raw), "run"); run != "" {
			runs[name] = run
		}
	}
	return runs
}

// applyCommandRunTemplates substitutes '{cmd}' in commands overridden by srcRuns using baseRuns.
func applyCommandRunTemplates(commandsAny any, srcRuns, baseRuns map[string]string) {
	if len(baseRuns) == 0 || len(srcRuns) == 0 {
		return
	}
	cmds, ok := commandsAny.(map[string]any)
	if !ok {
		return
	}
	count := 0
	for name, srcRun := range srcRuns {
		if count >= MaxJobs {
			break
		}
		count++
		baseRun, hasBase := baseRuns[name]
		cmdMap := asMap(cmds[name])
		if hasBase && cmdMap != nil && strings.Contains(srcRun, lefthookCmdPlaceholder) {
			cmdMap["run"] = strings.ReplaceAll(srcRun, lefthookCmdPlaceholder, baseRun)
		}
	}
}

// deepMergeMapsIterative merges nested map[string]any values from src onto dest using an explicit stack (HISS-01).
func deepMergeMapsIterative(src, dest map[string]any) error {
	stack := []mapMergePair{{src: src, dest: dest}}
	for step := 0; len(stack) > 0 && step < maxMergeOperations; step++ {
		pair := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		keyCount := 0
		for k, val := range pair.src {
			if keyCount >= maxMergeOperations {
				return errors.New("lefthookconfig: map size exceeds merge bound")
			}
			keyCount++
			srcSub, isSrcMap := val.(map[string]any)
			if !isSrcMap {
				pair.dest[k] = val
				continue
			}
			destSub, isDestMap := pair.dest[k].(map[string]any)
			if !isDestMap {
				destSub = make(map[string]any, len(srcSub))
				pair.dest[k] = destSub
			}
			stack = append(stack, mapMergePair{src: srcSub, dest: destSub})
		}
	}
	if len(stack) > 0 {
		return errors.New("lefthookconfig: nested map merge exceeded bound")
	}
	return nil
}

// mergeJobsSliceIterative merges src jobs into dest jobs by name (including nested group.jobs) without recursion (HISS-01).
func mergeJobsSliceIterative(src, dest []any) ([]any, error) {
	rootHolder := map[string]any{"jobs": dest}
	queue := []jobsMergeTask{{src: src, holder: rootHolder, key: "jobs"}}
	for step := 0; len(queue) > 0 && step < maxMergeOperations; step++ {
		task := queue[0]
		queue = queue[1:]
		merged, followups, err := mergeOneJobsFrame(task.src, util.AnySlice(task.holder[task.key]))
		if err != nil {
			return nil, err
		}
		task.holder[task.key] = merged
		queue = append(queue, followups...)
	}
	if len(queue) > 0 {
		return nil, errors.New("lefthookconfig: nested job group merge exceeded bound")
	}
	return util.AnySlice(rootHolder["jobs"]), nil
}

// mergeOneJobsFrame merges one level of jobs slice entries and returns nested group merge tasks.
func mergeOneJobsFrame(src, dest []any) ([]any, []jobsMergeTask, error) {
	if len(src)+len(dest) > MaxJobs*2 {
		return nil, nil, errors.New("lefthookconfig: jobs list exceeds bound")
	}
	byName, result := indexDestJobsByName(dest, len(src))
	var followups []jobsMergeTask
	for i := 0; i < len(src) && i < MaxJobs*2; i++ {
		var err error
		result, followups, err = mergeOrAppendSrcJob(src[i], byName, result, followups)
		if err != nil {
			return nil, nil, err
		}
	}
	return result, followups, nil
}

// indexDestJobsByName indexes named destination jobs while preserving order in result.
func indexDestJobsByName(dest []any, extraCap int) (map[string]map[string]any, []any) {
	byName := make(map[string]map[string]any, len(dest))
	result := make([]any, 0, len(dest)+extraCap)
	for i := 0; i < len(dest) && i < MaxJobs*2; i++ {
		destMap, ok := dest[i].(map[string]any)
		if !ok {
			continue
		}
		if name, hasName := destMap["name"].(string); hasName {
			byName[name] = destMap
		}
		result = append(result, destMap)
	}
	return byName, result
}

// mergeOrAppendSrcJob merges a named src job onto its matching dest job or appends it to result.
func mergeOrAppendSrcJob(rawSrc any, byName map[string]map[string]any, result []any, followups []jobsMergeTask) ([]any, []jobsMergeTask, error) {
	srcMap, ok := rawSrc.(map[string]any)
	if !ok {
		return result, followups, nil
	}
	if name, hasName := srcMap["name"].(string); hasName {
		if destMap, exists := byName[name]; exists {
			nextTask, err := mergeNamedJobMaps(srcMap, destMap)
			if err != nil {
				return nil, nil, err
			}
			if nextTask != nil {
				followups = append(followups, *nextTask)
			}
			return result, followups, nil
		}
	}
	return append(result, srcMap), followups, nil
}

// mergeNamedJobMaps merges srcMap onto destMap, preserving both group.jobs slices for iterative child merging.
func mergeNamedJobMaps(srcMap, destMap map[string]any) (*jobsMergeTask, error) {
	srcSub := nestedGroupJobs(srcMap)
	destSub := nestedGroupJobs(destMap)
	srcCopy := make(map[string]any, len(srcMap))
	count := 0
	for k, v := range srcMap {
		if count >= maxMergeOperations {
			return nil, errors.New("lefthookconfig: job field count exceeds bound")
		}
		count++
		srcCopy[k] = v
	}
	if srcRun, ok := srcCopy["run"].(string); ok {
		if destRun, hasDest := destMap["run"].(string); hasDest {
			srcCopy["run"] = strings.ReplaceAll(srcRun, lefthookCmdPlaceholder, destRun)
		}
	}
	if err := deepMergeMapsIterative(srcCopy, destMap); err != nil {
		return nil, err
	}
	if len(destSub) > 0 && len(srcSub) > 0 {
		if destGroup, ok := destMap["group"].(map[string]any); ok {
			destGroup["jobs"] = destSub
			return &jobsMergeTask{src: srcSub, holder: destGroup, key: "jobs"}, nil
		}
	}
	return nil, nil
}

// nestedGroupJobs returns job["group"]["jobs"] when present as a slice.
func nestedGroupJobs(job map[string]any) []any {
	group, ok := job["group"].(map[string]any)
	if !ok {
		return nil
	}
	return util.AnySlice(group["jobs"])
}
