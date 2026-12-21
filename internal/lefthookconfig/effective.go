// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package lefthookconfig

import (
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
)

// mergedJobs resolves named overrides before using the same job reader as the raw config.
func mergedJobs(layers []map[string]any, hook string) ([]Job, bool, error) {
	commands := map[string]any{}
	scripts := map[string]any{}
	section := map[string]any{}
	found := false
	for _, layer := range layers {
		raw, exists := layer[hook]
		if !exists {
			continue
		}
		found = true
		body := asMap(raw)
		group, jobs, err := hookCommands(body)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", hook, err)
		}
		incoming := asMap(body["scripts"])
		if len(commands)+len(scripts)+len(group)+len(incoming)+len(jobs) > MaxJobs {
			return nil, false, fmt.Errorf("too many %s jobs", hook)
		}
		overlayNamed(commands, group)
		overlayNamed(scripts, incoming)
		if err := overlayList(section, jobs); err != nil {
			return nil, false, fmt.Errorf("%s: %w", hook, err)
		}
	}
	return commandJobs(hook, commands, scripts, groupJobs(section), found)
}

// overlayNamed retains fields omitted from overrides of commands and scripts.
func overlayNamed(dest, incoming map[string]any) {
	for name, job := range incoming {
		dest[name] = overlayJob(asMap(dest[name]), asMap(job))
	}
}

// hookCommands validates hook containers before merging their contents.
func hookCommands(section map[string]any) (map[string]any, []any, error) {
	if section == nil || !unconditional(section) {
		return nil, nil, errors.New("invalid or disabled hook, or conditional execution")
	}
	group := asMap(section["commands"])
	jobs, list := section["jobs"].([]any)
	if section["scripts"] != nil && asMap(section["scripts"]) == nil {
		return nil, nil, errors.New("invalid scripts")
	}
	if (section["jobs"] != nil && !list) || (section["commands"] != nil && group == nil) {
		return nil, nil, errors.New("invalid jobs or commands")
	}
	return group, jobs, nil
}

// listOverlay pairs one hook or group with its incoming sibling list.
type listOverlay struct {
	group    map[string]any
	incoming []any
}

// groupJobs reads the list shared by a hook and each of its nested groups.
func groupJobs(group map[string]any) []any {
	jobs, ok := group["jobs"].([]any)
	if !ok {
		return nil
	}
	return jobs
}

// overlayList mirrors Lefthook's mergeJobsSlice with a queue. Each incoming job
// can enqueue at most one group, so the budget covers the root and MaxJobs children.
func overlayList(section map[string]any, jobs []any) error {
	queue := []listOverlay{{section, jobs}}
	remaining := MaxJobs
	for i := 0; i < len(queue) && i <= MaxJobs; i++ {
		list := queue[i]
		if len(list.incoming) > remaining || len(groupJobs(list.group)) > MaxJobs {
			return errors.New("too many nested job overrides")
		}
		remaining -= len(list.incoming)
		queue = list.merge(queue)
		if len(groupJobs(list.group)) > MaxJobs {
			return errors.New("too many merged jobs")
		}
	}
	return nil
}

// merge indexes inherited siblings only. A matching group keeps its children
// until their own overrides are applied, even when the new group has no jobs.
func (list listOverlay) merge(queue []listOverlay) []listOverlay {
	entries := groupJobs(list.group)
	index := make(map[string]map[string]any, len(entries))
	for _, entry := range entries {
		job := asMap(entry)
		index[field(job, "name")] = job
	}
	for _, entry := range list.incoming {
		job := asMap(entry)
		name := field(job, "name")
		base := index[name]
		if name == "" || base == nil {
			entries = append(entries, entry)
			continue
		}
		inherited := asMap(base["group"])
		override := asMap(job["group"])
		overlayJob(base, job)
		if inherited != nil && override != nil {
			queue = append(queue, listOverlay{inherited, groupJobs(override)})
			base["group"] = inherited
		}
	}
	list.group["jobs"] = entries
	return queue
}

// unconditional accepts explicit enablement, but no filters, alternate working
// directory or interactive input that could replace Git's stdin.
func unconditional(body map[string]any) bool {
	if skip := body["skip"]; skip != nil && skip != false {
		return false
	}
	if only := body["only"]; only != nil && only != true {
		return false
	}
	for _, key := range [...]string{"glob", "tags", "root", "files", "exclude", "file_types", "exclude_tags"} {
		if body[key] != nil {
			return false
		}
	}
	return body["interactive"] != true
}

// effectiveChildren refuses ambiguous jobs before following group edges. Lefthook
// dispatches run and script before group (2.2.2, internal/run/controller/job.go:40-53).
func effectiveChildren(job map[string]any) ([]any, error) {
	group := asMap(job["group"])
	if group != nil && (field(job, "run") != "" || field(job, "script") != "") {
		return nil, errors.New("job combines group with run or script")
	}
	if disabled(job) {
		return nil, nil
	}
	return groupJobs(group), nil
}

// filterRun keeps the stdin reservation when the run line cannot prove coverage.
func filterRun(job map[string]any, inherited bool) bool {
	if inherited || !unconditional(job) {
		delete(job, "run")
		return true
	}
	return false
}

// commandJobs exposes only unconditional run lines, while keeping every possible
// stdin reader. Filters on a group apply to all its descendants.
func commandJobs(hook string, commands, scripts map[string]any, entries []any, found bool) ([]Job, bool, error) {
	if len(commands)+len(scripts)+len(entries) > MaxJobs {
		return nil, false, fmt.Errorf("too many %s jobs", hook)
	}
	for _, command := range commands {
		filterRun(asMap(command), false)
	}
	var filtered [MaxJobs]bool
	for i := 0; i < len(entries) && i < MaxJobs; i++ {
		job := asMap(entries[i])
		children, err := effectiveChildren(job)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", hook, err)
		}
		filtered[i] = filterRun(job, filtered[i])
		if len(commands)+len(scripts)+len(entries)+len(children) > MaxJobs {
			return nil, false, fmt.Errorf("too many nested %s jobs", hook)
		}
		for j := range children {
			filtered[len(entries)+j] = filtered[i]
		}
		entries = append(entries, children...)
	}
	section := map[string]any{"commands": commands, "scripts": scripts, "jobs": entries}
	return Jobs(map[string]any{hook: section}), found, nil
}

// overlayJob keeps inherited fields when an override changes only part of a named job.
func overlayJob(base, override map[string]any) map[string]any {
	if base == nil {
		return override
	}
	prior := field(base, "run")
	maps.Copy(base, override)
	if run := field(override, "run"); strings.Contains(run, "{cmd}") {
		// Avoid expanding an unbounded template. Keep the placeholder visible to the caller.
		if len(prior) <= (contextopt.MaxSourceBytes-len(run))/strings.Count(run, "{cmd}") {
			base["run"] = strings.ReplaceAll(run, "{cmd}", prior)
		}
	}
	return base
}
