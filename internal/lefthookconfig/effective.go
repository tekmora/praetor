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
	if section == nil || section["skip"] == true || section["only"] == false {
		return nil, nil, errors.New("invalid or disabled hook")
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

// commandJobs includes nested group commands but never credits a literal skip as a run.
func commandJobs(hook string, commands, scripts map[string]any, entries []any, found bool) ([]Job, bool, error) {
	if len(commands)+len(scripts)+len(entries) > MaxJobs {
		return nil, false, fmt.Errorf("too many %s jobs", hook)
	}
	for _, command := range commands {
		if job := asMap(command); job["skip"] == true {
			delete(job, "run")
		}
	}
	for i := 0; i < len(entries) && i < MaxJobs; i++ {
		job := asMap(entries[i])
		if job["skip"] == true || job["only"] == false {
			delete(job, "run")
			continue
		}
		children := groupJobs(asMap(job["group"]))
		if len(commands)+len(scripts)+len(entries)+len(children) > MaxJobs {
			return nil, false, fmt.Errorf("too many nested %s jobs", hook)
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
