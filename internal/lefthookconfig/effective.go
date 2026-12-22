// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package lefthookconfig

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/strictjson"
)

// hookJSONOptions gives policy layers and merged dumps the same bounds and case-sensitive keys.
func hookJSONOptions() strictjson.Options {
	return strictjson.Options{MaxBytes: contextopt.MaxSourceBytes, MaxDepth: MaxJobs*3 + 4, Names: strictjson.ExactNames}
}

// dumpJobs reads only the hook Lefthook actually produced. An empty hook is
// distinct from one absent from the dump, and neither proves coverage.
func dumpJobs(data []byte, hook string) ([]Job, bool, error) {
	var config map[string]any
	if err := strictjson.Decode(data, &config, hookJSONOptions()); err != nil {
		return nil, false, fmt.Errorf("invalid lefthook dump JSON: %w", err)
	}
	if config == nil {
		return nil, false, errors.New("invalid lefthook dump JSON object")
	}
	raw, found := config[hook]
	if !found {
		return nil, false, nil
	}
	body := asMap(raw)
	if asMap(config["templates"])["files"] != nil {
		return nil, false, errors.New("custom Lefthook template overrides {files}")
	}
	commands, entries, err := hookCommands(body)
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", hook, err)
	}
	return commandJobs(hook, commands, asMap(body["scripts"]), entries)
}

// hookCommands validates hook containers in a merged dump.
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

// groupJobs reads the list shared by a hook and each of its nested groups.
func groupJobs(group map[string]any) []any {
	jobs, ok := group["jobs"].([]any)
	if !ok {
		return nil
	}
	return jobs
}

// unconditional permits only known hook options that do not restrict execution.
func unconditional(body map[string]any) bool {
	return onlyKeys(body, "commands", "scripts", "jobs", "parallel", "follow", "skip", "only") && enabled(body)
}

// enabled accepts explicit enablement and the default without filters.
func enabled(body map[string]any) bool {
	skip, hasSkip := body["skip"]
	only, hasOnly := body["only"]
	return (!hasSkip || skip == false) && (!hasOnly || only == true)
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

// onlyKeys rejects new execution options until their effect on coverage is known.
func onlyKeys(body map[string]any, keys ...string) bool {
	if len(body) > len(keys) {
		return false
	}
	for key := range body {
		if !slices.Contains(keys, key) {
			return false
		}
	}
	return true
}

// plainJob checks the merged job, including fields inherited from other layers.
// Lefthook appends args to run and passes a group wrapper's env to its children.
func plainJob(job map[string]any) bool {
	if _, grouped := job["group"]; grouped {
		return onlyKeys(job, "name", "group") && onlyKeys(asMap(job["group"]), "jobs", "parallel")
	}
	return enabled(job) && onlyKeys(job, "name", "run", "use_stdin", "skip", "only", "fail_text", "timeout", "files")
}

// filterRun preserves the rejected text for diagnostics. Admission of a files
// command depends on the exact pair of files and run, checked by the caller.
func (j *Job) filterRun(body map[string]any, filtered bool) {
	if filtered || (j.UseStdin && body["use_stdin"] != true) {
		j.RejectedRun = field(body, "run")
		j.Run = ""
	}
}

// commandJobs exposes only unconditional run lines, while keeping every possible
// stdin reader. Filters on a group apply to all its descendants.
func commandJobs(hook string, commands, scripts map[string]any, entries []any) ([]Job, bool, error) {
	if len(commands)+len(scripts)+len(entries) > MaxJobs {
		return nil, false, fmt.Errorf("too many %s jobs", hook)
	}
	var filtered [MaxJobs]bool
	for i := 0; i < len(entries) && i < MaxJobs; i++ {
		job := asMap(entries[i])
		children, err := effectiveChildren(job)
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", hook, err)
		}
		filtered[i] = filtered[i] || !plainJob(job)
		if len(commands)+len(scripts)+len(entries)+len(children) > MaxJobs {
			return nil, false, fmt.Errorf("too many nested %s jobs", hook)
		}
		for j := range children {
			filtered[len(entries)+j] = filtered[i]
		}
		entries = append(entries, children...)
	}
	jobs := appendMapJobs(nil, hook, "commands", commands)
	for i, job := range jobs {
		body := asMap(commands[strings.TrimPrefix(job.Name, "commands/")])
		jobs[i].filterRun(body, !plainJob(body))
	}
	jobs = appendMapJobs(jobs, hook, "scripts", scripts)
	offset := len(jobs)
	jobs = appendListJobs(jobs, hook, entries)
	for i, entry := range entries {
		jobs[offset+i].filterRun(asMap(entry), filtered[i])
	}
	return jobs, true, nil
}
