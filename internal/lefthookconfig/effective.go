// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package lefthookconfig

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

const maxConfigs = 32

// EffectiveHook reads one hook's command jobs from the observed lefthook.yml, its repository-relative
// extensions and the first local override. It reports whether the hook was declared. Unknown
// sources are errors so an editor never infers that a job is missing from a partial inventory.
func EffectiveHook(ctx context.Context, root string, main []byte, hook string) ([]Job, bool, error) {
	var parsed map[string]any
	if err := util.DecodeYAMLDocument(main, &parsed, util.YAMLDocumentOptions{}); err != nil {
		return nil, false, fmt.Errorf("decode Lefthook configuration: %w", err)
	}
	layers, err := hookLayers(ctx, root, parsed)
	if err != nil {
		return nil, false, err
	}
	local, err := localConfig(ctx, root)
	if err != nil {
		return nil, false, err
	}
	if local != nil {
		overrides, err := hookLayers(ctx, root, local)
		if err != nil {
			return nil, false, err
		}
		layers = append(layers, overrides...)
	}
	return mergedJobs(layers, hook)
}

// localConfig follows Lefthook's extension-first lookup order (config.Loader.loadFirst).
func localConfig(ctx context.Context, root string) (map[string]any, error) {
	for _, ext := range []string{".yml", ".yaml", ".json", ".jsonc", ".toml"} {
		for _, name := range []string{"lefthook-local", ".lefthook-local", ".config/lefthook-local"} {
			parsed, err := readConfig(ctx, root, name+ext)
			if err != nil || parsed != nil {
				return parsed, err
			}
		}
	}
	return nil, nil
}

// readConfig reads a bounded regular file below root without following symlinks.
func readConfig(ctx context.Context, root, path string) (map[string]any, error) {
	if !filepath.IsLocal(path) || strings.ContainsAny(path, "*?[\\") {
		return nil, fmt.Errorf("unsupported Lefthook configuration path %q", path)
	}
	data, exists, err := contextopt.ObserveSnapshotIn(ctx, root, filepath.FromSlash(path))
	if err != nil || !exists {
		return nil, err
	}
	parsed := map[string]any{}
	switch filepath.Ext(path) {
	case ".yml", ".yaml", ".json":
		err = util.DecodeYAMLDocument(data, &parsed, util.YAMLDocumentOptions{})
	case ".toml":
		err = util.DecodeTOML(path, data, &parsed)
	default:
		return nil, fmt.Errorf("unsupported Lefthook configuration %q", path)
	}
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	return parsed, nil
}

// hookLayers visits extensions depth first in declaration order. Lefthook resolves even
// nested extends from the repository root and applies each extension over its parent.
func hookLayers(ctx context.Context, root string, main map[string]any) ([]map[string]any, error) {
	layers := []map[string]any{main}
	seen := map[string]bool{}
	var pending []any
	for i := 0; i < len(layers) && i < maxConfigs; i++ {
		next, err := queueExtensions(layers[i], pending, len(layers))
		if err != nil {
			return nil, err
		}
		pending = next
		if len(pending) == 0 {
			break
		}
		path, ok := pending[0].(string)
		if !ok || seen[filepath.Clean(path)] {
			return nil, errors.New("invalid or repeated Lefthook extension")
		}
		seen[filepath.Clean(path)] = true
		parsed, err := readConfig(ctx, root, path)
		if err != nil {
			return nil, err
		}
		if parsed == nil {
			return nil, fmt.Errorf("missing Lefthook extension %q", path)
		}
		layers = append(layers, parsed)
		pending = pending[1:]
	}
	return layers, nil
}

// queueExtensions prepends this file's extensions and refuses partial or unbounded reads.
func queueExtensions(layer map[string]any, pending []any, loaded int) ([]any, error) {
	if layer["remotes"] != nil {
		return nil, errors.New("cannot inspect remote Lefthook configurations")
	}
	extends := layer["extends"]
	paths, list := extends.([]any)
	if !list && extends != nil {
		paths = []any{extends}
	}
	if loaded+len(paths)+len(pending) > maxConfigs {
		return nil, errors.New("too many Lefthook extensions")
	}
	return slices.Concat(paths, pending), nil
}

// mergedJobs resolves named overrides before using the same job reader as the raw config.
func mergedJobs(layers []map[string]any, hook string) ([]Job, bool, error) {
	commands := map[string]any{}
	var entries []any
	index := map[string]int{}
	found := false
	for _, layer := range layers {
		raw, exists := layer[hook]
		if !exists {
			continue
		}
		found = true
		group, jobs, err := hookCommands(asMap(raw))
		if err != nil {
			return nil, false, fmt.Errorf("%s: %w", hook, err)
		}
		if len(commands)+len(entries)+len(group)+len(jobs) > MaxJobs {
			return nil, false, fmt.Errorf("too many %s jobs", hook)
		}
		for name, command := range group {
			commands[name] = overlayJob(asMap(commands[name]), asMap(command))
		}
		entries = overlayList(entries, jobs, index)
	}
	return commandJobs(hook, commands, entries, found)
}

// hookCommands checks the two command containers before merging their contents.
func hookCommands(section map[string]any) (map[string]any, []any, error) {
	if section == nil || section["skip"] == true {
		return nil, nil, errors.New("invalid or disabled hook")
	}
	group := asMap(section["commands"])
	jobs, list := section["jobs"].([]any)
	if (section["jobs"] != nil && !list) || (section["commands"] != nil && group == nil) {
		return nil, nil, errors.New("invalid jobs or commands")
	}
	return group, jobs, nil
}

// overlayList combines named jobs and appends unnamed entries in declaration order.
func overlayList(entries, jobs []any, index map[string]int) []any {
	for _, entry := range jobs {
		name := field(asMap(entry), "name")
		if at, ok := index[name]; name != "" && ok {
			entries[at] = overlayJob(asMap(entries[at]), asMap(entry))
			continue
		}
		index[name] = len(entries)
		entries = append(entries, entry)
	}
	return entries
}

// commandJobs includes nested group commands but never credits a literal skip as a run.
func commandJobs(hook string, commands map[string]any, entries []any, found bool) ([]Job, bool, error) {
	for _, command := range commands {
		if job := asMap(command); job["skip"] == true {
			delete(job, "run")
		}
	}
	for i := 0; i < len(entries) && i < MaxJobs; i++ {
		job := asMap(entries[i])
		if job["skip"] == true {
			delete(job, "run")
			continue
		}
		children, nested := asMap(job["group"])["jobs"].([]any)
		if !nested {
			continue
		}
		if len(commands)+len(entries)+len(children) > MaxJobs {
			return nil, false, fmt.Errorf("too many nested %s jobs", hook)
		}
		entries = append(entries, children...)
	}
	section := map[string]any{"commands": commands, "jobs": entries}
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
