// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package lefthookconfig

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

const maxConfigs = 32

// Inspection records the inputs to one hook decision. The zero value uses strict
// adoption rules for formats and remotes. TrackedOnly limits optional layers to
// files in the Git index. The supplied main document is always the edit target.
type Inspection struct {
	TrackedOnly bool
	Untracked   []string
	sources     []source
	policy      bool
}

// source distinguishes a missing candidate from an empty file and tracks index membership.
type source struct {
	path              string
	digest            [sha256.Size]byte
	exists, untracked bool
}

// observe reads a confined snapshot and checks Git membership only for existing layers.
func (in *Inspection) observe(ctx context.Context, root, path string) (source, []byte, error) {
	data, exists, err := contextopt.ObserveSnapshotIn(ctx, root, filepath.FromSlash(path))
	src := source{path: path, exists: exists, digest: sha256.Sum256(data)}
	if err != nil || !exists || !in.TrackedOnly {
		return src, data, err
	}
	untracked, err := util.GitUntrackedPaths(ctx, root, []string{path})
	src.untracked = len(untracked) != 0
	return src, data, err
}

// Verify compares every inspected layer, including absent higher-priority local names,
// immediately before the caller publishes the separately guarded main document.
func (in *Inspection) Verify(ctx context.Context, root string) error {
	for _, prior := range in.sources {
		current, _, err := in.observe(ctx, root, prior.path)
		if err != nil {
			return fmt.Errorf("recheck %q: %w", prior.path, err)
		}
		if current != prior {
			return fmt.Errorf("layer %q changed since inspection", prior.path)
		}
	}
	return nil
}

// EffectiveHook reads the supplied root, its extensions and the first local override.
// Lefthook skips a local extension list identical to the main list (loader.go:194).
func (in *Inspection) EffectiveHook(ctx context.Context, root string, main []byte, hook string) ([]Job, bool, error) {
	in.sources = nil
	in.Untracked = nil
	var parsed map[string]any
	if err := util.DecodeYAMLDocument(main, &parsed, util.YAMLDocumentOptions{}); err != nil {
		return nil, false, fmt.Errorf("decode Lefthook configuration: %w", err)
	}
	layers, err := in.layers(ctx, root, parsed)
	if err != nil {
		return nil, false, err
	}
	local, err := in.localConfig(ctx, root)
	if err != nil {
		return nil, false, err
	}
	if local != nil {
		if reflect.DeepEqual(Extensions(parsed), Extensions(local)) {
			delete(local, "extends")
		}
		overrides, err := in.layers(ctx, root, local)
		if err != nil {
			return nil, false, err
		}
		layers = append(layers, overrides...)
	}
	return mergedJobs(layers, hook)
}

// PolicyLayers returns the root and its declared policy files for rule evidence.
// Registry evidence requires all files and confines extensions to .config/lefthook/.
// It reads local declarations as YAML regardless of suffix and never follows remotes.
func PolicyLayers(ctx context.Context, root string) ([]map[string]any, error) {
	in := Inspection{policy: true}
	main, _, err := in.read(ctx, root, "lefthook.yml")
	if err != nil {
		return nil, err
	}
	return in.layers(ctx, root, main)
}

// localConfig follows the extension-first lookup in Lefthook's Loader.loadFirst.
func (in *Inspection) localConfig(ctx context.Context, root string) (map[string]any, error) {
	for _, ext := range []string{".yml", ".yaml", ".json", ".jsonc", ".toml"} {
		for _, name := range []string{"lefthook-local", ".lefthook-local", ".config/lefthook-local"} {
			parsed, _, err := in.read(ctx, root, name+ext)
			if err != nil || parsed != nil {
				return parsed, err
			}
		}
	}
	return nil, nil
}

// read records even missing paths. Lefthook treats a missing literal extension as
// an unmatched glob, and an empty or null document still wins local file selection.
func (in *Inspection) read(ctx context.Context, root, path string) (map[string]any, bool, error) {
	src, data, err := in.observe(ctx, root, path)
	if err != nil {
		return nil, src.exists, fmt.Errorf("read %q: %w", path, err)
	}
	in.sources = append(in.sources, src)
	if src.untracked {
		in.Untracked = append(in.Untracked, path)
		return nil, src.exists, nil
	}
	if !src.exists {
		if in.policy {
			return nil, src.exists, fmt.Errorf("missing Lefthook policy %q", path)
		}
		return nil, src.exists, nil
	}
	var parsed map[string]any
	ext := filepath.Ext(path)
	switch {
	case in.policy, ext == ".yml", ext == ".yaml", ext == ".json":
		err = util.DecodeYAMLDocument(data, &parsed, util.YAMLDocumentOptions{AllowEmpty: true})
	case ext == ".toml":
		err = util.DecodeTOML(path, data, &parsed)
	default:
		return nil, src.exists, fmt.Errorf("unsupported Lefthook configuration %q", path)
	}
	if err != nil {
		return nil, src.exists, fmt.Errorf("read %q: %w", path, err)
	}
	if parsed == nil {
		parsed = map[string]any{}
	}
	return parsed, src.exists, nil
}

// Extensions mirrors Koanf's list-only lookup. A scalar extends names no files.
func Extensions(layer map[string]any) []any {
	paths, ok := layer["extends"].([]any)
	if !ok {
		return nil
	}
	return paths
}

// layers traverses extensions depth first without recursion. Missing candidates
// consume the same budget as present ones. Each tree has its own visited set.
func (in *Inspection) layers(ctx context.Context, root string, main map[string]any) ([]map[string]any, error) {
	limit := maxConfigs
	if in.policy {
		limit = 16
	}
	layers := []map[string]any{main}
	seen := map[string]bool{}
	var pending []any
	for i := 0; i < limit; i++ {
		layer := layers[i]
		if !in.policy && layer["remotes"] != nil {
			return nil, errors.New("cannot inspect remote Lefthook configurations")
		}
		paths := Extensions(layer)
		if len(layers)+len(paths)+len(pending) > limit {
			return nil, errors.New("too many Lefthook extensions")
		}
		pending = slices.Concat(paths, pending)
		if len(pending) == 0 {
			break
		}
		path, err := in.extensionPath(pending[0])
		if err != nil {
			return nil, err
		}
		if seen[path] {
			return nil, errors.New("repeated Lefthook extension")
		}
		next, exists, err := in.read(ctx, root, path)
		if err != nil {
			return nil, err
		}
		// Lefthook marks only glob matches as visited (2.2.2, loader.go:345-354).
		seen[path] = exists
		layers = append(layers, next)
		pending = pending[1:]
	}
	return layers, nil
}

// extensionPath validates the original path before cleaning aliases for cycle detection.
func (in *Inspection) extensionPath(value any) (string, error) {
	path, ok := value.(string)
	if !ok || !filepath.IsLocal(path) || strings.ContainsAny(path, "*?[\\") {
		return "", fmt.Errorf("unsupported Lefthook configuration path %q", path)
	}
	clean := filepath.ToSlash(filepath.Clean(path))
	if in.policy && !strings.HasPrefix(clean, ".config/lefthook/") {
		return "", fmt.Errorf("unsafe Lefthook extension %q", path)
	}
	return clean, nil
}
