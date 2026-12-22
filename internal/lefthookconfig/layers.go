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
	"github.com/cordanaLLM/praetor/internal/strictjson"
	"github.com/cordanaLLM/praetor/internal/util"
)

const maxConfigs = 32

// Inspection binds the configuration exported from Git to its publication guard.
type Inspection struct {
	Untracked []string
	sources   []source
	files     map[string][]byte
	policy    bool
}

// source tracks worktree and index independently, including missing candidates.
type source struct {
	path, object              string
	digest                    [sha256.Size]byte
	exists, untracked, onDisk bool
}

// observe keeps the worktree guard while reading adoption inputs from the index.
// A deleted working copy must not hide a tracked override.
func (in *Inspection) observe(ctx context.Context, root, path string) (source, []byte, error) {
	data, exists, err := contextopt.ObserveSnapshotIn(ctx, root, filepath.FromSlash(path))
	src := source{path: path, exists: exists, onDisk: exists, digest: sha256.Sum256(data)}
	if err != nil || in.policy {
		return src, data, err
	}
	src.object, err = indexObject(ctx, root, path)
	if err != nil || src.object == "" {
		src.untracked = exists
		return src, nil, err
	}
	blob, err := util.RunGitProbe(ctx, root, contextopt.MaxSourceBytes, "cat-file", "blob", src.object)
	if err != nil {
		return src, nil, fmt.Errorf("export indexed blob: %w", err)
	}
	src.exists = true
	return src, blob.Stdout, nil
}

// indexObject accepts a single regular stage-zero entry. Reading blobs directly
// avoids checkout filters and exporting unrelated repository files or symlinks.
func indexObject(ctx context.Context, root, path string) (string, error) {
	result, err := util.RunGitProbe(ctx, root, contextopt.MaxSourceBytes, "--literal-pathspecs", "ls-files", "--stage", "-z", "--", path)
	if err != nil {
		return "", fmt.Errorf("list index: %w", err)
	}
	if len(result.Stdout) == 0 {
		return "", nil
	}
	meta, name, _ := strings.Cut(string(result.Stdout), "\t")
	fields := strings.Fields(meta)
	if name != path+"\x00" || len(fields) != 3 || fields[2] != "0" || (fields[0] != "100644" && fields[0] != "100755") {
		return "", fmt.Errorf("expected a regular, unconflicted index entry for %q", path)
	}
	return fields[1], nil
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

// Inspect gathers the tracked root, its extensions and the first tracked local
// override. Only Lefthook decides how their hooks combine.
func (in *Inspection) Inspect(ctx context.Context, root string, main []byte) error {
	*in = Inspection{files: make(map[string][]byte)}
	parsed, _, err := in.read(ctx, root, "lefthook.yml")
	if err != nil {
		return err
	}
	indexed, _ := util.NormalizeLineEndings(string(in.files["lefthook.yml"]))
	current, _ := util.NormalizeLineEndings(string(main))
	if parsed == nil || current != indexed {
		return errors.New("stage lefthook.yml before inspecting its pre-push hook")
	}
	if _, err := in.layers(ctx, root, parsed); err != nil {
		return err
	}
	local, err := in.localConfig(ctx, root)
	if err != nil || local == nil {
		return err
	}
	if reflect.DeepEqual(Extensions(parsed), Extensions(local)) {
		delete(local, "extends")
	}
	_, err = in.layers(ctx, root, local)
	return err
}

// PolicyLayers returns the root and its declared policy files for rule evidence.
// Registry evidence requires all files and confines extensions to .config/lefthook/.
// It reads local declarations by suffix and never follows remotes.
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
	if !in.policy {
		in.files[path] = data
		if !slices.Contains([]string{".yml", ".yaml", ".json", ".toml"}, filepath.Ext(path)) {
			return nil, src.exists, fmt.Errorf("unsupported Lefthook configuration %q", path)
		}
	}
	parsed, err := in.decodeLayer(path, data)
	if err != nil {
		return nil, src.exists, fmt.Errorf("read %q: %w", path, err)
	}
	if parsed == nil {
		parsed = map[string]any{}
	}
	return parsed, src.exists, nil
}

// decodeLayer keeps the indexed inspection formats separate from rule evidence.
// Legacy policy files can contain YAML under any suffix. A repeated JSON key
// is conclusive even when YAML would treat an adjacent comment as part of the key.
func (in *Inspection) decodeLayer(path string, data []byte) (map[string]any, error) {
	var parsed map[string]any
	ext := filepath.Ext(path)
	switch {
	case in.policy && (ext == ".json" || ext == ".jsonc"):
		opts := hookJSONOptions()
		opts.Dialect = strictjson.JSONC
		opts.Messages.Duplicate = "duplicate JSON key %q"
		err := strictjson.Decode(data, &parsed, opts)
		if err == nil || errors.Is(err, strictjson.ErrDuplicate) {
			return parsed, err
		}
	case ext == ".toml":
		err := util.DecodeTOML(path, data, &parsed)
		if err == nil || !in.policy {
			return parsed, err
		}
	}
	var layer map[string]any
	err := util.DecodeYAMLDocument(data, &layer, util.YAMLDocumentOptions{AllowEmpty: true})
	return layer, err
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
	if strings.EqualFold(strings.SplitN(clean, "/", 2)[0], ".git") {
		return "", fmt.Errorf("unsafe Lefthook extension %q", path)
	}
	if in.policy && !strings.HasPrefix(clean, ".config/lefthook/") {
		return "", fmt.Errorf("unsafe Lefthook extension %q", path)
	}
	return clean, nil
}
