// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package lefthookconfig

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/strictjson"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/pelletier/go-toml/v2"
)

const (
	// MaxConfigBytes bounds the byte size of any single Lefthook configuration file (HISS-02).
	MaxConfigBytes = 1 << 20
	// MaxConfigFiles bounds the total number of Lefthook configuration files loaded per resolution (HISS-02).
	MaxConfigFiles = 128
	// MaxExtendsPerFile bounds extends entries per Lefthook configuration file (HISS-02).
	MaxExtendsPerFile = 64
	// MaxRemotes bounds remotes entries in Lefthook configuration (HISS-02).
	MaxRemotes = 32
	// MaxRemoteConfigs bounds configs paths per remote entry (HISS-02).
	MaxRemoteConfigs = 32
	// maxJSONConfigDepth bounds JSON/JSONC container nesting depth (HISS-02).
	maxJSONConfigDepth = 32
	// lefthookRemotesSubdir is Lefthook's directory name under .git/info (lefthook/v2 internal/git/remote.go).
	lefthookRemotesSubdir = "lefthook-remotes"
	// defaultRemoteConfigName is Lefthook's default remote config filename when configs is omitted.
	defaultRemoteConfigName = "lefthook.yml"
)

var (
	mainConfigBaseNames  = [...]string{"lefthook", ".lefthook", ".config/lefthook"}
	localConfigBaseNames = [...]string{"lefthook-local", ".lefthook-local", ".config/lefthook-local"}
	configExtensions     = [...]string{".yml", ".yaml", ".json", ".jsonc", ".toml"}
)

// LoadOptions configures effective Lefthook configuration resolution for a repository working tree.
type LoadOptions struct {
	WorkTreeRoot   string
	GitInfoDir     string
	ConfigOverride string
}

type remoteSpec struct {
	gitURL  string
	ref     string
	configs []string
}

// RemoteDirectoryName computes Lefthook's .git/info/lefthook-remotes subdirectory name for gitURL and ref.
func RemoteDirectoryName(gitURL, ref string) string {
	slashURL := strings.TrimRight(util.NormalizeSlashes(gitURL), "/")
	name := path.Base(strings.TrimSuffix(slashURL, path.Ext(slashURL)))
	if ref != "" {
		escaped := strings.ReplaceAll(ref, "-", "--")
		name = name + "-" + strings.ReplaceAll(escaped, "/", "-")
	}
	return name
}

// LoadEffectiveFromEnv resolves the effective Lefthook configuration honoring LEFTHOOK_CONFIG when set.
func LoadEffectiveFromEnv(workTreeRoot, gitInfoDir string) (map[string]any, bool, error) {
	return LoadEffective(LoadOptions{
		WorkTreeRoot:   workTreeRoot,
		GitInfoDir:     gitInfoDir,
		ConfigOverride: os.Getenv("LEFTHOOK_CONFIG"),
	})
}

// LoadEffective resolves and merges main, extends, remotes, and local Lefthook configuration files (fail closed).
func LoadEffective(opts LoadOptions) (_ map[string]any, _ bool, retErr error) {
	if opts.WorkTreeRoot == "" {
		return nil, false, errors.New("lefthookconfig: worktree root is required")
	}
	root, err := os.OpenRoot(opts.WorkTreeRoot)
	if err != nil {
		return nil, false, fmt.Errorf("lefthookconfig: open worktree root: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, root.Close()) }()

	mainMap, mainLabel, localRel, found, err := loadMainAndLocalCandidates(root, opts.WorkTreeRoot, opts.ConfigOverride)
	if err != nil || !found {
		return nil, false, err
	}
	secondary, err := buildSecondaryConfig(root, opts.GitInfoDir, mainMap, mainLabel, localRel)
	if err != nil {
		return nil, false, err
	}
	if err := mergeConfigMaps(secondary, mainMap); err != nil {
		return nil, false, err
	}
	return mainMap, true, nil
}

// buildSecondaryConfig loads main extends, remotes, local config, and local extends in Lefthook v2.2.2 precedence order.
func buildSecondaryConfig(root *os.Root, gitInfoDir string, mainMap map[string]any, mainLabel, localRel string) (map[string]any, error) {
	mainExtends, _, err := extractExtendsList(mainMap, mainLabel)
	if err != nil {
		return nil, err
	}
	remotes, err := extractRemotesList(mainMap, mainLabel)
	if err != nil {
		return nil, err
	}
	secondary := make(map[string]any)
	budget := MaxConfigFiles
	if err := loadExtendsInto(secondary, root, ".", mainExtends, "", &budget); err != nil {
		return nil, err
	}
	delete(secondary, "extends")
	if err := loadRemotesInto(secondary, gitInfoDir, remotes, &budget); err != nil {
		return nil, err
	}
	delete(secondary, "lefthook")
	if localRel != "" {
		if err := applyLocalConfig(secondary, root, localRel, mainExtends, &budget); err != nil {
			return nil, err
		}
	}
	return secondary, nil
}

// applyLocalConfig loads localRel onto secondary and resolves any distinct local extends list.
func applyLocalConfig(secondary map[string]any, root *os.Root, localRel string, mainExtends []string, budget *int) error {
	localMap, err := readAndParseConfig(root, localRel, localRel, budget)
	if err != nil {
		return err
	}
	localExtends, hasLocalExtends, err := extractExtendsList(localMap, localRel)
	if err != nil {
		return err
	}
	if err := mergeConfigMaps(localMap, secondary); err != nil {
		return err
	}
	if hasLocalExtends && !slices.Equal(mainExtends, localExtends) {
		return loadExtendsInto(secondary, root, ".", localExtends, "", budget)
	}
	return nil
}

// loadMainAndLocalCandidates locates the main config (or LEFTHOOK_CONFIG override) and optional local override file.
func loadMainAndLocalCandidates(root *os.Root, workTreeRoot, override string) (map[string]any, string, string, bool, error) {
	localRel, hasLocal, err := findFirstConfigCandidate(root, localConfigBaseNames[:])
	if err != nil {
		return nil, "", "", false, err
	}
	budget := MaxConfigFiles
	if override != "" {
		overrideRel, relErr := resolveOverrideRelPath(workTreeRoot, override)
		if relErr != nil {
			return nil, "", "", false, relErr
		}
		mainMap, readErr := readAndParseConfig(root, overrideRel, override, &budget)
		if readErr != nil {
			return nil, "", "", false, readErr
		}
		return mainMap, overrideRel, localRel, true, nil
	}
	mainRel, hasMain, err := findFirstConfigCandidate(root, mainConfigBaseNames[:])
	if err != nil {
		return nil, "", "", false, err
	}
	if !hasMain && !hasLocal {
		return nil, "", "", false, nil
	}
	if !hasMain {
		return make(map[string]any), localRel, localRel, true, nil
	}
	mainMap, err := readAndParseConfig(root, mainRel, mainRel, &budget)
	if err != nil {
		return nil, "", "", false, err
	}
	return mainMap, mainRel, localRel, true, nil
}

// resolveOverrideRelPath confines a LEFTHOOK_CONFIG path within workTreeRoot.
func resolveOverrideRelPath(workTreeRoot, override string) (string, error) {
	if strings.ContainsRune(override, 0) {
		return "", fmt.Errorf("lefthookconfig: invalid LEFTHOOK_CONFIG %q", safeDiag(override))
	}
	candidate := override
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(workTreeRoot, candidate)
	}
	rel, err := filepath.Rel(workTreeRoot, filepath.Clean(candidate))
	if err != nil || !filepath.IsLocal(rel) || rel == "." {
		return "", fmt.Errorf("lefthookconfig: LEFTHOOK_CONFIG %s escapes worktree root", safeDiag(override))
	}
	return util.NormalizeSlashes(rel), nil
}

// findFirstConfigCandidate searches extensions x baseNames in Lefthook v2.2.2 discovery order.
func findFirstConfigCandidate(root *os.Root, baseNames []string) (string, bool, error) {
	for i := 0; i < len(configExtensions); i++ {
		ext := configExtensions[i]
		for j := 0; j < len(baseNames); j++ {
			relSlash := baseNames[j] + ext
			osRel := filepath.FromSlash(relSlash)
			if _, err := root.Lstat(osRel); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return "", false, fmt.Errorf("lefthookconfig: inspect config %s: %w", safeDiag(relSlash), err)
			}
			return relSlash, true, nil
		}
	}
	return "", false, nil
}

// readAndParseConfig decrements budget, reads relSlash inside root as a regular file, and parses its configuration map.
func readAndParseConfig(root *os.Root, relSlash, displayPath string, budget *int) (map[string]any, error) {
	if *budget <= 0 {
		return nil, fmt.Errorf("lefthookconfig: configuration file limit (%d) exceeded at %s", MaxConfigFiles, safeDiag(displayPath))
	}
	*budget--
	raw, err := readBoundedRegularFile(root, relSlash, displayPath)
	if err != nil {
		return nil, err
	}
	return parseConfigBytes(raw, strings.ToLower(path.Ext(relSlash)), displayPath)
}

// readBoundedRegularFile reads relSlash inside root up to MaxConfigBytes after verifying it resolves to a regular file.
func readBoundedRegularFile(root *os.Root, relSlash, displayPath string) (_ []byte, retErr error) {
	osRel := filepath.FromSlash(relSlash)
	info, err := root.Stat(osRel)
	if err != nil {
		return nil, fmt.Errorf("lefthookconfig: inspect config %s: %w", safeDiag(displayPath), err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("lefthookconfig: config %s is not a regular file", safeDiag(displayPath))
	}
	f, err := root.Open(osRel)
	if err != nil {
		return nil, fmt.Errorf("lefthookconfig: open config %s: %w", safeDiag(displayPath), err)
	}
	defer func() { retErr = errors.Join(retErr, f.Close()) }()

	raw, err := io.ReadAll(io.LimitReader(f, MaxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("lefthookconfig: read config %s: %w", safeDiag(displayPath), err)
	}
	if len(raw) > MaxConfigBytes {
		return nil, fmt.Errorf("lefthookconfig: config %s exceeds %d bytes", safeDiag(displayPath), MaxConfigBytes)
	}
	return raw, nil
}

// parseConfigBytes decodes YAML, JSON, JSONC, or TOML configuration bytes, refusing unsupported extensions.
func parseConfigBytes(raw []byte, ext, displayPath string) (map[string]any, error) {
	var parsed map[string]any
	switch ext {
	case ".yml", ".yaml":
		if err := util.DecodeYAMLDocument(raw, &parsed, util.YAMLDocumentOptions{AllowEmpty: true}); err != nil {
			return nil, fmt.Errorf("lefthookconfig: parse config %s: %w", safeDiag(displayPath), err)
		}
	case ".json":
		if err := decodeJSONConfig(raw, &parsed, strictjson.StrictJSON); err != nil {
			return nil, fmt.Errorf("lefthookconfig: parse config %s: %w", safeDiag(displayPath), err)
		}
	case ".jsonc":
		if err := decodeJSONConfig(raw, &parsed, strictjson.JSONC); err != nil {
			return nil, fmt.Errorf("lefthookconfig: parse config %s: %w", safeDiag(displayPath), err)
		}
	case ".toml":
		if err := toml.Unmarshal(raw, &parsed); err != nil {
			return nil, fmt.Errorf("lefthookconfig: parse config %s: %w", safeDiag(displayPath), err)
		}
	default:
		return nil, fmt.Errorf("lefthookconfig: config %s has unsupported extension %q", safeDiag(displayPath), safeDiag(ext))
	}
	if parsed == nil {
		parsed = make(map[string]any)
	}
	return parsed, nil
}

// decodeJSONConfig decodes a bounded JSON or JSONC object into out, rejecting top-level null.
func decodeJSONConfig(raw []byte, out *map[string]any, dialect strictjson.Dialect) error {
	opts := strictjson.Options{
		MaxBytes: MaxConfigBytes,
		MaxDepth: maxJSONConfigDepth,
		Names:    strictjson.ExactNames,
		Dialect:  dialect,
	}
	if err := strictjson.Decode(raw, out, opts); err != nil {
		return err
	}
	if *out == nil {
		return errors.New("JSON root must be an object")
	}
	return nil
}

// loadExtendsInto iteratively resolves and merges extends entries in depth-first pre-order without recursion (HISS-01).
func loadExtendsInto(target map[string]any, root *os.Root, baseDir string, extends []string, displayPrefix string, budget *int) error {
	if len(extends) == 0 {
		return nil
	}
	stack := make([]string, 0, len(extends))
	for i := len(extends) - 1; i >= 0; i-- {
		stack = append(stack, extends[i])
	}
	visited := make(map[string]bool, len(extends))
	for step := 0; len(stack) > 0 && step < MaxConfigFiles*MaxExtendsPerFile; step++ {
		pattern := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		matches, err := resolveExtendsPattern(root, baseDir, pattern, displayPrefix)
		if err != nil {
			return err
		}
		subExtends, err := mergeResolvedExtendsMatches(target, root, matches, displayPrefix, visited, budget)
		if err != nil {
			return err
		}
		for i := len(subExtends) - 1; i >= 0; i-- {
			stack = append(stack, subExtends[i])
		}
	}
	if len(stack) > 0 {
		return errors.New("lefthookconfig: extends traversal exceeded bound")
	}
	return nil
}

// mergeResolvedExtendsMatches loads each matched path once, checks cycles, merges onto target, and collects child extends.
func mergeResolvedExtendsMatches(target map[string]any, root *os.Root, matches []string, displayPrefix string, visited map[string]bool, budget *int) ([]string, error) {
	var children []string
	for i := 0; i < len(matches) && i < MaxConfigFiles; i++ {
		rel := matches[i]
		disp := joinDisplayPath(displayPrefix, rel)
		if visited[rel] {
			return nil, fmt.Errorf("lefthookconfig: cyclic or duplicate extends path %s", safeDiag(disp))
		}
		visited[rel] = true
		parsed, err := readAndParseConfig(root, rel, disp, budget)
		if err != nil {
			return nil, err
		}
		nested, _, err := extractExtendsList(parsed, disp)
		if err != nil {
			return nil, err
		}
		if err := mergeConfigMaps(parsed, target); err != nil {
			return nil, err
		}
		children = append(children, nested...)
	}
	return children, nil
}

// resolveExtendsPattern resolves a literal path or glob pattern inside root relative to baseDir, failing closed on 0 matches.
func resolveExtendsPattern(root *os.Root, baseDir, rawPattern, displayPrefix string) ([]string, error) {
	disp := joinDisplayPath(displayPrefix, rawPattern)
	if rawPattern == "" || strings.ContainsRune(rawPattern, 0) {
		return nil, fmt.Errorf("lefthookconfig: invalid extends path %q", safeDiag(disp))
	}
	relSlash, err := cleanConfinedSlashPattern(root.Name(), baseDir, rawPattern)
	if err != nil {
		return nil, fmt.Errorf("lefthookconfig: extends path %s escapes root", safeDiag(disp))
	}
	if !strings.ContainsAny(relSlash, "*?[") {
		return []string{relSlash}, nil
	}
	matches, err := fs.Glob(root.FS(), relSlash)
	if err != nil {
		return nil, fmt.Errorf("lefthookconfig: invalid extends glob %s: %w", safeDiag(disp), err)
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("lefthookconfig: extends glob %s matched no files", safeDiag(disp))
	}
	if len(matches) > MaxConfigFiles {
		return nil, fmt.Errorf("lefthookconfig: extends glob %s matched more than %d files", safeDiag(disp), MaxConfigFiles)
	}
	return matches, nil
}

// cleanConfinedSlashPattern normalizes rawPattern relative to baseDir and verifies it stays strictly within rootDir.
func cleanConfinedSlashPattern(rootDir, baseDir, rawPattern string) (string, error) {
	if filepath.IsAbs(rawPattern) {
		return cleanConfinedAbsPattern(rootDir, baseDir, rawPattern)
	}
	joined := util.NormalizeSlashes(rawPattern)
	if baseDir != "" && baseDir != "." {
		joined = baseDir + "/" + joined
	}
	cleaned := path.Clean(joined)
	if cleaned == "." || !fs.ValidPath(cleaned) {
		return "", errors.New("relative path escapes root")
	}
	return cleaned, nil
}

// cleanConfinedAbsPattern resolves an absolute pattern when it lies strictly inside rootDir.
func cleanConfinedAbsPattern(rootDir, baseDir, rawPattern string) (string, error) {
	if baseDir != "." || rootDir == "" {
		return "", errors.New("absolute path outside root")
	}
	rel, err := filepath.Rel(rootDir, filepath.Clean(rawPattern))
	if err != nil || !filepath.IsLocal(rel) || rel == "." {
		return "", errors.New("absolute path escapes root")
	}
	return util.NormalizeSlashes(rel), nil
}

// loadRemotesInto loads configured remote Lefthook configurations from gitInfoDir/lefthook-remotes (fail closed).
func loadRemotesInto(target map[string]any, gitInfoDir string, remotes []remoteSpec, budget *int) error {
	for i := 0; i < len(remotes) && i < MaxRemotes; i++ {
		rem := remotes[i]
		if rem.gitURL == "" {
			continue
		}
		dirName := RemoteDirectoryName(rem.gitURL, rem.ref)
		if gitInfoDir == "" || dirName == "" || dirName == "." || dirName == ".." || strings.ContainsAny(dirName, `/\`) {
			return fmt.Errorf("lefthookconfig: cannot resolve remote %q", safeDiag(rem.gitURL))
		}
		remoteDir := filepath.Join(gitInfoDir, lefthookRemotesSubdir, dirName)
		if err := loadOneRemoteFolder(target, remoteDir, dirName, rem.configs, budget); err != nil {
			return err
		}
		delete(target, "extends")
	}
	return nil
}

// loadOneRemoteFolder opens remoteDir as an os.Root and merges each requested remote config plus its local extends.
func loadOneRemoteFolder(target map[string]any, remoteDir, dirName string, configs []string, budget *int) (retErr error) {
	if len(configs) == 0 {
		configs = []string{defaultRemoteConfigName}
	}
	remoteRoot, err := os.OpenRoot(remoteDir)
	if err != nil {
		firstDisp := joinDisplayPath(dirName, configs[0])
		return fmt.Errorf("lefthookconfig: open remote config %s: %w", safeDiag(firstDisp), err)
	}
	defer func() { retErr = errors.Join(retErr, remoteRoot.Close()) }()

	for j := 0; j < len(configs) && j < MaxRemoteConfigs; j++ {
		cfgRel, cleanErr := cleanConfinedSlashPattern("", ".", configs[j])
		disp := joinDisplayPath(dirName, configs[j])
		if cleanErr != nil {
			return fmt.Errorf("lefthookconfig: remote config %s escapes remote root", safeDiag(disp))
		}
		parsed, readErr := readAndParseConfig(remoteRoot, cfgRel, disp, budget)
		if readErr != nil {
			return readErr
		}
		remExtends, _, extErr := extractExtendsList(parsed, disp)
		if extErr != nil {
			return extErr
		}
		if err := mergeConfigMaps(parsed, target); err != nil {
			return err
		}
		if err := loadExtendsInto(target, remoteRoot, path.Dir(cfgRel), remExtends, dirName, budget); err != nil {
			return err
		}
	}
	return nil
}

// extractExtendsList validates and extracts an optional extends string list from parsed.
func extractExtendsList(parsed map[string]any, sourceLabel string) ([]string, bool, error) {
	raw, exists := parsed["extends"]
	if !exists || raw == nil {
		return nil, false, nil
	}
	switch v := raw.(type) {
	case []string:
		out, err := copyBoundedNonEmptyStrings(v, sourceLabel)
		return out, err == nil, err
	case []any:
		out, err := copyBoundedAnyStrings(v, sourceLabel, "extends", MaxExtendsPerFile)
		return out, err == nil, err
	default:
		return nil, false, fmt.Errorf("lefthookconfig: %s extends must be a list of strings", safeDiag(sourceLabel))
	}
}

// copyBoundedNonEmptyStrings validates a []string list against MaxExtendsPerFile and non-empty items.
func copyBoundedNonEmptyStrings(items []string, sourceLabel string) ([]string, error) {
	if len(items) > MaxExtendsPerFile {
		return nil, fmt.Errorf("lefthookconfig: %s exceeds %d extends entries", safeDiag(sourceLabel), MaxExtendsPerFile)
	}
	out := make([]string, 0, len(items))
	for i := 0; i < len(items) && i < MaxExtendsPerFile; i++ {
		if items[i] == "" {
			return nil, fmt.Errorf("lefthookconfig: %s contains empty extends path", safeDiag(sourceLabel))
		}
		out = append(out, items[i])
	}
	return out, nil
}

// copyBoundedAnyStrings validates a []any list of non-empty strings up to limit.
func copyBoundedAnyStrings(items []any, sourceLabel, fieldName string, limit int) ([]string, error) {
	if len(items) > limit {
		return nil, fmt.Errorf("lefthookconfig: %s %s exceeds %d entries", safeDiag(sourceLabel), fieldName, limit)
	}
	out := make([]string, 0, len(items))
	for i := 0; i < len(items) && i < limit; i++ {
		s, ok := items[i].(string)
		if !ok || s == "" {
			return nil, fmt.Errorf("lefthookconfig: %s %s[%d] must be a non-empty string", safeDiag(sourceLabel), fieldName, i)
		}
		out = append(out, s)
	}
	return out, nil
}

// extractRemotesList validates and extracts an optional remotes list from parsed.
func extractRemotesList(parsed map[string]any, sourceLabel string) ([]remoteSpec, error) {
	raw, exists := parsed["remotes"]
	if !exists || raw == nil {
		return nil, nil
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("lefthookconfig: %s remotes must be a list", safeDiag(sourceLabel))
	}
	if len(items) > MaxRemotes {
		return nil, fmt.Errorf("lefthookconfig: %s exceeds %d remotes", safeDiag(sourceLabel), MaxRemotes)
	}
	specs := make([]remoteSpec, 0, len(items))
	for i := 0; i < len(items) && i < MaxRemotes; i++ {
		spec, err := parseOneRemoteSpec(items[i], sourceLabel, i)
		if err != nil {
			return nil, err
		}
		specs = append(specs, spec)
	}
	return specs, nil
}

// parseOneRemoteSpec validates one entry of a remotes list.
func parseOneRemoteSpec(raw any, sourceLabel string, idx int) (remoteSpec, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return remoteSpec{}, fmt.Errorf("lefthookconfig: %s remotes[%d] must be a mapping", safeDiag(sourceLabel), idx)
	}
	gitURL, err := optionalStringField(m, "git_url", sourceLabel)
	if err != nil {
		return remoteSpec{}, err
	}
	ref, err := optionalStringField(m, "ref", sourceLabel)
	if err != nil {
		return remoteSpec{}, err
	}
	configs, err := parseRemoteConfigsField(m["configs"], sourceLabel, idx)
	if err != nil {
		return remoteSpec{}, err
	}
	return remoteSpec{gitURL: gitURL, ref: ref, configs: configs}, nil
}

// parseRemoteConfigsField validates an optional configs list on a remotes entry.
func parseRemoteConfigsField(rawConfigs any, sourceLabel string, idx int) ([]string, error) {
	if rawConfigs == nil {
		return nil, nil
	}
	list, isList := rawConfigs.([]any)
	if !isList {
		return nil, fmt.Errorf("lefthookconfig: %s remotes[%d].configs must be a string list", safeDiag(sourceLabel), idx)
	}
	return copyBoundedAnyStrings(list, sourceLabel, fmt.Sprintf("remotes[%d].configs", idx), MaxRemoteConfigs)
}

// optionalStringField returns m[key] as a string when present, failing closed on non-string values.
func optionalStringField(m map[string]any, key, sourceLabel string) (string, error) {
	raw, exists := m[key]
	if !exists || raw == nil {
		return "", nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("lefthookconfig: %s field %s must be a string", safeDiag(sourceLabel), key)
	}
	return s, nil
}

// joinDisplayPath combines prefix and rel for diagnostic messages.
func joinDisplayPath(prefix, rel string) string {
	if prefix == "" {
		return rel
	}
	return prefix + "/" + rel
}

// safeDiag strips terminal control characters from untrusted paths or values in diagnostics.
func safeDiag(s string) string {
	return util.BodyPreview([]byte(s))
}
