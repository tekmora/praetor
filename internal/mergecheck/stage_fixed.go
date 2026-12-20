// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mergecheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/cordanaLLM/praetor/internal/lefthookconfig"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

const (
	// maxLefthookConfigBytes bounds lefthook configuration reads (HISS-02).
	maxLefthookConfigBytes = 1 << 20
	// maxIndexFileBytes bounds Git index file copies for shadow staging (HISS-02).
	maxIndexFileBytes = 64 << 20
	// maxDiffListingBytes bounds NUL-delimited staged path output (HISS-02).
	maxDiffListingBytes = 8 << 20
	// maxStageFixedJobs bounds pre-commit jobs inspected in lefthook configuration (HISS-02).
	maxStageFixedJobs = 256
	// maxStageFixedGlobs bounds glob or exclude patterns per pre-commit job (HISS-02).
	maxStageFixedGlobs = 64
	// maxWildcardRunes bounds glob and path length in iterative wildcard matching (HISS-02).
	maxWildcardRunes = 1024
)

var lefthookConfigCandidates = [...]string{
	"lefthook.yml",
	"lefthook.yaml",
	".lefthook.yml",
	".lefthook.yaml",
	filepath.Join(".config", "lefthook.yml"),
	filepath.Join(".config", "lefthook.yaml"),
}

// stageFixedRule holds the file-matching filters of one pre-commit stage_fixed job.
type stageFixedRule struct {
	root     string
	globs    []string
	excludes []string
}

// noopStageFixedCleanup performs no cleanup when no shadow index was created.
func noopStageFixedCleanup() error { return nil }

// yamlMapBool returns a boolean entry from m or false when absent or non-bool.
func yamlMapBool(m map[string]any, key string) bool {
	val, ok := m[key].(bool)
	return ok && val
}

// yamlMapSlice returns a slice entry from m or nil when absent or non-slice.
func yamlMapSlice(m map[string]any, key string) []any {
	val, ok := m[key].([]any)
	if !ok {
		return nil
	}
	return val
}

// overlayStageFixedIndex stages working-tree outputs of pre-commit stage_fixed jobs into a temporary shadow index.
func overlayStageFixedIndex(ctx context.Context, repoDir, indexPath string, forwardIndex bool) (string, bool, func() error, error) {
	workTreeRoot, err := resolveWorkTreeRoot(ctx, repoDir)
	if err != nil {
		return "", false, noopStageFixedCleanup, err
	}
	rules, globMatcher, err := loadPreCommitStageFixedRules(workTreeRoot)
	if err != nil || len(rules) == 0 {
		return indexPath, false, noopStageFixedCleanup, err
	}
	staged, err := listStagedACMRFiles(ctx, repoDir, indexPath, forwardIndex)
	if err != nil || len(staged) == 0 {
		return indexPath, false, noopStageFixedCleanup, err
	}
	matched, err := filterStageFixedPaths(workTreeRoot, staged, rules, globMatcher)
	if err != nil || len(matched) == 0 {
		return indexPath, false, noopStageFixedCleanup, err
	}
	shadowPath, cleanup, err := stageIntoShadowIndex(ctx, workTreeRoot, indexPath, matched)
	if err != nil {
		return "", false, noopStageFixedCleanup, err
	}
	return shadowPath, true, cleanup, nil
}

// resolveWorkTreeRoot resolves the absolute top-level working tree directory of repoDir.
func resolveWorkTreeRoot(ctx context.Context, repoDir string) (string, error) {
	opCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()
	res, err := util.RunGitProbe(opCtx, repoDir, util.MaxCommandOutputBytes, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", fmt.Errorf("mergecheck: resolve worktree top-level: %w", err)
	}
	top := strings.TrimSpace(string(res.Stdout))
	if top == "" {
		return "", errors.New("mergecheck: git rev-parse --show-toplevel returned empty path")
	}
	abs, err := filepath.Abs(top)
	if err != nil {
		return "", fmt.Errorf("mergecheck: resolve absolute worktree top-level: %w", err)
	}
	return filepath.Clean(abs), nil
}

// readLefthookConfigBytes reads the first existing lefthook YAML file confined within workTreeRoot.
func readLefthookConfigBytes(workTreeRoot string) (_ []byte, _ string, _ bool, retErr error) {
	root, err := os.OpenRoot(workTreeRoot)
	if err != nil {
		return nil, "", false, fmt.Errorf("mergecheck: open worktree root: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, root.Close()) }()

	for i := 0; i < len(lefthookConfigCandidates); i++ {
		rel := lefthookConfigCandidates[i]
		data, found, readErr := readOptionalRootRegularFile(root, rel)
		if readErr != nil || found {
			return data, rel, found, readErr
		}
	}
	return nil, "", false, nil
}

// readOptionalRootRegularFile reads rel inside root up to maxLefthookConfigBytes when present as a regular file.
func readOptionalRootRegularFile(root *os.Root, rel string) (_ []byte, _ bool, retErr error) {
	info, err := root.Stat(rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("mergecheck: inspect lefthook config %s: %w", sanitizeTerminalPath(rel), err)
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("mergecheck: lefthook config %s is not a regular file", sanitizeTerminalPath(rel))
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, false, fmt.Errorf("mergecheck: open lefthook config %s: %w", sanitizeTerminalPath(rel), err)
	}
	defer func() { retErr = errors.Join(retErr, f.Close()) }()

	raw, err := io.ReadAll(io.LimitReader(f, maxLefthookConfigBytes+1))
	if err != nil {
		return nil, false, fmt.Errorf("mergecheck: read lefthook config %s: %w", sanitizeTerminalPath(rel), err)
	}
	if len(raw) > maxLefthookConfigBytes {
		return nil, false, fmt.Errorf("mergecheck: lefthook config %s exceeds %d bytes", sanitizeTerminalPath(rel), maxLefthookConfigBytes)
	}
	return raw, true, nil
}

// loadPreCommitStageFixedRules parses pre-commit stage_fixed job filters from the repository's lefthook configuration.
func loadPreCommitStageFixedRules(workTreeRoot string) ([]stageFixedRule, string, error) {
	raw, cfgName, found, err := readLefthookConfigBytes(workTreeRoot)
	if err != nil || !found {
		return nil, "", err
	}
	var parsed map[string]any
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		return nil, "", fmt.Errorf("mergecheck: parse lefthook config %s: %w", sanitizeTerminalPath(cfgName), err)
	}
	globMatcher := lefthookconfig.Field(parsed, "glob_matcher")
	section, ok := parsed["pre-commit"].(map[string]any)
	if !ok {
		return nil, globMatcher, nil
	}
	rules := collectMapStageFixedRules(section["commands"])
	rules = appendListStageFixedRules(rules, section["jobs"])
	return rules, globMatcher, nil
}

// collectMapStageFixedRules extracts stage_fixed rules from a pre-commit commands map.
func collectMapStageFixedRules(commands any) []stageFixedRule {
	named, ok := commands.(map[string]any)
	if !ok {
		return nil
	}
	var rules []stageFixedRule
	count := 0
	for _, raw := range named {
		if count >= maxStageFixedJobs {
			break
		}
		count++
		if rule, ok := parseStageFixedEntry(raw, stageFixedRule{}); ok {
			rules = append(rules, rule)
		}
	}
	return rules
}

// appendListStageFixedRules extracts stage_fixed rules from a pre-commit jobs list, including one-level groups (HISS-01).
func appendListStageFixedRules(rules []stageFixedRule, jobsAny any) []stageFixedRule {
	entries, ok := jobsAny.([]any)
	if !ok {
		return rules
	}
	for i := 0; i < len(entries) && len(rules) < maxStageFixedJobs; i++ {
		if entryMap, isMap := entries[i].(map[string]any); isMap {
			rules = appendJobEntryRules(rules, entryMap)
		}
	}
	return rules
}

// appendJobEntryRules appends stage_fixed rules from one jobs-list entry or its nested group.
func appendJobEntryRules(rules []stageFixedRule, entryMap map[string]any) []stageFixedRule {
	groupMap, isGroup := entryMap["group"].(map[string]any)
	if !isGroup {
		if rule, ok := parseStageFixedEntry(entryMap, stageFixedRule{}); ok {
			return append(rules, rule)
		}
		return rules
	}
	parentScope := extractRuleFilters(entryMap, stageFixedRule{})
	if groupRoot := lefthookconfig.Field(groupMap, "root"); groupRoot != "" {
		parentScope.root = joinRuleRoots(parentScope.root, groupRoot)
	}
	subJobs := yamlMapSlice(groupMap, "jobs")
	for j := 0; j < len(subJobs) && len(rules) < maxStageFixedJobs; j++ {
		if rule, ok := parseStageFixedEntry(subJobs[j], parentScope); ok {
			rules = append(rules, rule)
		}
	}
	return rules
}

// parseStageFixedEntry converts one command or job YAML map into a stageFixedRule when stage_fixed is true.
func parseStageFixedEntry(raw any, inherited stageFixedRule) (stageFixedRule, bool) {
	entry, ok := raw.(map[string]any)
	if !ok || !yamlMapBool(entry, "stage_fixed") {
		return stageFixedRule{}, false
	}
	return extractRuleFilters(entry, inherited), true
}

// extractRuleFilters merges root, glob, and exclude filters of entry onto inherited group filters.
func extractRuleFilters(entry map[string]any, inherited stageFixedRule) stageFixedRule {
	return stageFixedRule{
		root:     joinRuleRoots(inherited.root, lefthookconfig.Field(entry, "root")),
		globs:    appendYAMLStrings(inherited.globs, entry["glob"]),
		excludes: appendYAMLStrings(inherited.excludes, entry["exclude"]),
	}
}

// joinRuleRoots combines parent and child root prefixes in normalized slash form.
func joinRuleRoots(parent, child string) string {
	parent = strings.Trim(util.NormalizeSlashes(parent), "/")
	child = strings.Trim(util.NormalizeSlashes(child), "/")
	switch {
	case parent == "":
		return child
	case child == "":
		return parent
	default:
		return parent + "/" + child
	}
}

// appendYAMLStrings appends a string or string-list YAML field onto base up to maxStageFixedGlobs.
func appendYAMLStrings(base []string, raw any) []string {
	out := append([]string(nil), base...)
	switch val := raw.(type) {
	case string:
		if val != "" && len(out) < maxStageFixedGlobs {
			out = append(out, val)
		}
	case []any:
		for i := 0; i < len(val) && len(out) < maxStageFixedGlobs; i++ {
			if s, ok := val[i].(string); ok && s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// listStagedACMRFiles returns root-relative non-deleted paths staged in indexPath against HEAD.
func listStagedACMRFiles(ctx context.Context, repoDir, indexPath string, forwardIndex bool) ([]string, error) {
	probeCtx, err := util.WithGitProbeEnvironment(ctx)
	if err != nil {
		return nil, fmt.Errorf("mergecheck: prepare staged diff environment: %w", err)
	}
	if forwardIndex {
		probeCtx, err = util.WithCommandEnvironmentEntry(probeCtx, "GIT_INDEX_FILE", indexPath)
		if err != nil {
			return nil, fmt.Errorf("mergecheck: forward GIT_INDEX_FILE for staged diff: %w", err)
		}
	}
	opCtx, cancel := context.WithTimeout(probeCtx, gitOpTimeout)
	defer cancel()
	args := util.GitProbeArgs("diff", "--name-only", "-z", "--cached", "--no-relative", "--diff-filter=ACMR", "HEAD")
	res, err := util.RunGitBytes(opCtx, repoDir, maxDiffListingBytes, args...)
	if err != nil {
		return nil, fmt.Errorf("mergecheck: list staged files: %w: %s", err, string(res.Stderr))
	}
	trimmed := strings.TrimSuffix(string(res.Stdout), "\x00")
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, "\x00")
	if len(parts) > maxDiffFiles {
		return nil, fmt.Errorf("mergecheck: staged file count %d exceeds limit %d", len(parts), maxDiffFiles)
	}
	return parts, nil
}

// filterStageFixedPaths selects staged paths that exist in workTreeRoot and match at least one stage_fixed rule.
func filterStageFixedPaths(workTreeRoot string, staged []string, rules []stageFixedRule, globMatcher string) (_ []string, retErr error) {
	root, err := os.OpenRoot(workTreeRoot)
	if err != nil {
		return nil, fmt.Errorf("mergecheck: open worktree root: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, root.Close()) }()

	matched := make([]string, 0, len(staged))
	for i := 0; i < len(staged) && i < maxDiffFiles; i++ {
		rel := staged[i]
		if rel == "" || !matchesAnyStageFixedRule(rel, rules, globMatcher) {
			continue
		}
		if _, err := root.Lstat(filepath.FromSlash(rel)); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("mergecheck: inspect staged worktree file %s: %w", sanitizeTerminalPath(rel), err)
		}
		matched = append(matched, rel)
	}
	return matched, nil
}

// matchesAnyStageFixedRule reports whether slashPath matches at least one stageFixedRule.
func matchesAnyStageFixedRule(slashPath string, rules []stageFixedRule, globMatcher string) bool {
	norm := util.NormalizeSlashes(slashPath)
	for i := 0; i < len(rules) && i < maxStageFixedJobs; i++ {
		if matchesStageFixedRule(norm, rules[i], globMatcher) {
			return true
		}
	}
	return false
}

// matchesStageFixedRule mirrors Lefthook's Filter.Apply (glob, exclude, then root).
func matchesStageFixedRule(normPath string, rule stageFixedRule, globMatcher string) bool {
	if len(rule.globs) > 0 && !matchesAnyLefthookGlob(normPath, rule.globs, globMatcher, true) {
		return false
	}
	if len(rule.excludes) > 0 && matchesAnyLefthookGlob(normPath, rule.excludes, globMatcher, false) {
		return false
	}
	if rule.root != "" {
		return normPath == rule.root || strings.HasPrefix(normPath, rule.root+"/")
	}
	return true
}

// matchesAnyLefthookGlob reports whether path matches any pattern under Lefthook's default or doublestar matcher.
func matchesAnyLefthookGlob(normPath string, patterns []string, globMatcher string, foldCase bool) bool {
	target := foldIfRequested(normPath, foldCase)
	for i := 0; i < len(patterns) && i < maxStageFixedGlobs; i++ {
		pat := foldIfRequested(util.NormalizeSlashes(patterns[i]), foldCase)
		if pat != "" && matchSingleLefthookGlob(pat, target, globMatcher) {
			return true
		}
	}
	return false
}

// foldIfRequested lowercases s when foldCase is true.
func foldIfRequested(s string, foldCase bool) string {
	if foldCase {
		return strings.ToLower(s)
	}
	return s
}

// matchSingleLefthookGlob evaluates one normalized pattern against target under globMatcher.
func matchSingleLefthookGlob(pat, target, globMatcher string) bool {
	if globMatcher == "doublestar" {
		return util.MatchGlobSegments(strings.Split(pat, "/"), strings.Split(target, "/"))
	}
	return matchFlatWildcard(pat, target)
}

// wildcardCursor tracks pattern, text, and last '*' backtrack positions during flat wildcard matching.
type wildcardCursor struct {
	pi       int
	ti       int
	starIdx  int
	matchIdx int
}

// step advances c across one text rune against pRunes, returning false on unrecoverable mismatch.
func (c *wildcardCursor) step(pRunes []rune, tRune rune) bool {
	if c.pi < len(pRunes) && (pRunes[c.pi] == '?' || pRunes[c.pi] == tRune) {
		c.pi++
		c.ti++
		return true
	}
	if c.pi < len(pRunes) && pRunes[c.pi] == '*' {
		c.starIdx = c.pi
		c.matchIdx = c.ti
		c.pi++
		return true
	}
	if c.starIdx >= 0 {
		c.pi = c.starIdx + 1
		c.matchIdx++
		c.ti = c.matchIdx
		return true
	}
	return false
}

// matchFlatWildcard iteratively matches '*' (any runes including '/') and '?' (any single rune) within maxWildcardRunes (HISS-01).
func matchFlatWildcard(pattern, text string) bool {
	if !utf8.ValidString(pattern) || !utf8.ValidString(text) {
		return false
	}
	pRunes, tRunes := []rune(pattern), []rune(text)
	if len(pRunes) > maxWildcardRunes || len(tRunes) > maxWildcardRunes {
		return false
	}
	cur := wildcardCursor{starIdx: -1}
	maxSteps := (len(pRunes) + 1) * (len(tRunes) + 1)
	for step := 0; step <= maxSteps && cur.ti < len(tRunes); step++ {
		if !cur.step(pRunes, tRunes[cur.ti]) {
			return false
		}
	}
	for ; cur.pi < len(pRunes) && pRunes[cur.pi] == '*'; cur.pi++ {
	}
	return cur.pi == len(pRunes) && cur.ti == len(tRunes)
}

// stageIntoShadowIndex copies indexPath to a temporary file and stages matched worktree files into it.
func stageIntoShadowIndex(ctx context.Context, workTreeRoot, indexPath string, matched []string) (string, func() error, error) {
	rawIndex, err := util.ReadFileLimited(indexPath, maxIndexFileBytes)
	if err != nil {
		return "", nil, fmt.Errorf("mergecheck: read index for shadow staging: %w", err)
	}
	shadowPath, err := writeShadowIndexCopy(rawIndex)
	if err != nil {
		return "", nil, err
	}
	cleanup := func() error {
		if rmErr := os.Remove(shadowPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return rmErr
		}
		return nil
	}
	runCtx, err := util.WithCommandEnvironmentEntry(ctx, "GIT_INDEX_FILE", shadowPath)
	if err != nil {
		return "", nil, errors.Join(fmt.Errorf("mergecheck: set shadow GIT_INDEX_FILE: %w", err), cleanup())
	}
	opCtx, cancel := context.WithTimeout(runCtx, gitOpTimeout)
	defer cancel()
	stdinCtx, err := util.WithCommandStdin(opCtx, []byte(strings.Join(matched, "\x00")+"\x00"))
	if err != nil {
		return "", nil, errors.Join(fmt.Errorf("mergecheck: prepare shadow stage stdin: %w", err), cleanup())
	}
	res, err := util.RunGitBytes(stdinCtx, workTreeRoot, util.MaxCommandOutputBytes,
		"--no-lazy-fetch", "--literal-pathspecs", "add", "--force", "--pathspec-from-file=-", "--pathspec-file-nul")
	if err != nil {
		return "", nil, errors.Join(fmt.Errorf("mergecheck: stage fixed files into shadow index: %w: %s", err, string(res.Stderr)), cleanup())
	}
	return shadowPath, cleanup, nil
}

// writeShadowIndexCopy writes rawIndex into a fresh 0600 temporary file and closes it.
func writeShadowIndexCopy(rawIndex []byte) (string, error) {
	tmpFile, err := os.CreateTemp("", "mergecheck-stagefixed-*")
	if err != nil {
		return "", fmt.Errorf("mergecheck: create shadow index: %w", err)
	}
	shadowPath := tmpFile.Name()
	_, writeErr := tmpFile.Write(rawIndex)
	if err := errors.Join(writeErr, tmpFile.Close()); err != nil {
		return "", errors.Join(fmt.Errorf("mergecheck: populate shadow index: %w", err), os.Remove(shadowPath))
	}
	return shadowPath, nil
}
