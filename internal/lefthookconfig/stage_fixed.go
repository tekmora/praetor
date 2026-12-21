// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package lefthookconfig

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// MaxStageFixedJobs bounds pre-commit jobs inspected across commands, scripts, and jobs (HISS-02).
	MaxStageFixedJobs = 512
	// MaxStageFixedGlobs bounds glob, exclude, or tag entries accumulated per job scope (HISS-02).
	MaxStageFixedGlobs = 128
	// MaxGroupDepth bounds nested job group depth in pre-commit jobs lists (HISS-02).
	MaxGroupDepth = 16
	// mergeGitState is Lefthook's git state value whenever MERGE_HEAD is present (lefthook/v2 internal/git/wrapper/state.go).
	mergeGitState = "merge"
)

// StageFixedRule holds compiled file-matching filters for one active pre-commit stage_fixed job.
type StageFixedRule struct {
	root     string
	globs    []CompiledGlob
	excludes []CompiledGlob
}

type ruleScope struct {
	root     string
	globs    []string
	excludes []string
	tags     []string
}

type stageFixedBuildCtx struct {
	globMatcher string
	excludeTags []string
}

type jobStackFrame struct {
	entries []any
	scope   ruleScope
	depth   int
}

// PreCommitStageFixedRules compiles active pre-commit stage_fixed rules from an effective Lefthook configuration.
func PreCommitStageFixedRules(effective map[string]any) ([]StageFixedRule, error) {
	globMatcher, section, active, err := extractActivePreCommitSection(effective)
	if err != nil || !active {
		return nil, err
	}
	baseScope, buildCtx, err := initPreCommitRuleContext(section, globMatcher)
	if err != nil {
		return nil, err
	}
	rules, err := collectNamedStageFixedRules(nil, section["commands"], "pre-commit.commands", baseScope, buildCtx)
	if err != nil {
		return nil, err
	}
	rules, err = collectNamedStageFixedRules(rules, section["scripts"], "pre-commit.scripts", baseScope, buildCtx)
	if err != nil {
		return nil, err
	}
	return collectListStageFixedRules(rules, section["jobs"], baseScope, buildCtx)
}

// extractActivePreCommitSection validates glob_matcher and returns the pre-commit mapping when present and unskipped.
func extractActivePreCommitSection(effective map[string]any) (string, map[string]any, bool, error) {
	if len(effective) == 0 {
		return "", nil, false, nil
	}
	globMatcher, err := NormalizeGlobMatcher(effective["glob_matcher"])
	if err != nil {
		return "", nil, false, err
	}
	rawSection, exists := effective["pre-commit"]
	if !exists || rawSection == nil {
		return "", nil, false, nil
	}
	section, ok := rawSection.(map[string]any)
	if !ok {
		return "", nil, false, errors.New("lefthookconfig: pre-commit section must be a mapping")
	}
	skipped, err := isSkippedInMergeState(section["skip"], section["only"], "pre-commit")
	return globMatcher, section, err == nil && !skipped, err
}

// MatchesAnyStageFixedRule reports whether slashPath matches at least one compiled StageFixedRule.
func MatchesAnyStageFixedRule(slashPath string, rules []StageFixedRule) (bool, error) {
	norm := util.NormalizeSlashes(slashPath)
	for i := 0; i < len(rules) && i < MaxStageFixedJobs; i++ {
		matched, err := rules[i].Matches(norm)
		if err != nil || matched {
			return matched, err
		}
	}
	return false, nil
}

// Matches reports whether slashPath satisfies r under Lefthook's Filter.Apply order (glob, exclude, root).
func (r StageFixedRule) Matches(slashPath string) (bool, error) {
	norm := util.NormalizeSlashes(slashPath)
	if len(r.globs) > 0 {
		matchedGlob, err := matchesAnyCompiledGlob(norm, r.globs, true)
		if err != nil || !matchedGlob {
			return false, err
		}
	}
	excluded, err := matchesAnyCompiledGlob(norm, r.excludes, false)
	if err != nil || excluded {
		return false, err
	}
	if r.root != "" {
		return norm == r.root || strings.HasPrefix(norm, r.root+"/"), nil
	}
	return true, nil
}

// matchesAnyCompiledGlob reports whether norm matches at least one compiled pattern in patterns.
func matchesAnyCompiledGlob(norm string, patterns []CompiledGlob, foldCase bool) (bool, error) {
	for i := 0; i < len(patterns) && i < MaxStageFixedGlobs; i++ {
		ok, err := patterns[i].Match(norm, foldCase)
		if err != nil || ok {
			return ok, err
		}
	}
	return false, nil
}

// initPreCommitRuleContext builds initial hook-level exclude and exclude_tags filters for pre-commit.
func initPreCommitRuleContext(section map[string]any, globMatcher string) (ruleScope, stageFixedBuildCtx, error) {
	hookExcludes, err := parseOptionalStringList(section["exclude"], "pre-commit.exclude")
	if err != nil {
		return ruleScope{}, stageFixedBuildCtx{}, err
	}
	excludeTags, err := parseOptionalStringList(section["exclude_tags"], "pre-commit.exclude_tags")
	if err != nil {
		return ruleScope{}, stageFixedBuildCtx{}, err
	}
	if envExcl := os.Getenv("LEFTHOOK_EXCLUDE"); envExcl != "" {
		parts := strings.Split(envExcl, ",")
		for i := 0; i < len(parts) && len(excludeTags) < MaxStageFixedGlobs; i++ {
			if trimmed := strings.TrimSpace(parts[i]); trimmed != "" {
				excludeTags = append(excludeTags, trimmed)
			}
		}
	}
	return ruleScope{excludes: hookExcludes}, stageFixedBuildCtx{globMatcher: globMatcher, excludeTags: excludeTags}, nil
}

// collectNamedStageFixedRules extracts stage_fixed rules from pre-commit commands or scripts maps.
func collectNamedStageFixedRules(rules []StageFixedRule, mapAny any, sectionLabel string, baseScope ruleScope, ctx stageFixedBuildCtx) ([]StageFixedRule, error) {
	if mapAny == nil {
		return rules, nil
	}
	named, ok := mapAny.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("lefthookconfig: %s must be a mapping", sectionLabel)
	}
	if len(named) > MaxStageFixedJobs {
		return nil, fmt.Errorf("lefthookconfig: %s exceeds %d entries", sectionLabel, MaxStageFixedJobs)
	}
	names := make([]string, 0, len(named))
	for k := range named {
		names = append(names, k)
	}
	sort.Strings(names)
	for i := 0; i < len(names) && i < MaxStageFixedJobs; i++ {
		name := names[i]
		label := sectionLabel + "." + safeDiag(name)
		entry, isMap := named[name].(map[string]any)
		if !isMap {
			if named[name] == nil {
				continue
			}
			return nil, fmt.Errorf("lefthookconfig: %s must be a mapping", label)
		}
		var err error
		rules, err = appendLeafStageFixedRule(rules, entry, name, label, baseScope, ctx)
		if err != nil {
			return nil, err
		}
	}
	return rules, nil
}

// collectListStageFixedRules iteratively traverses pre-commit jobs and nested groups without recursion (HISS-01).
func collectListStageFixedRules(rules []StageFixedRule, jobsAny any, baseScope ruleScope, ctx stageFixedBuildCtx) ([]StageFixedRule, error) {
	if jobsAny == nil {
		return rules, nil
	}
	topEntries, ok := jobsAny.([]any)
	if !ok {
		return nil, errors.New("lefthookconfig: pre-commit.jobs must be a list")
	}
	stack := []jobStackFrame{{entries: topEntries, scope: baseScope, depth: 0}}
	inspected := 0
	for step := 0; len(stack) > 0 && step < MaxStageFixedJobs*2; step++ {
		frame := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if frame.depth > MaxGroupDepth {
			return nil, fmt.Errorf("lefthookconfig: pre-commit.jobs group nesting exceeds %d", MaxGroupDepth)
		}
		var subFrames []jobStackFrame
		var err error
		rules, subFrames, inspected, err = processJobsSliceFrame(rules, frame, inspected, ctx)
		if err != nil {
			return nil, err
		}
		for i := len(subFrames) - 1; i >= 0; i-- {
			stack = append(stack, subFrames[i])
		}
	}
	if len(stack) > 0 {
		return nil, errors.New("lefthookconfig: pre-commit.jobs traversal exceeded bound")
	}
	return rules, nil
}

// processJobsSliceFrame processes one jobs list level, collecting leaf rules and child group frames.
func processJobsSliceFrame(rules []StageFixedRule, frame jobStackFrame, inspected int, ctx stageFixedBuildCtx) ([]StageFixedRule, []jobStackFrame, int, error) {
	var subFrames []jobStackFrame
	for i := 0; i < len(frame.entries); i++ {
		inspected++
		if inspected > MaxStageFixedJobs {
			return nil, nil, inspected, fmt.Errorf("lefthookconfig: pre-commit job count exceeds %d", MaxStageFixedJobs)
		}
		label := fmt.Sprintf("pre-commit.jobs[%d]", i)
		entry, ok := frame.entries[i].(map[string]any)
		if !ok {
			return nil, nil, inspected, fmt.Errorf("lefthookconfig: %s must be a mapping", label)
		}
		if rawGroup, hasGroup := entry["group"]; hasGroup && rawGroup != nil {
			childFrame, skipGroup, err := buildGroupChildFrame(entry, rawGroup, i, frame, label, ctx)
			if err != nil {
				return nil, nil, inspected, err
			}
			if !skipGroup {
				subFrames = append(subFrames, childFrame)
			}
			continue
		}
		jobName := printableListJobName(entry, i)
		var err error
		rules, err = appendLeafStageFixedRule(rules, entry, jobName, label, frame.scope, ctx)
		if err != nil {
			return nil, nil, inspected, err
		}
	}
	return rules, subFrames, inspected, nil
}

// buildGroupChildFrame validates a group job entry, checks group skip rules, and prepares its child frame.
func buildGroupChildFrame(entry map[string]any, rawGroup any, idx int, parent jobStackFrame, label string, ctx stageFixedBuildCtx) (jobStackFrame, bool, error) {
	groupMap, ok := rawGroup.(map[string]any)
	if !ok {
		return jobStackFrame{}, false, fmt.Errorf("lefthookconfig: %s.group must be a mapping", label)
	}
	childScope, err := extendRuleScope(parent.scope, entry, groupMap, label)
	if err != nil {
		return jobStackFrame{}, false, err
	}
	groupName := Field(entry, "name")
	if groupName == "" {
		groupName = fmt.Sprintf("group (%d)", idx)
	}
	skipped, err := shouldSkipEntry(entry, childScope.tags, ctx.excludeTags, groupName, label)
	if err != nil || skipped {
		return jobStackFrame{}, true, err
	}
	rawSubJobs := groupMap["jobs"]
	if rawSubJobs == nil {
		return jobStackFrame{}, true, nil
	}
	subJobs, ok := rawSubJobs.([]any)
	if !ok {
		return jobStackFrame{}, false, fmt.Errorf("lefthookconfig: %s.group.jobs must be a list", label)
	}
	return jobStackFrame{entries: subJobs, scope: childScope, depth: parent.depth + 1}, false, nil
}

// appendLeafStageFixedRule evaluates one command, script, or leaf job and appends a compiled rule when active.
func appendLeafStageFixedRule(rules []StageFixedRule, entry map[string]any, jobName, label string, parentScope ruleScope, ctx stageFixedBuildCtx) ([]StageFixedRule, error) {
	stageFixed, err := parseOptionalBool(entry["stage_fixed"], label+".stage_fixed")
	if err != nil || !stageFixed {
		return rules, err
	}
	scope, err := extendRuleScope(parentScope, entry, nil, label)
	if err != nil {
		return nil, err
	}
	skipped, err := shouldSkipEntry(entry, scope.tags, ctx.excludeTags, jobName, label)
	if err != nil || skipped {
		return rules, err
	}
	if len(rules) >= MaxStageFixedJobs {
		return nil, fmt.Errorf("lefthookconfig: active stage_fixed rules exceed %d", MaxStageFixedJobs)
	}
	compiled, err := compileStageFixedRule(scope, ctx.globMatcher)
	if err != nil {
		return nil, err
	}
	return append(rules, compiled), nil
}

// extendRuleScope merges entry's root, glob, exclude, and tags onto parent following Lefthook's scope.extend.
func extendRuleScope(parent ruleScope, entry, groupMap map[string]any, label string) (ruleScope, error) {
	entryRoot, err := optionalStringField(entry, "root", label)
	if err != nil {
		return ruleScope{}, err
	}
	groupRoot, err := optionalStringField(groupMap, "root", label+".group")
	if err != nil {
		return ruleScope{}, err
	}
	globs, err := appendOptionalStrings(parent.globs, entry["glob"], label+".glob")
	if err != nil {
		return ruleScope{}, err
	}
	excludes, err := appendOptionalStrings(parent.excludes, entry["exclude"], label+".exclude")
	if err != nil {
		return ruleScope{}, err
	}
	tags, err := appendOptionalStrings(parent.tags, entry["tags"], label+".tags")
	if err != nil {
		return ruleScope{}, err
	}
	chosenRoot := parent.root
	if groupRoot != "" {
		chosenRoot = normalizeRuleRoot(groupRoot)
	}
	if entryRoot != "" {
		chosenRoot = normalizeRuleRoot(entryRoot)
	}
	return ruleScope{root: chosenRoot, globs: globs, excludes: excludes, tags: tags}, nil
}

// normalizeRuleRoot normalizes a Lefthook job root path to trimmed slash form relative to the repository root.
func normalizeRuleRoot(raw string) string {
	norm := strings.TrimPrefix(util.NormalizeSlashes(strings.TrimSpace(raw)), "./")
	return strings.Trim(norm, "/")
}

// compileStageFixedRule compiles every non-empty glob and exclude pattern of scope under globMatcher.
func compileStageFixedRule(scope ruleScope, globMatcher string) (StageFixedRule, error) {
	var globs []CompiledGlob
	for i := 0; i < len(scope.globs) && i < MaxStageFixedGlobs; i++ {
		if scope.globs[i] == "" {
			continue
		}
		g, err := CompileGlob(scope.globs[i], globMatcher, true)
		if err != nil {
			return StageFixedRule{}, err
		}
		globs = append(globs, g)
	}
	var excludes []CompiledGlob
	for i := 0; i < len(scope.excludes) && i < MaxStageFixedGlobs; i++ {
		g, err := CompileGlob(scope.excludes[i], globMatcher, false)
		if err != nil {
			return StageFixedRule{}, err
		}
		excludes = append(excludes, g)
	}
	return StageFixedRule{root: scope.root, globs: globs, excludes: excludes}, nil
}

// printableListJobName mirrors Lefthook config.Job.PrintableName for exclude_tags matching.
func printableListJobName(entry map[string]any, idx int) string {
	for _, key := range []string{"name", "run", "script"} {
		if v := Field(entry, key); v != "" {
			return v
		}
	}
	return fmt.Sprintf("[%d]", idx)
}

// shouldSkipEntry reports whether entry is skipped during a merge commit by skip/only or exclude_tags.
func shouldSkipEntry(entry map[string]any, tags, excludeTags []string, jobName, label string) (bool, error) {
	skipped, err := isSkippedInMergeState(entry["skip"], entry["only"], label)
	if err != nil || skipped {
		return skipped, err
	}
	if slices.Contains(excludeTags, jobName) {
		return true, nil
	}
	for i := 0; i < len(tags) && i < MaxStageFixedGlobs; i++ {
		if slices.Contains(excludeTags, tags[i]) {
			return true, nil
		}
	}
	return false, nil
}

// isSkippedInMergeState evaluates Lefthook skip and only fields when Git is in merge state (MERGE_HEAD present).
func isSkippedInMergeState(skipRaw, onlyRaw any, label string) (bool, error) {
	if skipRaw != nil {
		skipped, err := evalSkipField(skipRaw, label+".skip")
		if err != nil || skipped {
			return skipped, err
		}
	}
	if onlyRaw != nil {
		return evalOnlyField(onlyRaw, label+".only")
	}
	return false, nil
}

// evalSkipField reports whether skipRaw deterministically skips execution in merge state.
func evalSkipField(skipRaw any, label string) (bool, error) {
	switch v := skipRaw.(type) {
	case bool:
		return v, nil
	case string:
		return v == mergeGitState, nil
	case []any:
		if len(v) > MaxStageFixedGlobs {
			return false, fmt.Errorf("lefthookconfig: %s exceeds bound", label)
		}
		for i := 0; i < len(v) && i < MaxStageFixedGlobs; i++ {
			switch item := v[i].(type) {
			case string:
				if item == mergeGitState {
					return true, nil
				}
			case map[string]any:
			default:
				return false, fmt.Errorf("lefthookconfig: %s[%d] has invalid type", label, i)
			}
		}
		return false, nil
	default:
		return false, fmt.Errorf("lefthookconfig: %s must be a boolean, string, or list", label)
	}
}

// evalOnlyField reports whether onlyRaw deterministically excludes execution in merge state.
func evalOnlyField(onlyRaw any, label string) (bool, error) {
	switch v := onlyRaw.(type) {
	case bool:
		return !v, nil
	case string:
		return v != mergeGitState, nil
	case []any:
		return evalOnlySlice(v, label)
	default:
		return false, fmt.Errorf("lefthookconfig: %s must be a boolean, string, or list", label)
	}
}

// evalOnlySlice evaluates a Lefthook only array when Git is in merge state.
func evalOnlySlice(items []any, label string) (bool, error) {
	if len(items) > MaxStageFixedGlobs {
		return false, fmt.Errorf("lefthookconfig: %s exceeds bound", label)
	}
	matchedOrDynamic := false
	for i := 0; i < len(items) && i < MaxStageFixedGlobs; i++ {
		switch item := items[i].(type) {
		case string:
			matchedOrDynamic = matchedOrDynamic || item == mergeGitState
		case map[string]any:
			matchedOrDynamic = true
		default:
			return false, fmt.Errorf("lefthookconfig: %s[%d] has invalid type", label, i)
		}
	}
	return !matchedOrDynamic, nil
}

// parseOptionalStringList parses an optional string or list of strings up to MaxStageFixedGlobs.
func parseOptionalStringList(raw any, label string) ([]string, error) {
	return appendOptionalStrings(nil, raw, label)
}

// appendOptionalStrings appends a string or list of strings onto base, failing closed on invalid types or overflow.
func appendOptionalStrings(base []string, raw any, label string) ([]string, error) {
	out := append([]string(nil), base...)
	if raw == nil {
		return out, nil
	}
	switch v := raw.(type) {
	case string:
		return appendBoundedStrings(out, []string{v}, label)
	case []string:
		return appendBoundedStrings(out, v, label)
	case []any:
		return appendBoundedAnyStrings(out, v, label)
	default:
		return nil, fmt.Errorf("lefthookconfig: %s must be a string or list of strings", label)
	}
}

// appendBoundedStrings appends items onto out, refusing totals exceeding MaxStageFixedGlobs.
func appendBoundedStrings(out, items []string, label string) ([]string, error) {
	if len(out)+len(items) > MaxStageFixedGlobs {
		return nil, fmt.Errorf("lefthookconfig: %s exceeds %d entries", label, MaxStageFixedGlobs)
	}
	return append(out, items...), nil
}

// appendBoundedAnyStrings validates items as strings and appends them onto out within MaxStageFixedGlobs.
func appendBoundedAnyStrings(out []string, items []any, label string) ([]string, error) {
	if len(out)+len(items) > MaxStageFixedGlobs {
		return nil, fmt.Errorf("lefthookconfig: %s exceeds %d entries", label, MaxStageFixedGlobs)
	}
	for i := 0; i < len(items) && len(out) < MaxStageFixedGlobs; i++ {
		s, ok := items[i].(string)
		if !ok {
			return nil, fmt.Errorf("lefthookconfig: %s[%d] must be a string", label, i)
		}
		out = append(out, s)
	}
	return out, nil
}

// parseOptionalBool parses an optional boolean field, failing closed on non-bool values.
func parseOptionalBool(raw any, label string) (bool, error) {
	if raw == nil {
		return false, nil
	}
	b, ok := raw.(bool)
	if !ok {
		return false, fmt.Errorf("lefthookconfig: %s must be a boolean", label)
	}
	return b, nil
}
