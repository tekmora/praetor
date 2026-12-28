// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/buildid"
	"github.com/cordanaLLM/praetor/internal/clientjson"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/gomanifest"
	"github.com/cordanaLLM/praetor/internal/util"
)

// Order: engine-fr-rule-checks-20261027. Engine pins move with coordinated adoption.
const renovateEngineDescription = "praetor-managed engine: updates arrive in one coordinated adoption pull request"

// renovateEngineNames lists the package names the managed engine rule excludes: the Go module and its
// subpaths, the tool package, and the forge repository under its current and its former owner.
func renovateEngineNames() []string {
	return append(formerEngineNames(), movedEngineNames()...)
}

// formerEngineNames are the names of the engine before it moved to its present forge owner.
func formerEngineNames() []string {
	return []string{
		gomanifest.EngineModulePath, gomanifest.EngineModulePath + "/**", engineToolPackage,
		formerEngineForgeRepository, formerEngineForgeRepository + "/**",
	}
}

func engineRepository(ctx context.Context, root string) (bool, error) {
	data, exists, err := contextopt.ObserveSnapshotIn(ctx, root, "go.mod")
	if err != nil || !exists {
		return false, err
	}
	module, _ := gomanifest.ModuleDirective(data)
	return module == gomanifest.EngineModulePath, nil
}

// AuditRenovateEngineBumps verifies engine suppression through adoption's config discovery, and that the workflow pin
// manager there holds what running, the auditing engine, writes (renovateCase.judge).
func AuditRenovateEngineBumps(ctx context.Context, root string, running buildid.Identity) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, contextopt.MaxDuration)
	defer cancel()
	engine, err := engineRepository(ctx, root)
	if err != nil {
		return "", fmt.Errorf("[FAIL] renovate-engine-bumps: %w", err)
	}
	if engine {
		return "[SKIP] renovate-engine-bumps: engine repository identified by module " + gomanifest.EngineModulePath + ".", nil
	}
	s := &adoptSession{repoPath: root, report: &AdoptReport{}}
	rel, data, found, err := findRenovateConfig(ctx, s, nil)
	if err != nil {
		return "", fmt.Errorf("[FAIL] renovate-engine-bumps: %w", err)
	}
	if len(s.report.Warnings) > 0 {
		return "", fmt.Errorf("[FAIL] renovate-engine-bumps: %s", strings.Join(s.report.Warnings, "; "))
	}
	if !found {
		return "[PASS] renovate-engine-bumps: No Renovate configuration found; none required.", nil
	}
	if rel == packageJSONFile {
		object, decodeErr := clientjson.DecodeObject(data)
		if decodeErr != nil {
			return "", fmt.Errorf("[FAIL] renovate-engine-bumps: %s: %w", rel, decodeErr)
		}
		data, _ = object.Get("renovate")
	}
	return auditRenovateEntries(ctx, s, rel, data, running)
}

// renovateEngineGraceUntil ends the grace for a managed engine rule that covers the former engine identity but
// not yet the moved one (order finding-renovate-engine-bumps-tekmora-red-main-20261121): every renovate.json
// adopted before the move to tekmora/praetor lacks the moved names, so the tightened audit failed clean adopter
// mains. Their next adoption adds the names; after this date the audit fails as for any uncovered name.
var renovateEngineGraceUntil = time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)

// renovateEngineNow is the audit clock; tests pin it to either side of renovateEngineGraceUntil.
var renovateEngineNow = time.Now

// movedEngineNames are the package names the move to the current forge owner added to the managed rule.
func movedEngineNames() []string {
	return []string{engineForgeRepository, engineForgeRepository + "/**"}
}

// renovateEngineMissing names an engine rule that does not cover every engine name, and whether that fails: not while
// only the moved names are missing before the grace ends.
func renovateEngineMissing(ctx context.Context, rel string, data []byte, now time.Time) (string, bool) {
	uncovered, err := renovateEngineUncovered(ctx, data)
	if err == nil && len(uncovered) > 0 && now.Before(renovateEngineGraceUntil) && onlyMovedEngineNames(uncovered) {
		return fmt.Sprintf("%s covers the former engine identity but not %v; this fails after %s",
			rel, uncovered, renovateEngineGraceUntil.Format(time.DateOnly)), false
	}
	return fmt.Sprintf("%s missing effective packageRules entry %q: matchPackageNames=%v, enabled=false", rel,
		renovateEngineDescription, renovateEngineNames()), true
}

// onlyMovedEngineNames reports whether every uncovered name is one the move added.
func onlyMovedEngineNames(uncovered []string) bool {
	moved := movedEngineNames()
	for _, name := range uncovered {
		if !slices.Contains(moved, name) {
			return false
		}
	}
	return true
}

// renovateEngineUncovered lists the engine package names that no disabling packageRules entry covers.
func renovateEngineUncovered(ctx context.Context, data []byte) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	text, _, err := normalizeRenovateDocument(data)
	if err != nil {
		return nil, err
	}
	root, err := clientjson.DecodeObject([]byte(text))
	if err != nil {
		return nil, err
	}
	rules, err := renovatePackageRules(root)
	if err != nil {
		return nil, err
	}
	return uncoveredRenovateValues(rules, renovateEngineNames(), "matchPackageNames"), nil
}

// mergeEnginePin adds the workflow pin manager, which follows the engine's default branch.
func mergeEnginePin(ctx context.Context, s *adoptSession, data []byte) ([]byte, bool, error) {
	branch, warning, err := renovatePinBranch(ctx, s.opts.LockSourceRoot, data)
	if err != nil {
		return nil, false, err
	}
	merged, changed, err := mergeRenovatePinManager(data, branch)
	if err == nil && warning != "" {
		s.report.addWarning("%s", warning)
	}
	return merged, changed, err
}

// mergeRenovateEngineRule ensures Renovate configuration disables automatic bumps for Praetor engine packages.
func mergeRenovateEngineRule(ctx context.Context, data []byte) ([]byte, bool, error) {
	return planRenovateEngineRule(ctx, data, true)
}

// Adoption refreshes the previous generated rule. Audit only checks that
// the selector still disables every engine package.
func planRenovateEngineRule(ctx context.Context, data []byte, refresh bool) ([]byte, bool, error) {
	text, crlf, err := normalizeRenovateDocument(data)
	if err != nil {
		return nil, false, err
	}
	if err := clientjson.Validate(ctx, []byte(text)); err != nil {
		return nil, false, renovateUnsafe("engine rule requires strict JSON: %v", err)
	}
	root, err := clientjson.DecodeObject([]byte(text))
	if err != nil {
		return nil, false, renovateUnsafe("engine rule requires an object: %v", err)
	}
	rules, err := renovatePackageRules(root)
	if err != nil {
		return nil, false, err
	}
	next, changed, err := withRenovateEngineRule(rules, refresh)
	if err != nil || !changed {
		return nil, changed, err
	}
	encoded, err := encodeRenovateArray(text, "packageRules", next)
	if err != nil {
		return nil, false, err
	}
	return []byte(util.RestoreLineEndings(string(encoded), crlf)), true, nil
}

// Semgrep's renovate-missing-minimum-release-age also checks disabled
// package selectors. Keep the guard local to the disabled engine rule.
const renovateEngineMinimumAge = "7 days"

// renderRenovateEngineRule builds the disabled selector for all current engine names.
func renderRenovateEngineRule() (jsontext.Value, error) {
	return engineRuleWithAge(renovateEngineNames(), renovateEngineMinimumAge)
}

// engineRuleWithAge renders both the current format and its age-free predecessor.
func engineRuleWithAge(names []string, age string) (jsontext.Value, error) {
	raw, err := json.Marshal(renovateRule{
		Description: renovateEngineDescription, MatchPackageNames: names, MinimumReleaseAge: age,
	}, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("render engine Renovate rule: %w", err)
	}
	return raw, nil
}

// refreshPreviousEngineRule limits migration to entries produced by earlier releases.
func refreshPreviousEngineRule(rules []jsontext.Value, found int, refresh bool) (bool, error) {
	if !refresh || found < 0 {
		return false, nil
	}
	previous, err := formerEngineRules()
	if err != nil {
		return false, err
	}
	return sameAsOneOf(previous...)(rules[found]), nil
}

// withRenovateEngineRule appends or updates the packageRule entry that disables engine package updates.
func withRenovateEngineRule(rules []jsontext.Value, refresh bool) ([]jsontext.Value, bool, error) {
	found, err := findRenovateRule(rules, renovateEngineDescription, "packageRules")
	if err != nil {
		return nil, false, err
	}
	start := renovateCoverageStart(rules)
	covered := len(uncoveredRenovateValues(rules, renovateEngineNames(), "matchPackageNames")) == 0
	if found >= 0 && found < start {
		return nil, false, renovateUnsafe("a later packageRules entry may re-enable engine packages after the owned engine rule")
	}
	if covered {
		upgrade, err := refreshPreviousEngineRule(rules, found, refresh)
		if err != nil || !upgrade {
			return rules, false, err
		}
	}
	raw, err := renderRenovateEngineRule()
	if err != nil {
		return nil, false, err
	}
	next := append([]jsontext.Value(nil), rules...)
	if found >= 0 {
		next[found] = raw
		return next, true, nil
	}
	if len(next) >= maxRenovateRules {
		return nil, false, renovateUnsafe("engine entry exceeds %d rules", maxRenovateRules)
	}
	return append(next, raw), true, nil
}

// isEngineAgeMember recognizes the engine age only on a package selector.
func isEngineAgeMember(rule jsontext.Value, matcher, name string) bool {
	return matcher == "matchPackageNames" && name == "minimumReleaseAge" && entryMember(rule, name) == renovateEngineMinimumAge
}

// renovateDisablingPatterns counts only an unconditional exclusion for the requested matcher.
func renovateDisablingPatterns(rule jsontext.Value, matcher string) ([]string, bool) {
	object, _ := decodeRenovateRule(rule)
	if object == nil {
		return nil, false
	}
	for i := 0; i < len(object) && i < maxRenovatePatterns; i++ {
		name := object[i].Name
		if isEngineAgeMember(rule, matcher, name) {
			continue
		}
		if !renovateEquivalentMembers[name] && name != matcher {
			return nil, false
		}
	}
	if len(object) > maxRenovatePatterns {
		return nil, false
	}
	if enabled, _ := object.Get("enabled"); enabled.Kind() != 'f' {
		return nil, false
	}
	raw, _ := object.Get(matcher)
	return supportedRenovatePatterns(raw)
}
