// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package nodemanifest

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const sharedSet = "@sveltesentio/versions"

// customManager is a part of one custom manager in renovate.json.
type customManager struct {
	CustomType          string   `json:"customType"`
	DatasourceTemplate  string   `json:"datasourceTemplate"`
	ManagerFilePatterns []string `json:"managerFilePatterns"`
	MatchStrings        []string `json:"matchStrings"`
}

// packageRule is a part of one package rule in renovate.json.
type packageRule struct {
	MatchPackageNames []string `json:"matchPackageNames"`
	GroupName         string   `json:"groupName"`
}

// mayMatchSharedSet reports whether the rule can apply to the shared set. A rule does not when it
// lists plain names of other packages; one that selects by a pattern, or by something other than
// the name, such as a file, may.
func (r packageRule) mayMatchSharedSet() bool {
	return len(r.MatchPackageNames) == 0 || slices.ContainsFunc(r.MatchPackageNames, func(name string) bool {
		return name == sharedSet || strings.ContainsAny(name, "*!") || strings.HasPrefix(name, "/")
	})
}

// sharedSetGroup returns the group of the shared set. Renovate applies the rules in their order, so
// the last one that may match the set decides.
func sharedSetGroup(rules []packageRule) string {
	group := ""
	for _, rule := range rules {
		if rule.GroupName != "" && rule.mayMatchSharedSet() {
			group = rule.GroupName
		}
	}
	return group
}

// exactVersion matches one version and no range.
var exactVersion = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

// sharedSetCaptures counts the npm pins of the shared set that the manager reads from workspace:
// Renovate takes the package from the group depName and its version from the group currentValue.
func (m customManager) sharedSetCaptures(workspace string) (int, error) {
	if m.CustomType != "regex" || m.DatasourceTemplate != "npm" ||
		!slices.Contains(m.ManagerFilePatterns, `/^console/pnpm-workspace\.yaml$/`) {
		return 0, nil
	}
	captures := 0
	for _, match := range m.MatchStrings {
		pattern, err := regexp.Compile(match)
		if err != nil {
			return 0, fmt.Errorf("compile %s: %w", match, err)
		}
		captures += countSharedSetPins(pattern, workspace)
	}
	return captures, nil
}

// countSharedSetPins counts the places where pattern captures the shared set and an exact version.
func countSharedSetPins(pattern *regexp.Regexp, workspace string) int {
	name, version := pattern.SubexpIndex("depName"), pattern.SubexpIndex("currentValue")
	if name < 0 || version < 0 {
		return 0
	}
	pins := 0
	for _, found := range pattern.FindAllStringSubmatch(workspace, -1) {
		if found[name] == sharedSet && exactVersion.MatchString(found[version]) {
			pins++
		}
	}
	return pins
}

// sharedSetProblems reports what keeps Renovate from proposing a complete update of the version set
// the console shares: one manager that captures its pin, a pull request of its own, and the option
// that refreshes the lockfile.
// Renovate runs no "pnpm install" for a pin its npm manager does not read, but it does run "pnpm dedupe".
func sharedSetProblems(config, workspace string) ([]string, error) {
	var renovate struct {
		PostUpdateOptions []string        `json:"postUpdateOptions"`
		CustomManagers    []customManager `json:"customManagers"`
		PackageRules      []packageRule   `json:"packageRules"`
	}
	if err := json.Unmarshal([]byte(config), &renovate); err != nil {
		return nil, fmt.Errorf("decode renovate.json: %w", err)
	}
	captures := 0
	for _, manager := range renovate.CustomManagers {
		found, err := manager.sharedSetCaptures(workspace)
		if err != nil {
			return nil, err
		}
		captures += found
	}
	var problems []string
	if captures != 1 {
		problems = append(problems, fmt.Sprintf("Renovate captures %s %d time(s), want 1", sharedSet, captures))
	}
	if group := sharedSetGroup(renovate.PackageRules); group != "shared web versions" {
		problems = append(problems, fmt.Sprintf("Renovate puts %s in the group %q, not in its own", sharedSet, group))
	}
	if !slices.Contains(renovate.PostUpdateOptions, "pnpmDedupe") {
		problems = append(problems, "postUpdateOptions lacks pnpmDedupe; an update leaves console/pnpm-lock.yaml behind")
	}
	return problems, nil
}

// readRepositoryFile returns the committed file at path, relative to the repository root, with the
// line ends it has in Git: a Windows checkout may write others.
func readRepositoryFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile("../../" + path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

// TestRenovateMovesTheSharedSet checks that Renovate updates the shared version set in a group of its
// own, and that each planted fault in the configuration is reported.
func TestRenovateMovesTheSharedSet(t *testing.T) {
	config, workspace := readRepositoryFile(t, "renovate.json"), readRepositoryFile(t, "console/pnpm-workspace.yaml")
	const ownGroup = `"groupName": "shared web versions"` + "\n    }"
	for name, tc := range map[string]struct {
		old, planted string
		want         int
	}{
		"committed":             {"pnpmDedupe", "pnpmDedupe", 0},
		"planted lockfile step": {`"pnpmDedupe"`, `"npmDedupe"`, 1},
		"planted pattern":       {"(?<depName>" + sharedSet + ")", "(?<depName>" + sharedSet + "x)", 1},
		"planted group name":    {`"'(?<depName>` + sharedSet, `"'(?<package>` + sharedSet, 1},
		"planted own group":     {`"matchPackageNames": ["` + sharedSet + `"]`, `"matchPackageNames": ["other"]`, 1},
		"planted later file":    {ownGroup, ownGroup + `, {"matchFileNames": ["console/**"], "groupName": "console"}`, 1},
		"planted later pattern": {ownGroup, ownGroup + `, {"matchPackageNames": ["@sveltesentio/**"], "groupName": "scope"}`, 1},
		"later other package":   {ownGroup, ownGroup + `, {"matchPackageNames": ["react"], "groupName": "react"}`, 0},
		"planted datasource":    {`"datasourceTemplate": "npm"`, `"datasourceTemplate": "docker"`, 1},
		"both planted":          {`"postUpdateOptions": ["pnpmDedupe"],` + "\n" + `  "customManagers"`, `"other"`, 2},
	} {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(config, tc.old) {
				t.Fatalf("renovate.json has no %s to change", tc.old)
			}
			problems, err := sharedSetProblems(strings.ReplaceAll(config, tc.old, tc.planted), workspace)
			if err != nil || len(problems) != tc.want {
				t.Fatalf("problems = %q, error %v, want %d problems", problems, err, tc.want)
			}
		})
	}
}

func TestSharedSetProblemsRefusesABrokenConfiguration(t *testing.T) {
	if _, err := sharedSetProblems("{", ""); err == nil {
		t.Fatal("a broken renovate.json was accepted")
	}
}
