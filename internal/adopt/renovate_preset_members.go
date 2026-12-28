// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"slices"

	"github.com/cordanaLLM/praetor/internal/clientjson"
)

// The members of the plain form (renovate_preset_form.go). A top-level member is listed only where it cannot switch off
// the custom managers or the packageRules of the preset, as read in the option descriptions of Renovate 45.53.0
// (docs/usage/configuration-options.md there). Each carries the reason, and its value shape is checked. The list is
// closed: a member that is not here, however harmless, keeps the preset out.

// plainMembers are the members of a configuration in the plain form.
var plainMembers = map[string]plainKind{
	// Read for themselves.
	"$schema":        isText,  // names the schema of the file
	"description":    isTexts, // text about the file
	"extends":        isList,  // judged by outsideExtends
	"packageRules":   isArray, // judged by outsideRule
	"customManagers": isArray, // adds managers; Renovate merges the array with the preset's
	// Pull requests, branches and commits.
	"assignees":           isList,   // who a pull request is assigned to
	"reviewers":           isList,   // who reviews it
	"labels":              isList,   // its labels
	"milestone":           isNumber, // its milestone
	"draftPR":             isFlag,   // whether it is a draft
	"prHeader":            isText,   // text at the top of its body
	"prBodyNotes":         isList,   // text in its body
	"prCreation":          isText,   // when it opens
	"commitBody":          isText,   // the body of a commit
	"commitMessagePrefix": isText,   // the prefix of a commit and title
	"branchPrefix":        isText,   // the name of a branch
	"platformCommit":      isText,   // how a commit is made
	"platformAutomerge":   isFlag,   // who merges
	"automerge":           isFlag,   // whether it merges without a review
	"rebaseWhen":          isText,   // when a branch is rebased
	"semanticCommits":     isText,   // the form of a commit message
	"gitIgnoredAuthors":   isList,   // whose commits do not mark a branch as edited
	// Pace and schedule.
	"timezone":              isText,   // the zone of schedules
	"schedule":              isTexts,  // when Renovate proposes
	"updateNotScheduled":    isFlag,   // whether open branches move outside it
	"prConcurrentLimit":     isNumber, // open pull requests
	"prHourlyLimit":         isNumber, // pull requests opened in an hour
	"branchConcurrentLimit": isNumber, // branches
	"commitHourlyLimit":     isNumber, // commits pushed in an hour
	// Which release is proposed and how it is written.
	"minimumReleaseAge":                   isTextOrNull,  // how old a release has to be
	"minimumReleaseAgeBehaviour":          isText,        // how a release without a date counts
	"minimumReleaseAgePackageManagerSync": isFlag,        // ties that age to the package managers
	"internalChecksFilter":                isText,        // which releases that age holds back
	"rangeStrategy":                       isText,        // how a version range moves
	"postUpdateOptions":                   isList,        // commands run after an update
	"constraints":                         isTextMap,     // tool versions of those commands
	"lockFileMaintenance":                 isMaintenance, // the lock file refresh, an update of its own
	// The run, its sources and its reports.
	"configMigration":        isFlag,        // proposes a rewritten file as a pull request
	"forkProcessing":         isForkRun,     // whether a fork runs: "disabled" would stop every manager, so not that
	"enabledManagers":        isManagerList, // only a list that keeps the managers the preset uses
	"osvVulnerabilityAlerts": isFlag,        // adds alerts, which override the preset's rules and a copy alike
	"vulnerabilityAlerts":    isAlerts,      // how alerts are proposed; a rule inside turns nothing on
	"dependencyDashboard":    isDashboard,   // the dashboard issue
	"customDatasources":      isDatasources, // sources named custom.*; the pins use git-refs
	"registryAliases":        isTextMap,     // other names of registries
	"hostRules":              isHostRules,   // access to hosts, without the member that turns one off
	"logLevelRemap":          isLogRemap,    // log levels
	// Settings of one manager apply to that manager's files, never to custom.regex or to a packageRules entry.
	"ansible":          isManager, // Ansible task files
	"argocd":           isManager, // Argo CD manifests
	"devcontainer":     isManager, // DevContainer images
	"dockerfile":       isManager, // Dockerfiles
	"git-submodules":   isManager, // submodules
	"github-actions":   isManager, // workflow actions
	"gomod":            isManager, // Go modules
	"helm-values":      isManager, // Helm values
	"kubernetes":       isManager, // Kubernetes manifests
	"pep723":           isManager, // inline Python metadata
	"pip-compile":      isManager, // compiled requirement files
	"pip_requirements": isManager, // requirement files
	"pip_setup":        isManager, // setup.py
	"pre-commit":       isManager, // pre-commit hooks
	"terraform":        isManager, // Terraform files
}

// managersOfThePreset are the managers enabledManagers has to keep: the one the pin manager of the preset runs as, and
// the one its updates of workflow actions come from.
var managersOfThePreset = []string{"custom.regex", "github-actions"}

var (
	alertMembers = map[string]plainKind{"enabled": isFlag, "description": isTexts, "groupName": isTextOrNull,
		"labels": isList, "automerge": isFlag, "draftPR": isFlag, "minimumReleaseAge": isTextOrNull, "schedule": isTexts,
		"vulnerabilityFixStrategy": isText, "rangeStrategy": isText, "packageRules": isPlainRules}
	isAlerts  = objectOf(alertMembers)
	isManager = objectOf(map[string]plainKind{"enabled": isFlag, "description": isTexts, "managerFilePatterns": isList,
		"vulnerabilityAlerts": isAlerts})
	isDashboardObject = objectOf(map[string]plainKind{"enabled": isFlag, "title": isText, "osvVulnerabilitySummary": isText})
	isMaintenance     = objectOf(map[string]plainKind{"enabled": isFlag, "description": isTexts, "schedule": isTexts,
		"automerge": isFlag, "automergeStrategy": isText, "platformAutomerge": isFlag, "groupName": isTextOrNull})
	isDatasource = objectOf(map[string]plainKind{"defaultRegistryUrlTemplate": isText, "format": isText,
		"transformTemplates": isList, "description": isTexts})
	isHostRule = objectOf(map[string]plainKind{"matchHost": isText, "hostType": isText, "description": isTexts,
		"timeout": isNumber, "abortOnError": isFlag, "maxRequestsPerSecond": isNumber, "concurrentRequestLimit": isNumber})
	isLogMapping  = objectOf(map[string]plainKind{"matchMessage": isText, "newLogLevel": isText})
	isDatasources = mapOf(isDatasource)
	isTextMap     = mapOf(isText)
	isHostRules   = listOf(isHostRule)
	isLogRemap    = listOf(isLogMapping)
)

func isDashboard(value jsontext.Value) bool { return isFlag(value) || isDashboardObject(value) }

// isForkRun reports whether value lets a fork run.
func isForkRun(value jsontext.Value) bool {
	return slices.Contains([]string{"enabled", "auto"}, clientjson.StringValue(value))
}

// isManagerList reports whether value is a list of managers that keeps each of managersOfThePreset.
func isManagerList(value jsontext.Value) bool {
	var managers []string
	if !isList(value) || json.Unmarshal(value, &managers) != nil {
		return false
	}
	return !slices.ContainsFunc(managersOfThePreset, func(name string) bool { return !slices.Contains(managers, name) })
}

// isPlainRules reports whether value is a list of packageRules entries none of which turns an update on.
func isPlainRules(value jsontext.Value) bool {
	return listOf(func(rule jsontext.Value) bool { return outsideRule(rule) == "" })(value)
}

// objectOf returns the kind of an object whose members are all of members, each of its kind.
func objectOf(members map[string]plainKind) plainKind {
	return func(value jsontext.Value) bool {
		object, err := clientjson.DecodeObject(value)
		return value.Kind() == '{' && err == nil && !slices.ContainsFunc(object, func(member clientjson.Member) bool {
			holds, listed := members[member.Name]
			return !listed || !holds(member.Value)
		})
	}
}

// mapOf returns the kind of an object with any member names whose values are all of kind.
func mapOf(kind plainKind) plainKind {
	return func(value jsontext.Value) bool {
		object, err := clientjson.DecodeObject(value)
		return value.Kind() == '{' && err == nil &&
			!slices.ContainsFunc(object, func(member clientjson.Member) bool { return !kind(member.Value) })
	}
}

// listOf returns the kind of an array whose values are all of kind.
func listOf(kind plainKind) plainKind {
	return func(value jsontext.Value) bool {
		var values []jsontext.Value
		return value.Kind() == '[' && json.Unmarshal(value, &values) == nil &&
			!slices.ContainsFunc(values, func(one jsontext.Value) bool { return !kind(one) })
	}
}
