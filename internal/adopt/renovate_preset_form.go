// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/clientjson"
)

// The shared preset counts for a configuration in one plain form alone. Adoption and audit do not model how Renovate
// merges presets, rules and settings, so whatever they were not shown to read right is outside the form. A configuration
// that names the preset and is outside it is treated as one the preset does not count for: its own entries stay and one
// line names the first thing outside the form. The form:
//
//   - one strict JSON object whose members are all of plainMembers (renovate_preset_members.go), each holding a value of
//     its kind: ignorePresets is none of them;
//   - extends is a list of strings that holds renovateSharedPreset itself, none of them takes arguments, and each behind
//     the preset is one of plainFollowers;
//   - for the two packageRules entries alone, each packageRules entry holds members of plainRuleMembers only, each with
//     a value of its kind (outsideRule).

// plainKind reports whether a member holds a value of the kind the plain form has for it.
type plainKind func(jsontext.Value) bool

// plainRuleMembers are the members of a packageRules entry in the plain form, which turns no update on and selects no
// more than its matchers name. The list is closed.
var plainRuleMembers = map[string]plainKind{
	"description": isTexts, "enabled": isOff, "allowedVersions": isText, "automerge": isFlag, "groupName": isTextOrNull,
	"groupSlug": isText, "minimumReleaseAge": isTextOrNull, "prBodyNotes": isList, "schedule": isTexts,
	"matchDatasources": isList, "matchDepTypes": isList, "matchFileNames": isList, "matchManagers": isList,
	"matchPackageNames": isList, "matchRepositories": isList, "matchUpdateTypes": isList,
}

// plainFollowers are the presets built into Renovate that may stand behind the shared preset in extends. As read in
// Renovate 45.53.0 (lib/config/presets/internal), none turns a package update on or adds a manager.
var plainFollowers = []string{":dependencyDashboard", ":gitSignOff", ":semanticCommits", "docker:pinDigests",
	"helpers:pinGitHubActionDigests"}

func isText(value jsontext.Value) bool   { return value.Kind() == '"' }
func isNumber(value jsontext.Value) bool { return value.Kind() == '0' }
func isArray(value jsontext.Value) bool  { return value.Kind() == '[' }
func isOff(value jsontext.Value) bool    { return value.Kind() == 'f' }
func isFlag(value jsontext.Value) bool   { return value.Kind() == 't' || value.Kind() == 'f' }

// isList reports whether value is an array of strings.
func isList(value jsontext.Value) bool { return listOf(isText)(value) }

func isTexts(value jsontext.Value) bool      { return isText(value) || isList(value) }
func isTextOrNull(value jsontext.Value) bool { return isText(value) || value.Kind() == 'n' }

// namesSharedPreset reports whether the configuration data names the shared preset's repository, in any letter case: in
// extends or ignorePresets of strict JSON, whatever their form, and anywhere in a text that is none.
func namesSharedPreset(data []byte) bool {
	named := func(text jsontext.Value) bool {
		canonical := text.Clone()
		if canonical.Canonicalize() != nil {
			canonical = text
		}
		return bytes.Contains(bytes.ToLower(canonical), []byte(sharedPresetOwner+"/"+sharedPresetRepository))
	}
	root, err := clientjson.DecodeObject(data)
	if err != nil || !jsontext.Value(data).IsValid() {
		return named(data)
	}
	return slices.ContainsFunc(root, func(member clientjson.Member) bool {
		return (member.Name == "extends" || member.Name == "ignorePresets") && named(member.Value)
	})
}

// outsidePlainForm says what of the configuration data, its packageRules entries apart, is outside the plain form, ""
// where nothing is.
func outsidePlainForm(ctx context.Context, data []byte) string {
	text, _, err := normalizeRenovateDocument(data)
	if err != nil || clientjson.Validate(ctx, []byte(text)) != nil {
		return "it is not one strict JSON object"
	}
	root, err := clientjson.DecodeObject([]byte(text))
	if err != nil {
		return "it is not one strict JSON object"
	}
	for _, member := range root {
		if holds, listed := plainMembers[member.Name]; !listed || !holds(member.Value) {
			return "its member " + member.Name + " is outside the plain form"
		}
	}
	return outsideExtends(stringMembers(root, "extends"))
}

// outsideExtends says what of the extends list is outside the plain form, "" where nothing is.
func outsideExtends(extends []string) string {
	at := slices.Index(extends, renovateSharedPreset)
	if at < 0 {
		return "extends does not hold " + renovateSharedPreset + " itself"
	}
	for index, name := range extends {
		if strings.Contains(name, "(") {
			return "extends names " + name + ", which takes arguments"
		}
		if index > at && !slices.Contains(plainFollowers, name) {
			return "extends names " + name + " behind " + renovateSharedPreset
		}
	}
	return ""
}

// outsideRule says what of the packageRules entry rule is outside the plain form, "" where nothing is: such an entry
// turns no update on.
func outsideRule(rule jsontext.Value) string {
	object, _ := decodeRenovateRule(rule)
	if object == nil {
		return "a packageRules entry is not an object"
	}
	for _, member := range object {
		if holds, listed := plainRuleMembers[member.Name]; !listed || !holds(member.Value) {
			return "a packageRules entry is outside the plain form by its member " + member.Name
		}
	}
	return ""
}

// ruledOut says why the packageRules entries rules of a repository rule the preset out, "" where none does. foreign
// reports whether one that does is the repository's own, under no description of adoption's.
func ruledOut(rules []jsontext.Value) (reason string, foreign bool) {
	for _, rule := range rules {
		outside := outsideRule(rule)
		if outside == "" {
			continue
		}
		reason = outside
		if description := entryMember(rule, "description"); description != renovateRuleDescription && description != renovateEngineDescription {
			return reason, true
		}
	}
	return reason, false
}
