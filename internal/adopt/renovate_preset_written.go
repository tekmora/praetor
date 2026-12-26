// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"

	"github.com/cordanaLLM/praetor/internal/clientjson"
	"github.com/cordanaLLM/praetor/internal/devcontainer"
	"github.com/cordanaLLM/praetor/internal/gomanifest"
	"github.com/cordanaLLM/praetor/internal/managedasset"
	figureassets "github.com/cordanaLLM/praetor/tools/figures"
)

// An entry under a description of adoption's is either a text the engine wrote, which nobody edited, or an edited one.
// Beside a preset that has its effect a written one is removed, and an edited one stays. The texts, from the history of
// this package:
//
//   - the pin manager followed "HEAD" at the former forge address until 2026-12-23 (15c45827c), then a branch at that
//     address until 2026-12-24 (0110fb5ea), and since then a branch at the present one;
//   - the engine entry named the former repository alone until 2026-11-21 (384bae3b6), and since then both;
//   - the managed-files entry held its three members with the paths of that run, a list that differs per repository,
//     so any list of paths a release managed counts (everListedPaths).

// formerEnginePinAddress is the forge address the pin manager named before the engine moved.
const formerEnginePinAddress = "https://" + gomanifest.EngineModulePath

// formerEnginePins returns the pin manager as earlier releases wrote it, on "HEAD", on branch and on the default one.
func formerEnginePins(branch, fallback string) ([]jsontext.Value, error) {
	var managers []jsontext.Value
	for _, followed := range []string{"HEAD", branch, fallback} {
		manager, err := renderPinManagerAt(followed, formerEnginePinAddress)
		if err != nil {
			return nil, err
		}
		managers = append(managers, manager)
	}
	return managers, nil
}

// formerEngineRule is the engine entry as releases wrote it before the engine moved.
func formerEngineRule() (jsontext.Value, error) {
	raw, err := json.Marshal(renovateRule{Description: renovateEngineDescription, MatchPackageNames: formerEngineNames()},
		json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("render the former engine Renovate rule: %w", err)
	}
	return raw, nil
}

// sameAsOneOf returns a predicate for the entries equal to one of texts as JSON values.
func sameAsOneOf(texts ...jsontext.Value) func(jsontext.Value) bool {
	return func(entry jsontext.Value) bool {
		return slices.ContainsFunc(texts, func(text jsontext.Value) bool { return clientjson.SameValue(entry, text) })
	}
}

// retiredPaths are the figure player files releases listed while they committed them, before they were fetched.
func retiredPaths() []string {
	return slices.Sorted(maps.Keys(figureassets.PriorPlayerDigests()))
}

// keepsOn returns the paths entry lists that the preset does not turn off and a release still manages, none for an entry
// without paths. An entry that keeps one off is more than a copy of what the preset does.
func (p sharedPreset) keepsOn(entry jsontext.Value) []string {
	object, _ := decodeRenovateRule(entry)
	retired := retiredPaths()
	return slices.DeleteFunc(stringMembers(object, "matchFileNames"), func(path string) bool {
		return slices.Contains(retired, path) || p.disables(path, "matchFileNames")
	})
}

// everListedPaths returns every path a release listed in the managed-files entry: those of every family, of the
// DevContainer bundle and of the hosted REUSE gate, and the retired ones.
func everListedPaths() []string {
	paths := append(devcontainer.UpdateBotBundleFiles(devcontainerFile), reuseWorkflowFile, reuseRequirementsFile)
	for _, family := range managedasset.Families() {
		paths = append(paths, family.ManagedPaths()...)
	}
	return append(paths, retiredPaths()...)
}

// isWrittenFilesRule reports whether entry is a managed-files entry a release wrote: its three members alone, and paths
// a release listed.
func isWrittenFilesRule(entry jsontext.Value) bool {
	object, managed := decodeRenovateRule(entry)
	if !managed || len(object) != 3 {
		return false
	}
	listed, _ := object.Get("matchFileNames")
	enabled, _ := object.Get("enabled")
	paths := stringMembers(object, "matchFileNames")
	if !isList(listed) || !isOff(enabled) || len(paths) == 0 {
		return false
	}
	ever := everListedPaths()
	return !slices.ContainsFunc(paths, func(path string) bool { return !slices.Contains(ever, path) })
}
