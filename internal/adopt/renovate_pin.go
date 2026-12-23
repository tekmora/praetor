// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"

	"github.com/cordanaLLM/praetor/internal/clientjson"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/gomanifest"
	"github.com/cordanaLLM/praetor/internal/util"
)

const renovatePinDescription = "praetor workflow engine commit pin: track the engine default branch"

// renovatePinBranch names the branch the pin manager in data is to follow: the default branch of the engine repository, as the
// engine checkout adoption runs from records it. Without that record a manager that is there keeps its branch, for an earlier
// adoption may have read it, and a new one gets forge.FallbackDefaultBranch. warning says so, "" when the branch was read.
func renovatePinBranch(ctx context.Context, lockSourceRoot string, data []byte) (branch, warning string, err error) {
	branch, unread := recordedEngineBranch(ctx, lockSourceRoot)
	if unread == nil {
		return branch, "", nil
	}
	if ctx.Err() != nil {
		return "", "", fmt.Errorf("read the engine's default branch: %w", ctx.Err())
	}
	branch, how := presentPinBranch(data), "keeps following"
	if branch == "" {
		branch, how = forge.FallbackDefaultBranch, "follows"
	}
	return branch, fmt.Sprintf("renovate-engine-branch: the Renovate manager for workflow engine pins %s branch %q, because adoption "+
		"could not read the engine's default branch (%v). If https://%s has another default branch, rerun adopt with --lock-source-root "+
		"naming a clone of it.", how, branch, unread, gomanifest.EngineModulePath), nil
}

// presentPinBranch is the branch the pin manager in data follows, "" when there is none or it names no branch, as the HEAD of
// earlier releases. A document the merge refuses holds none.
func presentPinBranch(data []byte) string {
	text, _, err := normalizeRenovateDocument(data)
	if err != nil {
		return ""
	}
	root, err := clientjson.DecodeObject([]byte(text))
	if err != nil {
		return ""
	}
	managers, err := readRenovatePinManagers(root)
	if err != nil {
		return ""
	}
	found, err := findRenovateRule(managers, renovatePinDescription, "customManagers")
	if err != nil || found < 0 {
		return ""
	}
	var manager struct {
		CurrentValueTemplate string `json:"currentValueTemplate"`
	}
	if json.Unmarshal(managers[found], &manager) != nil || manager.CurrentValueTemplate == "HEAD" || !config.ValidBranchName(manager.CurrentValueTemplate) {
		return ""
	}
	return manager.CurrentValueTemplate
}

// recordedEngineBranch reads the origin HEAD that the engine checkout at root records. A fork's
// default branch does not count: the manager reads the engine repository, which may not have it.
func recordedEngineBranch(ctx context.Context, root string) (string, error) {
	if root == "" {
		return "", errors.New("no engine checkout is in use")
	}
	remote, err := util.ReadOriginRemote(ctx, root)
	if err != nil {
		return "", err
	}
	if remote.Host != "github.com" ||
		(!strings.EqualFold(remote.Path, engineForgeRepository) && !strings.EqualFold(remote.Path, formerEngineForgeRepository)) {
		return "", fmt.Errorf("the engine checkout comes from %s/%s", remote.Host, remote.Path)
	}
	branch, recorded, err := util.ReadOriginHeadBranch(ctx, root)
	if err != nil {
		return "", err
	}
	if !recorded || !config.ValidBranchName(branch) {
		return "", fmt.Errorf("the engine checkout records no usable origin HEAD (%q)", branch)
	}
	return branch, nil
}

// renderRenovatePinManager constructs the Renovate regex customManager configuration for workflow engine commit pins
// that follow branch.
func renderRenovatePinManager(branch string) (jsontext.Value, error) {
	// Keep this dependency name outside the engine module/repository namespaces disabled by
	// renovateEngineNames. Updating a workflow pin is independent of managed asset updates.
	manager := map[string]any{
		"customType": "regex", "description": renovatePinDescription,
		"managerFilePatterns": []string{`/^\.github/workflows/[^/]+\.ya?ml$/`},
		"matchStrings": []string{
			fmt.Sprintf(workflowPinPattern, "PRAETOR_COMMIT", `[0-9a-f]{40}`),
			fmt.Sprintf(workflowPinPattern, "PRAETOR_REF", `[0-9a-fA-F]{7,40}`),
		},
		"depNameTemplate":     "praetor-workflow-engine-pin",
		"packageNameTemplate": "https://" + gomanifest.EngineModulePath,
		// git-refs looks the value up among heads and tags only, so the "HEAD" of earlier releases
		// never resolved and no pin was ever updated. The value cannot be left out either: a regex
		// manager without one is a configuration error before Renovate 44.62.2.
		"datasourceTemplate": "git-refs", "currentValueTemplate": branch,
	}
	raw, err := json.Marshal(manager, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("render workflow pin Renovate manager: %w", err)
	}
	return raw, nil
}

// mergeRenovatePinManager ensures Renovate configuration declares the custom regex manager for workflow engine pins.
func mergeRenovatePinManager(data []byte, branch string) ([]byte, bool, error) {
	text, crlf, err := normalizeRenovateDocument(data)
	if err != nil {
		return nil, false, err
	}
	root, err := clientjson.DecodeObject([]byte(text))
	if err != nil {
		return nil, false, renovateUnsafe("pin manager requires an object: %v", err)
	}
	managers, err := readRenovatePinManagers(root)
	if err != nil {
		return nil, false, err
	}
	found, err := findRenovateRule(managers, renovatePinDescription, "customManagers")
	if err != nil {
		return nil, false, err
	}
	manager, err := renderRenovatePinManager(branch)
	if err != nil {
		return nil, false, err
	}
	if found >= 0 && sameJSON(managers[found], manager) {
		return data, false, nil
	}
	managers, err = withRenovatePinManager(managers, found, manager)
	if err != nil {
		return nil, false, err
	}
	encoded, err := encodeRenovatePinManagers(root, managers)
	if err != nil {
		return nil, false, err
	}
	return []byte(util.RestoreLineEndings(string(encoded), crlf)), true, nil
}

// withRenovatePinManager updates an existing customManager or appends a new workflow pin manager entry.
func withRenovatePinManager(managers []jsontext.Value, found int, manager jsontext.Value) ([]jsontext.Value, error) {
	if found >= 0 {
		managers[found] = manager
		return managers, nil
	}
	if len(managers) >= maxRenovateRules {
		return nil, renovateUnsafe("workflow pin manager exceeds %d customManagers", maxRenovateRules)
	}
	return append(managers, manager), nil
}

// readRenovatePinManagers extracts and validates the customManagers array from decoded Renovate JSON.
func readRenovatePinManagers(root clientjson.Object) ([]jsontext.Value, error) {
	managers := []jsontext.Value{}
	if raw, exists := root.Get("customManagers"); exists {
		if raw.Kind() != '[' || json.Unmarshal(raw, &managers) != nil || len(managers) > maxRenovateRules {
			return nil, renovateUnsafe("customManagers must be an array with at most %d entries", maxRenovateRules)
		}
	}
	return managers, nil
}

// encodeRenovatePinManagers serializes the customManagers array back into the root Renovate configuration object.
func encodeRenovatePinManagers(root clientjson.Object, managers []jsontext.Value) ([]byte, error) {
	raw, err := json.Marshal(managers)
	if err != nil {
		return nil, fmt.Errorf("encode workflow pin managers: %w", err)
	}
	encoded, err := root.With("customManagers", raw).Encode()
	if err != nil {
		return nil, fmt.Errorf("encode workflow pin configuration: %w", err)
	}
	return encoded, nil
}

// renovatePinReport returns an informational summary fragment if the workflow engine pin customManager is present.
func renovatePinReport(data []byte) string {
	if strings.Contains(string(data), renovatePinDescription) {
		return "; workflow engine SHA pins updated by a custom regex manager (git-refs, the engine's default branch)"
	}
	return ""
}
