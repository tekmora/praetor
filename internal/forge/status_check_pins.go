// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"fmt"
	"slices"

	"github.com/cordanaLLM/praetor/internal/config"
)

// maxNamedPins bounds the contexts one refusal names (HISS-02).
const maxNamedPins = 8

// renderedContexts are those of contexts a ruleset rendered under policy requires: a merge queue
// with CodeQL default setup gates on a code_scanning rule instead of the setup's contexts.
func renderedContexts(policy config.BranchProtectionPolicy, contexts []string) []string {
	if policy.MergeQueue && policy.CodeQLDefaultSetup {
		return slices.DeleteFunc(slices.Clone(contexts), IsDefaultSetupContext)
	}
	return contexts
}

// requirePinnedContexts refuses, by name, a status_context_apps entry for a context the ruleset
// does not require. A renamed or misspelled check would otherwise lose its App without a word.
func requirePinnedContexts(policy config.BranchProtectionPolicy, contexts []string) error {
	absent := policy.UnrequiredContextApps(contexts)
	if len(absent) == 0 {
		return nil
	}
	return fmt.Errorf("overrides.branch_protection.status_context_apps pins %d context(s) the ruleset does not require: %q; "+
		"correct each name or remove its entry", len(absent), absent[:min(len(absent), maxNamedPins)])
}

// RemoteBranchPolicy is policy for the repository on the forge, which requires the contexts
// remote, while the committed ruleset requires local. A check a repository guard keeps out of
// that repository is in local alone, so its status_context_apps entry goes with it. An entry
// neither requires is refused, as RenderRepositoryRuleset refuses it.
func RemoteBranchPolicy(policy config.BranchProtectionPolicy, remote, local []string) (config.BranchProtectionPolicy, error) {
	remote, local = renderedContexts(policy, remote), renderedContexts(policy, local)
	leftOff := slices.DeleteFunc(policy.UnrequiredContextApps(remote), func(check string) bool { return !slices.Contains(local, check) })
	hosted := policy.WithoutContextApps(leftOff)
	if err := requirePinnedContexts(hosted, remote); err != nil {
		return config.BranchProtectionPolicy{}, err
	}
	return hosted, nil
}

// renamedPins binds the old name of a pending rename as its new name is declared: the branch
// still requires the check under the old name, from the same App.
func renamedPins(pins config.StatusCheckPins, contexts []string, renames []StatusContextRename) config.StatusCheckPins {
	if len(renames) != 1 || slices.Contains(contexts, renames[0].Old) {
		return pins
	}
	return pins.Renamed(renames[0].Old, renames[0].New)
}
