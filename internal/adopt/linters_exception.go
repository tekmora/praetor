// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"go.yaml.in/yaml/v3"
)

// adoptionLinterReason starts the reason of each declared-linters entry that adoption writes, in every release so far. It tells them
// from entries written by hand, which adoption leaves alone.
const adoptionLinterReason = "adoption scaffolds no CI job for "

// reconcileDeclaredLintersExceptions measures which declared linters under the effective policy
// are not run by any workflow after workflows are rendered, and reconciles declared-linters
// exception entries in .standards.yaml (#1289): scaffolding missing entries, keeping existing
// live or expired entries as written, and dropping entries whose linters now run. The same write
// records the HISS-11 entry a first adoption records, when an existing manifest declares none
// (withSupplyChainException, #1069).
func (s *adoptSession) reconcileDeclaredLintersExceptions(ctx context.Context) error {
	if ctx == nil {
		return errors.New("reconcile declared linters exceptions requires a context")
	}
	policy := s.policy
	if policy == nil {
		p, err := prospectivePolicy(ctx, s, s.opts.LockSourceRoot)
		if err != nil {
			if errors.Is(err, ErrLockSourceRequired) {
				return nil
			}
			return err
		}
		policy = p
	}
	if policy == nil {
		return nil
	}
	missing, err := s.measureMissingDeclaredLinters(ctx, policy)
	if err != nil {
		return err
	}
	full, err := repoFile(s.repoPath, manifestFile)
	if err != nil {
		return err
	}
	return s.syncDeclaredLintersExceptions(ctx, full, missing)
}

// measureMissingDeclaredLinters uses the audit's applicability and workflow evidence for exception reconciliation.
func (s *adoptSession) measureMissingDeclaredLinters(ctx context.Context, policy *config.EffectivePolicy) ([]config.DeclaredLinter, error) {
	declared, err := policy.DeclaredLinters(ctx)
	if err != nil {
		return nil, err
	}
	if len(declared) == 0 {
		return nil, nil
	}
	inputs, err := loadRepoLinterInputs(ctx, s.repoPath)
	if err != nil {
		return nil, err
	}
	applicable, _ := filterApplicableLinters(declared, inputs)
	if len(applicable) == 0 {
		return nil, nil
	}
	missing, _, err := checkMissingWorkflowLinters(ctx, s.repoPath, applicable)
	return missing, err
}

func (s *adoptSession) syncDeclaredLintersExceptions(ctx context.Context, full string, missing []config.DeclaredLinter) error {
	data, err := s.readManifestData(ctx, full)
	if err != nil || len(data) == 0 {
		return err
	}
	return s.reconcileDeclaredLinterManifest(ctx, full, data, missing)
}

// reconcileDeclaredLinterManifest writes the entries the manifest needs after this run and names what it took out or added.
func (s *adoptSession) reconcileDeclaredLinterManifest(ctx context.Context, full string, data []byte, missing []config.DeclaredLinter) error {
	manifest, err := config.DecodeManifest(data)
	if err != nil {
		return err
	}
	nextExceptions, changed := reconcileLintersExceptionsList(manifest.Exceptions, missing, time.Now())
	removed := removedGeneratedDeclaredLinterExceptions(manifest.Exceptions, nextExceptions)
	nextExceptions, idle := s.withoutIdleSupplyChainException(ctx, nextExceptions)
	s.supplyChain.resolved, s.supplyChain.entry = false, nil // measured before this run wrote its workflows
	nextExceptions, recorded := s.withSupplyChainException(ctx, nextExceptions)
	if !changed && !idle && recorded == nil {
		return nil
	}
	if recorded != nil {
		s.report.addWarning("%s declared no %s exception, so this adoption recorded the one a first adoption records%s",
			manifestFile, config.ExceptionRuleSupplyChain, supplyChainExceptionNote(*recorded))
	}
	s.reportRemovedDeclaredLinterExceptions(removed)
	return s.writeDeclaredLinterManifest(ctx, full, data, nextExceptions)
}

// reportRemovedDeclaredLinterExceptions names each entry taken out because a workflow runs its linter now.
func (s *adoptSession) reportRemovedDeclaredLinterExceptions(removed []config.Exception) {
	done := "removed"
	if s.opts.DryRun {
		done = "would be removed"
	}
	for i := 0; i < len(removed) && i < config.MaxExceptions; i++ {
		s.report.addWarning("%s declared-linters entry for %s %s: %s", manifestFile, removed[i].Tool, done, removed[i].Reason)
	}
}

// writeDeclaredLinterManifest writes data with exceptions in place of its own.
func (s *adoptSession) writeDeclaredLinterManifest(ctx context.Context, full string, data []byte, exceptions []config.Exception) error {
	updated, err := setManifestExceptions(ctx, data, exceptions)
	if err != nil {
		return err
	}
	if bytes.Equal(data, updated) {
		return nil
	}
	if s.opts.DryRun {
		return s.applyDryRunManifestExceptions(ctx, updated)
	}
	return s.applyLiveManifestExceptions(ctx, full, data, updated)
}

func (s *adoptSession) readManifestData(ctx context.Context, full string) ([]byte, error) {
	if s.opts.DryRun {
		return plannedManifestBytes(ctx, s)
	}
	if fileExists(full) {
		data, _, err := contextopt.ObserveSnapshot(ctx, full)
		return data, err
	}
	return nil, nil
}

func (s *adoptSession) applyDryRunManifestExceptions(ctx context.Context, updated []byte) error {
	lock, err := plannedLock(ctx, s, updated)
	if err != nil {
		return err
	}
	policy, err := resolvePlannedPolicy(ctx, s, s.opts.LockSourceRoot, updated, lock)
	if err != nil {
		return err
	}
	s.policy = policy
	return nil
}

func (s *adoptSession) applyLiveManifestExceptions(ctx context.Context, full string, expected, updated []byte) error {
	if err := contextopt.ReplaceSnapshot(ctx, full, updated, contextopt.ReplaceOptions{
		Expected: expected, Exists: true, Mode: filePerm,
	}); err != nil {
		return err
	}
	policy, err := config.LoadEffectivePolicyContext(ctx, config.EffectiveOptions{Root: s.repoPath, Audit: true})
	if err != nil {
		return err
	}
	s.policy = policy
	return nil
}

// reconcileLintersExceptionsList reconciles existing manifest exceptions against the declared
// linters still missing from workflows. Existing declared-linters entries for still-missing tools
// stand as written, live or expired, so re-adoption never renews an expired waiver; entries for
// tools that now run and repeated entries for one tool are removed, and newly missing tools get
// a category-D entry anchored at today.
func reconcileLintersExceptionsList(existing []config.Exception, missing []config.DeclaredLinter, today time.Time) ([]config.Exception, bool) {
	missingMap := make(map[string]config.DeclaredLinter, len(missing))
	for i := 0; i < len(missing) && i < config.MaxExceptions; i++ {
		missingMap[missing[i].Name] = missing[i]
	}
	result, kept, changed := filterExistingExceptions(existing, missingMap)
	for i := 0; i < len(missing) && i < config.MaxExceptions; i++ {
		linter := missing[i]
		if kept[linter.Name] {
			continue
		}
		result = append(result, newDeclaredLinterException(linter, today))
		kept[linter.Name] = true
		changed = true
	}
	return result, changed
}

// filterExistingExceptions retains non-declared-linters entries and the first declared-linters
// entry for each still-missing tool, whether live or expired, dropping generated entries whose
// tool is no longer missing and preserving hand-written stale entries.
func filterExistingExceptions(existing []config.Exception, missingMap map[string]config.DeclaredLinter) ([]config.Exception, map[string]bool, bool) {
	kept := make(map[string]bool, len(missingMap))
	result := make([]config.Exception, 0, len(existing)+len(missingMap))
	var changed bool
	for i := 0; i < len(existing) && i < config.MaxExceptions; i++ {
		entry := existing[i]
		if entry.Rule != config.ExceptionRuleDeclaredLinters {
			result = append(result, entry)
			continue
		}
		if _, isMissing := missingMap[entry.Tool]; !isMissing {
			if isAdoptionDeclaredLinterException(entry) {
				changed = true
				continue
			}
			result = append(result, entry)
			continue
		}
		if kept[entry.Tool] {
			changed = true
			continue
		}
		result = append(result, entry)
		kept[entry.Tool] = true
	}
	return result, kept, changed
}

func newDeclaredLinterException(linter config.DeclaredLinter, today time.Time) config.Exception {
	return config.Exception{
		Rule:     config.ExceptionRuleDeclaredLinters,
		Tool:     linter.Name,
		Category: "D",
		Reason:   adoptionLinterReason + linter.Name + " declared by " + linter.Source + adoptionLinterRemedy,
		Expires:  config.ExceptionDay(today).AddDate(0, 0, config.MaxExceptionDays).Format(config.ExceptionDateLayout),
	}
}

// adoptionLinterRemedy ends the reason of an entry adoption writes, as adoptionLinterReason begins it.
const adoptionLinterRemedy = "; run it in a workflow, or remove this entry"

// isAdoptionDeclaredLinterException tells an entry that adoption wrote from one written by hand or carrying a note of the operator.
func isAdoptionDeclaredLinterException(entry config.Exception) bool {
	return entry.Rule == config.ExceptionRuleDeclaredLinters && strings.HasPrefix(entry.Reason, adoptionLinterReason+entry.Tool+" ") &&
		strings.HasSuffix(entry.Reason, adoptionLinterRemedy)
}

// removedGeneratedDeclaredLinterExceptions returns the entries of adoption that before holds and after does not.
func removedGeneratedDeclaredLinterExceptions(before, after []config.Exception) []config.Exception {
	var removed []config.Exception
	for i := 0; i < len(before) && i < config.MaxExceptions; i++ {
		entry := before[i]
		if !isAdoptionDeclaredLinterException(entry) || slices.ContainsFunc(after, func(kept config.Exception) bool { return reflect.DeepEqual(kept, entry) }) {
			continue
		}
		removed = append(removed, entry)
	}
	return removed
}

func setManifestExceptions(ctx context.Context, data []byte, exceptions []config.Exception) ([]byte, error) {
	document, err := decodeAdoptManifestNode(ctx, data)
	if err != nil {
		return nil, err
	}
	root := document.Content[0]
	at := mappingKeyIndex(root, "exceptions")
	if len(exceptions) == 0 {
		if at >= 0 {
			root.Content = append(root.Content[:at], root.Content[at+2:]...)
		}
		return encodeAdoptManifest(document)
	}

	var excNode yaml.Node
	if err := excNode.Encode(exceptions); err != nil {
		return nil, fmt.Errorf("encode exceptions: %w", err)
	}
	valNode := &excNode
	if excNode.Kind == yaml.DocumentNode && len(excNode.Content) == 1 {
		valNode = excNode.Content[0]
	}
	if at >= 0 {
		root.Content[at+1] = valNode
	} else {
		appendAdoptYAMLMapping(root, "exceptions", valNode)
	}
	return encodeAdoptManifest(document)
}
