// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/hiss"
)

// acceptedLinters formats a declaration as its primary name joined with its equivalents,
// one label per equivalent naming program and mode (e.g. "checkov or trivy config").
func acceptedLinters(linter config.DeclaredLinter) string {
	names := []string{linter.Name}
	for _, equivalent := range linter.Equivalents {
		names = append(names, strings.TrimSpace(equivalent.Program+" "+equivalent.Mode))
	}
	return strings.Join(names, " or ")
}

// Only a command can establish a hook's scan mode. Its ID may describe a different scan.
func runsEquivalentCommand(script string, equivalents []config.LinterEquivalent) bool {
	if script == "" || len(equivalents) == 0 {
		return false
	}
	const maxLinterScriptLines = 4096
	source, ok := hiss.WorkflowShellCommandSource(script, maxLinterScriptLines)
	if !ok {
		return false
	}
	for _, command := range source.Commands {
		for _, equivalent := range equivalents {
			if matchesLinterCommand(command.Words, equivalent) {
				return true
			}
		}
	}
	return false
}

// matchesLinterCommand reports whether a parsed shell command line runs equivalent's program,
// and, when equivalent.Mode is non-empty, whether the first argument equals it.
func matchesLinterCommand(words []hiss.ShellCodeWord, equivalent config.LinterEquivalent) bool {
	if len(words) == 0 || filepath.Base(words[0].Value) != equivalent.Program {
		return false
	}
	return equivalent.Mode == "" || (len(words) > 1 && words[1].Value == equivalent.Mode)
}

// stepRunsEquivalent reports whether step runs any of equivalents: a run step through its
// command words, a uses step through the action name and its with input for the mode.
// A step that is skipped or set to continue on error does not count.
func stepRunsEquivalent(step ghworkflow.Step, equivalents []config.LinterEquivalent) bool {
	if !rustMSRVRunnable(step.If, step.ContinueOnError) {
		return false
	}
	if step.Uses == "" {
		return runsEquivalentCommand(step.Run, equivalents)
	}
	action, _, _ := strings.Cut(strings.TrimSpace(step.Uses), "@")
	for _, equivalent := range equivalents {
		if strings.EqualFold(action, equivalent.Action) && step.With[equivalent.ModeInput] == equivalent.Mode {
			return true
		}
	}
	return false
}

// workflowRunsEquivalent reports whether any step in spec runs any of equivalents,
// checking every runnable job up to the per-job step bound.
func workflowRunsEquivalent(spec ghworkflow.Spec, equivalents []config.LinterEquivalent) bool {
	for _, job := range spec.Jobs {
		if !rustMSRVRunnable(job.If, job.ContinueOnError) {
			continue
		}
		for i := 0; i < len(job.Steps) && i < ghworkflow.MaxStepsPerJob; i++ {
			if stepRunsEquivalent(job.Steps[i], equivalents) {
				return true
			}
		}
	}
	return false
}

// pendingEquivalents returns the linters in linters that are not yet marked present and
// declare at least one equivalent, the set for which equivalent measurement is needed.
func pendingEquivalents(linters []config.DeclaredLinter, present map[string]bool) []config.DeclaredLinter {
	var pending []config.DeclaredLinter
	for _, linter := range linters {
		if !present[linter.Name] && len(linter.Equivalents) > 0 {
			pending = append(pending, linter)
		}
	}
	return pending
}

// The ordinary workflow measurement reports program names only. Check scan modes
// only for declarations the program and hook measurements left unsatisfied.
func measureWorkflowEquivalents(ctx context.Context, root string, linters []config.DeclaredLinter, present map[string]bool) error {
	pending := pendingEquivalents(linters, present)
	if len(pending) == 0 {
		return nil
	}
	dir := filepath.Join(root, ghworkflow.Dir)
	entries, err := readVerificationDirectory(ctx, dir, ghworkflow.MaxFiles)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) > ghworkflow.MaxFiles {
		return fmt.Errorf("workflow inventory exceeds %d entries", ghworkflow.MaxFiles)
	}
	for _, entry := range entries {
		if entry.IsDir() || !ghworkflow.IsYAMLName(entry.Name()) {
			continue
		}
		if err := measureEquivalentFile(ctx, filepath.Join(dir, entry.Name()), pending, present); err != nil {
			return err
		}
	}
	return nil
}

// measureEquivalentFile parses the workflow file at path and marks present for each pending
// linter whose equivalents the file runs. Fails when the file cannot be read or parsed.
func measureEquivalentFile(ctx context.Context, path string, pending []config.DeclaredLinter, present map[string]bool) error {
	data, err := contextopt.ReadSnapshot(ctx, path)
	if err != nil {
		return err
	}
	spec, err := ghworkflow.Parse(data)
	if err != nil {
		return fmt.Errorf("workflow %s: %w", filepath.Base(path), err)
	}
	for _, linter := range pending {
		if !present[linter.Name] && workflowRunsEquivalent(spec, linter.Equivalents) {
			present[linter.Name] = true
		}
	}
	return nil
}
