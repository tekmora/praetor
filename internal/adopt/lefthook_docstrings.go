// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/lefthookconfig"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

const docstringsArgs = "docstrings check --pre-push"

// docstringsBridge describes how another hook runner can forward Git's ref updates.
func docstringsBridge() string {
	return "pass Git's pre-push stdin to " + lefthookGovernedCommand(docstringsArgs)
}

// reconcilePushDocstrings merges only the missing job. A repository-owned configuration
// never enters the activation path, even when the merge succeeds.
func reconcilePushDocstrings(ctx context.Context, s *adoptSession, existing []byte) (bool, error) {
	plan := pushMerge{existing: existing}
	merged, err := plan.prepare(ctx, s.repoPath)
	for _, path := range plan.layers.Untracked {
		s.report.addWarning("Adoption ignored untracked layer %q. Check its pre-push jobs for duplicate docstrings checks and use_stdin conflicts before installing hooks.", path)
	}
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		s.report.addWarning("lefthook.yml: docstrings job left unchanged (%q), %s", err.Error(), docstringsBridge())
		return false, nil
	}
	if merged == nil {
		return false, nil
	}
	return plan.publish(ctx, s, merged)
}

// pushMerge binds a proposed edit to the inputs inspected during planning.
type pushMerge struct {
	existing []byte
	layers   lefthookconfig.Inspection
}

// publish applies the planned edit through the shared snapshot writer.
func (plan *pushMerge) publish(ctx context.Context, s *adoptSession, merged []byte) (bool, error) {
	if err := plan.layers.Verify(ctx, s.repoPath); err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		s.report.addWarning("lefthook.yml: docstrings merge cancelled (%s). Review the changed configuration and rerun adopt.", err)
		return false, nil
	}
	err := publishAdoptionMerge(ctx, s, lefthookFile, plan.existing, merged,
		"Added the docstrings pre-push job with use_stdin to the repository's Lefthook configuration. "+
			"Hooks were not activated. Review the commands before running lefthook install.")
	return err == nil, err
}

// prepare checks command identity independently of job names. Only the main
// document is edited, even when pre-push is inherited from another file.
func (plan *pushMerge) prepare(ctx context.Context, root string) ([]byte, error) {
	plan.layers.TrackedOnly = true
	jobs, found, err := plan.layers.EffectiveHook(ctx, root, plan.existing, "pre-push")
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, errors.New("no pre-push hook configured")
	}
	covered, err := pushCoverageStatus(jobs)
	if err != nil || covered {
		return nil, err
	}
	return appendPushDocstrings(ctx, plan.existing)
}

// pushCoverageStatus requires the push command and stdin on the same enabled job.
// Inspect every reader even when an earlier job already covers the pushed range.
func pushCoverageStatus(jobs []lefthookconfig.Job) (bool, error) {
	covered, occupied := false, false
	for _, job := range jobs {
		if job.UseStdin {
			if !runsDocstrings(job.Run) || covered {
				return false, fmt.Errorf("pre-push job %q requests use_stdin. Keep one reader and replay the ref updates for commands/docstrings", job.Name)
			}
			covered = true
		}
		occupied = occupied || job.Name == "commands/docstrings"
	}
	if occupied && !covered {
		return false, errors.New("another job uses the docstrings name")
	}
	return covered, nil
}

// runsDocstrings matches actual shell invocations, excluding comments and echoed examples.
func runsDocstrings(run string) bool {
	commands, ok := hiss.ShellCodeCommands(run, maxLefthookJobs, nil)
	if !ok {
		return false
	}
	for _, command := range commands {
		if invokesDocstrings(command.Words) {
			return true
		}
	}
	return false
}

// invokesDocstrings recognizes both installed CLI names and the adopted engine launcher.
func invokesDocstrings(words []hiss.ShellCodeWord) bool {
	if len(words) < 3 {
		return false
	}
	switch filepath.Base(words[0].Value) {
	case "sh", "bash":
		words = words[1:]
		if len(words) < 3 || strings.TrimPrefix(words[0].Value, "./") != engineLauncherFile {
			return false
		}
	case util.PraetorCLI, util.LegacyCLI:
	default:
		if strings.TrimPrefix(words[0].Value, "./") != engineLauncherFile {
			return false
		}
	}
	return words[1].Value == "docstrings" && words[2].Value == "check" && checksPushRanges(words[3:])
}

// checksPushRanges accepts the flags compatible with runDocstringsCheck's stdin mode.
// Parse values so a path named --pre-push or a later false flag cannot claim coverage.
func checksPushRanges(words []hiss.ShellCodeWord) bool {
	if len(words) == 0 || len(words) > maxLefthookJobs {
		return false
	}
	args := make([]string, len(words))
	for i, word := range words {
		args[i] = word.Value
	}
	flags := flag.NewFlagSet("docstrings check", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	prePush := flags.Bool("pre-push", false, "")
	flags.String("path", "", "")
	flags.Int("threshold", 0, "")
	return flags.Parse(args) == nil && flags.NArg() == 0 && *prePush
}

// appendPushDocstrings uses the generated job verbatim and the shared YAML editor to
// preserve comments and layout. Lefthook runs commands alongside jobs and scripts.
func appendPushDocstrings(ctx context.Context, data []byte) ([]byte, error) {
	document, err := decodeAdoptManifestNode(ctx, data)
	if err != nil {
		return nil, err
	}
	root := document.Content[0]
	var job yaml.Node
	if err := yaml.Unmarshal([]byte(lefthookDocstringsJob()), &job); err != nil {
		return nil, fmt.Errorf("decode managed docstrings job: %w", err)
	}
	value := util.YAMLMappingValue(job.Content[0], "docstrings")
	path := []string{"pre-push", "commands", "docstrings"}
	patched, ok, err := patchYAMLPath(data, root, path, value)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("cannot preserve the pre-push YAML layout")
	}
	parent := root
	for _, key := range path[:2] {
		parent, err = ensureAdoptYAMLMapping(parent, key)
		if err != nil {
			return nil, err
		}
	}
	appendAdoptYAMLMapping(parent, "docstrings", value)
	encoded, err := encodeAdoptManifest(document)
	if err != nil {
		return nil, err
	}
	if !sameManifest(ctx, patched, encoded) {
		return nil, errors.New("cannot verify the pre-push YAML edit")
	}
	return patched, nil
}
