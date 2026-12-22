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
	"regexp"
	"strings"

	"github.com/cordanaLLM/praetor/internal/lefthookconfig"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

// A nonempty substitution bypasses Lefthook 2.2.2's HEAD-based push-file
// estimate. Git supplies the one launcher path, including before it is staged.
const (
	docstringsArgs  = "docstrings check --pre-push"
	docstringsFiles = "git ls-files --cached --others -- " + engineLauncherFile
	docstringsRun   = "sh {files} " + docstringsArgs
	managedPushName = "commands/docstrings"
)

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
		s.report.addWarning("lefthook.yml: docstrings merge cancelled (%q). Review the changed configuration and rerun adopt.", err.Error())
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
	if err := plan.layers.Inspect(ctx, root, plan.existing); err != nil {
		return nil, err
	}
	bin, err := lefthookconfig.Binary(ctx, root)
	if err != nil {
		return nil, fmt.Errorf("resolve lefthook: %w", err)
	}
	jobs, found, err := plan.layers.DumpHook(ctx, bin, nil, "pre-push")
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
	edited, err := appendPushDocstrings(ctx, plan.existing)
	if err != nil {
		return nil, err
	}
	if err = plan.checkEdit(ctx, bin, edited); err != nil {
		return nil, fmt.Errorf("pre-push/%s conflict after append: %w", managedPushName, err)
	}
	return edited, nil
}

// checkEdit requires the inserted command itself to survive every tracked override.
func (plan *pushMerge) checkEdit(ctx context.Context, bin string, edited []byte) error {
	jobs, _, err := plan.layers.DumpHook(ctx, bin, edited, "pre-push")
	if err != nil {
		return err
	}
	if _, err := pushCoverageStatus(jobs); err != nil {
		return err
	}
	for _, job := range jobs {
		if job.Name == managedPushName && job.UseStdin && runsManagedPush(job) {
			return nil
		}
	}
	return errors.New("merged hook lacks the managed command with use_stdin")
}

// runsManagedPush admits exactly one files substitution. Any other files command
// can return an empty list or substitute a different program.
func runsManagedPush(job lefthookconfig.Job) bool {
	return job.Run == docstringsRun && job.Files == docstringsFiles
}

// pushCoverageStatus checks every reader before returning a coverage verdict.
func pushCoverageStatus(jobs []lefthookconfig.Job) (bool, error) {
	var reader bool
	var conflict error
	occupied := false
	for _, job := range jobs {
		occupied = occupied || job.Name == managedPushName

		if !job.UseStdin {
			continue
		}
		if conflict == nil {
			conflict = checkPushReader(job, reader)
		}
		reader = true
	}
	if gap := legacyPushGap(jobs); gap != nil || conflict != nil {
		return false, errors.Join(gap, conflict)
	}
	if occupied && !reader {
		return false, errors.New("another job uses the docstrings name")
	}
	return reader, nil
}

// legacyPushGap gives the replacement even when another job also reads stdin.
func legacyPushGap(jobs []lefthookconfig.Job) error {
	for _, job := range jobs {
		if job.Files == "" && runsDocstrings(job.Run) {
			return fmt.Errorf("pre-push job %q can be skipped when Lefthook estimates no pushed files (other branch or deletions only). "+
				"Replace its body with {use_stdin: true, files: %s, run: '%s'}", job.Name, docstringsFiles, docstringsRun)
		}
	}
	return nil
}

// docstringsMention selects a diagnostic only. It never grants coverage.
var docstringsMention = regexp.MustCompile(`\bdocstrings\s+check\b`)

// checkPushReader distinguishes a changed check from an uncertain or competing stdin reader.
func checkPushReader(job lefthookconfig.Job, covered bool) error {
	plain := runsManagedPush(job) || (job.Files == "" && runsDocstrings(job.Run))
	if !plain && docstringsMention.MatchString(job.Run+job.RejectedRun) {
		return fmt.Errorf("pre-push job %q requests use_stdin with a non-plain docstrings call. "+
			"Review the command, job options and enclosing groups", job.Name)
	}
	if !plain || covered {
		return fmt.Errorf("pre-push job %q requests use_stdin. "+
			"Lefthook 2.2.2 replays stdin sequentially, but parallel readers can race. "+
			"Review stdin delivery before adding commands/docstrings", job.Name)
	}
	return nil
}

// plainPushLine allows literal words separated by horizontal whitespace. An assignment
// in command position, shell syntax or a second line could change what actually runs.
var plainPushLine = regexp.MustCompile(`^[A-Za-z0-9_./-]*[A-Za-z0-9_-][ \t]+[A-Za-z0-9_./= \t-]+$`)

// runsDocstrings recognizes a single installed CLI or repository launcher invocation.
func runsDocstrings(run string) bool {
	run = strings.Trim(run, " \t\n")
	if !plainPushLine.MatchString(run) {
		return false
	}
	words := strings.Fields(run)
	if len(words) < 3 {
		return false
	}
	switch words[0] {
	case "sh", "bash":
		words = words[1:]
		if len(words) < 3 || strings.TrimPrefix(words[0], "./") != engineLauncherFile {
			return false
		}
	case util.PraetorCLI, util.LegacyCLI:
	default:
		if strings.TrimPrefix(words[0], "./") != engineLauncherFile {
			return false
		}
	}
	return words[1] == "docstrings" && words[2] == "check" && checksPushRanges(words[3:])
}

// checksPushRanges accepts only stdin mode at the repository root with its configured
// threshold. The argument limit matches parseInterspersed in cmd/standardsctl/flagargs.go.
func checksPushRanges(args []string) bool {
	if len(args) > 256 {
		return false
	}
	flags := flag.NewFlagSet("docstrings check", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	prePush := flags.Bool("pre-push", false, "")
	root := flags.String("path", ".", "")
	return flags.Parse(args) == nil && flags.NArg() == 0 && *prePush && *root == "."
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
