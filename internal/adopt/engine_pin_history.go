// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/buildid"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/rulearrival"
	"github.com/cordanaLLM/praetor/internal/util"
)

// maxPinAnswerBytes bounds git's short answers and the listing of the files that pin the engine.
const maxPinAnswerBytes = 1 << 16

// previousPins are the engine commits or tags pinned before this change and where they were read,
// or why no rule can be compared with them.
type previousPins struct {
	pins []string
	// ref is the default branch ref whose merge base with HEAD holds them; "" for --from-engine.
	ref      string
	unjudged string
}

// source names where the pins were read.
func (p previousPins) source() string {
	if p.ref == "" {
		return "--from-engine"
	}
	return "the merge base of HEAD and " + p.ref
}

// previousEnginePins returns --from-engine, else the pins at the merge base of HEAD with the
// default branch.
func (s *adoptSession) previousEnginePins(ctx context.Context) (previousPins, error) {
	found := previousPins{pins: []string{s.opts.FromEngine}}
	if s.opts.FromEngine == "" {
		builds, ref, err := mergeBaseEngineBuilds(ctx, s.repoPath, s.declared)
		if err != nil {
			return found, fmt.Errorf("read the engine pin before this change: %w", err)
		}
		found = previousPins{pins: buildRefs(builds), ref: ref}
	}
	var err error
	found.unjudged, err = s.unjudgedPins(ctx, found.pins)
	return found, err
}

// unjudgedPins says why no rule can be compared with pins, or "".
func (s *adoptSession) unjudgedPins(ctx context.Context, pins []string) (string, error) {
	if len(pins) == 0 {
		shallow, err := rulearrival.ShallowCheckout(ctx, s.repoPath)
		if err != nil || !shallow {
			return "no engine pin is recorded before this change (at the merge base with the default branch); " +
				"--from-engine=<commit> names it", err
		}
		return "this checkout is shallow, so the merge base with the default branch may be missing; run git fetch " +
			"--unshallow and rerun, or name the previous pin with --from-engine=<commit>", nil
	}
	if s.opts.LockSourceRoot == "" {
		return "comparing with the previous engine pin needs --lock-source-root=<engine checkout>", nil
	}
	checkout, err := gitCheckout(ctx, s.opts.LockSourceRoot)
	if err != nil || checkout {
		return "", err
	}
	return "the engine source is no git checkout, so it cannot show whether the previous engine pin holds the rule", nil
}

// gitCheckout reports whether dir lies in a git repository.
func gitCheckout(ctx context.Context, dir string) (bool, error) {
	result, err := util.RunGitProbe(ctx, dir, maxPinAnswerBytes, "rev-parse", "--git-dir")
	if util.GitAnsweredNotARepository(result, err) && ctx.Err() == nil {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect the engine source %s: %w", dir, err)
	}
	return true, nil
}

// buildRefs are the sorted, distinct release tags and revisions of builds.
func buildRefs(builds []buildid.Identity) []string {
	refs := make([]string, 0, len(builds))
	for _, build := range builds {
		if ref := cmp.Or(build.Release, build.Revision); ref != "" {
			refs = append(refs, ref)
		}
	}
	slices.Sort(refs)
	return slices.Compact(refs)
}

// mergeBaseEngineBuilds returns the engine builds root declared where HEAD left its default
// branch (declaredEngineBuilds over that commit's files) and the ref that named the branch: none
// without a repository, a commit or such a branch.
func mergeBaseEngineBuilds(ctx context.Context, root string, manifest *config.Manifest) (builds []buildid.Identity, ref string, resultErr error) {
	base, ref, err := defaultBranchMergeBase(ctx, root, manifest)
	if err != nil || base == "" {
		return nil, "", err
	}
	dir, err := os.MkdirTemp("", "praetor-pins-*")
	if err != nil {
		return nil, "", fmt.Errorf("hold the engine pins of %s: %w", base, err)
	}
	defer func() { resultErr = errors.Join(resultErr, os.RemoveAll(dir)) }()
	if err := copyPinFiles(ctx, root, base, dir); err != nil {
		return nil, "", err
	}
	builds, err = declaredEngineBuilds(ctx, &adoptSession{repoPath: dir, report: &AdoptReport{}})
	return builds, ref, err
}

// defaultBranchMergeBase is the merge base of HEAD with the default branch and the ref it was
// taken with, origin's before the local one; both are "" when the checkout cannot name one.
func defaultBranchMergeBase(ctx context.Context, root string, manifest *config.Manifest) (base, ref string, err error) {
	head, status, err := util.RunGitProbeStatus(ctx, root, maxPinAnswerBytes, "rev-parse", "--verify", "--quiet", "HEAD")
	if util.GitAnsweredNotARepository(head, err) && ctx.Err() == nil {
		return "", "", nil
	}
	if err != nil || status != 0 {
		return "", "", err
	}
	branch, err := forge.RepositoryDefaultBranch(ctx, root, manifest)
	if err != nil {
		return "", "", err
	}
	for _, ref := range []string{"refs/remotes/origin/" + branch, "refs/heads/" + branch} {
		base, err := mergeBaseWith(ctx, root, ref)
		if err != nil || base != "" {
			return base, ref, err
		}
	}
	return "", "", nil
}

// mergeBaseWith is the merge base of HEAD and ref, or "" when ref is absent or shares no history.
func mergeBaseWith(ctx context.Context, root, ref string) (string, error) {
	tip, err := util.ResolveGitCommit(ctx, root, ref)
	if err != nil || tip == "" {
		return "", err
	}
	// git answers 1 and prints nothing where the two share no history.
	base, _, err := util.RunGitProbeStatus(ctx, root, maxPinAnswerBytes, "merge-base", "HEAD", tip)
	if err != nil {
		return "", fmt.Errorf("merge base of HEAD and %s: %w", ref, err)
	}
	return strings.TrimSpace(string(base.Stdout)), nil
}

// copyPinFiles writes the files that pin the engine, as commit holds them, below dir.
func copyPinFiles(ctx context.Context, root, commit, dir string) error {
	listed, err := util.RunGitProbe(ctx, root, maxPinAnswerBytes, "ls-tree", "-r", "-z", "--full-tree", "--name-only", commit,
		"--", ghworkflow.Dir, toolsModuleFile, lockFile)
	if err != nil {
		return fmt.Errorf("list the engine pin files of %s: %w", commit, err)
	}
	names := strings.Split(strings.TrimRight(string(listed.Stdout), "\x00"), "\x00")
	for _, name := range names {
		if name == "" {
			continue
		}
		blob, err := util.RunGitProbe(ctx, root, contextopt.MaxSourceBytes, "cat-file", "blob", commit+":"+name)
		if err != nil {
			return fmt.Errorf("read %s at %s: %w", name, commit, err)
		}
		full, err := util.ConfinePath(dir, filepath.FromSlash(name))
		if err != nil {
			return err
		}
		if err := contextopt.EnsureDirectory(ctx, filepath.Dir(full), 0o700); err != nil {
			return fmt.Errorf("hold %s of %s: %w", name, commit, err)
		}
		if err := os.WriteFile(full, blob.Stdout, 0o600); err != nil {
			return fmt.Errorf("hold %s of %s: %w", name, commit, err)
		}
	}
	return nil
}

// PinUpdateHint is the line an audit adds when a file no entry names fails rule, a rule of the
// arrival register: when the engine pin moved since the default branch, or that cannot be read
// here, it names the command that opens the window. It is "" otherwise.
func PinUpdateHint(ctx context.Context, root string, manifest *config.Manifest, rule string) string {
	rows, err := rulearrival.Rows()
	if err == nil && !slices.ContainsFunc(rows, func(row rulearrival.Row) bool { return row.Rule == rule }) {
		return ""
	}
	current, previous, err := pinsBeforeAndNow(ctx, root, manifest)
	switch {
	case err != nil:
		return unreadPinHint(rule, err.Error())
	case len(current) == 0:
		return ""
	case len(previous) == 0:
		return unreadPinHint(rule, "this checkout shows no pin at the merge base with the default branch")
	case slices.Equal(buildRefs(current), buildRefs(previous)):
		return ""
	}
	before, now := engineBuildList(previous), engineBuildList(current)
	return fmt.Sprintf("[INFO] %s: the engine pin moved from %s to %s since the default branch; run "+
		"'praetorctl adopt --lock-source-root=<engine checkout at %s>' on this branch: it dates a file only when %s did not hold the rule yet",
		rule, before, now, now, before)
}

// pinsBeforeAndNow reads the engine pins of the working tree and of the merge base.
func pinsBeforeAndNow(ctx context.Context, root string, manifest *config.Manifest) (current, previous []buildid.Identity, err error) {
	current, err = declaredEngineBuilds(ctx, &adoptSession{repoPath: root, report: &AdoptReport{}})
	if err != nil || len(current) == 0 {
		return current, nil, err
	}
	previous, _, err = mergeBaseEngineBuilds(ctx, root, manifest)
	return current, previous, err
}

// unreadPinHint names the command where the audit cannot tell whether the pin moved.
func unreadPinHint(rule, why string) string {
	return fmt.Sprintf("[INFO] %s: whether the engine pin moved cannot be told (%s); after a pin update, run "+
		"'praetorctl adopt --lock-source-root=<engine checkout>' on the update branch: it dates a file only when the "+
		"pin before the update did not hold the rule yet", rule, why)
}
