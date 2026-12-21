// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mergecheck

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cordanaLLM/praetor/internal/lefthookconfig"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// maxIndexFileBytes bounds Git index file copies for shadow staging (HISS-02).
	maxIndexFileBytes = 64 << 20
	// maxDiffListingBytes bounds NUL-delimited staged path output (HISS-02).
	maxDiffListingBytes = 8 << 20
)

// noopStageFixedCleanup performs no cleanup when no shadow index was created.
func noopStageFixedCleanup() error { return nil }

// overlayStageFixedIndex stages working-tree outputs of pre-commit stage_fixed jobs into a temporary shadow index.
func overlayStageFixedIndex(ctx context.Context, repoDir, indexPath string, forwardIndex bool) (string, bool, func() error, error) {
	workTreeRoot, err := resolveWorkTreeRoot(ctx, repoDir)
	if err != nil {
		return "", false, noopStageFixedCleanup, err
	}
	gitInfoDir, err := resolveGitPath(ctx, repoDir, "info")
	if err != nil {
		return "", false, noopStageFixedCleanup, fmt.Errorf("mergecheck: resolve git info path: %w", err)
	}
	rules, err := loadPreCommitStageFixedRules(workTreeRoot, gitInfoDir)
	if err != nil || len(rules) == 0 {
		return indexPath, false, noopStageFixedCleanup, err
	}
	staged, err := listStagedACMRFiles(ctx, repoDir, indexPath, forwardIndex)
	if err != nil || len(staged) == 0 {
		return indexPath, false, noopStageFixedCleanup, err
	}
	matched, err := filterStageFixedPaths(workTreeRoot, staged, rules)
	if err != nil || len(matched) == 0 {
		return indexPath, false, noopStageFixedCleanup, err
	}
	shadowPath, cleanup, err := stageIntoShadowIndex(ctx, workTreeRoot, indexPath, matched)
	if err != nil {
		return "", false, noopStageFixedCleanup, err
	}
	return shadowPath, true, cleanup, nil
}

// resolveWorkTreeRoot resolves the absolute top-level working tree directory of repoDir.
func resolveWorkTreeRoot(ctx context.Context, repoDir string) (string, error) {
	opCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()
	res, err := util.RunGitProbe(opCtx, repoDir, util.MaxCommandOutputBytes, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", fmt.Errorf("mergecheck: resolve worktree top-level: %w", err)
	}
	top := strings.TrimSpace(string(res.Stdout))
	if top == "" {
		return "", errors.New("mergecheck: git rev-parse --show-toplevel returned empty path")
	}
	abs, err := filepath.Abs(top)
	if err != nil {
		return "", fmt.Errorf("mergecheck: resolve absolute worktree top-level: %w", err)
	}
	return filepath.Clean(abs), nil
}

// loadPreCommitStageFixedRules loads effective Lefthook configuration and compiles active pre-commit stage_fixed rules.
func loadPreCommitStageFixedRules(workTreeRoot, gitInfoDir string) ([]lefthookconfig.StageFixedRule, error) {
	effective, found, err := lefthookconfig.LoadEffectiveFromEnv(workTreeRoot, gitInfoDir)
	if err != nil || !found {
		return nil, err
	}
	rules, err := lefthookconfig.PreCommitStageFixedRules(effective)
	if err != nil {
		return nil, fmt.Errorf("mergecheck: %w", err)
	}
	return rules, nil
}

// listStagedACMRFiles returns root-relative non-deleted paths staged in indexPath against HEAD.
func listStagedACMRFiles(ctx context.Context, repoDir, indexPath string, forwardIndex bool) ([]string, error) {
	probeCtx, err := util.WithGitProbeEnvironment(ctx)
	if err != nil {
		return nil, fmt.Errorf("mergecheck: prepare staged diff environment: %w", err)
	}
	if forwardIndex {
		probeCtx, err = util.WithCommandEnvironmentEntry(probeCtx, "GIT_INDEX_FILE", indexPath)
		if err != nil {
			return nil, fmt.Errorf("mergecheck: forward GIT_INDEX_FILE for staged diff: %w", err)
		}
	}
	opCtx, cancel := context.WithTimeout(probeCtx, gitOpTimeout)
	defer cancel()
	args := util.GitProbeArgs("diff", "--name-only", "-z", "--cached", "--no-relative", "--diff-filter=ACMR", "HEAD")
	res, err := util.RunGitBytes(opCtx, repoDir, maxDiffListingBytes, args...)
	if err != nil {
		return nil, fmt.Errorf("mergecheck: list staged files: %w: %s", err, string(res.Stderr))
	}
	trimmed := strings.TrimSuffix(string(res.Stdout), "\x00")
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, "\x00")
	if len(parts) > maxDiffFiles {
		return nil, fmt.Errorf("mergecheck: staged file count %d exceeds limit %d", len(parts), maxDiffFiles)
	}
	return parts, nil
}

// filterStageFixedPaths selects staged paths that exist in workTreeRoot and match at least one stage_fixed rule.
func filterStageFixedPaths(workTreeRoot string, staged []string, rules []lefthookconfig.StageFixedRule) (_ []string, retErr error) {
	root, err := os.OpenRoot(workTreeRoot)
	if err != nil {
		return nil, fmt.Errorf("mergecheck: open worktree root: %w", err)
	}
	defer func() { retErr = errors.Join(retErr, root.Close()) }()

	matched := make([]string, 0, len(staged))
	for i := 0; i < len(staged) && i < maxDiffFiles; i++ {
		rel := staged[i]
		if rel == "" {
			continue
		}
		ok, matchErr := lefthookconfig.MatchesAnyStageFixedRule(rel, rules)
		if matchErr != nil {
			return nil, fmt.Errorf("mergecheck: match stage_fixed rule on %s: %w", sanitizeTerminalPath(rel), matchErr)
		}
		if !ok {
			continue
		}
		if _, err := root.Lstat(filepath.FromSlash(rel)); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("mergecheck: inspect staged worktree file %s: %w", sanitizeTerminalPath(rel), err)
		}
		matched = append(matched, rel)
	}
	return matched, nil
}

// stageIntoShadowIndex copies indexPath to a temporary file and stages matched worktree files into it.
func stageIntoShadowIndex(ctx context.Context, workTreeRoot, indexPath string, matched []string) (string, func() error, error) {
	rawIndex, err := util.ReadFileLimited(indexPath, maxIndexFileBytes)
	if err != nil {
		return "", nil, fmt.Errorf("mergecheck: read index for shadow staging: %w", err)
	}
	shadowPath, err := writeShadowIndexCopy(rawIndex)
	if err != nil {
		return "", nil, err
	}
	cleanup := func() error {
		if rmErr := os.Remove(shadowPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return rmErr
		}
		return nil
	}
	runCtx, err := util.WithCommandEnvironmentEntry(ctx, "GIT_INDEX_FILE", shadowPath)
	if err != nil {
		return "", nil, errors.Join(fmt.Errorf("mergecheck: set shadow GIT_INDEX_FILE: %w", err), cleanup())
	}
	opCtx, cancel := context.WithTimeout(runCtx, gitOpTimeout)
	defer cancel()
	stdinCtx, err := util.WithCommandStdin(opCtx, []byte(strings.Join(matched, "\x00")+"\x00"))
	if err != nil {
		return "", nil, errors.Join(fmt.Errorf("mergecheck: prepare shadow stage stdin: %w", err), cleanup())
	}
	res, err := util.RunGitBytes(stdinCtx, workTreeRoot, util.MaxCommandOutputBytes,
		"--no-lazy-fetch", "--literal-pathspecs", "add", "--force", "--pathspec-from-file=-", "--pathspec-file-nul")
	if err != nil {
		return "", nil, errors.Join(fmt.Errorf("mergecheck: stage fixed files into shadow index: %w: %s", err, string(res.Stderr)), cleanup())
	}
	return shadowPath, cleanup, nil
}

// writeShadowIndexCopy writes rawIndex into a fresh 0600 temporary file and closes it.
func writeShadowIndexCopy(rawIndex []byte) (string, error) {
	tmpFile, err := os.CreateTemp("", "mergecheck-stagefixed-*")
	if err != nil {
		return "", fmt.Errorf("mergecheck: create shadow index: %w", err)
	}
	shadowPath := tmpFile.Name()
	_, writeErr := tmpFile.Write(rawIndex)
	if err := errors.Join(writeErr, tmpFile.Close()); err != nil {
		return "", errors.Join(fmt.Errorf("mergecheck: populate shadow index: %w", err), os.Remove(shadowPath))
	}
	return shadowPath, nil
}
