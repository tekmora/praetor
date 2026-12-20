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

	"github.com/cordanaLLM/praetor/internal/util"
)

// noMergeInProgressNotice is emitted when --staged runs outside a merge.
const noMergeInProgressNotice = "merge-check: no merge in progress, skipping staged check"

// runStagedMergeCheck inspects the staged index against HEAD and MERGE_HEAD parents.
func runStagedMergeCheck(ctx context.Context, repoDir string) (*Result, error) {
	mergeHeadPath, err := resolveGitPath(ctx, repoDir, "MERGE_HEAD")
	if err != nil {
		return nil, fmt.Errorf("mergecheck: resolve MERGE_HEAD path: %w", err)
	}
	if _, statErr := os.Lstat(mergeHeadPath); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return &Result{
				Range:       "staged",
				MergesCount: 0,
				Notices:     []string{noMergeInProgressNotice},
			}, nil
		}
		return nil, fmt.Errorf("mergecheck: inspect MERGE_HEAD: %w", statErr)
	}
	parents, err := stagedMergeParents(ctx, repoDir, mergeHeadPath)
	if err != nil {
		return nil, err
	}
	treeOID, err := writeStagedTree(ctx, repoDir)
	if err != nil {
		return nil, err
	}
	findings, notices, err := checkMergeParents(ctx, repoDir, treeOID, parents, "--cached")
	if err != nil {
		return nil, err
	}
	return &Result{
		Range:       "staged",
		MergesCount: 1,
		Findings:    findings,
		Notices:     notices,
	}, nil
}

// resolveGitPath resolves a git-dir-relative path via git rev-parse --git-path.
func resolveGitPath(ctx context.Context, repoDir, rel string) (string, error) {
	opCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()
	res, err := util.RunGitProbe(opCtx, repoDir, util.MaxCommandOutputBytes, "rev-parse", "--git-path", rel)
	if err != nil {
		return "", err
	}
	resolved := strings.TrimSpace(string(res.Stdout))
	if resolved == "" {
		return "", fmt.Errorf("git rev-parse --git-path %s returned empty path", rel)
	}
	if !filepath.IsAbs(resolved) {
		resolved = filepath.Join(repoDir, resolved)
	}
	return filepath.Clean(resolved), nil
}

// repoTopLevel resolves the working-tree root directory for repoDir.
func repoTopLevel(ctx context.Context, repoDir string) (string, error) {
	opCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()
	res, err := util.RunGitProbe(opCtx, repoDir, util.MaxCommandOutputBytes, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", fmt.Errorf("git rev-parse --show-toplevel: %w", err)
	}
	top := strings.TrimSpace(string(res.Stdout))
	if top == "" {
		return "", errors.New("git rev-parse --show-toplevel returned empty path")
	}
	return filepath.Clean(top), nil
}

// stagedMergeParents reads HEAD and every commit listed in MERGE_HEAD, bounded by maxParents.
func stagedMergeParents(ctx context.Context, repoDir, mergeHeadPath string) ([]string, error) {
	raw, err := util.ReadFileLimited(mergeHeadPath, maxMergeHeadBytes)
	if err != nil {
		return nil, fmt.Errorf("mergecheck: read MERGE_HEAD: %w", err)
	}
	opCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()
	headOID, err := util.ResolveGitCommit(opCtx, repoDir, "HEAD")
	if err != nil || headOID == "" {
		return nil, fmt.Errorf("mergecheck: resolve HEAD: %w", errors.Join(err, errors.New("unresolvable HEAD commit")))
	}
	mergeHeads, err := parseMergeHeadLines(opCtx, repoDir, string(raw))
	if err != nil {
		return nil, err
	}
	return append([]string{headOID}, mergeHeads...), nil
}

// parseMergeHeadLines validates every non-empty MERGE_HEAD line as an existing commit up to maxParents-1.
func parseMergeHeadLines(ctx context.Context, repoDir, content string) ([]string, error) {
	rawLines := strings.Split(content, "\n")
	maxExtra := maxParents - 1
	if len(rawLines) > maxParents+2 {
		return nil, fmt.Errorf("mergecheck: staged merge exceeds limit %d parents", maxParents)
	}
	var heads []string
	for i := 0; i < len(rawLines) && i <= maxParents+1; i++ {
		line := strings.TrimSpace(rawLines[i])
		if line == "" {
			continue
		}
		if len(heads) >= maxExtra {
			return nil, fmt.Errorf("mergecheck: staged merge exceeds limit %d parents", maxParents)
		}
		if !util.ValidGitObjectID(line) {
			return nil, fmt.Errorf("mergecheck: invalid object ID %q in MERGE_HEAD", sanitizeTerminalPath(line))
		}
		commit, err := util.ResolveGitCommit(ctx, repoDir, line)
		if err != nil || commit == "" {
			return nil, fmt.Errorf("mergecheck: unresolvable MERGE_HEAD commit %s: %w", shortSHA(line), errors.Join(err, errors.New("missing commit")))
		}
		heads = append(heads, commit)
	}
	if len(heads) == 0 {
		return nil, errors.New("mergecheck: MERGE_HEAD contains no parent commits")
	}
	return heads, nil
}

// writeStagedTree runs git write-tree on the current index, failing closed on unmerged entries.
func writeStagedTree(ctx context.Context, repoDir string) (string, error) {
	opCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()
	out, err := util.RunGit(opCtx, repoDir, "--no-lazy-fetch", "write-tree")
	if err != nil {
		return "", fmt.Errorf("mergecheck: git write-tree: %w", err)
	}
	treeOID := strings.TrimSpace(out)
	if !util.ValidGitObjectID(treeOID) {
		return "", fmt.Errorf("mergecheck: git write-tree returned invalid tree ID %q", sanitizeTerminalPath(treeOID))
	}
	return treeOID, nil
}

// collectNonGeneratedDiffFiles unions base..p1 and base..p2 changed paths and drops linguist-generated paths.
func collectNonGeneratedDiffFiles(ctx context.Context, repoDir, base, p1, p2, attrFlag string) ([]string, map[string]bool, map[string]bool, error) {
	filesP1, err := filesChanged(ctx, repoDir, base, p1)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("diff %s %s: %w", shortSHA(base), shortSHA(p1), err)
	}
	filesP2, err := filesChanged(ctx, repoDir, base, p2)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("diff %s %s: %w", shortSHA(base), shortSHA(p2), err)
	}
	all, p1Set, p2Set, err := unionDiffFiles(filesP1, filesP2)
	if err != nil || len(all) == 0 {
		return nil, nil, nil, err
	}
	generated, err := linguistGeneratedSet(ctx, repoDir, attrFlag, all)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(generated) == 0 {
		return all, p1Set, p2Set, nil
	}
	filtered := make([]string, 0, len(all))
	for i := 0; i < len(all) && i < maxDiffFiles; i++ {
		if !generated[all[i]] {
			filtered = append(filtered, all[i])
		}
	}
	return filtered, p1Set, p2Set, nil
}

// unionDiffFiles combines two bounded path lists while recording membership in each parent diff.
func unionDiffFiles(filesP1, filesP2 []string) ([]string, map[string]bool, map[string]bool, error) {
	p1Set := make(map[string]bool, len(filesP1))
	p2Set := make(map[string]bool, len(filesP2))
	all := make([]string, 0, min(len(filesP1)+len(filesP2), maxDiffFiles))
	for i := 0; i < len(filesP1) && i < maxDiffFiles; i++ {
		f := filesP1[i]
		if !p1Set[f] {
			p1Set[f] = true
			all = append(all, f)
		}
	}
	for i := 0; i < len(filesP2) && i < maxDiffFiles; i++ {
		f := filesP2[i]
		p2Set[f] = true
		if !p1Set[f] {
			if len(all) >= maxDiffFiles {
				return nil, nil, nil, fmt.Errorf("mergecheck: diff exceeds %d changed files", maxDiffFiles)
			}
			all = append(all, f)
		}
	}
	return all, p1Set, p2Set, nil
}

// linguistGeneratedSet queries git check-attr for linguist-generated (set or true) using attrFlag.
func linguistGeneratedSet(ctx context.Context, repoDir, attrFlag string, paths []string) (map[string]bool, error) {
	topLevel, err := repoTopLevel(ctx, repoDir)
	if err != nil {
		return nil, fmt.Errorf("mergecheck: resolve top-level for attributes: %w", err)
	}
	opCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()
	stdinCtx, err := util.WithCommandStdin(opCtx, []byte(strings.Join(paths, "\x00")+"\x00"))
	if err != nil {
		return nil, fmt.Errorf("mergecheck: prepare check-attr stdin: %w", err)
	}
	res, err := util.RunGitProbeWithin(stdinCtx, topLevel, util.MaxCommandOutputBytes, gitOpTimeout,
		"check-attr", "--stdin", "-z", attrFlag, "linguist-generated")
	if err != nil {
		return nil, fmt.Errorf("mergecheck: git check-attr %s: %w", attrFlag, err)
	}
	records, err := util.ParseCheckAttrRecords(res.Stdout)
	if err != nil {
		return nil, fmt.Errorf("mergecheck: parse check-attr output: %w", err)
	}
	generated := make(map[string]bool)
	for i := 0; i < len(records) && i < maxDiffFiles; i++ {
		if util.LinguistGeneratedAttrValue(records[i].Value) {
			generated[records[i].Path] = true
		}
	}
	return generated, nil
}
