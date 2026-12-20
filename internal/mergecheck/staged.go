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

// attrScope evaluates gitattributes in an isolated bare Git directory without local overrides.
type attrScope struct {
	bareGitDir string
	objectsDir string
	indexPath  string
}

// runStagedMergeCheck inspects the staged index against HEAD and MERGE_HEAD parents.
func runStagedMergeCheck(ctx context.Context, repoDir string, stageFixed bool) (_ *Result, retErr error) {
	mergeHeadPath, err := resolveGitPath(ctx, repoDir, "MERGE_HEAD")
	if err != nil {
		return nil, fmt.Errorf("mergecheck: resolve MERGE_HEAD path: %w", err)
	}
	if _, statErr := os.Lstat(mergeHeadPath); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return &Result{Range: "staged", MergesCount: 0}, nil
		}
		return nil, fmt.Errorf("mergecheck: inspect MERGE_HEAD: %w", statErr)
	}
	parents, err := stagedMergeParents(ctx, repoDir, mergeHeadPath)
	if err != nil {
		return nil, err
	}
	treeOID, indexPath, cleanup, err := prepareStagedTreeAndIndex(ctx, repoDir, stageFixed)
	if err != nil {
		return nil, err
	}
	defer func() { retErr = errors.Join(retErr, cleanup()) }()
	findings, notices, err := checkMergeParents(ctx, repoDir, treeOID, parents, "--cached", indexPath)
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

// prepareStagedTreeAndIndex snapshots the active index tree and optionally overlays stage_fixed outputs into a shadow index.
func prepareStagedTreeAndIndex(ctx context.Context, repoDir string, stageFixed bool) (string, string, func() error, error) {
	indexPath, forwardIndex, err := resolveStagedIndexPath(ctx, repoDir)
	if err != nil {
		return "", "", noopStageFixedCleanup, err
	}
	treeOID, err := writeStagedTree(ctx, repoDir, indexPath, forwardIndex)
	if err != nil || !stageFixed {
		return treeOID, indexPath, noopStageFixedCleanup, err
	}
	shadowPath, overlaid, cleanup, err := overlayStageFixedIndex(ctx, repoDir, indexPath, forwardIndex)
	if err != nil || !overlaid {
		return treeOID, indexPath, cleanup, err
	}
	shadowTree, err := writeStagedTree(ctx, repoDir, shadowPath, true)
	if err != nil {
		return "", "", noopStageFixedCleanup, errors.Join(err, cleanup())
	}
	return shadowTree, shadowPath, cleanup, nil
}

// resolveStagedIndexPath resolves the index file to judge, forwarding GIT_INDEX_FILE when it belongs to repoDir.
func resolveStagedIndexPath(ctx context.Context, repoDir string) (string, bool, error) {
	if raw, hasEnv := os.LookupEnv("GIT_INDEX_FILE"); hasEnv {
		belongs, err := ambientGitDirMatchesRepo(ctx, repoDir)
		if err != nil {
			return "", false, err
		}
		if belongs {
			resolved, err := resolveOwnedIndexFile(raw)
			if err != nil {
				return "", false, err
			}
			return resolved, true, nil
		}
	}
	defaultIndex, err := resolveGitPath(ctx, repoDir, "index")
	if err != nil {
		return "", false, fmt.Errorf("mergecheck: resolve git index path: %w", err)
	}
	if err := validateIndexFile(defaultIndex); err != nil {
		return "", false, err
	}
	return defaultIndex, false, nil
}

// resolveOwnedIndexFile resolves a repo-owned GIT_INDEX_FILE against the working directory and validates it.
func resolveOwnedIndexFile(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("mergecheck: GIT_INDEX_FILE must not be empty")
	}
	resolved, err := resolveWorkingDirPath(raw)
	if err != nil {
		return "", fmt.Errorf("mergecheck: resolve GIT_INDEX_FILE: %w", err)
	}
	if err := validateIndexFile(resolved); err != nil {
		return "", err
	}
	return resolved, nil
}

// ambientGitDirMatchesRepo reports whether an ambient GIT_DIR is unset or refers to repoDir's own git directory.
func ambientGitDirMatchesRepo(ctx context.Context, repoDir string) (bool, error) {
	gitDirEnv, ok := os.LookupEnv("GIT_DIR")
	if !ok {
		return true, nil
	}
	if gitDirEnv == "" {
		return false, errors.New("mergecheck: GIT_DIR must not be empty")
	}
	resolvedEnv, err := resolveWorkingDirPath(gitDirEnv)
	if err != nil {
		return false, fmt.Errorf("mergecheck: resolve GIT_DIR: %w", err)
	}
	actualGitDir, err := resolveGitPath(ctx, repoDir, ".")
	if err != nil {
		return false, fmt.Errorf("mergecheck: resolve git-dir: %w", err)
	}
	if _, err := os.Stat(actualGitDir); err != nil {
		return false, fmt.Errorf("mergecheck: inspect git-dir %s: %w", sanitizeTerminalPath(actualGitDir), err)
	}
	return util.SameDirectory(resolvedEnv, actualGitDir), nil
}

// resolveWorkingDirPath resolves p against the process working directory, failing closed on empty or NUL-bearing paths.
func resolveWorkingDirPath(p string) (string, error) {
	if p == "" {
		return "", errors.New("empty path")
	}
	if strings.ContainsRune(p, 0) {
		return "", errors.New("path contains NUL byte")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

// validateIndexFile verifies that path exists as a regular index file.
func validateIndexFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("mergecheck: inspect index %s: %w", sanitizeTerminalPath(path), err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("mergecheck: index %s is not a regular file", sanitizeTerminalPath(path))
	}
	return nil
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
	abs, absErr := filepath.Abs(resolved)
	if absErr != nil {
		return "", fmt.Errorf("resolve absolute git path %s: %w", rel, absErr)
	}
	return filepath.Clean(abs), nil
}

// repoObjectFormat returns the repository's object hash format (sha1 or sha256).
func repoObjectFormat(ctx context.Context, repoDir string) (string, error) {
	opCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()
	res, err := util.RunGitProbe(opCtx, repoDir, maxMergeBaseBytes, "rev-parse", "--show-object-format")
	if err != nil {
		return "", fmt.Errorf("git rev-parse --show-object-format: %w", err)
	}
	format := strings.TrimSpace(string(res.Stdout))
	if format != "sha1" && format != "sha256" {
		return "", fmt.Errorf("mergecheck: unsupported git object format %q", sanitizeTerminalPath(format))
	}
	return format, nil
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

// writeStagedTree runs git write-tree on the active index, failing closed on unmerged entries.
func writeStagedTree(ctx context.Context, repoDir, indexPath string, forwardIndex bool) (string, error) {
	runCtx := ctx
	if forwardIndex {
		var err error
		runCtx, err = util.WithCommandEnvironmentEntry(ctx, "GIT_INDEX_FILE", indexPath)
		if err != nil {
			return "", fmt.Errorf("mergecheck: forward GIT_INDEX_FILE: %w", err)
		}
	}
	opCtx, cancel := context.WithTimeout(runCtx, gitOpTimeout)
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

// openAttrScope creates a temporary bare Git directory sharing repoDir's objects without template or local attributes.
func openAttrScope(ctx context.Context, repoDir, indexPath string) (*attrScope, func() error, error) {
	objectsDir, err := resolveGitPath(ctx, repoDir, "objects")
	if err != nil {
		return nil, nil, fmt.Errorf("mergecheck: resolve objects dir: %w", err)
	}
	objFormat, err := repoObjectFormat(ctx, repoDir)
	if err != nil {
		return nil, nil, err
	}
	bareDir, err := os.MkdirTemp("", "mergecheck-attr-*")
	if err != nil {
		return nil, nil, fmt.Errorf("mergecheck: create temp attr git-dir: %w", err)
	}
	initCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()
	if _, err := util.RunGit(initCtx, bareDir, "init", "--bare", "-q", "--template=", "--object-format="+objFormat, bareDir); err != nil {
		return nil, nil, errors.Join(fmt.Errorf("mergecheck: init temp attr git-dir: %w", err), os.RemoveAll(bareDir))
	}
	scope := &attrScope{
		bareGitDir: bareDir,
		objectsDir: objectsDir,
		indexPath:  indexPath,
	}
	return scope, func() error { return os.RemoveAll(bareDir) }, nil
}

// generatedHistorySets holds linguist-generated lookup maps across merge result, base, and both parents.
type generatedHistorySets struct {
	merge map[string]bool
	base  map[string]bool
	p1    map[string]bool
	p2    map[string]bool
}

// isPreexistingGenerated reports whether tf is linguist-generated at M and already was in base or both parents.
func (g generatedHistorySets) isPreexistingGenerated(tf trackedFile, blobs *commitBlobs) bool {
	if !g.merge[tf.mergeAttrPath(blobs)] {
		return false
	}
	if g.base[tf.baseAttrPath()] {
		return true
	}
	return g.p1[tf.p1AttrPath()] && g.p2[tf.p2AttrPath()]
}

// filterNonGeneratedTracked removes tracked files marked linguist-generated at the merge result
// when the attribute already existed in the merge base or in both parents.
func filterNonGeneratedTracked(ctx context.Context, repoDir, base, p1, p2, mergeAttrFlag, indexPath string, tracked []trackedFile, blobs *commitBlobs) (_ []trackedFile, err error) {
	if len(tracked) == 0 {
		return nil, nil
	}
	scope, cleanup, err := openAttrScope(ctx, repoDir, indexPath)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, cleanup()) }()

	sets, err := scope.queryGeneratedHistory(ctx, base, p1, p2, mergeAttrFlag, tracked, blobs)
	if err != nil || len(sets.merge) == 0 {
		return tracked, err
	}
	filtered := make([]trackedFile, 0, len(tracked))
	for i := 0; i < len(tracked) && i < maxDiffFiles; i++ {
		if !sets.isPreexistingGenerated(tracked[i], blobs) {
			filtered = append(filtered, tracked[i])
		}
	}
	return filtered, nil
}

// queryGeneratedHistory queries linguist-generated attributes at M and, when present, across base, p1, and p2.
func (s *attrScope) queryGeneratedHistory(ctx context.Context, base, p1, p2, mergeAttrFlag string, tracked []trackedFile, blobs *commitBlobs) (generatedHistorySets, error) {
	genM, err := s.linguistGeneratedSet(ctx, mergeAttrFlag, collectAttrQueryPaths(tracked, blobs, "m", nil))
	if err != nil || len(genM) == 0 {
		return generatedHistorySets{}, err
	}
	genBase, err := s.linguistGeneratedSet(ctx, "--source="+base, collectAttrQueryPaths(tracked, blobs, "base", genM))
	if err != nil {
		return generatedHistorySets{}, err
	}
	genP1, err := s.linguistGeneratedSet(ctx, "--source="+p1, collectAttrQueryPaths(tracked, blobs, "p1", genM))
	if err != nil {
		return generatedHistorySets{}, err
	}
	genP2, err := s.linguistGeneratedSet(ctx, "--source="+p2, collectAttrQueryPaths(tracked, blobs, "p2", genM))
	if err != nil {
		return generatedHistorySets{}, err
	}
	return generatedHistorySets{merge: genM, base: genBase, p1: genP1, p2: genP2}, nil
}

// collectAttrQueryPaths gathers unique non-empty attribute lookup paths for treeSelector, optionally gated by genM.
func collectAttrQueryPaths(tracked []trackedFile, blobs *commitBlobs, treeSelector string, genM map[string]bool) []string {
	seen := make(map[string]bool, len(tracked))
	paths := make([]string, 0, len(tracked))
	for i := 0; i < len(tracked) && i < maxDiffFiles; i++ {
		tf := tracked[i]
		if genM != nil && !genM[tf.mergeAttrPath(blobs)] {
			continue
		}
		p := tf.attrPathFor(blobs, treeSelector)
		if p != "" && !seen[p] {
			seen[p] = true
			paths = append(paths, p)
		}
	}
	return paths
}

// linguistGeneratedSet queries git check-attr in s.bareGitDir without local info/attributes or config overrides.
func (s *attrScope) linguistGeneratedSet(ctx context.Context, attrFlag string, paths []string) (map[string]bool, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	probeCtx, err := s.commandContext(ctx, attrFlag == "--cached")
	if err != nil {
		return nil, err
	}
	opCtx, cancel := context.WithTimeout(probeCtx, gitOpTimeout)
	defer cancel()
	stdinCtx, err := util.WithCommandStdin(opCtx, []byte(strings.Join(paths, "\x00")+"\x00"))
	if err != nil {
		return nil, fmt.Errorf("mergecheck: prepare check-attr stdin: %w", err)
	}
	// Second barrier beside WithGitProbeEnvironment (which sets GIT_CONFIG_NOSYSTEM=1,
	// GIT_CONFIG_GLOBAL=/dev/null, GIT_ATTR_NOSYSTEM=1 and omits HOME/XDG_CONFIG_HOME) and
	// --git-dir=s.bareGitDir (--template=): -c core.attributesFile=/dev/null also overrides any
	// s.bareGitDir/config setting and disables Git's $XDG_CONFIG_HOME/git/attributes fallback
	// when HOME or XDG_CONFIG_HOME enters ctx via WithCommandEnvironmentEntry.
	args := util.GitProbeArgs("--git-dir="+s.bareGitDir, "-c", "core.attributesFile="+os.DevNull,
		"check-attr", "--stdin", "-z", attrFlag, "linguist-generated")
	res, err := util.RunGitBytes(stdinCtx, s.bareGitDir, util.MaxCommandOutputBytes, args...)
	if err != nil {
		return nil, fmt.Errorf("mergecheck: git check-attr %s: %w: %s", attrFlag, err, string(res.Stderr))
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

// commandContext prepares an isolated probe environment pointing at s.objectsDir and, when cached, s.indexPath.
func (s *attrScope) commandContext(ctx context.Context, cached bool) (context.Context, error) {
	probeCtx, err := util.WithGitProbeEnvironment(ctx)
	if err != nil {
		return nil, fmt.Errorf("mergecheck: prepare probe environment: %w", err)
	}
	probeCtx, err = util.WithCommandEnvironmentEntry(probeCtx, "GIT_OBJECT_DIRECTORY", s.objectsDir)
	if err != nil {
		return nil, fmt.Errorf("mergecheck: set GIT_OBJECT_DIRECTORY: %w", err)
	}
	if cached {
		if s.indexPath == "" {
			return nil, errors.New("mergecheck: cached attribute lookup requires index path")
		}
		probeCtx, err = util.WithCommandEnvironmentEntry(probeCtx, "GIT_INDEX_FILE", s.indexPath)
		if err != nil {
			return nil, fmt.Errorf("mergecheck: set GIT_INDEX_FILE: %w", err)
		}
	}
	return probeCtx, nil
}
