// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

// Package mergecheck inspects merge commits and staged merge resolutions to ensure
// neither parent's changes were dropped in favor of whole-file side takes.
// Order: engine-dropped-hunk-gate-20261027.
package mergecheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// DefaultMaxMerges bounds the number of merge commits inspected per range (HISS-02).
	DefaultMaxMerges = 1000
	// maxDiffFiles bounds the number of changed files inspected per parent pair (HISS-02).
	maxDiffFiles = 10000
	// maxParents bounds the number of parents inspected for an octopus merge (HISS-02).
	maxParents = 32
	// gitOpTimeout bounds each individual git operation (HISS-02).
	gitOpTimeout = 30 * time.Second
	// maxBlobBytes bounds the size of a single blob read (HISS-02).
	maxBlobBytes = 16 << 20
	// binaryProbeBytes bounds the prefix inspected for NUL bytes.
	binaryProbeBytes = 8000
	// maxLsTreeArgBytes bounds the path argument bytes per git ls-tree call (HISS-02, HISS-21).
	maxLsTreeArgBytes = 16 << 10
	// maxMergeBaseBytes bounds git merge-base output (HISS-02; SHA-256 is 65 bytes with newline).
	maxMergeBaseBytes = 128
	// maxMergeHeadBytes bounds MERGE_HEAD file reads (HISS-02).
	maxMergeHeadBytes = 8 << 10
)

// mergeFileDiffAlgorithm is the diff algorithm of both git merge-file replays in judgeDroppedHunk. It is the one
// git merge's default ort strategy uses ("ort defaults to diff-algorithm=histogram", git-merge(1), git 2.56.1), so
// the replay aligns hunks the way the merge it checks was made. merge-file's own default, myers, placed one
// insertion a line apart in the two diffs of a correct main merge into lusoris/fae PR 42 and re-inserted a removed
// line, so the gate refused the merge (order engine-merge-check-histogram-20261205). A variable so the mutant test
// can restore myers.
var mergeFileDiffAlgorithm = "histogram"

// mergeFileMinGit names the first git whose merge-file takes --diff-algorithm (Git 2.44 release notes).
const mergeFileMinGit = "2.44"

// Finding records one file whose changes were dropped in a merge commit or staged merge.
type Finding struct {
	MergeSHA      string
	FilePath      string
	Parent1       string
	Parent2       string
	Deleted       bool
	Binary        bool
	DroppedParent int
	Expired       string
}

// Result records the outcome of inspecting merge commits in a revision range or staged merge.
type Result struct {
	Range       string
	MergesCount int
	Findings    []Finding
	Notices     []string
}

// Options configures merge check execution.
type Options struct {
	RepoDir    string
	Range      string
	Staged     bool
	StageFixed bool
	MaxMerges  int
}

type commitBlobs struct {
	repoDir    string
	mergeSHA   string
	p1SHA      string
	p2SHA      string
	m          map[string]string
	p1         map[string]string
	p2         map[string]string
	base       map[string]string
	exceptions *mergeExceptionScope
}

type fileHunkContext struct {
	repoDir       string
	mergeSHA      string
	p1            string
	p2            string
	file          string
	blobM         string
	blobCurrent   string
	blobOther     string
	blobBase      string
	okBase        bool
	droppedParent int
}

// diffEntry records one status entry from git diff --name-status --find-renames.
type diffEntry struct {
	key     string
	newPath string
	renamed bool
}

// diffSet indexes changed entries by logical base/added key and by rename destination.
type diffSet struct {
	entries []diffEntry
	byKey   map[string]diffEntry
	byDest  map[string]string
}

// trackedFile maps one logical file across base, both parents, and merge candidate paths.
type trackedFile struct {
	key         string
	basePath    string
	p1Path      string
	p2Path      string
	mCandidates []string
	inP1        bool
	inP2        bool
}

// resolveM finds the blob and path of tf in the merge tree using tf.mCandidates in priority order.
func (tf trackedFile) resolveM(blobs *commitBlobs) (blob string, path string, ok bool) {
	for i := 0; i < len(tf.mCandidates) && i < 4; i++ {
		cand := tf.mCandidates[i]
		if cand == "" {
			continue
		}
		if b, found := blobs.m[cand]; found {
			return b, cand, true
		}
	}
	return "", "", false
}

// mergeAttrPath returns the path to query for attributes at the merge result.
func (tf trackedFile) mergeAttrPath(blobs *commitBlobs) string {
	if blobs != nil {
		if _, p, ok := tf.resolveM(blobs); ok {
			return p
		}
	}
	if len(tf.mCandidates) > 0 && tf.mCandidates[0] != "" {
		return tf.mCandidates[0]
	}
	return tf.key
}

// baseAttrPath returns the path to query for attributes at the merge base.
func (tf trackedFile) baseAttrPath() string {
	if tf.basePath != "" {
		return tf.basePath
	}
	return tf.key
}

// p1AttrPath returns the path to query for attributes at the first parent.
func (tf trackedFile) p1AttrPath() string {
	if tf.p1Path != "" {
		return tf.p1Path
	}
	return tf.key
}

// p2AttrPath returns the path to query for attributes at the second parent.
func (tf trackedFile) p2AttrPath() string {
	if tf.p2Path != "" {
		return tf.p2Path
	}
	return tf.key
}

// attrPathFor selects the attribute query path for a named tree ("m", "base", "p1", or "p2").
func (tf trackedFile) attrPathFor(blobs *commitBlobs, treeSelector string) string {
	switch treeSelector {
	case "m":
		return tf.mergeAttrPath(blobs)
	case "base":
		return tf.baseAttrPath()
	case "p1":
		return tf.p1AttrPath()
	case "p2":
		return tf.p2AttrPath()
	default:
		return tf.key
	}
}

// deletionReportPath selects the path reported when tf was deleted in the merge.
func (tf trackedFile) deletionReportPath(droppedParent int) string {
	if droppedParent == 1 && tf.p1Path != "" {
		return tf.p1Path
	}
	if droppedParent == 2 && tf.p2Path != "" {
		return tf.p2Path
	}
	return tf.key
}

// Check inspects merge commits in range or the staged merge index for dropped parent work.
// Order: engine-dropped-hunk-gate-20261027.
func Check(ctx context.Context, opts Options) (*Result, error) {
	if ctx == nil {
		return nil, errors.New("mergecheck: context must not be nil")
	}
	repoDir := opts.RepoDir
	if repoDir == "" {
		repoDir = "."
	}
	commitRange := strings.TrimSpace(opts.Range)
	if opts.StageFixed && !opts.Staged {
		return nil, errors.New("mergecheck: --stage-fixed requires --staged")
	}
	if opts.Staged {
		if commitRange != "" {
			return nil, errors.New("mergecheck: --staged cannot be combined with --range")
		}
		return runStagedMergeCheck(ctx, repoDir, opts.StageFixed)
	}
	if commitRange == "" {
		resolved, err := ResolveDefaultRange(ctx, repoDir)
		if err != nil {
			return nil, fmt.Errorf("mergecheck: resolve default range: %w", err)
		}
		commitRange = resolved
	}
	maxMerges := opts.MaxMerges
	if maxMerges <= 0 {
		maxMerges = DefaultMaxMerges
	}
	return runMergeCheck(ctx, repoDir, commitRange, maxMerges)
}

// runMergeCheck inspects merge commits within commitRange up to maxMerges.
func runMergeCheck(ctx context.Context, repoDir, commitRange string, maxMerges int) (*Result, error) {
	merges, err := listMergeCommits(ctx, repoDir, commitRange, maxMerges)
	if err != nil {
		return nil, err
	}
	res := &Result{
		Range:       commitRange,
		MergesCount: len(merges),
		Findings:    nil,
		Notices:     nil,
	}
	for i := 0; i < len(merges) && i < maxMerges; i++ {
		findings, notices, err := checkMergeCommit(ctx, repoDir, merges[i])
		if err != nil {
			return nil, err
		}
		res.Findings = append(res.Findings, findings...)
		res.Notices = append(res.Notices, notices...)
	}
	return res, nil
}

// ResolveDefaultRange resolves the default range (origin default branch..HEAD).
// Order: engine-dropped-hunk-gate-20261027.
func ResolveDefaultRange(ctx context.Context, repoDir string) (string, error) {
	if before := strings.TrimSpace(os.Getenv("GITHUB_EVENT_BEFORE")); !isZeroOID(before) {
		if commit, err := util.ResolveGitCommit(ctx, repoDir, before); err == nil && commit != "" {
			return before + "..HEAD", nil
		}
	}
	branch, err := forge.RepositoryDefaultBranch(ctx, repoDir, nil)
	if err != nil {
		return "", fmt.Errorf("resolve default branch: %w", err)
	}
	if branch == "" {
		branch = forge.FallbackDefaultBranch
	}
	remoteRef := "refs/remotes/origin/" + branch
	if commit, err := util.ResolveGitCommit(ctx, repoDir, remoteRef); err == nil && commit != "" {
		return "origin/" + branch + "..HEAD", nil
	}
	localRef := "refs/heads/" + branch
	if commit, err := util.ResolveGitCommit(ctx, repoDir, localRef); err == nil && commit != "" {
		return branch + "..HEAD", nil
	}
	return "origin/" + branch + "..HEAD", nil
}

// isZeroOID reports whether the given object ID is empty or all zeroes.
func isZeroOID(oid string) bool {
	return oid == "" || strings.Trim(oid, "0") == ""
}

// parentLabel returns the human-readable parent label for a dropped-parent index.
func parentLabel(droppedParent int, allowEither bool) string {
	switch droppedParent {
	case 1:
		return "first-parent"
	case 2:
		return "second-parent"
	default:
		if allowEither {
			return "either-parent"
		}
		return "first-parent"
	}
}

// sanitizeTerminalPath escapes terminal control characters in a path while preserving printable bytes.
func sanitizeTerminalPath(path string) string {
	if !strings.ContainsFunc(path, unicode.IsControl) {
		return path
	}
	quoted := strconv.QuoteToGraphic(path)
	return quoted[1 : len(quoted)-1]
}

// FormatFinding formats one finding line naming merge sha12, file, dropped parent, and both parents.
// Order: engine-dropped-hunk-gate-20261027.
func FormatFinding(f Finding) string {
	mSha12 := shortSHA(f.MergeSHA)
	p1Sha12 := shortSHA(f.Parent1)
	p2Sha12 := shortSHA(f.Parent2)
	safePath := sanitizeTerminalPath(f.FilePath)
	expired := ""
	if f.Expired != "" {
		expired = fmt.Sprintf("; its %s exception expired on %s",
			config.ExceptionRuleMergeCheck, sanitizeTerminalPath(f.Expired))
	}
	if f.Deleted {
		parent := parentLabel(f.DroppedParent, true)
		return fmt.Sprintf("[FAIL] merge %s: %s dropped %s changes (deleted in merge; parents %s, %s%s)",
			mSha12, safePath, parent, p1Sha12, p2Sha12, expired)
	}
	parent := parentLabel(f.DroppedParent, false)
	if f.Binary {
		return fmt.Sprintf("[FAIL] merge %s: %s dropped %s changes (binary comparison; parents %s, %s%s)",
			mSha12, safePath, parent, p1Sha12, p2Sha12, expired)
	}
	return fmt.Sprintf("[FAIL] merge %s: %s dropped %s changes (parents %s, %s%s)",
		mSha12, safePath, parent, p1Sha12, p2Sha12, expired)
}

// shortSHA returns the first 12 characters of a commit hash or the full string if shorter.
func shortSHA(sha string) string {
	if len(sha) >= 12 {
		return sha[:12]
	}
	return sha
}

// checkMergeCommit inspects all parent pairs of a merge commit for dropped hunks.
func checkMergeCommit(ctx context.Context, repoDir, sha string) ([]Finding, []string, error) {
	parents, err := commitParents(ctx, repoDir, sha)
	if err != nil {
		return nil, nil, fmt.Errorf("read parents for %s: %w", shortSHA(sha), err)
	}
	return checkMergeParents(ctx, repoDir, sha, parents, "--source="+sha, "")
}

// checkMergeParents inspects all parent pairs against targetSHA using attrFlag and optional indexPath.
func checkMergeParents(ctx context.Context, repoDir, targetSHA string, parents []string, attrFlag, indexPath string) ([]Finding, []string, error) {
	if len(parents) < 2 {
		return nil, nil, nil
	}
	if len(parents) > maxParents {
		return nil, nil, fmt.Errorf("mergecheck: merge %s has %d parents, exceeds limit %d", shortSHA(targetSHA), len(parents), maxParents)
	}
	p1 := parents[0]
	excScope := newMergeExceptionScope(repoDir, targetSHA)
	var allFindings []Finding
	var allNotices []string
	seenNoBase := false
	for i := 1; i < len(parents) && i < maxParents; i++ {
		findings, noBase, err := checkParentPair(ctx, repoDir, targetSHA, p1, parents[i], attrFlag, indexPath, excScope)
		if err != nil {
			return nil, nil, err
		}
		if noBase && !seenNoBase {
			seenNoBase = true
			allNotices = append(allNotices, fmt.Sprintf("merge %s: no merge base, not judged", shortSHA(targetSHA)))
		}
		allFindings = append(allFindings, findings...)
	}
	return allFindings, allNotices, nil
}

// checkParentPair verifies symmetric parent hunk and rename-aware deletion preservation, skipping pre-existing linguist-generated paths.
func checkParentPair(ctx context.Context, repoDir, mergeSHA, p1, p2, attrFlag, indexPath string, excScope *mergeExceptionScope) ([]Finding, bool, error) {
	base, err := mergeBase(ctx, repoDir, p1, p2)
	if err != nil {
		return nil, false, fmt.Errorf("find merge-base between %s and %s: %w", shortSHA(p1), shortSHA(p2), err)
	}
	if base == "" {
		return nil, true, nil
	}
	tracked, err := collectTrackedDiffFiles(ctx, repoDir, base, p1, p2)
	if err != nil || len(tracked) == 0 {
		return nil, false, err
	}
	blobs, err := loadBlobsForTracked(ctx, repoDir, mergeSHA, p1, p2, base, tracked)
	if err != nil {
		return nil, false, err
	}
	blobs.exceptions = excScope
	tracked, err = filterNonGeneratedTracked(ctx, repoDir, base, p1, p2, attrFlag, indexPath, tracked, blobs)
	if err != nil || len(tracked) == 0 {
		return nil, false, err
	}
	findings, err := evaluateTrackedFiles(ctx, mergeSHA, tracked, blobs)
	return findings, false, err
}

// evaluateTrackedFiles checks every non-generated trackedFile for deletion or dropped parent hunks.
func evaluateTrackedFiles(ctx context.Context, mergeSHA string, tracked []trackedFile, blobs *commitBlobs) ([]Finding, error) {
	var findings []Finding
	for i := 0; i < len(tracked) && i < maxDiffFiles; i++ {
		tf := tracked[i]
		fileFindings, err := checkFileHunks(ctx, tf, blobs)
		if err != nil {
			return nil, fmt.Errorf("merge %s: file %s: %w", shortSHA(mergeSHA), sanitizeTerminalPath(tf.mergeAttrPath(blobs)), err)
		}
		findings = append(findings, fileFindings...)
	}
	return findings, nil
}

// collectTrackedDiffFiles diffs base..p1 and base..p2 with rename detection and joins logical files.
func collectTrackedDiffFiles(ctx context.Context, repoDir, base, p1, p2 string) ([]trackedFile, error) {
	d1, err := diffChanges(ctx, repoDir, base, p1)
	if err != nil {
		return nil, fmt.Errorf("diff %s %s: %w", shortSHA(base), shortSHA(p1), err)
	}
	d2, err := diffChanges(ctx, repoDir, base, p2)
	if err != nil {
		return nil, fmt.Errorf("diff %s %s: %w", shortSHA(base), shortSHA(p2), err)
	}
	keys, err := unionDiffKeys(d1.entries, d2.entries)
	if err != nil || len(keys) == 0 {
		return nil, err
	}
	out := make([]trackedFile, 0, len(keys))
	for i := 0; i < len(keys) && i < maxDiffFiles; i++ {
		out = append(out, buildTrackedFile(keys[i], d1, d2))
	}
	return out, nil
}

// unionDiffKeys returns unique logical keys from two bounded diffEntry slices in stable order.
func unionDiffKeys(e1, e2 []diffEntry) ([]string, error) {
	seen := make(map[string]bool, len(e1)+len(e2))
	keys := make([]string, 0, min(len(e1)+len(e2), maxDiffFiles))
	for i := 0; i < len(e1) && i < maxDiffFiles; i++ {
		k := e1[i].key
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	for i := 0; i < len(e2) && i < maxDiffFiles; i++ {
		k := e2[i].key
		if !seen[k] {
			if len(keys) >= maxDiffFiles {
				return nil, fmt.Errorf("mergecheck: diff exceeds %d changed files", maxDiffFiles)
			}
			seen[k] = true
			keys = append(keys, k)
		}
	}
	return keys, nil
}

// buildTrackedFile maps one logical key to its paths in base, P1, P2, and candidate merge paths.
func buildTrackedFile(key string, d1, d2 diffSet) trackedFile {
	p1Path, inP1 := resolveParentPath(key, d1)
	p2Path, inP2 := resolveParentPath(key, d2)
	var mCands []string
	if p1Path != "" && p1Path != key {
		mCands = append(mCands, p1Path)
	}
	if p2Path != "" && p2Path != key && p2Path != p1Path {
		mCands = append(mCands, p2Path)
	}
	mCands = append(mCands, key)
	return trackedFile{
		key:         key,
		basePath:    key,
		p1Path:      p1Path,
		p2Path:      p2Path,
		mCandidates: mCands,
		inP1:        inP1,
		inP2:        inP2,
	}
}

// resolveParentPath determines the path of logical key in one parent diffSet and whether that parent modified it.
func resolveParentPath(key string, d diffSet) (string, bool) {
	if e, ok := d.byKey[key]; ok {
		return e.newPath, true
	}
	if orig, claimed := d.byDest[key]; claimed && orig != key {
		return "", false
	}
	return key, false
}

// loadBlobsForTracked fetches blob object IDs across merge, parents, and base for all paths referenced by tracked.
func loadBlobsForTracked(ctx context.Context, repoDir, m, p1, p2, base string, tracked []trackedFile) (*commitBlobs, error) {
	mPrimary, mExtra, p1Paths, p2Paths, basePaths := collectTrackedTreePaths(tracked)
	bm, err := loadMergeTreeBlobs(ctx, repoDir, m, mPrimary, mExtra)
	if err != nil {
		return nil, fmt.Errorf("read tree for %s: %w", shortSHA(m), err)
	}
	bp1, err := treeBlobs(ctx, repoDir, p1, p1Paths)
	if err != nil {
		return nil, fmt.Errorf("read tree for %s: %w", shortSHA(p1), err)
	}
	bp2, err := treeBlobs(ctx, repoDir, p2, p2Paths)
	if err != nil {
		return nil, fmt.Errorf("read tree for %s: %w", shortSHA(p2), err)
	}
	bBase, err := treeBlobs(ctx, repoDir, base, basePaths)
	if err != nil {
		return nil, fmt.Errorf("read tree for %s: %w", shortSHA(base), err)
	}
	return &commitBlobs{
		repoDir:  repoDir,
		mergeSHA: m,
		p1SHA:    p1,
		p2SHA:    p2,
		m:        bm,
		p1:       bp1,
		p2:       bp2,
		base:     bBase,
	}, nil
}

// loadMergeTreeBlobs loads primary and secondary rename candidate paths from M while keeping each batch <= maxDiffFiles.
func loadMergeTreeBlobs(ctx context.Context, repoDir, m string, primary, extra []string) (map[string]string, error) {
	bm, err := treeBlobs(ctx, repoDir, m, primary)
	if err != nil || len(extra) == 0 {
		return bm, err
	}
	for start := 0; start < len(extra) && start < 2*maxDiffFiles; start += maxDiffFiles {
		end := min(start+maxDiffFiles, len(extra))
		more, err := treeBlobs(ctx, repoDir, m, extra[start:end])
		if err != nil {
			return nil, err
		}
		for k, v := range more {
			bm[k] = v
		}
	}
	return bm, nil
}

// collectTrackedTreePaths builds deduplicated path lists per tree for git ls-tree queries.
func collectTrackedTreePaths(tracked []trackedFile) (mPrimary, mExtra, p1Paths, p2Paths, basePaths []string) {
	seenM := make(map[string]bool, len(tracked))
	seenP1 := make(map[string]bool, len(tracked))
	seenP2 := make(map[string]bool, len(tracked))
	seenBase := make(map[string]bool, len(tracked))
	for i := 0; i < len(tracked) && i < maxDiffFiles; i++ {
		tf := tracked[i]
		for j := 0; j < len(tf.mCandidates) && j < 4; j++ {
			if len(mPrimary) < maxDiffFiles {
				mPrimary = appendUniquePath(mPrimary, seenM, tf.mCandidates[j])
			} else {
				mExtra = appendUniquePath(mExtra, seenM, tf.mCandidates[j])
			}
		}
		p1Paths = appendUniquePath(p1Paths, seenP1, tf.p1Path)
		p2Paths = appendUniquePath(p2Paths, seenP2, tf.p2Path)
		basePaths = appendUniquePath(basePaths, seenBase, tf.basePath)
	}
	return mPrimary, mExtra, p1Paths, p2Paths, basePaths
}

// appendUniquePath appends p to list when p is non-empty and not yet present in seen.
func appendUniquePath(list []string, seen map[string]bool, p string) []string {
	if p == "" || seen[p] {
		return list
	}
	seen[p] = true
	return append(list, p)
}

// checkFileHunks evaluates rename-aware deletion and symmetric parent hunk preservation for one trackedFile.
func checkFileHunks(ctx context.Context, tf trackedFile, blobs *commitBlobs) ([]Finding, error) {
	if blobs == nil {
		return nil, nil
	}
	deleted, err := applyModifyDeleteExceptions(ctx, tf, blobs, deletionFindings(tf, blobs))
	if err != nil || len(deleted) > 0 {
		return deleted, err
	}
	out, err := appendParentHunk(ctx, tf, blobs, 1, tf.inP1, nil)
	if err != nil {
		return nil, err
	}
	return appendParentHunk(ctx, tf, blobs, 2, tf.inP2, out)
}

// appendParentHunk evaluates one parent's hunk preservation when active and appends any finding to out.
func appendParentHunk(ctx context.Context, tf trackedFile, blobs *commitBlobs, parent int, active bool, out []Finding) ([]Finding, error) {
	if !active {
		return out, nil
	}
	f, err := checkParentHunk(ctx, tf, blobs, parent)
	if err != nil || f == nil {
		return out, err
	}
	return append(out, *f), nil
}

// deletionFindings reports dropped work when M deletes a modified file or keeps a merge-base file deleted by a parent.
func deletionFindings(tf trackedFile, blobs *commitBlobs) []Finding {
	if deleted := deletionFinding(tf, blobs); deleted != nil {
		return []Finding{*deleted}
	}
	return keptDeletedFindings(tf, blobs)
}

// keptDeletedFindings reports any parent whose deletion of a merge-base file was dropped because M still holds it.
func keptDeletedFindings(tf trackedFile, blobs *commitBlobs) []Finding {
	_, mPath, okM := tf.resolveM(blobs)
	if !okM {
		return nil
	}
	if _, okBase := lookupTreeBlob(blobs.base, tf.basePath); !okBase {
		return nil
	}
	_, okP1 := lookupTreeBlob(blobs.p1, tf.p1Path)
	_, okP2 := lookupTreeBlob(blobs.p2, tf.p2Path)
	var out []Finding
	if !okP1 {
		out = append(out, Finding{
			MergeSHA:      blobs.mergeSHA,
			FilePath:      mPath,
			Parent1:       blobs.p1SHA,
			Parent2:       blobs.p2SHA,
			DroppedParent: 1,
		})
	}
	if !okP2 {
		out = append(out, Finding{
			MergeSHA:      blobs.mergeSHA,
			FilePath:      mPath,
			Parent1:       blobs.p1SHA,
			Parent2:       blobs.p2SHA,
			DroppedParent: 2,
		})
	}
	return out
}

// lookupTreeBlob looks up path in treeMap, returning ("", false) when path is empty or absent.
func lookupTreeBlob(treeMap map[string]string, path string) (string, bool) {
	if path == "" {
		return "", false
	}
	b, ok := treeMap[path]
	return b, ok
}

// deletionFinding returns a deleted-in-merge Finding when a tracked file absent in M was modified by either parent.
func deletionFinding(tf trackedFile, blobs *commitBlobs) *Finding {
	_, _, okM := tf.resolveM(blobs)
	blobP1, okP1 := lookupTreeBlob(blobs.p1, tf.p1Path)
	blobP2, okP2 := lookupTreeBlob(blobs.p2, tf.p2Path)
	blobBase, okBase := lookupTreeBlob(blobs.base, tf.basePath)
	parent, ok := droppedByDeletion(okM, okP1, okP2, okBase, blobP1, blobP2, blobBase)
	if !ok {
		return nil
	}
	return &Finding{
		MergeSHA:      blobs.mergeSHA,
		FilePath:      tf.deletionReportPath(parent),
		Parent1:       blobs.p1SHA,
		Parent2:       blobs.p2SHA,
		Deleted:       true,
		DroppedParent: parent,
	}
}

// checkParentHunk evaluates whether droppedParent (1 or 2) lost non-conflicting hunks in the merge result.
func checkParentHunk(ctx context.Context, tf trackedFile, blobs *commitBlobs, droppedParent int) (*Finding, error) {
	h, ok := resolveHunkContext(tf, blobs, droppedParent)
	if !ok {
		return nil, nil
	}
	return judgeDroppedHunk(ctx, h)
}

// selectParentBlobs returns (currentBlob, okCurrent, otherBlob, okOther) for droppedParent (1 or 2).
func selectParentBlobs(blobP1 string, okP1 bool, blobP2 string, okP2 bool, droppedParent int) (string, bool, string, bool) {
	if droppedParent == 2 {
		return blobP2, okP2, blobP1, okP1
	}
	return blobP1, okP1, blobP2, okP2
}

// needsHunkReplay reports whether current modified content relative to base/other that M has not taken verbatim.
func needsHunkReplay(blobM, blobCurrent, blobOther, blobBase string, okBase bool) bool {
	if blobM == blobCurrent || blobOther == blobCurrent {
		return false
	}
	return !okBase || blobCurrent != blobBase
}

// resolveHunkContext builds a fileHunkContext when droppedParent has content changes requiring three-way replay.
func resolveHunkContext(tf trackedFile, blobs *commitBlobs, droppedParent int) (fileHunkContext, bool) {
	blobM, mPath, okM := tf.resolveM(blobs)
	if !okM {
		return fileHunkContext{}, false
	}
	blobP1, okP1 := lookupTreeBlob(blobs.p1, tf.p1Path)
	blobP2, okP2 := lookupTreeBlob(blobs.p2, tf.p2Path)
	blobBase, okBase := lookupTreeBlob(blobs.base, tf.basePath)

	blobCurrent, okCurrent, blobOther, okOther := selectParentBlobs(blobP1, okP1, blobP2, okP2, droppedParent)
	if !okOther && okBase {
		blobOther, okOther = blobBase, true
	}
	if !okCurrent || !okOther || !needsHunkReplay(blobM, blobCurrent, blobOther, blobBase, okBase) {
		return fileHunkContext{}, false
	}
	return fileHunkContext{
		repoDir:       blobs.repoDir,
		mergeSHA:      blobs.mergeSHA,
		p1:            blobs.p1SHA,
		p2:            blobs.p2SHA,
		file:          mPath,
		blobM:         blobM,
		blobCurrent:   blobCurrent,
		blobOther:     blobOther,
		blobBase:      blobBase,
		okBase:        okBase,
		droppedParent: droppedParent,
	}, true
}

// droppedByDeletion reports which parent's modifications were dropped when a file is absent in the merge.
func droppedByDeletion(okM, okP1, okP2, okBase bool, blobP1, blobP2, blobBase string) (int, bool) {
	if okM {
		return 0, false
	}
	p1Mod := okP1 && (!okBase || blobP1 != blobBase)
	p2Mod := okP2 && (!okBase || blobP2 != blobBase)
	if p1Mod && p2Mod {
		return 0, true
	}
	if p1Mod {
		return 1, true
	}
	if p2Mod {
		return 2, true
	}
	return 0, false
}

// judgeDroppedHunk applies three-way merge reconstruction to determine if a non-conflicting hunk was dropped.
func judgeDroppedHunk(ctx context.Context, h fileHunkContext) (*Finding, error) {
	mBytes, curBytes, othBytes, baseBytes, err := readHunkBlobs(ctx, h)
	if err != nil {
		return nil, err
	}
	if anyBinaryBlob(mBytes, curBytes, othBytes, baseBytes) {
		return binaryDropped(h), nil
	}
	reconstructed, bin, err := mergeFileBlobs(ctx, h.repoDir, "--theirs", curBytes, baseBytes, othBytes)
	if err != nil {
		return nil, err
	}
	if bin {
		return binaryDropped(h), nil
	}
	if bytes.Equal(reconstructed, othBytes) {
		return nil, nil
	}
	applied, bin, err := mergeFileBlobs(ctx, h.repoDir, "--ours", mBytes, othBytes, reconstructed)
	if err != nil {
		return nil, err
	}
	if bin {
		return binaryDropped(h), nil
	}
	if bytes.Equal(applied, mBytes) {
		return nil, nil
	}
	return &Finding{MergeSHA: h.mergeSHA, FilePath: h.file, Parent1: h.p1, Parent2: h.p2, Binary: false, DroppedParent: h.droppedParent}, nil
}

// readHunkBlobs reads the merge's, the checked parent's, the other parent's and, when the merge base holds the
// file, the base's blob; a file the base lacks reads as empty.
func readHunkBlobs(ctx context.Context, h fileHunkContext) (m, cur, oth, base []byte, err error) {
	if m, err = readBlob(ctx, h.repoDir, h.blobM); err != nil {
		return nil, nil, nil, nil, err
	}
	if cur, err = readBlob(ctx, h.repoDir, h.blobCurrent); err != nil {
		return nil, nil, nil, nil, err
	}
	if oth, err = readBlob(ctx, h.repoDir, h.blobOther); err != nil {
		return nil, nil, nil, nil, err
	}
	if h.okBase {
		if base, err = readBlob(ctx, h.repoDir, h.blobBase); err != nil {
			return nil, nil, nil, nil, err
		}
	}
	return m, cur, oth, base, nil
}

// binaryDropped judges a binary file the merge took whole from the other parent. A binary merges
// by taking one side, so when both parents changed it the choice is the resolution, not a dropped
// hunk. Only an other parent that left the file as the merge base had it turns the take into a
// revert of the checked parent's change.
func binaryDropped(h fileHunkContext) *Finding {
	if h.blobM != h.blobOther || !h.okBase || h.blobOther != h.blobBase {
		return nil
	}
	return &Finding{
		MergeSHA:      h.mergeSHA,
		FilePath:      h.file,
		Parent1:       h.p1,
		Parent2:       h.p2,
		Binary:        true,
		DroppedParent: h.droppedParent,
	}
}

// mergeFileBlobs executes git merge-file between three byte buffers in a temporary directory.
func mergeFileBlobs(ctx context.Context, repoDir, conflictFlag string, currentBytes, baseBytes, otherBytes []byte) (merged []byte, isBin bool, err error) {
	tmpDir, err := os.MkdirTemp("", "mergecheck-blob-*")
	if err != nil {
		return nil, false, fmt.Errorf("create temp dir for merge-file: %w", err)
	}
	defer func() { err = errors.Join(err, os.RemoveAll(tmpDir)) }()

	currentFile := filepath.Join(tmpDir, "current")
	baseFile := filepath.Join(tmpDir, "base")
	otherFile := filepath.Join(tmpDir, "other")

	if err := os.WriteFile(currentFile, currentBytes, 0o600); err != nil {
		return nil, false, err
	}
	if err := os.WriteFile(baseFile, baseBytes, 0o600); err != nil {
		return nil, false, err
	}
	if err := os.WriteFile(otherFile, otherBytes, 0o600); err != nil {
		return nil, false, err
	}

	opCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()

	cmdBytes, runErr := util.RunGitProbeWithin(opCtx, repoDir, maxBlobBytes, gitOpTimeout,
		"merge-file", "-p", "--diff-algorithm="+mergeFileDiffAlgorithm, conflictFlag, currentFile, baseFile, otherFile)
	if runErr != nil {
		return mergeFileFailure(runErr, cmdBytes.Stderr)
	}
	if isBinaryBlob(cmdBytes.Stdout) {
		return nil, true, nil
	}
	return cmdBytes.Stdout, false, nil
}

// mergeFileFailure classifies a failed git merge-file run: a binary refusal reads as binary; a git that does not
// know --diff-algorithm (older than mergeFileMinGit) fails by name, never falling back to the myers replay that
// reports correct merges as dropped hunks; any other failure is wrapped with git's message.
func mergeFileFailure(runErr error, stderr []byte) (merged []byte, isBin bool, err error) {
	lower := bytes.ToLower(stderr)
	if bytes.Contains(lower, []byte("unknown option")) && bytes.Contains(lower, []byte("diff-algorithm")) {
		return nil, false, fmt.Errorf("merge-check needs git %s or later: git merge-file has no --diff-algorithm: %w: %s",
			mergeFileMinGit, runErr, string(stderr))
	}
	if bytes.Contains(lower, []byte("binary")) {
		return nil, true, nil
	}
	return nil, false, fmt.Errorf("git merge-file: %w: %s", runErr, string(stderr))
}

// readBlob reads raw object contents from git cat-file for the given blob SHA.
func readBlob(ctx context.Context, repoDir, sha string) ([]byte, error) {
	opCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()
	cmdBytes, err := util.RunGitProbe(opCtx, repoDir, maxBlobBytes, "cat-file", "blob", sha)
	if err != nil {
		return nil, fmt.Errorf("read blob %s: %w", shortSHA(sha), err)
	}
	return cmdBytes.Stdout, nil
}

// isBinaryBlob checks whether the initial byte slice contains a null byte.
func isBinaryBlob(b []byte) bool {
	limit := len(b)
	if limit > binaryProbeBytes {
		limit = binaryProbeBytes
	}
	return bytes.IndexByte(b[:limit], 0) != -1
}

// anyBinaryBlob reports whether any of the supplied byte slices is classified as binary.
func anyBinaryBlob(blobs ...[]byte) bool {
	for i := 0; i < len(blobs); i++ {
		if isBinaryBlob(blobs[i]) {
			return true
		}
	}
	return false
}

// treeBlobs returns a map of file path to blob SHA for the specified commit or tree and paths.
func treeBlobs(ctx context.Context, repoDir, commit string, paths []string) (map[string]string, error) {
	blobs := make(map[string]string)
	if len(paths) == 0 || commit == "" {
		return blobs, nil
	}
	chunks, err := chunkPaths(paths, maxLsTreeArgBytes)
	if err != nil {
		return nil, err
	}
	for c := 0; c < len(chunks) && c < maxDiffFiles; c++ {
		if err := readTreeBlobChunk(ctx, repoDir, commit, chunks[c], blobs); err != nil {
			return nil, err
		}
	}
	return blobs, nil
}

// chunkPaths splits a list of file paths into chunks bounded by byte size.
func chunkPaths(paths []string, budget int) ([][]string, error) {
	if budget <= 0 {
		budget = maxLsTreeArgBytes
	}
	if len(paths) > maxDiffFiles {
		return nil, fmt.Errorf("mergecheck: changed file count %d exceeds limit %d", len(paths), maxDiffFiles)
	}
	var chunks [][]string
	var cur []string
	size := 0
	for i := 0; i < len(paths) && i < maxDiffFiles; i++ {
		need := len(paths[i]) + 1
		if size+need > budget && len(cur) > 0 {
			chunks = append(chunks, cur)
			cur = nil
			size = 0
		}
		cur = append(cur, paths[i])
		size += need
	}
	if len(cur) > 0 {
		chunks = append(chunks, cur)
	}
	return chunks, nil
}

// readTreeBlobChunk populates the blobs map by running git ls-tree on a chunk of paths.
func readTreeBlobChunk(ctx context.Context, repoDir, commit string, chunk []string, blobs map[string]string) error {
	opCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()
	args := make([]string, 0, len(chunk)+7)
	args = append(args, "--literal-pathspecs", "ls-tree", "--full-tree", "-r", "-z", commit, "--")
	args = append(args, chunk...)
	cmdBytes, err := util.RunGitProbe(opCtx, repoDir, util.MaxCommandOutputBytes, args...)
	if err != nil {
		return err
	}
	entries, err := util.ParseGitTreeListing(cmdBytes.Stdout, false, maxDiffFiles)
	if err != nil {
		return fmt.Errorf("parse ls-tree for %s: %w", shortSHA(commit), err)
	}
	for i := 0; i < len(entries) && i < maxDiffFiles; i++ {
		if entries[i].Type == "blob" {
			blobs[entries[i].Path] = entries[i].Object
		}
	}
	return nil
}

// listMergeCommits retrieves merge commit hashes within commitRange bounded by maxMerges.
func listMergeCommits(ctx context.Context, repoDir, commitRange string, maxMerges int) ([]string, error) {
	opCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()
	out, err := util.RunGit(opCtx, repoDir, "rev-list", "--merges", "--max-count="+strconv.Itoa(maxMerges+1), commitRange)
	if err != nil {
		return nil, fmt.Errorf("mergecheck: read merge commits in %q: %w", commitRange, err)
	}
	lines := strings.Fields(out)
	if len(lines) > maxMerges {
		return nil, fmt.Errorf("mergecheck: commit range %s exceeds %d merge commits", commitRange, maxMerges)
	}
	return lines, nil
}

// commitParents returns the parent commit hashes of the specified commit.
func commitParents(ctx context.Context, repoDir, sha string) ([]string, error) {
	opCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()
	out, err := util.RunGit(opCtx, repoDir, "rev-list", "--parents", "-n", "1", sha)
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(out)
	if len(fields) <= 1 {
		return nil, nil
	}
	return fields[1:], nil
}

// mergeBase returns the best common ancestor commit between p1 and p2.
func mergeBase(ctx context.Context, repoDir, p1, p2 string) (string, error) {
	opCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()
	out, status, err := util.RunGitProbeStatus(opCtx, repoDir, maxMergeBaseBytes, "merge-base", p1, p2)
	if err != nil {
		return "", err
	}
	if status == 1 {
		return "", nil
	}
	return strings.TrimSpace(string(out.Stdout)), nil
}

// diffChanges runs rename-aware root-relative git diff --name-status between base and target.
func diffChanges(ctx context.Context, repoDir, base, target string) (diffSet, error) {
	opCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()
	cmdBytes, err := util.RunGitProbe(opCtx, repoDir, util.MaxCommandOutputBytes,
		"diff", "--name-status", "--find-renames", "--no-relative", "-z", base, target)
	if err != nil {
		return diffSet{}, err
	}
	return parseNameStatus(cmdBytes.Stdout, maxDiffFiles)
}

// parseNameStatus parses NUL-delimited git diff --name-status -z output up to maxItems.
func parseNameStatus(raw []byte, maxItems int) (diffSet, error) {
	tokens, err := splitNameStatusTokens(raw, maxItems)
	if err != nil || len(tokens) == 0 {
		return diffSet{}, err
	}
	ds := diffSet{
		entries: make([]diffEntry, 0, min(len(tokens)/2, maxItems)),
		byKey:   make(map[string]diffEntry),
		byDest:  make(map[string]string),
	}
	maxTokens := 3*maxItems + 3
	for i := 0; i < len(tokens) && i < maxTokens; {
		entry, next, err := consumeNameStatusEntry(tokens, i)
		if err != nil {
			return diffSet{}, err
		}
		if len(ds.entries) >= maxItems {
			return diffSet{}, fmt.Errorf("mergecheck: diff exceeds %d changed files", maxItems)
		}
		ds.entries = append(ds.entries, entry)
		ds.byKey[entry.key] = entry
		if entry.renamed {
			ds.byDest[entry.newPath] = entry.key
		}
		i = next
	}
	return ds, nil
}

// splitNameStatusTokens splits NUL-delimited diff output into bounded non-empty fields.
func splitNameStatusTokens(raw []byte, maxItems int) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if raw[len(raw)-1] != 0 {
		return nil, errors.New("mergecheck: malformed diff --name-status output (missing trailing NUL)")
	}
	trimmed := raw[:len(raw)-1]
	maxTokens := 3*maxItems + 3
	if bytes.Count(trimmed, []byte{0})+1 > maxTokens {
		return nil, fmt.Errorf("mergecheck: diff exceeds %d changed files", maxItems)
	}
	parts := bytes.Split(trimmed, []byte{0})
	tokens := make([]string, 0, len(parts))
	for i := 0; i < len(parts) && i < maxTokens; i++ {
		s := string(parts[i])
		if s == "" {
			return nil, errors.New("mergecheck: empty token in diff --name-status output")
		}
		tokens = append(tokens, s)
	}
	return tokens, nil
}

// consumeNameStatusEntry parses one status record starting at index i in tokens.
func consumeNameStatusEntry(tokens []string, i int) (diffEntry, int, error) {
	status := tokens[i]
	if strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C") {
		if i+2 >= len(tokens) {
			return diffEntry{}, 0, fmt.Errorf("mergecheck: truncated rename entry %q in diff output", sanitizeTerminalPath(status))
		}
		return diffEntry{
			key:     tokens[i+1],
			newPath: tokens[i+2],
			renamed: strings.HasPrefix(status, "R"),
		}, i + 3, nil
	}
	if i+1 >= len(tokens) {
		return diffEntry{}, 0, fmt.Errorf("mergecheck: truncated status entry %q in diff output", sanitizeTerminalPath(status))
	}
	return diffEntry{
		key:     tokens[i+1],
		newPath: tokens[i+1],
		renamed: false,
	}, i + 2, nil
}
