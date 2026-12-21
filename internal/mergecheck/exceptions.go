// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mergecheck

import (
	"context"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

// maxManifestLsTreeEntries bounds git ls-tree records read when probing .standards.yaml (HISS-02).
const maxManifestLsTreeEntries = 4

// maxModifyDeleteFindings bounds per-file deletion findings filtered for exceptions (HISS-02).
const maxModifyDeleteFindings = 4

// mergeExceptionScope lazily loads declared merge-check exceptions from one merge result tree.
type mergeExceptionScope struct {
	repoDir   string
	targetSHA string
	today     time.Time
	loaded    bool
	entries   []config.Exception
}

// newMergeExceptionScope creates a lazy exception reader bound to targetSHA's tree.
func newMergeExceptionScope(repoDir, targetSHA string) *mergeExceptionScope {
	return &mergeExceptionScope{
		repoDir:   repoDir,
		targetSHA: targetSHA,
		today:     time.Now(),
	}
}

// exceptions loads and caches valid merge-check exceptions from s.targetSHA's .standards.yaml.
func (s *mergeExceptionScope) exceptions(ctx context.Context) ([]config.Exception, error) {
	if s == nil {
		return nil, nil
	}
	if s.loaded {
		return s.entries, nil
	}
	entries, err := loadTreeMergeCheckExceptions(ctx, s.repoDir, s.targetSHA)
	if err != nil {
		return nil, err
	}
	s.loaded = true
	s.entries = entries
	return s.entries, nil
}

// isRegularTreeBlob reports whether e is a regular-file blob entry in a git tree listing.
func isRegularTreeBlob(e util.GitTreeEntry) bool {
	return e.Type == "blob" && (e.Mode == "100644" || e.Mode == "100755")
}

// findRegularManifestObject selects .standards.yaml from entries when it is a regular blob within MaxSourceBytes.
func findRegularManifestObject(entries []util.GitTreeEntry) (string, bool) {
	for i := 0; i < len(entries) && i < maxManifestLsTreeEntries; i++ {
		e := entries[i]
		if e.Path != config.ManifestFileName {
			continue
		}
		if !isRegularTreeBlob(e) || e.Size < 0 || e.Size > contextopt.MaxSourceBytes {
			return "", false
		}
		return e.Object, true
	}
	return "", false
}

// lookupManifestTreeBlob resolves the regular-file blob OID of .standards.yaml in targetSHA within MaxSourceBytes.
func lookupManifestTreeBlob(ctx context.Context, repoDir, targetSHA string) (string, bool, error) {
	if targetSHA == "" {
		return "", false, nil
	}
	opCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()
	cmdBytes, err := util.RunGitProbe(opCtx, repoDir, maxLsTreeArgBytes,
		"--literal-pathspecs", "ls-tree", "--full-tree", "-l", "-z", targetSHA, "--", config.ManifestFileName)
	if err != nil {
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		return "", false, nil
	}
	entries, err := util.ParseGitTreeListing(cmdBytes.Stdout, true, maxManifestLsTreeEntries)
	if err != nil {
		return "", false, nil
	}
	obj, ok := findRegularManifestObject(entries)
	return obj, ok, nil
}

// loadTreeMergeCheckExceptions reads and validates .standards.yaml from targetSHA, returning nil on missing or invalid manifests.
func loadTreeMergeCheckExceptions(ctx context.Context, repoDir, targetSHA string) ([]config.Exception, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	blobSHA, ok, err := lookupManifestTreeBlob(ctx, repoDir, targetSHA)
	if err != nil || !ok {
		return nil, err
	}
	opCtx, cancel := context.WithTimeout(ctx, gitOpTimeout)
	defer cancel()
	cmdBytes, err := util.RunGitProbe(opCtx, repoDir, contextopt.MaxSourceBytes, "cat-file", "blob", blobSHA)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, nil
	}
	manifest, err := config.ParseManifest(config.ManifestFileName, cmdBytes.Stdout)
	if err != nil {
		return nil, nil
	}
	return config.ExceptionsFor(manifest.Exceptions, config.ExceptionRuleMergeCheck), nil
}

// isModifyDeleteConflict reports whether tf is a merge-base file modified by one parent and deleted by the other.
func isModifyDeleteConflict(tf trackedFile, blobs *commitBlobs) bool {
	if _, okBase := lookupTreeBlob(blobs.base, tf.basePath); !okBase {
		return false
	}
	_, okP1 := lookupTreeBlob(blobs.p1, tf.p1Path)
	_, okP2 := lookupTreeBlob(blobs.p2, tf.p2Path)
	if okP1 == okP2 {
		return false
	}
	if okP1 {
		return tf.inP1
	}
	return tf.inP2
}

// applyModifyDeleteExceptions filters modify/delete findings against declared merge-check exceptions in blobs.exceptions.
func applyModifyDeleteExceptions(ctx context.Context, tf trackedFile, blobs *commitBlobs, deleted []Finding) ([]Finding, error) {
	if len(deleted) == 0 || !isModifyDeleteConflict(tf, blobs) {
		return deleted, nil
	}
	entries, err := blobs.exceptions.exceptions(ctx)
	if err != nil || len(entries) == 0 {
		return deleted, err
	}
	today := blobs.exceptions.today
	kept := make([]Finding, 0, len(deleted))
	for i := 0; i < len(deleted) && i < maxModifyDeleteFindings; i++ {
		f := deleted[i]
		live, expired := config.ExceptionFor(entries, f.FilePath, today, nil)
		if live != nil {
			continue
		}
		if expired != nil {
			f.Expired = expired.Expires
		}
		kept = append(kept, f)
	}
	return kept, nil
}
