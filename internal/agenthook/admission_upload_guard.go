// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/util"
)

// matchPushGuard checks the committed guard path and exact bytes from the bounded script snapshot.
func matchPushGuard(ctx context.Context, dir, path string, body []byte) (bool, error) {
	if dir == "" {
		return false, nil
	}
	root, err := repositoryRoot(ctx, dir)
	if err != nil || root == "" {
		return false, err
	}
	manifest, err := committedPushGuardManifest(ctx, root)
	if err != nil || manifest == nil || manifest.Adoption == nil || manifest.Adoption.PushGuard == nil {
		return false, err
	}
	guard := manifest.Adoption.PushGuard
	if filepath.Clean(joinRepoDir(root, guard.Path)) != path {
		return false, nil
	}
	digest := sha256.Sum256(body)
	if !strings.EqualFold(guard.SHA256, hex.EncodeToString(digest[:])) {
		return false, fmt.Errorf("declared push guard %q: SHA-256 mismatch", path)
	}
	return true, nil
}

// committedPushGuardManifest reads the origin-tracking default branch without consulting the index or worktree.
func committedPushGuardManifest(ctx context.Context, root string) (*config.Manifest, error) {
	branch, recorded, err := util.ReadOriginHeadBranch(ctx, root)
	if err != nil {
		return nil, err
	}
	if !recorded {
		branch, err = declaredPushGuardBase(ctx, root)
		if err != nil {
			return nil, err
		}
	}
	if !config.ValidBranchName(branch) {
		return nil, fmt.Errorf("invalid push guard base branch %q", branch)
	}
	manifest, err := pushGuardManifestAt(ctx, root, "refs/remotes/origin/"+branch)
	if !recorded && manifest != nil && branch != forge.FallbackDefaultBranch && manifest.Repository.DefaultBranch != branch {
		return nil, fmt.Errorf("push guard base %q does not declare itself as the default branch", branch)
	}
	return manifest, err
}

// declaredPushGuardBase uses only the branch name from the current commit when origin/HEAD is absent.
func declaredPushGuardBase(ctx context.Context, root string) (string, error) {
	manifest, err := pushGuardManifestAt(ctx, root, "HEAD")
	if manifest != nil && manifest.Repository.DefaultBranch != "" {
		return manifest.Repository.DefaultBranch, err
	}
	return forge.FallbackDefaultBranch, err
}

// pushGuardManifestAt reads a regular manifest blob from one locally available commit.
func pushGuardManifestAt(ctx context.Context, root, ref string) (*config.Manifest, error) {
	commit, status, err := util.RunGitProbeStatus(ctx, root, 128, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err != nil || status == 1 {
		return nil, err
	}
	tree, err := util.RunGitProbe(ctx, root, 512, "ls-tree", "-z", strings.TrimSpace(string(commit.Stdout)), "--", config.ManifestFileName)
	if err != nil {
		return nil, fmt.Errorf("list push guard declaration at %s: %w", ref, err)
	}
	entries, err := util.ParseGitTreeListing(tree.Stdout, false, 1)
	if err != nil || len(entries) == 0 {
		return nil, err
	}
	if !entries[0].RegularBlob() {
		return nil, fmt.Errorf("push guard declaration at %s is not a regular file", ref)
	}
	data, err := util.RunGitProbe(ctx, root, MaxInputBytes, "cat-file", "blob", entries[0].Object)
	if err != nil {
		return nil, fmt.Errorf("read push guard declaration at %s: %w", ref, err)
	}
	manifest, err := config.DecodeManifest(data.Stdout)
	if err != nil {
		return nil, fmt.Errorf("decode push guard declaration at %s: %w", ref, err)
	}
	return manifest, nil
}
