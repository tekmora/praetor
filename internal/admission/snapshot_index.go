// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

// invalidCheckout marks a preparation failure that comes from what the checkout holds, not from this host:
// no snapshot can be made of it now.
type invalidCheckout struct{ error }

// Unwrap returns the failure itself.
func (invalid invalidCheckout) Unwrap() error { return invalid.error }

// snapshotTree gives write-tree a disposable index so its cache update never locks the checkout.
func snapshotTree(ctx context.Context) (tree string, resultErr error) {
	ctx, cancel := context.WithTimeout(ctx, util.GitTreeProbeTimeout)
	defer cancel()
	live, err := gitPath(ctx, "index")
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("", "praetor-admit-index-*")
	if err != nil {
		return "", err
	}
	defer func() { resultErr = errors.Join(resultErr, os.RemoveAll(dir)) }()
	private := filepath.Join(dir, "index")
	before, err := copySnapshotIndex(ctx, live, private)
	if err != nil {
		return "", err
	}
	if !sameSnapshotIndex(live, before) {
		return "", invalidCheckout{errors.New("index changed while copying the snapshot")}
	}
	tree, err = writePrivateTree(ctx, dir, private)
	if err != nil {
		return "", err
	}
	if !sameSnapshotIndex(live, before) {
		return "", invalidCheckout{errors.New("index changed while preparing the snapshot")}
	}
	return tree, nil
}

// gitPath names a file of the Git folder of the checkout, such as its index.
func gitPath(ctx context.Context, name string) (string, error) {
	path, err := util.RunGitProbe(ctx, "", 8192, "rev-parse", "--git-path", name)
	if err != nil {
		return "", util.CommandDiagnostic(err, path.Stderr)
	}
	return strings.TrimSuffix(string(path.Stdout), "\n"), nil
}

// indexStamp names the index and records which file it is now, for sameSnapshotIndex. An absent index has
// no record.
func indexStamp(ctx context.Context) (string, os.FileInfo, error) {
	live, err := gitPath(ctx, "index")
	if err != nil {
		return "", nil, err
	}
	info, err := os.Lstat(live)
	if errors.Is(err, os.ErrNotExist) {
		return live, nil, nil
	}
	return live, info, err
}

// writePrivateTree runs write-tree on the private index with dir as its work tree. Git compares the content of entries
// as young as the index while it writes one, and that comparison runs a selected clean filter; dir holds no file to compare.
func writePrivateTree(ctx context.Context, dir, private string) (string, error) {
	gitDir, err := util.RunGitProbe(ctx, "", 8192, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return "", util.CommandDiagnostic(err, gitDir.Stderr)
	}
	ctx, err = util.WithGitProbeEnvironment(ctx)
	if err != nil {
		return "", err
	}
	for _, entry := range [][2]string{{"GIT_DIR", strings.TrimSuffix(string(gitDir.Stdout), "\n")}, {"GIT_WORK_TREE", dir}, {"GIT_INDEX_FILE", private}} {
		if ctx, err = util.WithCommandEnvironmentEntry(ctx, entry[0], entry[1]); err != nil {
			return "", err
		}
	}
	tree, err := util.RunGit(ctx, dir, util.GitProbeArgs("-c", "core.splitIndex=false", "write-tree")...)
	if err != nil {
		return "", unmergedIndex(ctx, dir, err)
	}
	return tree, nil
}

// unmergedIndex marks a failed write-tree of an index that holds unmerged entries.
func unmergedIndex(ctx context.Context, dir string, cause error) error {
	entries, err := util.RunGit(ctx, dir, util.GitProbeArgs("ls-files", "--unmerged")...)
	if err == nil && entries != "" {
		return invalidCheckout{cause}
	}
	return cause
}

// copySnapshotIndex leaves an absent index absent so write-tree produces Git's empty tree.
func copySnapshotIndex(ctx context.Context, live, private string) (os.FileInfo, error) {
	info, err := os.Lstat(live)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, invalidCheckout{errors.New("git index must be a regular file")}
	}
	if info.Size() > util.MaxCommandOutputBytes {
		return nil, invalidCheckout{fmt.Errorf("git index exceeds %d bytes", util.MaxCommandOutputBytes)}
	}
	if err := refuseSplitIndex(ctx); err != nil {
		return nil, err
	}
	data, err := util.ReadFileLimited(live, util.MaxCommandOutputBytes)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return info, util.WriteFileSecure(private, data, util.SecureFilePerm)
}

// refuseSplitIndex refuses an index whose entries lie in a second file, which the private copy would miss.
// A selected Git filter is no reason to refuse: writePrivateTree gives Git no working file to run one on.
func refuseSplitIndex(ctx context.Context) error {
	shared, err := util.RunGitProbe(ctx, "", 8192, "rev-parse", "--shared-index-path")
	if err != nil {
		return util.CommandDiagnostic(err, shared.Stderr)
	}
	if len(shared.Stdout) != 0 {
		return invalidCheckout{errors.New("cannot snapshot a split index")}
	}
	return nil
}

// sameSnapshotIndex detects atomic Git replacements, including creation or removal during the copy.
func sameSnapshotIndex(path string, before os.FileInfo) bool {
	after, err := os.Lstat(path)
	if before == nil {
		return errors.Is(err, os.ErrNotExist)
	}
	return err == nil && os.SameFile(before, after) && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}
