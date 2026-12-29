// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package nodemanifest

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"go.yaml.in/yaml/v3"

	"github.com/cordanaLLM/praetor/internal/util"
)

// pnpmWorkspaceFile marks the root of a pnpm workspace, the directory its one lockfile is in.
const pnpmWorkspaceFile = "pnpm-workspace.yaml"

// maxWorkspaceDepth bounds the directories workspaceRoot climbs (HISS-02).
const maxWorkspaceDepth = 32

// ReadPnpmLock reads the pnpm-lock.yaml that applies to the package in packageDir: the one of
// the workspace around it, or the one beside its package.json when no workspace is around it or
// the workspace gives every member its own lock. pnpm reads no other lock, so a leftover one
// beside a member is not read. exists is false only when the lock that applies is not there. A
// lock that is there and cannot be read is an error: a link that leaves its directory or leads
// nowhere, a file that is not regular, a file over MaxPnpmLockBytes.
func ReadPnpmLock(packageDir string) (lock []byte, exists bool, err error) {
	dir, err := lockDirectory(packageDir)
	if err != nil {
		return nil, false, err
	}
	if present, err := entryExists(filepath.Join(dir, PnpmLockFile)); err != nil || !present {
		return nil, false, err
	}
	if lock, err = util.ReadConfinedLimited(dir, PnpmLockFile, MaxPnpmLockBytes); err != nil {
		return nil, false, fmt.Errorf("read %s of %q: %w", PnpmLockFile, packageDir, err)
	}
	return lock, true, nil
}

// lockDirectory returns the directory pnpm keeps the lock of the package in packageDir in.
func lockDirectory(packageDir string) (string, error) {
	root, err := workspaceRoot(packageDir)
	if err != nil {
		return "", err
	}
	if root == "" {
		return packageDir, nil
	}
	shared, err := sharesOneLock(root)
	if err != nil {
		return "", err
	}
	if !shared {
		return packageDir, nil
	}
	return root, nil
}

// sharesOneLock reports whether the members of the workspace in root share the lock in root,
// which they do unless sharedWorkspaceLockfile in pnpm-workspace.yaml is false
// (https://pnpm.io/settings#sharedworkspacelockfile). pnpm 11 and newer read the setting from
// no .npmrc.
func sharesOneLock(root string) (bool, error) {
	data, err := util.ReadConfinedLimited(root, pnpmWorkspaceFile, MaxManifestBytes)
	if err != nil {
		return false, fmt.Errorf("read %s of %q: %w", pnpmWorkspaceFile, root, err)
	}
	var settings struct {
		SharedWorkspaceLockfile *bool `yaml:"sharedWorkspaceLockfile"`
	}
	if err := yaml.Unmarshal(data, &settings); err != nil {
		return false, fmt.Errorf("parse %s of %q: %w", pnpmWorkspaceFile, root, err)
	}
	return settings.SharedWorkspaceLockfile == nil || *settings.SharedWorkspaceLockfile, nil
}

// workspaceRoot returns the nearest directory from packageDir upward that holds
// pnpm-workspace.yaml, which is how pnpm finds the workspace of a member, or "" when there is
// none. The climb ends at the root of the Git repository: a file above the repository is not the
// repository's. A tree without .git, such as a source archive, has no such end.
func workspaceRoot(packageDir string) (string, error) {
	dir, err := filepath.Abs(packageDir)
	if err != nil {
		return "", fmt.Errorf("resolve %q: %w", packageDir, err)
	}
	found := ""
	for range maxWorkspaceDepth {
		isRoot, err := entryExists(filepath.Join(dir, pnpmWorkspaceFile))
		if err != nil {
			return "", err
		}
		if isRoot && found == "" {
			found = dir
		}
		isRepository, err := entryExists(filepath.Join(dir, ".git"))
		if err != nil {
			return "", err
		}
		if isRepository {
			return found, nil
		}
		dir = filepath.Dir(dir)
	}
	return found, nil
}

// entryExists reports whether path names a directory entry. It does not follow a link, so a
// link that leads nowhere is present and its reader reports it.
func entryExists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect %q: %w", path, err)
	}
	return true, nil
}
