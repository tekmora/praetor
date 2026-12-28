// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package nodemanifest

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cordanaLLM/praetor/internal/util"
)

// pnpmWorkspaceFile marks the root of a pnpm workspace, the directory its one lockfile is in.
const pnpmWorkspaceFile = "pnpm-workspace.yaml"

// maxWorkspaceDepth bounds the directories workspaceRoot climbs (HISS-02).
const maxWorkspaceDepth = 32

// ReadPnpmLock reads the pnpm-lock.yaml that applies to the package in packageDir: the one
// beside its package.json, or the one of the workspace the package is a member of. exists is
// false only when there is no such file. A lock that is there and cannot be read is an error: a
// link that leaves its directory or leads nowhere, a file that is not regular, a file over
// MaxPnpmLockBytes.
func ReadPnpmLock(packageDir string) (lock []byte, exists bool, err error) {
	dir := packageDir
	present, err := entryExists(filepath.Join(dir, PnpmLockFile))
	if err != nil {
		return nil, false, err
	}
	if !present {
		if dir, err = workspaceRoot(packageDir); err != nil || dir == "" {
			return nil, false, err
		}
		if present, err = entryExists(filepath.Join(dir, PnpmLockFile)); err != nil || !present {
			return nil, false, err
		}
	}
	if lock, err = util.ReadConfinedLimited(dir, PnpmLockFile, MaxPnpmLockBytes); err != nil {
		return nil, false, fmt.Errorf("read %s of %q: %w", PnpmLockFile, packageDir, err)
	}
	return lock, true, nil
}

// workspaceRoot returns the nearest directory from packageDir upward that holds
// pnpm-workspace.yaml, which is how pnpm finds the workspace of a member. The climb ends at the
// root of the Git repository, and outside one there is no answer (""): a file above the
// repository is not the repository's.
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
	return "", nil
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
