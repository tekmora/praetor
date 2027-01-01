// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mutantrun

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	maxTreeEntries   = 16384
	maxCopyFileBytes = 64 << 20
	maxCopyBytes     = 512 << 20
)

// copyBudget is what the copy of one case may still write, and the paths it has written: one path may be named and lie below another one.
type copyBudget struct {
	remaining int64
	done      map[string]bool
}

// first reports whether rel was not copied before, and notes it.
func (b *copyBudget) first(rel string) bool {
	if b.done[rel] {
		return false
	}
	if b.done == nil {
		b.done = make(map[string]bool)
	}
	b.done[rel] = true
	return true
}

// consume takes size bytes from the remaining copy budget and refuses a size beyond what is left, which leaves the budget as it is.
func (b *copyBudget) consume(size int) error {
	if int64(size) > b.remaining {
		return fmt.Errorf("copy exceeds %d MiB total byte cap", maxCopyBytes>>20)
	}
	b.remaining -= int64(size)
	return nil
}

type treeEntry struct {
	rel string
}

// ValidateRepoPaths verifies that repoDir exists and every spec path and nested symlink stays confined inside it.
func ValidateRepoPaths(ctx context.Context, repoDir string, spec Spec) (string, error) {
	if ctx == nil {
		return "", errors.New("repository validation requires a context")
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("repository validation context: %w", err)
	}
	absRepo, err := resolveRepositoryDir(repoDir)
	if err != nil {
		return "", err
	}
	copyLimit := min(len(spec.Copy), MaxCopyPaths)
	for i := 0; i < copyLimit; i++ {
		if err := verifyRepoSubtree(ctx, absRepo, spec.Copy[i]); err != nil {
			return "", fmt.Errorf("copy path %q: %w", spec.Copy[i], err)
		}
	}
	caseLimit := min(len(spec.Cases), MaxCases)
	for i := 0; i < caseLimit; i++ {
		if err := verifyCaseTargetFile(absRepo, spec.Cases[i]); err != nil {
			return "", err
		}
	}
	return absRepo, nil
}

// resolveRepositoryDir returns the absolute form of repoDir and refuses an empty value, a missing path and anything but a directory.
func resolveRepositoryDir(repoDir string) (string, error) {
	if strings.TrimSpace(repoDir) == "" {
		return "", errors.New("repository directory must not be empty")
	}
	absRepo, err := filepath.Abs(filepath.Clean(repoDir))
	if err != nil {
		return "", fmt.Errorf("resolve repository directory %q: %w", repoDir, err)
	}
	info, err := os.Stat(absRepo)
	if err != nil {
		return "", fmt.Errorf("inspect repository directory %q: %w", repoDir, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("repository path %q is not a directory", repoDir)
	}
	return absRepo, nil
}

// verifyCaseTargetFile refuses a mutant case whose file leaves the repository, is missing, is a symlink or is no regular file.
func verifyCaseTargetFile(absRepo string, c Case) error {
	rel, err := cleanRelativePath(c.File, false)
	if err != nil {
		return fmt.Errorf("mutant case %q file: %w", c.Name, err)
	}
	confined, err := util.ConfinePath(absRepo, filepath.FromSlash(rel))
	if err != nil {
		return fmt.Errorf("mutant case %q file %q: %w", c.Name, c.File, err)
	}
	info, err := os.Lstat(confined)
	if err != nil {
		return fmt.Errorf("mutant case %q file %q: %w", c.Name, c.File, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("mutant case %q file %q must be a regular file (not symlink or directory)", c.Name, c.File)
	}
	return nil
}

// verifyRepoSubtree walks one copy path and refuses special files, symlinks that leave the repository, more than maxTreeEntries entries and
// a cancelled context.
func verifyRepoSubtree(ctx context.Context, absRepo, rawRel string) error {
	norm, err := cleanRelativePath(rawRel, true)
	if err != nil {
		return err
	}
	stack := []treeEntry{{rel: norm}}
	visited := 0
	for len(stack) > 0 && visited < maxTreeEntries {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("walk %q: %w", rawRel, err)
		}
		visited++
		item := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		children, err := inspectRepoEntry(absRepo, item.rel)
		if err != nil {
			return err
		}
		if len(stack)+len(children) > maxTreeEntries {
			return fmt.Errorf("copy tree %q exceeds %d entries", rawRel, maxTreeEntries)
		}
		stack = append(stack, children...)
	}
	if len(stack) > 0 {
		return fmt.Errorf("copy tree %q exceeds %d entries", rawRel, maxTreeEntries)
	}
	return nil
}

// inspectRepoEntry checks one path of the walk and returns the children of a directory. It refuses a path or symlink that leaves the
// repository and any special file.
func inspectRepoEntry(absRepo, rel string) ([]treeEntry, error) {
	confined, err := util.ConfinePath(absRepo, filepath.FromSlash(rel))
	if err != nil {
		return nil, fmt.Errorf("confine %q: %w", rel, err)
	}
	info, err := os.Lstat(confined)
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", rel, err)
	}
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		return nil, checkConfinedSymlink(absRepo, confined, rel)
	case info.IsDir():
		return listDirectoryChildren(confined, rel)
	case info.Mode().IsRegular():
		return nil, nil
	default:
		return nil, fmt.Errorf("%q is not a regular file, directory or confined symlink", rel)
	}
}

// checkConfinedSymlink refuses a symlink whose target is absolute or names a volume, or leaves the repository.
func checkConfinedSymlink(absRepo, confined, rel string) error {
	target, err := os.Readlink(confined)
	if err != nil {
		return fmt.Errorf("readlink %q: %w", rel, err)
	}
	if isRootedOrVolumePath(target) {
		return fmt.Errorf("symlink %q points to absolute target %q (escapes scratch workspace)", rel, target)
	}
	joined := filepath.Clean(filepath.Join(filepath.Dir(filepath.FromSlash(rel)), target))
	if _, err := util.ConfinePath(absRepo, joined); err != nil {
		return fmt.Errorf("symlink %q target %q escapes repository: %w", rel, target, err)
	}
	return nil
}

// listDirectoryChildren lists a directory as repository-relative paths, leaves out the names of scratch folders and refuses more than
// maxTreeEntries entries.
func listDirectoryChildren(confinedDir, rel string) ([]treeEntry, error) {
	entries, err := os.ReadDir(confinedDir)
	if err != nil {
		return nil, fmt.Errorf("readdir %q: %w", rel, err)
	}
	if len(entries) > maxTreeEntries {
		return nil, fmt.Errorf("directory %q exceeds %d entries", rel, maxTreeEntries)
	}
	children := make([]treeEntry, 0, len(entries))
	limit := min(len(entries), maxTreeEntries)
	for i := 0; i < limit; i++ {
		name := entries[i].Name()
		if util.IsScratchDir(name) {
			continue
		}
		childRel := name
		if rel != "." {
			childRel = rel + "/" + name
		}
		children = append(children, treeEntry{rel: childRel})
	}
	return children, nil
}

// copyPathsToScratch copies each spec path into scratchDir under one shared budget of maxCopyBytes and stops at the first error.
func copyPathsToScratch(ctx context.Context, absRepo, scratchDir string, copyPaths []string) error {
	budget := &copyBudget{remaining: maxCopyBytes}
	limit := min(len(copyPaths), MaxCopyPaths)
	for i := 0; i < limit; i++ {
		if err := copyOneTree(ctx, absRepo, scratchDir, copyPaths[i], budget); err != nil {
			return err
		}
	}
	return nil
}

// copyOneTree copies one path with all below it and refuses more than maxTreeEntries entries or a cancelled context.
func copyOneTree(ctx context.Context, absRepo, scratchDir, rawRel string, budget *copyBudget) error {
	norm, err := cleanRelativePath(rawRel, true)
	if err != nil {
		return err
	}
	stack := []treeEntry{{rel: norm}}
	copied := 0
	for len(stack) > 0 && copied < maxTreeEntries {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("copy %q: %w", rawRel, err)
		}
		copied++
		item := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		children, err := copyOneEntry(absRepo, scratchDir, item.rel, budget)
		if err != nil {
			return err
		}
		if len(stack)+len(children) > maxTreeEntries {
			return fmt.Errorf("copy tree %q exceeds %d entries", rawRel, maxTreeEntries)
		}
		stack = append(stack, children...)
	}
	if len(stack) > 0 {
		return fmt.Errorf("copy tree %q exceeds %d entries", rawRel, maxTreeEntries)
	}
	return nil
}

// copyOneEntry copies one file or symlink, or creates one directory and returns its children for the walk. What was copied before, with all
// below it, is left as it is.
func copyOneEntry(absRepo, scratchDir, rel string, budget *copyBudget) ([]treeEntry, error) {
	if !budget.first(rel) {
		return nil, nil
	}
	srcPath, err := util.ConfinePath(absRepo, filepath.FromSlash(rel))
	if err != nil {
		return nil, fmt.Errorf("confine source %q: %w", rel, err)
	}
	info, err := os.Lstat(srcPath)
	if err != nil {
		return nil, fmt.Errorf("stat source %q: %w", rel, err)
	}
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		return nil, copyConfinedSymlink(absRepo, scratchDir, srcPath, rel)
	case info.IsDir():
		if rel != "." {
			if err := util.MkdirConfined(scratchDir, filepath.FromSlash(rel), 0); err != nil {
				return nil, fmt.Errorf("mkdir scratch %q: %w", rel, err)
			}
		}
		return listDirectoryChildren(srcPath, rel)
	default:
		return nil, copyRegularFile(absRepo, scratchDir, rel, info.Mode(), budget)
	}
}

// copyRegularFile reads a file of at most maxCopyFileBytes from the repository, charges it to the budget and writes it with its permissions
// into scratchDir.
func copyRegularFile(absRepo, scratchDir, rel string, srcMode os.FileMode, budget *copyBudget) error {
	nativeRel := filepath.FromSlash(rel)
	data, err := util.ReadConfinedLimited(absRepo, nativeRel, maxCopyFileBytes)
	if err != nil {
		return fmt.Errorf("read %q: %w", rel, err)
	}
	if err := budget.consume(len(data)); err != nil {
		return fmt.Errorf("read %q: %w", rel, err)
	}
	parent := filepath.Dir(nativeRel)
	if parent != "." {
		if err := util.MkdirConfined(scratchDir, parent, 0); err != nil {
			return fmt.Errorf("mkdir parent for %q: %w", rel, err)
		}
	}
	if err := writeCopy(scratchDir, nativeRel, data, srcMode); err != nil {
		return fmt.Errorf("write scratch %q: %w", rel, err)
	}
	return nil
}

// writeCopy writes one file of the copy with the permissions of its source, which a test may look at. Its owner may always write.
func writeCopy(scratchDir, nativeRel string, data []byte, srcMode os.FileMode) error {
	if err := util.WriteFileConfined(scratchDir, nativeRel, data, util.SecureFilePerm); err != nil {
		return err
	}
	path, err := util.ConfinePath(scratchDir, nativeRel)
	if err != nil {
		return err
	}
	return os.Chmod(path, srcMode.Perm()|util.SecureFilePerm)
}

// copyConfinedSymlink recreates a symlink in scratchDir with the same target and refuses one that leaves the repository or the scratch
// folder.
func copyConfinedSymlink(absRepo, scratchDir, srcPath, rel string) error {
	if err := checkConfinedSymlink(absRepo, srcPath, rel); err != nil {
		return err
	}
	target, err := os.Readlink(srcPath)
	if err != nil {
		return fmt.Errorf("readlink %q: %w", rel, err)
	}
	nativeRel := filepath.FromSlash(rel)
	parent := filepath.Dir(nativeRel)
	if parent != "." {
		if err := util.MkdirConfined(scratchDir, parent, 0); err != nil {
			return fmt.Errorf("mkdir parent for symlink %q: %w", rel, err)
		}
	}
	dstPath, err := util.ConfinePath(scratchDir, nativeRel)
	if err != nil {
		return fmt.Errorf("confine symlink destination %q: %w", rel, err)
	}
	joinedTarget := filepath.Clean(filepath.Join(filepath.Dir(dstPath), target))
	if !util.WithinRoot(scratchDir, joinedTarget) {
		return fmt.Errorf("symlink %q target %q escapes scratch root", rel, target)
	}
	if err := os.Symlink(target, dstPath); err != nil {
		return fmt.Errorf("create scratch symlink %q: %w", rel, err)
	}
	return nil
}
