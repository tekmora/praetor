// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package nodemanifest

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// writeLockFixture writes content to rel below root, creating its directory.
func writeLockFixture(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Positive and negative: which lockfile applies to the package in apps/web of a repository.
func TestReadPnpmLockFindsTheLockOfThePackage(t *testing.T) {
	const own, shared, git = "repo/apps/web/pnpm-lock.yaml", "repo/pnpm-lock.yaml", "repo/.git/HEAD"
	const workspace = "repo/pnpm-workspace.yaml"
	// Text after "#" is the content of the file, by default its path as a comment.
	const separate, stated = workspace + "#sharedWorkspaceLockfile: false", workspace + "#sharedWorkspaceLockfile: true"
	for name, tc := range map[string]struct {
		files []string
		want  string
	}{
		"own lock":                          {[]string{own, git}, own},
		"own lock outside of a repository":  {[]string{own}, own},
		"leftover lock without .git":        {[]string{own, shared, workspace}, shared},
		"leftover lock of a member":         {[]string{own, shared, workspace, git}, shared},
		"leftover lock, none shared":        {[]string{own, workspace, git}, ""},
		"one lock each":                     {[]string{own, shared, separate, git}, own},
		"one lock each, none of its own":    {[]string{shared, separate, git}, ""},
		"shared lock stated":                {[]string{own, shared, stated, git}, shared},
		"workspace lock":                    {[]string{shared, workspace, git}, shared},
		"nearest workspace":                 {[]string{"repo/apps/pnpm-lock.yaml", "repo/apps/pnpm-workspace.yaml", shared, workspace, git}, "repo/apps/pnpm-lock.yaml"},
		"nearest workspace has none":        {[]string{"repo/apps/pnpm-workspace.yaml", shared, workspace, git}, ""},
		"lock above without a workspace":    {[]string{shared, git}, ""},
		"workspace above a linked worktree": {[]string{"pnpm-lock.yaml", "pnpm-workspace.yaml", "repo/.git#gitdir: elsewhere"}, ""},
		"workspace above the repository":    {[]string{"pnpm-lock.yaml", "pnpm-workspace.yaml", git}, ""},
		"workspace outside of a repository": {[]string{shared, workspace}, shared},
		"no lock":                           {[]string{workspace, git}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeLockFixture(t, root, "repo/apps/web/package.json", "{}")
			for _, file := range tc.files {
				path, content, given := strings.Cut(file, "#")
				if !given {
					content = "# " + path
				}
				writeLockFixture(t, root, path, content)
			}
			lock, exists, err := ReadPnpmLock(filepath.Join(root, "repo", "apps", "web"))
			if err != nil || strings.TrimPrefix(string(lock), "# ") != tc.want || exists != (tc.want != "") {
				t.Fatalf("lock = %q, exists = %v, err = %v; want %q", lock, exists, err, tc.want)
			}
		})
	}
}

// Boundary: the search reads maxWorkspaceDepth directories and says so when it needs more.
func TestWorkspaceRootStopsAtItsBound(t *testing.T) {
	root, err := filepath.Abs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	writeLockFixture(t, root, pnpmWorkspaceFile, "")
	last := filepath.Join(root, strings.Repeat("d/", maxWorkspaceDepth-1))
	if got, err := workspaceRoot(last); err != nil || got != root {
		t.Fatalf("workspaceRoot = %q, %v; want %q", got, err, root)
	}
	if got, err := workspaceRoot(filepath.Join(last, "d")); err == nil || got != "" || !strings.Contains(err.Error(), "no end within 32 directories") {
		t.Fatalf("workspaceRoot = %q, %v; want the error of the bound", got, err)
	}
}

// Boundary: without a workspace and a repository the search ends at the root of the file system.
func TestWorkspaceRootEndsAtTheFileSystemRoot(t *testing.T) {
	root := filepath.VolumeName(t.TempDir()) + string(filepath.Separator)
	for _, name := range []string{pnpmWorkspaceFile, ".git"} {
		if present, err := entryExists(filepath.Join(root, name)); err != nil || present {
			t.Skipf("%s in %s: present %v, %v", name, root, present, err)
		}
	}
	if got, err := workspaceRoot(root); err != nil || got != "" {
		t.Fatalf("workspaceRoot = %q, %v; want no workspace", got, err)
	}
}

// Negative: a lock that is there and cannot be used is an error, never a missing one.
func TestReadPnpmLockRefusesWhatItCannotRead(t *testing.T) {
	link := func(target string) func(*testing.T, string) {
		return func(t *testing.T, lock string) {
			if err := os.Symlink(target, lock); err != nil {
				t.Skipf("symbolic links are not available: %v", err)
			}
		}
	}
	outside := filepath.Join(t.TempDir(), "outside.yaml")
	if err := os.WriteFile(outside, []byte("catalogs: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		plant func(*testing.T, string)
		want  error
	}{
		"link out of the directory": {link(outside), util.ErrPathEscapesRoot},
		"link to nowhere":           {link("gone.yaml"), os.ErrNotExist},
		"directory": {func(t *testing.T, lock string) {
			// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
			if err := os.Mkdir(lock, 0o700); err != nil {
				t.Fatal(err)
			}
		}, util.ErrNotRegularFile},
		"over the byte bound": {func(t *testing.T, lock string) {
			if err := os.WriteFile(lock, []byte(strings.Repeat("#", MaxPnpmLockBytes+1)), 0o600); err != nil {
				t.Fatal(err)
			}
		}, util.ErrFileTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			tc.plant(t, filepath.Join(dir, PnpmLockFile))
			if _, exists, err := ReadPnpmLock(dir); exists || !errors.Is(err, tc.want) {
				t.Fatalf("exists = %v, err = %v; want %v", exists, err, tc.want)
			}
		})
	}
}

// Negative: a workspace file that cannot be read does not say which lock applies.
func TestReadPnpmLockRefusesABrokenWorkspace(t *testing.T) {
	for name, content := range map[string]string{
		"syntax":            "packages: [unclosed\n",
		"setting of a type": "sharedWorkspaceLockfile: sometimes\n",
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeLockFixture(t, root, ".git/HEAD", "")
			writeLockFixture(t, root, "pnpm-workspace.yaml", content)
			writeLockFixture(t, root, PnpmLockFile, "catalogs: {}\n")
			if _, exists, err := ReadPnpmLock(root); exists || err == nil || !strings.Contains(err.Error(), "parse pnpm-workspace.yaml") {
				t.Fatalf("exists = %v, err = %v; want a parse error", exists, err)
			}
		})
	}
}
