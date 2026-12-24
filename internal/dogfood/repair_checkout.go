// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package dogfood

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

// maxRepairObjectEntries bounds the folders and files below the object folder of one retained checkout (HISS-02).
const maxRepairObjectEntries = 100000

// repairRetainedCheckout returns the resolved directory of the retained checkout a report names, the one place where report data
// chooses a repository to open. folder is the one the report was read from, or the run directory of the suite that produced it: a
// suite writes report.json into its run directory and keeps each checkout below it, as
// case-NN/public-loop-*/repo-NN/checkout. The checkout is refused by name when it is no absolute path, holds a dot-dot element,
// does not resolve to a directory below folder, links followed, or does not hold its own git data.
func repairRetainedCheckout(ctx context.Context, folder, checkout string) (string, error) {
	switch {
	case folder == "":
		return "", fmt.Errorf("the recorded checkout %q has no folder of a report to lie below", checkout)
	case !filepath.IsAbs(checkout):
		return "", fmt.Errorf("the recorded checkout %q is no absolute path", checkout)
	case slices.Contains(strings.Split(filepath.ToSlash(checkout), "/"), ".."):
		return "", fmt.Errorf("the recorded checkout %q holds a dot-dot element", checkout)
	}
	base, err := util.ResolveAbsolutePath(folder)
	if err != nil {
		return "", fmt.Errorf("resolve the folder of the report %q: %w", folder, err)
	}
	resolved, err := util.ResolveAbsolutePath(checkout)
	if err != nil {
		return "", fmt.Errorf("resolve the recorded checkout %q: %w", checkout, err)
	}
	if resolved == base || !util.WithinRoot(base, resolved) {
		return "", fmt.Errorf("the recorded checkout %q resolves to %q, which is not below %q, the folder of the report",
			checkout, resolved, base)
	}
	if err := requireOwnGitData(ctx, resolved); err != nil {
		return "", fmt.Errorf("the recorded checkout %q: %w", checkout, err)
	}
	return resolved, nil
}

// requireOwnGitData refuses a checkout whose git data lies elsewhere: a checkout, .git or objects directory that is a file or a
// link, a common directory, an alternate object store, or what requireOwnObjects refuses below objects. A checkout the public
// loop cloned has none of these. The checkout is judged too, since a Windows junction is not resolved where links are.
func requireOwnGitData(ctx context.Context, checkout string) error {
	gitDir := filepath.Join(checkout, ".git")
	objects := filepath.Join(gitDir, "objects")
	for _, dir := range []string{checkout, gitDir, objects} {
		info, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("inspect %q: %w", dir, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("%q is no directory of the checkout itself", dir)
		}
	}
	for _, borrow := range []string{filepath.Join(gitDir, "commondir"), filepath.Join(objects, "info", "alternates")} {
		_, err := os.Lstat(borrow)
		if err == nil {
			return fmt.Errorf("%q takes git data from outside the checkout", borrow)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect %q: %w", borrow, err)
		}
	}
	return requireOwnObjects(ctx, objects, maxRepairObjectEntries)
}

// requireOwnObjects walks the object folder objects without following a link and refuses an entry that is neither a folder nor a
// regular file, since Git follows a link there to a fan-out folder, a pack or an object anywhere. It refuses more than bound
// entries too.
func requireOwnObjects(ctx context.Context, objects string, bound int) error {
	entries := 0
	return filepath.WalkDir(objects, func(path string, entry fs.DirEntry, err error) error {
		switch {
		case ctx.Err() != nil:
			return fmt.Errorf("inspect %q: %w", path, ctx.Err())
		case err != nil:
			return fmt.Errorf("inspect %q: %w", path, err)
		case path == objects:
			return nil
		case !entry.IsDir() && !entry.Type().IsRegular():
			return fmt.Errorf("%q is neither a folder nor a regular file of the checkout itself", path)
		}
		if entries++; entries > bound {
			return fmt.Errorf("%q holds more than %d entries", objects, bound)
		}
		return nil
	})
}

// repairCommittedBlob returns the blob that name, "<commit>:<path>", names in the object folder of checkout; commit is a full
// object name, whose length gives the object format. Git reads the configuration of the repository it runs in, and an include
// there opens a file anywhere, so it runs in an empty repository of its own that borrows the object folder. A multi-pack index
// there can name a pack by a path that leaves the folder, so git reads none. That folder is all that is read of checkout. The
// temporary repository is removed before the function returns.
func repairCommittedBlob(ctx context.Context, checkout, commit, name string) (data []byte, resultErr error) {
	alternate, err := repairAlternateLine(filepath.Join(checkout, ".git", "objects"))
	if err != nil {
		return nil, err
	}
	reader, err := os.MkdirTemp("", "praetor-repair-read-*")
	if err != nil {
		return nil, fmt.Errorf("make a repository to read %s with: %w", name, err)
	}
	defer func() { resultErr = errors.Join(resultErr, os.RemoveAll(reader)) }()
	format := "sha1"
	if len(commit) == 64 {
		format = "sha256"
	}
	result, err := util.RunGitProbe(ctx, reader, maxRepairManifestBytes,
		"init", "--quiet", "--bare", "--template=", "--object-format="+format)
	if err != nil {
		return nil, fmt.Errorf("git init of a repository to read %s with: %w", name, util.CommandDiagnostic(err, result.Stderr))
	}
	if err := os.WriteFile(filepath.Join(reader, "objects", "info", "alternates"), []byte(alternate), 0o600); err != nil {
		return nil, fmt.Errorf("name the objects to read %s from: %w", name, err)
	}
	result, err = util.RunGitProbe(ctx, reader, maxRepairManifestBytes,
		"-c", "core.multiPackIndex=false", "--git-dir="+reader, "cat-file", "blob", name)
	if err != nil {
		return nil, fmt.Errorf("git cat-file blob %s: %w", name, util.CommandDiagnostic(err, result.Stderr))
	}
	return result.Stdout, nil
}

// repairAlternateLine is the line of an alternates file that names the object folder objects. Git reads a line that starts with
// a quote as a quoted name and one that starts with a hash as a comment, and a line end ends the name, so such a path is refused.
func repairAlternateLine(objects string) (string, error) {
	name := filepath.ToSlash(objects)
	if strings.ContainsAny(name, "\r\n") || strings.HasPrefix(name, `"`) || strings.HasPrefix(name, "#") {
		return "", fmt.Errorf("the object folder %q cannot be named on a line of an alternates file", objects)
	}
	return name + "\n", nil
}
