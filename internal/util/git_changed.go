// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import (
	"context"
	"crypto/sha1" // #nosec G505 -- names the blobs of a SHA-1 repository as Git does; nothing is secured by it
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// The change set of a repository: what the touched-file rules of praetorctl audit and every gate that judges touched files read.

// MaxChangedFiles bounds one change set (HISS-02). A larger set is refused, never cut: a file left out would pass every rule that
// judges touched files.
const MaxChangedFiles = 10000

// CheckChangeSetBound refuses a change set of count files when that is past MaxChangedFiles.
func CheckChangeSetBound(count int) error {
	if count > MaxChangedFiles {
		return fmt.Errorf("the change set holds %d files, more than the bound of %d, and it is never judged in part: split the change",
			count, MaxChangedFiles)
	}
	return nil
}

// GitChangeSet lists the files changed in the repository holding root, relative to root: the uncommitted changes of tracked files
// and, when baseRef is set, what HEAD changed since its merge base with baseRef. Files outside root are left out. The change set is
// empty without an error only where there is nothing to compare: root is in no repository (GitRepositoryRoot), which fails when
// baseRef was asked for, or HEAD is an unborn branch. A repository git cannot read is an error.
func GitChangeSet(ctx context.Context, root, baseRef string) ([]string, error) {
	topLevel, found, err := GitRepositoryRoot(ctx, root)
	if err != nil {
		return nil, fmt.Errorf("list the changed files of %s: %w", root, err)
	}
	if !found {
		if baseRef != "" {
			return nil, fmt.Errorf("--base=%s requires a git repository at %s, and git finds none", baseRef, root)
		}
		return nil, nil
	}
	changed, err := gitChangedFiles(ctx, root, baseRef)
	if err != nil {
		return nil, err
	}
	return pathsBelow(root, topLevel, changed)
}

// GitTopLevel returns the working tree root of the repository containing dir as a path of the platform (gitRootPath).
func GitTopLevel(ctx context.Context, dir string) (string, error) {
	result, err := RunGitBytes(ctx, dir, MaxCommandOutputBytes, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", fmt.Errorf("git rev-parse --show-toplevel in %s: %w", dir, withCommandDiagnostic(err, result.Stderr))
	}
	return gitRootPath(string(result.Stdout)), nil
}

// gitRootPath turns git's answer to rev-parse --show-toplevel into a path of the platform. Only the line terminator is cut, so a
// root that ends in a blank keeps it. Git prints forward slashes on every platform, so the path is rewritten with the separators
// of this one, as filepath builds it. An empty answer stays empty and never names the current directory.
func gitRootPath(answer string) string {
	out := strings.TrimSuffix(answer, "\n")
	if runtime.GOOS == "windows" {
		// A Windows file name holds no carriage return, so one before the line feed is part of the terminator.
		out = strings.TrimSuffix(out, "\r")
	}
	if out == "" {
		return ""
	}
	return filepath.Clean(filepath.FromSlash(out))
}

// GitRepositoryRoot is GitTopLevel for a caller that reads a directory in no repository as one with nothing to read. found is
// false, with no error, only when that is confirmed: git names no root and neither dir nor a parent of it holds a repository
// (gitRepositoryClaimed). Every other failure is an error that carries git's cause: a broken configuration or HEAD, a repository
// git refuses, a git that does not start in one, a cut-off read. Where a .git claims dir, the error names it, since git's own
// message need not.
func GitRepositoryRoot(ctx context.Context, dir string) (topLevel string, found bool, err error) {
	topLevel, probeErr := GitTopLevel(ctx, dir)
	if probeErr == nil {
		return topLevel, true, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", false, fmt.Errorf("find the repository of %s: %w", dir, ctxErr)
	}
	claimant, err := gitRepositoryClaimed(ctx, dir)
	if err != nil {
		return "", false, errors.Join(probeErr, err)
	}
	if claimant != "" {
		return "", false, fmt.Errorf("%s holds a repository that git does not open here: %w", claimant, probeErr)
	}
	return "", false, nil
}

// GitHeadCommitted reports whether HEAD of the repository holding dir resolves to a commit. false without an error is answered
// for an unborn branch alone. Every other failure to resolve HEAD is an error.
func GitHeadCommitted(ctx context.Context, dir string) (bool, error) {
	_, err := RunGit(ctx, dir, "rev-parse", "--verify", "--quiet", "HEAD")
	if err == nil {
		return true, nil
	}
	// --quiet answers 1 for a HEAD that names no commit, and a branch ref git cannot read gets the same answer as an unborn
	// branch. symbolic-ref tells them apart: it names an unborn branch and fails on a ref it cannot read.
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		return false, fmt.Errorf("git rev-parse --verify HEAD in %s: %w", dir, err)
	}
	if _, err := RunGit(ctx, dir, "symbolic-ref", "--quiet", "HEAD"); err != nil {
		return false, fmt.Errorf("git symbolic-ref HEAD in %s: HEAD names no commit and no unborn branch: %w", dir, err)
	}
	return false, nil
}

// GitHasCommits reports whether HEAD resolves to a commit (false on an unborn branch, and where HEAD cannot be read; a caller
// that must tell those apart uses GitHeadCommitted).
func GitHasCommits(ctx context.Context, dir string) bool {
	committed, err := GitHeadCommitted(ctx, dir)
	return err == nil && committed
}

// gitChangedFiles lists files changed in the working tree versus HEAD and, when baseRef
// is set, on HEAD since its merge base with baseRef. Paths are relative to the git root.
func gitChangedFiles(ctx context.Context, dir, baseRef string) ([]string, error) {
	committed, err := GitHeadCommitted(ctx, dir)
	if err != nil {
		return nil, err
	}
	if !committed {
		// An unborn branch has nothing to diff against; every file is new by definition
		// and the baseline count rule still applies.
		return nil, nil
	}

	ranges := []string{"HEAD"}
	if baseRef != "" {
		if err := requireBaseCommit(ctx, dir, baseRef); err != nil {
			return nil, err
		}
		ranges = append(ranges, baseRef+"...HEAD")
	}
	overrides, err := gitFiltersOff(ctx, dir)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]struct{})
	var files []string
	for i := 0; i < len(ranges); i++ {
		names, err := gitDiffNames(ctx, dir, overrides, ranges[i])
		if err != nil {
			return nil, err
		}
		// Every name of the output, which gitDiffNames bounds in bytes; the bound on the set is checked once it is whole.
		for _, name := range names {
			if _, dup := seen[name]; dup {
				continue
			}
			seen[name] = struct{}{}
			files = append(files, name)
		}
	}
	return files, nil
}

// gitDiffNames lists the files one diff of revisions reports. It runs on the isolated inspection path of every working-tree
// comparison (changeSetRead) with the filters of overrides off, so the diff runs no program a configuration names: no filesystem
// monitor, hook, external diff, text conversion or filter. --no-relative: with diff.relative set, git leaves out every file above
// dir and names the rest from there. --no-renames: a rename lists both names, and finding one needs no blob a partial clone would
// have to fetch. --ignore-submodules=dirty: git starts nothing inside a submodule.
//
// Git compares what it would commit, so a file differs from a revision here only where a commit of it would. An edit that the
// ident attribute folds away is therefore not listed: a commit holds none of it. A shell unit no rule ran over does not rest on
// this list, since GitUnchangedSince compares its file as it lies on disk.
func gitDiffNames(ctx context.Context, dir string, overrides []string, revisions string) ([]string, error) {
	args := append(slices.Clip(overrides), "diff", "--no-relative", "--no-renames", "--no-ext-diff", "--no-textconv",
		"--ignore-submodules=dirty", "--name-only", "-z", revisions, "--")
	// NUL-separated, so git quotes no name.
	out, err := changeSetRead(ctx, dir, args...)
	if err != nil {
		return nil, fmt.Errorf("git diff %s failed: %w", revisions, err)
	}
	return splitNUL(out), nil
}

// changeSetRead runs one read of the change set through RunGitTreeProbe, the isolated inspection path and line-ending model
// every working-tree comparison shares.
func changeSetRead(ctx context.Context, dir string, args ...string) ([]byte, error) {
	result, err := RunGitTreeProbe(ctx, dir, MaxCommandOutputBytes, DefaultCommandTimeout, args...)
	if err != nil {
		return nil, withCommandDiagnostic(err, result.Stderr)
	}
	return result.Stdout, nil
}

// GitChangeBase names the commit a change set of the repository holding dir is held against: the commit HEAD names, or with
// baseRef the merge base of it and HEAD, which `git diff baseRef...HEAD` compares from.
func GitChangeBase(ctx context.Context, dir, baseRef string) (string, error) {
	args := []string{"rev-parse", "--verify", "HEAD^{commit}"}
	if baseRef != "" {
		if err := requireBaseCommit(ctx, dir, baseRef); err != nil {
			return "", err
		}
		args = []string{"merge-base", baseRef, "HEAD"}
	}
	out, err := changeSetRead(ctx, dir, args...)
	if err != nil {
		return "", fmt.Errorf("git %s in %s: %w", strings.Join(args, " "), dir, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// GitUnchangedSince returns the paths of relPaths, slash-separated files below dir, that hold on disk what commit holds at the
// same path: the same bytes, or bytes that are the committed ones once each CRLF is read as LF. Git converts nothing: no filter,
// attribute or line-ending setting takes part, so a file that ident or working-tree-encoding rewrites on checkout counts as
// changed, as does every edit such a conversion would fold away. It reads the commit and the files and never the index, so no
// staging, unstaging or index flag between two reads changes the answer. A path that commit does not hold as a file, or that is
// no regular file on disk, is not returned.
func GitUnchangedSince(ctx context.Context, dir, commit string, relPaths []string) ([]string, error) {
	if err := ValidateExecArg(commit); err != nil {
		return nil, fmt.Errorf("compare files with commit %q: %w", commit, err)
	}
	var unchanged []string
	for batch := range slices.Chunk(relPaths, maxGitTrackedQueryPaths) {
		part, err := gitUnchangedBatch(ctx, dir, commit, batch)
		if err != nil {
			return nil, fmt.Errorf("compare the files of %s with %s: %w", dir, commit, err)
		}
		unchanged = append(unchanged, part...)
	}
	return unchanged, nil
}

// gitUnchangedBatch is GitUnchangedSince for one query of at most maxGitTrackedQueryPaths paths. The bytes are compared first,
// so a file committed with CRLF endings matches its own blob; the others are compared with their CRLF read as LF.
func gitUnchangedBatch(ctx context.Context, dir, commit string, batch []string) ([]string, error) {
	blobs, err := gitCommittedFiles(ctx, dir, commit, batch)
	if err != nil {
		return nil, err
	}
	present, err := regularFiles(dir, batch, blobs)
	if err != nil {
		return nil, err
	}
	same, other, err := gitFilesHolding(ctx, dir, blobs, present)
	if err != nil {
		return nil, err
	}
	checkedOut, err := filesHoldingAsLF(dir, blobs, other)
	if err != nil {
		return nil, err
	}
	return append(same, checkedOut...), nil
}

// gitCommittedFiles maps each path of batch that commit holds as a file, executable or not, to the object name of its content.
// A leading ./ keeps a name that starts with a colon from being read as pathspec magic, which ls-tree refuses.
func gitCommittedFiles(ctx context.Context, dir, commit string, batch []string) (map[string]string, error) {
	args := []string{"ls-tree", "-z", commit, "--"}
	for i := 0; i < len(batch) && i < maxGitTrackedQueryPaths; i++ {
		if err := checkGitQueryPath("ls-tree", batch[i]); err != nil {
			return nil, err
		}
		args = append(args, "./"+batch[i])
	}
	out, err := changeSetRead(ctx, dir, args...)
	if err != nil {
		return nil, fmt.Errorf("git ls-tree: %w", err)
	}
	blobs := make(map[string]string, len(batch))
	for _, record := range splitNUL(out) {
		meta, path, found := strings.Cut(record, "\t")
		fields := strings.Fields(meta)
		if found && len(fields) == 3 && (fields[0] == "100644" || fields[0] == "100755") {
			blobs[path] = fields[2]
		}
	}
	return blobs, nil
}

// regularFiles returns the paths of batch that blobs names and that are regular files below dir.
func regularFiles(dir string, batch []string, blobs map[string]string) ([]string, error) {
	var present []string
	for i := 0; i < len(batch) && i < maxGitTrackedQueryPaths; i++ {
		if _, held := blobs[batch[i]]; !held {
			continue
		}
		info, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(batch[i])))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("inspect %s: %w", batch[i], err)
		}
		if info.Mode().IsRegular() {
			present = append(present, batch[i])
		}
	}
	return present, nil
}

// gitFilesHolding parts paths into the files whose bytes, hashed as they are, have the object name blobs gives and the rest.
func gitFilesHolding(ctx context.Context, dir string, blobs map[string]string, paths []string) (same, other []string, err error) {
	if len(paths) == 0 {
		return nil, nil, nil
	}
	out, err := changeSetRead(ctx, dir, append([]string{"hash-object", "--no-filters", "--"}, paths...)...)
	if err != nil {
		return nil, nil, fmt.Errorf("git hash-object: %w", err)
	}
	names := strings.Fields(string(out))
	if len(names) != len(paths) {
		return nil, nil, fmt.Errorf("git hash-object answered %d names for %d files", len(names), len(paths))
	}
	for i := 0; i < len(paths) && i < maxGitTrackedQueryPaths; i++ {
		if names[i] == blobs[paths[i]] {
			same = append(same, paths[i])
		} else {
			other = append(other, paths[i])
		}
	}
	return same, other, nil
}

// filesHoldingAsLF returns the paths whose bytes, each CRLF read as LF, have the object name blobs gives. The comparison is
// this function's own, since a conversion of Git, such as ident or working-tree-encoding, can turn an edited file back into its
// blob. A file past MaxCommandOutputBytes is not read and so not returned.
func filesHoldingAsLF(dir string, blobs map[string]string, paths []string) ([]string, error) {
	var same []string
	for i := 0; i < len(paths) && i < maxGitTrackedQueryPaths; i++ {
		data, err := ReadFileLimited(filepath.Join(dir, filepath.FromSlash(paths[i])), MaxCommandOutputBytes)
		if errors.Is(err, ErrFileTooLarge) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", paths[i], err)
		}
		// A file without a CRLF holds the bytes that were compared already.
		text, crlf := NormalizeLineEndings(string(data))
		if crlf && gitBlobName(text, len(blobs[paths[i]])) == blobs[paths[i]] {
			same = append(same, paths[i])
		}
	}
	return same, nil
}

// gitBlobName is the object name Git gives a blob of content in a repository whose names have digits hex digits: SHA-256 for
// 64 of them, else SHA-1.
func gitBlobName(content string, digits int) string {
	object := []byte("blob " + strconv.Itoa(len(content)) + "\x00" + content)
	if digits == 2*sha256.Size {
		sum := sha256.Sum256(object)
		return hex.EncodeToString(sum[:])
	}
	// #nosec G401 -- the name a SHA-1 repository gives the blob; it is compared with names Git wrote
	sum := sha1.Sum(object) // nosemgrep: go.lang.security.audit.crypto.use_of_weak_crypto.use-of-sha1 -- Git's object name
	return hex.EncodeToString(sum[:])
}

// requireBaseCommit refuses a --base value that is not a safe argument or does not resolve to a
// commit in dir, naming the value and the reason.
func requireBaseCommit(ctx context.Context, dir, baseRef string) error {
	if err := ValidateExecArg(baseRef); err != nil {
		return fmt.Errorf("invalid --base value: %w", err)
	}
	commit, err := ResolveGitCommit(ctx, dir, baseRef)
	if err != nil {
		return fmt.Errorf("base ref %q in %s: %w", baseRef, dir, err)
	}
	if commit == "" {
		return fmt.Errorf("base ref %q does not resolve to a commit in %s", baseRef, dir)
	}
	return nil
}

// pathsBelow converts git-root-relative paths into paths relative to root, dropping files
// outside it (they are not part of a scan of root), and refuses a set past the bound.
func pathsBelow(root, topLevel string, files []string) ([]string, error) {
	absRoot, err := ResolveAbsolutePath(root)
	if err != nil {
		return nil, fmt.Errorf("resolve audited root %s: %w", root, err)
	}
	absTop, err := ResolveAbsolutePath(topLevel)
	if err != nil {
		return nil, fmt.Errorf("resolve git root %s: %w", topLevel, err)
	}

	below := make([]string, 0, len(files))
	for _, file := range files {
		rel, relErr := filepath.Rel(absRoot, filepath.Join(absTop, filepath.FromSlash(file)))
		if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		below = append(below, rel)
	}
	if err := CheckChangeSetBound(len(below)); err != nil {
		return nil, err
	}
	return below, nil
}

// ResolveAbsolutePath returns path as a clean, absolute, symlink-resolved path, the form WithinRoot compares and os.Executable
// resolves to.
func ResolveAbsolutePath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}
