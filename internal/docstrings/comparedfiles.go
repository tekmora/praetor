// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package docstrings

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

// identityLimit bounds what one comparison by function reads (HISS-02). Past a bound the caller says so and counts changed lines. It is a
// variable for the tests of the bounds.
var identityLimit = struct{ files, fileBytes, totalBytes int }{files: 5000, fileBytes: 8 << 20, totalBytes: 128 << 20}

// overTotalBytes is the refusal of a comparison over its byte bound.
func overTotalBytes() error {
	return fmt.Errorf("the compared files have more than %d bytes", identityLimit.totalBytes)
}

// blobHeaderBytes is room for the line that git cat-file puts in front of each object, and for the newline behind it.
const blobHeaderBytes = 256

// fileChange is one path that differs between a commit and the head: the blob of each, "" where there is no regular file.
type fileChange struct{ from, head string }

// comparedFile is one path with the blob that each side holds there, "" where a side has no regular file. sides stand in the order of the
// commits that comparedFiles was given.
type comparedFile struct {
	path  string
	head  string
	sides []string
}

// comparedFiles returns, in path order, every file of a supported language that differs between head and one of commits, with the blob of
// each of commits there. A commit "" holds no file. A file that only a merge base holds differently is compared too: a function that both
// sides moved out of it is one function, not two.
func comparedFiles(ctx context.Context, repoDir, head string, commits []string) ([]comparedFile, error) {
	changes := make([]map[string]fileChange, len(commits))
	headOf := map[string]string{}
	for i := 0; i < len(commits); i++ {
		if commits[i] == "" {
			continue
		}
		changed, err := changedBlobs(ctx, repoDir, commits[i], head)
		if err != nil {
			return nil, err
		}
		changes[i] = changed
		for path, change := range changed {
			headOf[path] = change.head
		}
	}
	if len(headOf) > identityLimit.files {
		return nil, fmt.Errorf("%d changed files, more than %d", len(headOf), identityLimit.files)
	}
	files := make([]comparedFile, 0, len(headOf))
	for _, path := range slices.Sorted(maps.Keys(headOf)) {
		files = append(files, comparedFile{path: path, head: headOf[path], sides: sideBlobs(path, headOf[path], commits, changes)})
	}
	return files, nil
}

// sideBlobs returns the blob of path in each of commits: the one its change names, else the one of the head.
func sideBlobs(path, head string, commits []string, changes []map[string]fileChange) []string {
	sides := make([]string, len(commits))
	for i := range commits {
		change, differs := changes[i][path]
		switch {
		case differs:
			sides[i] = change.from
		case commits[i] != "":
			sides[i] = head
		}
	}
	return sides
}

// changedBlobs lists the files of a supported language that differ between the commit from and head. A rename is a removal and an addition.
func changedBlobs(ctx context.Context, repoDir, from, head string) (map[string]fileChange, error) {
	out, err := util.RunGitProbeWithin(ctx, repoDir, util.MaxCommandOutputBytes, gitReadTimeout, "diff", "--raw", "-z", "--no-renames",
		"--no-abbrev", "--no-relative", "--no-ext-diff", "--ignore-submodules=none", "--end-of-options", from, head, "--")
	if err != nil {
		return nil, fmt.Errorf("files that differ between %s and %s: %w", from, head, err)
	}
	return parseRawDiff(string(out.Stdout))
}

// parseRawDiff reads the output of git diff --raw -z: one field of modes, objects and status, then the path, for each file.
func parseRawDiff(out string) (map[string]fileChange, error) {
	fields := strings.Split(strings.TrimSuffix(out, "\x00"), "\x00")
	changed := map[string]fileChange{}
	if out == "" {
		return changed, nil
	}
	if len(fields)%2 != 0 {
		return nil, fmt.Errorf("git diff --raw ends without a path after %d fields", len(fields))
	}
	for i := 0; i+1 < len(fields); i += 2 {
		meta := strings.Fields(strings.TrimPrefix(fields[i], ":"))
		if len(meta) != 5 || !strings.HasPrefix(fields[i], ":") {
			return nil, fmt.Errorf("git diff --raw gave an unknown record %q", fields[i])
		}
		if isSupportedPath(fields[i+1]) {
			changed[fields[i+1]] = fileChange{from: regularBlob(meta[0], meta[2]), head: regularBlob(meta[1], meta[3])}
		}
	}
	return changed, nil
}

// regularBlob returns oid when mode is that of a regular file, and "" for a missing file, a symlink or a gitlink.
func regularBlob(mode, oid string) string {
	if strings.HasPrefix(mode, "100") {
		return oid
	}
	return ""
}

// readBlobs returns the content of each blob of oids. A blob that the clone does not hold, that is over the bound of one file, or that
// takes the sum over the bound of all of them is an error: none is left out.
func readBlobs(ctx context.Context, repoDir string, oids []string) (map[string][]byte, error) {
	sizes, err := blobSizes(ctx, repoDir, oids)
	if err != nil {
		return nil, err
	}
	blobs := make(map[string][]byte, len(oids))
	for first := 0; first < len(oids); {
		next, request := first, 0
		for ; next < len(oids) && request+sizes[next]+blobHeaderBytes <= util.MaxCommandOutputBytes; next++ {
			request += sizes[next] + blobHeaderBytes
		}
		if next == first {
			return nil, fmt.Errorf("blob %s of %d bytes does not fit one read", oids[first], sizes[first])
		}
		if err := readBlobBatch(ctx, repoDir, oids[first:next], sizes[first:next], blobs); err != nil {
			return nil, err
		}
		first = next
	}
	return blobs, nil
}

// catFile runs git cat-file in the given batch mode over oids and returns its output of at most limit bytes.
func catFile(ctx context.Context, repoDir, mode string, limit int, oids []string) ([]byte, error) {
	input, err := util.WithCommandStdin(ctx, []byte(strings.Join(oids, "\n")+"\n"))
	if err != nil {
		return nil, fmt.Errorf("git cat-file %s: %w", mode, err)
	}
	out, err := util.RunGitProbeWithin(input, repoDir, limit, gitReadTimeout, "cat-file", mode)
	if err != nil {
		return nil, fmt.Errorf("git cat-file %s: %w", mode, err)
	}
	return out.Stdout, nil
}

// blobSizes returns the size of each blob of oids, in that order, after checking both bounds.
func blobSizes(ctx context.Context, repoDir string, oids []string) ([]int, error) {
	if len(oids) == 0 {
		return nil, nil
	}
	out, err := catFile(ctx, repoDir, "--batch-check", min(len(oids)*blobHeaderBytes, util.MaxCommandOutputBytes), oids)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(lines) != len(oids) {
		return nil, fmt.Errorf("git cat-file answered %d lines for %d blobs", len(lines), len(oids))
	}
	sizes, total := make([]int, len(oids)), 0
	for i := range lines {
		if sizes[i], err = blobSize(lines[i], oids[i]); err != nil {
			return nil, err
		}
		if sizes[i] > identityLimit.fileBytes {
			return nil, fmt.Errorf("blob %s has %d bytes, more than %d", oids[i], sizes[i], identityLimit.fileBytes)
		}
		if total += sizes[i]; total > identityLimit.totalBytes {
			return nil, overTotalBytes()
		}
	}
	return sizes, nil
}

// blobSize reads the line "<oid> blob <size>" that git cat-file gives for a blob it holds.
func blobSize(line, oid string) (int, error) {
	fields := strings.Fields(line)
	if len(fields) != 3 || fields[0] != oid || fields[1] != "blob" {
		return 0, fmt.Errorf("blob %s cannot be read: git cat-file answered %q", oid, line)
	}
	size, err := strconv.Atoi(fields[2])
	if err != nil || size < 0 {
		return 0, fmt.Errorf("blob %s has the size %q", oid, fields[2])
	}
	return size, nil
}

// readBlobBatch reads the blobs oids of the given sizes with one git cat-file --batch into blobs.
func readBlobBatch(ctx context.Context, repoDir string, oids []string, sizes []int, blobs map[string][]byte) error {
	limit := 0
	for _, size := range sizes {
		limit += size + blobHeaderBytes
	}
	out, err := catFile(ctx, repoDir, "--batch", limit, oids)
	if err != nil {
		return err
	}
	for i := range oids {
		header, rest, found := bytes.Cut(out, []byte("\n"))
		if size, sizeErr := blobSize(string(header), oids[i]); !found || sizeErr != nil || size != sizes[i] || len(rest) <= size {
			return errors.Join(fmt.Errorf("blob %s was not read whole", oids[i]), sizeErr)
		}
		blobs[oids[i]], out = rest[:sizes[i]], rest[sizes[i]+1:]
	}
	return nil
}
