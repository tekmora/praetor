// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package facilitytest

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

var nativeName = regexp.MustCompile(`^(covmeta|covcounters)\.([0-9a-fA-F]{32})(\.[0-9]+\.[0-9]+)?$`)
var blockLine = regexp.MustCompile(`^(.+:[0-9]+\.[0-9]+,[0-9]+\.[0-9]+ [0-9]+) ([0-9]+)$`)

// checkShard validates that dir is a real coverage shard directory with well-formed, paired
// metadata and counter files, returning an error otherwise.
func checkShard(dir string) (err error) {
	root, err := checkShardOpen(dir)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	_, err = checkShardRoot(root, dir)
	return err
}

// checkShardOpen opens dir as an os.Root and pins the directory that was validated.
func checkShardOpen(dir string) (*os.Root, error) {
	if dir == "" || strings.Contains(dir, ",") {
		return nil, fmt.Errorf("invalid shard path %q", dir)
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("not a real directory: %q", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	rst, err := root.Stat(".")
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	if !os.SameFile(st, rst) {
		return nil, errors.Join(fmt.Errorf("shard directory changed while opening: %q", dir), root.Close())
	}
	return root, nil
}

// checkShardList lists entries from the pinned directory, rejecting empty or oversized
// shards.
func checkShardList(root *os.Root, dir string) (names []string, err error) {
	d, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, d.Close())
	}()
	entries, err := d.ReadDir(4097)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) == 0 || len(entries) > 4096 {
		return nil, fmt.Errorf("invalid shard size: %q", dir)
	}
	names = make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}

// checkShardEntry validates one shard file through the pinned root and returns its kind and hash.
func checkShardEntry(root *os.Root, name string) (kind, hash string, err error) {
	m := nativeName.FindStringSubmatch(name)
	if m == nil || (m[1] == "covmeta") != (m[3] == "") {
		return "", "", fmt.Errorf("unexpected shard file %q", name)
	}
	info, err := root.Lstat(name)
	if err != nil {
		return "", "", err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 {
		return "", "", fmt.Errorf("invalid shard file %q", name)
	}
	return m[1], m[2], nil
}

// checkShardCollect classifies every file into metadata (hash to name) and counter hashes.
func checkShardCollect(root *os.Root, names []string) (meta map[string]string, counters map[string]bool, err error) {
	meta, counters = map[string]string{}, map[string]bool{}
	for _, name := range names {
		kind, hash, err := checkShardEntry(root, name)
		if err != nil {
			return nil, nil, err
		}
		if kind != "covmeta" {
			counters[hash] = true
			continue
		}
		if _, dup := meta[hash]; dup {
			return nil, nil, fmt.Errorf("duplicate metadata for %s", hash)
		}
		meta[hash] = name
	}
	return meta, counters, nil
}

// checkShardPairs verifies that every counter hash has metadata and vice versa.
func checkShardPairs(meta map[string]string, counters map[string]bool, dir string) error {
	if len(counters) == 0 {
		return fmt.Errorf("no counters in %q", dir)
	}
	if len(counters) != len(meta) {
		return fmt.Errorf("incomplete metadata/counter pairs in %q", dir)
	}
	for hash := range counters {
		if _, ok := meta[hash]; !ok {
			return fmt.Errorf("missing metadata for %s in %q", hash, dir)
		}
	}
	return nil
}

// checkShardRoot validates the pinned shard and returns its metadata file names.
func checkShardRoot(root *os.Root, dir string) ([]string, error) {
	names, err := checkShardList(root, dir)
	if err != nil {
		return nil, err
	}
	meta, counters, err := checkShardCollect(root, names)
	if err != nil {
		return nil, err
	}
	if err := checkShardPairs(meta, counters, dir); err != nil {
		return nil, err
	}
	metaNames := make([]string, 0, len(meta))
	for _, name := range meta {
		metaNames = append(metaNames, name)
	}
	return metaNames, nil
}

// checkMatchingBuild requires identical coverage metadata hashes from the ordinary run and
// the offline run.
func checkMatchingBuild(left, right string) error {
	var fingerprint [2][32]byte
	for i, dir := range []string{left, right} {
		sum, err := checkMatchingBuildHash(dir)
		if err != nil {
			return err
		}
		fingerprint[i] = sum
	}
	if fingerprint[0] != fingerprint[1] {
		return fmt.Errorf("coverage metadata differs between ordinary and offline execution")
	}
	return nil
}

// checkMatchingBuildHash validates a shard and fingerprints its single metadata file via one pinned root.
func checkMatchingBuildHash(dir string) (sum [32]byte, err error) {
	root, err := checkShardOpen(dir)
	if err != nil {
		return sum, err
	}
	defer func() {
		err = errors.Join(err, root.Close())
	}()
	metaNames, err := checkShardRoot(root, dir)
	if err != nil {
		return sum, err
	}
	if len(metaNames) != 1 {
		return sum, fmt.Errorf("expected one package metadata file in %q", dir)
	}
	return checkMatchingBuildFile(root, metaNames[0])
}

// checkMatchingBuildFile hashes a file opened through the pinned root.
func checkMatchingBuildFile(root *os.Root, name string) ([32]byte, error) {
	var sum [32]byte
	f, err := root.Open(name)
	if err != nil {
		return sum, err
	}
	h := sha256.New()
	_, readErr := io.Copy(h, f)
	closeErr := f.Close()
	if readErr != nil {
		return sum, readErr
	}
	if closeErr != nil {
		return sum, closeErr
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// runCov runs `go tool covdata` with the given args, forwards its output to stderr, and
// fails on command error or if it emits any stdout/stderr diagnostics.
func runCov(ctx context.Context, exe string, stderr io.Writer, args ...string) error {
	out, err := util.RunCommandBytes(ctx, "", exe, 65536, append([]string{"tool", "covdata"}, args...)...)
	for _, stream := range [][]byte{out.Stdout, out.Stderr} {
		if len(stream) > 0 {
			if _, werr := stderr.Write(stream); werr != nil {
				return werr
			}
		}
	}
	if err != nil {
		return fmt.Errorf("covdata %s: %w", args[0], err)
	}
	if len(out.Stdout)+len(out.Stderr) > 0 {
		return fmt.Errorf("covdata %s emitted diagnostics", args[0])
	}
	return nil
}

// readCoverageIn reads an atomic-mode coverage text file through root and adds its block
// counts into counts, failing if the file is oversized, has the wrong header, or has no
// blocks.
func readCoverageIn(root *os.Root, name string, counts map[string]uint64) (err error) {
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() > 64<<20 {
		return fmt.Errorf("coverage text too large")
	}
	full := filepath.Join(root.Name(), name)
	s := bufio.NewScanner(f)
	if !s.Scan() || s.Text() != "mode: atomic" {
		return fmt.Errorf("expected atomic coverage in %q", full)
	}
	blocks, err := readCoverageScan(s, full, counts)
	if err != nil {
		return err
	}
	if blocks == 0 {
		return fmt.Errorf("no coverage blocks in %q", full)
	}
	return nil
}

// readCoverageScan reads and tallies coverage blocks, rejecting invalid input and oversized
// block or key sets.
func readCoverageScan(s *bufio.Scanner, name string, counts map[string]uint64) (int, error) {
	blocks := 0
	for s.Scan() {
		m := blockLine.FindStringSubmatch(s.Text())
		if m == nil {
			return 0, fmt.Errorf("invalid coverage block in %q", name)
		}
		if err := readCoverageAdd(counts, m[1], m[2]); err != nil {
			return 0, err
		}
		blocks++
		if blocks > 500000 || len(counts) > 500000 {
			return 0, fmt.Errorf("too many coverage blocks")
		}
	}
	if err := s.Err(); err != nil {
		return 0, err
	}
	return blocks, nil
}

// readCoverageAdd adds a decimal count to counts[key], failing on a parse error or uint64
// overflow.
func readCoverageAdd(counts map[string]uint64, key, text string) error {
	n, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return err
	}
	old := counts[key]
	if n > ^uint64(0)-old {
		return fmt.Errorf("coverage count overflow")
	}
	counts[key] = old + n
	return nil
}

// mergeCoverage publishes the merged profile only after its counts match the validated
// input shards.
func mergeCoverage(ctx context.Context, goExe, profile string, dirs []string, stderr io.Writer) (err error) {
	if len(dirs) == 0 || len(dirs) > 256 {
		return fmt.Errorf("invalid number of coverage shards")
	}
	for _, dir := range dirs {
		if err := checkShard(dir); err != nil {
			return err
		}
	}
	tmp, err := os.MkdirTemp(filepath.Dir(profile), ".coverage-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(tmp)) }()
	result, err := mergeCoverageRun(ctx, goExe, tmp, dirs, stderr)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Rename(result, profile)
}

// mergeCoverageRun merges the shards with covdata, converts the result to text, and returns
// its path only if it matches the counts summed from the individual shards.
func mergeCoverageRun(ctx context.Context, goExe, tmp string, dirs []string, stderr io.Writer) (result string, err error) {
	root, err := os.OpenRoot(tmp)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	native := filepath.Join(tmp, "native")
	if strings.Contains(native, ",") {
		return "", fmt.Errorf("coverage work directory contains a comma")
	}
	if err := root.Mkdir("native", 0700); err != nil {
		return "", err
	}
	want, err := mergeCoverageShards(ctx, goExe, root, dirs, stderr)
	if err != nil {
		return "", err
	}
	if err := runCov(ctx, goExe, stderr, "merge", "-i="+strings.Join(dirs, ","), "-o="+native); err != nil {
		return "", err
	}
	result = filepath.Join(tmp, "result.txt")
	if err := runCov(ctx, goExe, stderr, "textfmt", "-i="+native, "-o="+result); err != nil {
		return "", err
	}
	got := make(map[string]uint64)
	if err := readCoverageIn(root, "result.txt", got); err != nil {
		return "", err
	}
	if err := mergeCoverageCompare(want, got); err != nil {
		return "", err
	}
	return result, nil
}

// mergeCoverageShards converts each shard to text with covdata and returns the block counts
// summed across all shards.
func mergeCoverageShards(ctx context.Context, goExe string, root *os.Root, dirs []string, stderr io.Writer) (map[string]uint64, error) {
	want := make(map[string]uint64)
	shard := filepath.Join(root.Name(), "shard.txt")
	for _, dir := range dirs {
		if err := runCov(ctx, goExe, stderr, "textfmt", "-i="+dir, "-o="+shard); err != nil {
			return nil, err
		}
		if err := readCoverageIn(root, "shard.txt", want); err != nil {
			return nil, err
		}
		if err := root.Remove("shard.txt"); err != nil {
			return nil, err
		}
	}
	return want, nil
}

// mergeCoverageCompare returns an error unless the merged coverage has the same block set
// and counts as the expected totals.
func mergeCoverageCompare(want, got map[string]uint64) error {
	if len(got) != len(want) {
		return fmt.Errorf("merged coverage block set differs")
	}
	for key, count := range want {
		if n, ok := got[key]; !ok || n != count {
			return fmt.Errorf("merged coverage differs at %q", key)
		}
	}
	return nil
}
