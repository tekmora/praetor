// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package docstrings

import (
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/util"
)

// Landed names what a pushed range holds from a merge of the default branch: the old head of the range, and the commits of the default
// branch that the new head holds. The zero value is a range without such a merge.
type Landed struct {
	Old      string
	Defaults []string
}

// blobPath is one version of one file. The language of a blob depends on the path it stands at.
type blobPath struct{ path, oid string }

// textDigest is the SHA-256 of the text a function is compared by (identityOf). The text is dropped as soon as it is hashed: a file
// is compared once for each path that holds it, so what is kept of a function must not grow with its size.
type textDigest [sha256.Size]byte

// functionVersion is one function of one version of a file: what it is compared by, and what a report says about it.
type functionVersion struct {
	identity   textDigest
	path       string
	name       string
	line       int
	documented bool
}

// tally is what the compared versions hold of one identity that the new head has: the functions of the head, and for each side the number
// of copies in each path.
type tally struct {
	head  []functionVersion
	sides []map[string]int
}

// checkLanded counts the functions of head that are the work of the branch. A function is compared by its text (identityOf), never by
// line numbers or the name the scanner gives it: it is inherited as long as the old head and the default commits hold that text as often
// as the head does (inherited). The copies beyond that number are the work of the branch.
func checkLanded(ctx context.Context, repoDir, head string, landed Landed, cfg Config) (*Report, error) {
	commits, bases, err := comparedCommits(ctx, repoDir, landed)
	if err != nil {
		return nil, err
	}
	files, err := comparedFiles(ctx, repoDir, head, commits)
	if err != nil {
		return nil, err
	}
	functions, err := functionsOfBlobs(ctx, repoDir, files)
	if err != nil {
		return nil, err
	}
	rep := &Report{Threshold: cfg.Threshold, Mode: cfg.Mode}
	for _, fn := range ownFunctions(files, functions, bases) {
		rep.count(fn.path, fn.name, fn.line, fn.documented)
	}
	finalizeReport(rep)
	return rep, nil
}

// comparedCommits returns the commits whose files stand beside those of the head, the old head, the default commits and then every
// merge base of the old head with each of those, and for each default commit where its merge bases stand in that list.
func comparedCommits(ctx context.Context, repoDir string, landed Landed) (commits []string, bases [][]int, err error) {
	commits = append([]string{landed.Old}, landed.Defaults...)
	bases = make([][]int, len(landed.Defaults))
	for i, merged := range landed.Defaults {
		shared, err := mergeBases(ctx, repoDir, landed.Old, merged)
		if err != nil {
			return nil, nil, err
		}
		for _, base := range shared {
			bases[i] = append(bases[i], len(commits))
			commits = append(commits, base)
		}
	}
	return commits, bases, nil
}

// mergeBases returns every merge base of two commits, none when git answers that they have none and that can be believed. Crossed merges
// give several.
func mergeBases(ctx context.Context, repoDir, one, other string) ([]string, error) {
	out, err := readGit(ctx, repoDir, "merge-base", "--all", one, other)
	if err != nil {
		if util.GitAnsweredUnset(ctx, err) {
			return nil, checkHistoryWhole(ctx, repoDir, one, other)
		}
		return nil, fmt.Errorf("merge bases of %s and %s: %w", one, other, err)
	}
	bases := strings.Fields(out)
	if len(bases) > maxLandedBases {
		return nil, fmt.Errorf("%d merge bases of %s and %s, more than %d", len(bases), one, other, maxLandedBases)
	}
	return bases, nil
}

// checkHistoryWhole refuses the answer that two commits have no merge base in a shallow clone, which gives it too when the history
// that holds the base is cut off.
func checkHistoryWhole(ctx context.Context, repoDir, one, other string) error {
	shallow, err := readGit(ctx, repoDir, "rev-parse", "--is-shallow-repository")
	if err != nil {
		return fmt.Errorf("merge bases of %s and %s: %w", one, other, err)
	}
	if shallow != "false" {
		return fmt.Errorf("no merge base of %s and %s in a shallow clone", one, other)
	}
	return nil
}

// versionsOf returns each version of a file that files name, once, and the blobs to read for them.
func versionsOf(files []comparedFile) (versions []blobPath, oids []string) {
	seenVersion, seenOID := map[blobPath]bool{}, map[string]bool{}
	for _, file := range files {
		for _, oid := range append([]string{file.head}, file.sides...) {
			version := blobPath{path: file.path, oid: oid}
			if oid == "" || seenVersion[version] {
				continue
			}
			seenVersion[version] = true
			versions = append(versions, version)
			if !seenOID[oid] {
				seenOID[oid] = true
				oids = append(oids, oid)
			}
		}
	}
	return versions, oids
}

// functionsOfBlobs reads every version that files name and returns the functions of each.
func functionsOfBlobs(ctx context.Context, repoDir string, files []comparedFile) (map[blobPath][]functionVersion, error) {
	versions, oids := versionsOf(files)
	blobs, err := readBlobs(ctx, repoDir, oids)
	if err != nil {
		return nil, err
	}
	if err := withinTotal(versions, blobs); err != nil {
		return nil, err
	}
	functions := make(map[blobPath][]functionVersion, len(versions))
	for _, version := range versions {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if functions[version], err = functionsOf(version.path, blobs[version.oid]); err != nil {
			return nil, err
		}
	}
	return functions, nil
}

// withinTotal refuses versions that together pass the byte bound of one comparison. readBlobs holds the blobs to it too, but a blob that
// stands at several paths is read once there, and its functions are kept for each path.
func withinTotal(versions []blobPath, blobs map[string][]byte) error {
	total := 0
	for _, version := range versions {
		total += len(blobs[version.oid])
	}
	if total > identityLimit.totalBytes {
		return overTotalBytes()
	}
	return nil
}

// functionsOf returns the functions of one version of the file rel. It keeps nothing of data.
func functionsOf(rel string, data []byte) ([]functionVersion, error) {
	if resolveDocStyle(rel, data) == docStyleNone {
		return nil, nil
	}
	spans, err := hiss.ExtractFileFunctions(rel, data)
	if err != nil {
		return nil, fmt.Errorf("extract functions from %s: %w", rel, err)
	}
	src := NewSource(rel, data)
	functions := make([]functionVersion, len(spans))
	for i, span := range spans {
		// A scanner may cut the name out of a line of the file, which the name would then hold on to.
		functions[i] = functionVersion{identity: sha256.Sum256([]byte(src.identityOf(span))), path: rel, name: strings.Clone(span.Name),
			line: span.Start, documented: src.HasDocstring(span)}
	}
	return functions, nil
}

// ownFunctions returns, in the order of path and line, the functions of the head that are the work of the branch.
func ownFunctions(files []comparedFile, functions map[blobPath][]functionVersion, bases [][]int) []functionVersion {
	tallies := map[textDigest]*tally{}
	for _, file := range files {
		for _, fn := range functions[blobPath{path: file.path, oid: file.head}] {
			if tallies[fn.identity] == nil {
				tallies[fn.identity] = &tally{}
			}
			tallies[fn.identity].head = append(tallies[fn.identity].head, fn)
		}
	}
	for _, file := range files {
		countSides(tallies, file, functions)
	}
	var own []functionVersion
	for _, held := range tallies {
		own = append(own, held.own(bases)...)
	}
	slices.SortFunc(own, func(a, b functionVersion) int {
		return cmp.Or(strings.Compare(a.path, b.path), cmp.Compare(a.line, b.line), strings.Compare(a.name, b.name))
	})
	return own
}

// countSides adds the copies that each side of file holds to the tallies of the identities of the head.
func countSides(tallies map[textDigest]*tally, file comparedFile, functions map[blobPath][]functionVersion) {
	for side, oid := range file.sides {
		for _, fn := range functions[blobPath{path: file.path, oid: oid}] {
			held := tallies[fn.identity]
			if held == nil {
				continue
			}
			for len(held.sides) < len(file.sides) {
				held.sides = append(held.sides, map[string]int{})
			}
			held.sides[side][file.path]++
		}
	}
}

// inherited returns how many copies of one identity a merge of the old head and the default commits holds, and how many of them each path
// may have. The sides of t stand in the order of comparedCommits, and bases names those that are the merge bases of each default commit.
// A copy that both sides hold counts once, and copies that each added for itself count both: in total as old + default - base, never
// fewer than either side holds, and no more than the larger number of each path, so that the same change on both sides is one copy and a
// moved function stays one. Of several merge bases the one with the most copies is the base: what any of them holds, both sides had. Of
// several default commits the one that gives most counts: a text that two of them brought each for itself is one copy.
func (t *tally) inherited(bases [][]int) (int, map[string]int) {
	if len(t.sides) == 0 {
		return 0, nil
	}
	old, merged := total(t.sides[0]), 0
	paths := maps.Clone(t.sides[0])
	for i, shared := range bases {
		side, base := total(t.sides[i+1]), 0
		for _, at := range shared {
			base = max(base, total(t.sides[at]))
		}
		merged = max(merged, old, side, old+side-base)
		for path, copies := range t.sides[i+1] {
			paths[path] = max(paths[path], copies)
		}
	}
	return min(merged, total(paths)), paths
}

// own returns the functions of the head that are beyond the inherited copies, first those in a path that has more of them than it may.
func (t *tally) own(bases [][]int) []functionVersion {
	copies, paths := t.inherited(bases)
	excess := len(t.head) - copies
	if excess <= 0 {
		return nil
	}
	var within, beyond []functionVersion
	used := map[string]int{}
	for _, fn := range t.head {
		if used[fn.path]++; used[fn.path] > paths[fn.path] {
			beyond = append(beyond, fn)
		} else {
			within = append(within, fn)
		}
	}
	ordered := append(within, beyond...)
	return ordered[len(ordered)-excess:]
}

// total is the number of copies over all paths.
func total(paths map[string]int) int {
	sum := 0
	for _, copies := range paths {
		sum += copies
	}
	return sum
}
