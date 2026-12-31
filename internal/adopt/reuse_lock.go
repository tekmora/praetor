// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/supplychain"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

// Earlier releases installed reuse in the hosted gate with pip from a lock they wrote into the
// repository, so every adopter carried the versions of the tool and of its dependencies. The gate
// runs the pinned image now (reuseLintStep): no release writes the lock, and adoption takes an
// unedited copy back out.

// reuseRequirementsFile is where earlier releases wrote the lock.
const reuseRequirementsFile = ".config/reuse/requirements.txt"

// retiredReuseLockDigests are the digests (priorRendering) of every text a release wrote at
// reuseRequirementsFile; testdata/retired-reuse-lock reproduces each.
var retiredReuseLockDigests = map[string]string{
	"1b12bb30352a791a69661bd801974e3a3b9b9f918c0b35b51a4da53ea7e10bb7": "reuse 6.2.0 hash-pinned lock without a licence header",
	"de0b54dbce5729d457aa4296d80d16d506c5e3262866b5d80e5add508dbe9a52": "reuse 6.2.0 hash-pinned lock with its SPDX header",
}

// maxReuseLockMentions bounds the files naming the lock that one run sorts (HISS-02).
const maxReuseLockMentions = 256

// reuseLockDirectory is what a file that installs from the lock names, by its path or by the
// directory alone, as a cd or a working-directory: does.
const reuseLockDirectory = ".config/reuse"

// reuseLockSpellings are how a file that installs from the lock names it or its directory: with the slash, with the backslash of
// a Windows script, and with that backslash doubled, as a JSON string writes it.
var reuseLockSpellings = []string{reuseLockDirectory, `.config\reuse`, `.config\\reuse`}

// reuseLockMentions are the files of a repository that name the lock, by what that means for
// removing it.
type reuseLockMentions struct {
	// readers may install from the lock: any of them keeps it.
	readers []string
	// declarations list the path without installing from it, such as a REUSE.toml annotation, a
	// Renovate rule or an exception entry; they are named so the entry can be dropped.
	declarations []string
}

// namesReuseLock reports whether text names the lock or its directory, in any of reuseLockSpellings.
func namesReuseLock(text []byte) bool {
	return slices.ContainsFunc(reuseLockSpellings, func(spelling string) bool { return strings.Contains(string(text), spelling) })
}

// isLockDeclaration reports whether rel is one of the three kinds that list a path without
// installing from it: REUSE.toml, a Renovate configuration, an exception list outside .github.
func isLockDeclaration(rel string) bool {
	base := path.Base(rel)
	if base == supplychain.ReuseFile || slices.Contains(renovateConfigFiles, rel) {
		return true
	}
	data := slices.Contains([]string{".toml", ".yaml", ".yml", ".json"}, path.Ext(rel))
	return data && strings.Contains(base, "exception") && !strings.HasPrefix(rel, ".github/")
}

// namesLockOnlyInExceptions reports whether the manifest names the lock in its exceptions entries
// and nowhere else; a verification command of it that installs from the lock is a reader.
func namesLockOnlyInExceptions(manifest []byte) bool {
	var document map[string]any
	if err := yaml.Unmarshal(manifest, &document); err != nil {
		return false
	}
	delete(document, "exceptions")
	rest, err := yaml.Marshal(document)
	return err == nil && !namesReuseLock(rest)
}

// ownReuseLockMention reports whether rel, which names the lock, does so in what is the
// repository's own, and returns its text where that decides the kind. A file adoption writes
// counts only for that part: the lock itself and the baseline do not, .prettierignore counts
// outside the managed block, and a file a dry run would rewrite or remove counts as the run would
// leave it (dryRunWrites).
func (s *adoptSession) ownReuseLockMention(ctx context.Context, rel string) ([]byte, bool, error) {
	if slices.Contains([]string{reuseRequirementsFile, baselineFile}, rel) {
		return nil, false, nil
	}
	data, planned := s.dryRunWrites[rel]
	if planned && !namesReuseLock(data) {
		return nil, false, nil
	}
	if !planned && (rel == prettierIgnoreFile || rel == manifestFile) {
		observed, _, err := observeAdoptionInput(ctx, s, rel)
		if err != nil {
			return nil, false, err
		}
		data = observed
	}
	if rel != prettierIgnoreFile {
		return data, true, nil
	}
	own, _, err := formatterTailBlock().strip(string(data))
	return data, err == nil && namesReuseLock([]byte(own)), err
}

// sortReuseLockMention adds rel, which names the lock, to the list of mentions it belongs to.
func (s *adoptSession) sortReuseLockMention(ctx context.Context, mentions *reuseLockMentions, rel string) error {
	data, counts, err := s.ownReuseLockMention(ctx, rel)
	if err != nil || !counts {
		return err
	}
	if isLockDeclaration(rel) || rel == manifestFile && namesLockOnlyInExceptions(data) {
		mentions.declarations = append(mentions.declarations, rel)
		return nil
	}
	mentions.readers = append(mentions.readers, rel)
	return nil
}

// leadsTo reports whether the symbolic link at rel leads to one of targets or to a folder above one, through which a reader names the
// lock by another path.
func (s *adoptSession) leadsTo(rel string, targets []string) bool {
	resolved, err := filepath.EvalSymlinks(filepath.Join(s.repoPath, filepath.FromSlash(rel)))
	return err == nil && slices.ContainsFunc(targets, func(target string) bool {
		below, err := filepath.Rel(resolved, target)
		return err == nil && below != ".." && !strings.HasPrefix(below, ".."+string(filepath.Separator))
	})
}

// filesBesideLock returns the other entries of the lock's directory, any of which may include it
// by its name alone.
func (s *adoptSession) filesBesideLock() ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(s.repoPath, filepath.FromSlash(reuseLockDirectory)))
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", reuseLockDirectory, err)
	}
	var beside []string
	for _, entry := range entries {
		if name := path.Join(reuseLockDirectory, entry.Name()); name != reuseRequirementsFile {
			beside = append(beside, name)
		}
	}
	return beside, nil
}

// linkedReuseReaders returns the files that may read the lock without naming its path: a tracked
// symbolic link to it or to a directory above it, and another entry of its directory.
func (s *adoptSession) linkedReuseReaders(ctx context.Context) ([]string, error) {
	listed, err := util.RunGitProbe(ctx, s.repoPath, util.MaxCommandOutputBytes, "ls-files", "-z", "--stage")
	if err != nil {
		return nil, fmt.Errorf("list the tracked files: %w", err)
	}
	var targets []string
	for _, rel := range []string{reuseRequirementsFile, reuseLockDirectory} {
		resolved, err := filepath.EvalSymlinks(filepath.Join(s.repoPath, filepath.FromSlash(rel)))
		if err != nil {
			return nil, err
		}
		targets = append(targets, resolved)
	}
	readers, err := s.filesBesideLock()
	for _, record := range strings.Split(string(listed.Stdout), "\x00") {
		mode, name, found := strings.Cut(record, "\t")
		if found && strings.HasPrefix(mode, "120000 ") && s.leadsTo(name, targets) {
			readers = append(readers, name)
		}
	}
	return readers, err
}

// reuseLockMentions sorts the files of the repository that name the lock (gitFilesHolding), and adds the readers that do not name
// it (linkedReuseReaders). A file Git takes for binary, by its content or by an attribute such as -diff, is searched too: in doubt
// the lock stays.
func (s *adoptSession) reuseLockMentions(ctx context.Context) (reuseLockMentions, error) {
	var mentions reuseLockMentions
	patterns := make([]string, 0, 2*len(reuseLockSpellings))
	for _, spelling := range reuseLockSpellings {
		patterns = append(patterns, "-e", spelling)
	}
	names, err := gitFilesHolding(ctx, s.repoPath, patterns...)
	if err != nil {
		return mentions, fmt.Errorf("search for files naming %s: %w", reuseLockDirectory, err)
	}
	if len(names) > maxReuseLockMentions {
		return mentions, fmt.Errorf("more than %d files name %s", maxReuseLockMentions, reuseLockDirectory)
	}
	for _, name := range names {
		if err := s.sortReuseLockMention(ctx, &mentions, name); err != nil {
			return mentions, err
		}
	}
	linked, err := s.linkedReuseReaders(ctx)
	mentions.readers = append(mentions.readers, linked...)
	slices.Sort(mentions.readers)
	mentions.readers = slices.Compact(mentions.readers)
	return mentions, err
}

// retireReuseLock removes the lock an earlier release wrote. An edited one is the repository's and
// stays, with a warning; so does an unedited one a file of the repository may still install from,
// and one whose readers cannot be searched for, since an unchecked removal could fail a job that
// worked.
func (s *adoptSession) retireReuseLock(ctx context.Context) error {
	actual, exists, err := observeAdoptionInput(ctx, s, reuseRequirementsFile)
	if err != nil {
		reason, err := uninspectableReason(ctx, err)
		if err == nil {
			s.report.addWarning("%s kept: %s", reuseRequirementsFile, reason)
		}
		return err
	}
	if !exists {
		return nil
	}
	if !isPriorRendering(actual, retiredReuseLockDigests) {
		s.report.addWarning("%s kept: it is edited, so adoption does not remove it. No Praetor gate reads or "+
			"updates it: delete it once nothing of yours installs from it", reuseRequirementsFile)
		return nil
	}
	mentions, err := s.reuseLockMentions(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.report.addWarning("%s kept: whether a file still installs from it could not be checked: %v", reuseRequirementsFile, err)
		return nil
	}
	if len(mentions.readers) > 0 {
		s.report.addWarning("%s kept: %s name(s) it, link(s) to it or stand(s) beside it, and removing it could "+
			"break what installs from it. No Praetor gate reads or updates it: point each at %s or a lock of yours, "+
			"then run praetorctl adopt again",
			reuseRequirementsFile, strings.Join(mentions.readers, ", "), supplychain.ReuseImageRef())
		return nil
	}
	return s.removeReuseLock(ctx, actual, mentions.declarations)
}

// reuseLockStays reports whether an unedited lock is still there after this run, which makes it a file the engine wrote that the
// update bot leaves alone (reuseManagedPaths). It is asked before the reuse-gate step, so the hosted gate counts as a reader only
// when it is edited: that step renders an unedited one anew or removes it.
func (s *adoptSession) reuseLockStays(ctx context.Context) (bool, error) {
	actual, exists, err := observeAdoptionInput(ctx, s, reuseRequirementsFile)
	if err != nil {
		_, err = uninspectableReason(ctx, err)
		return false, err
	}
	if !exists || !isPriorRendering(actual, retiredReuseLockDigests) {
		return false, nil
	}
	mentions, err := s.reuseLockMentions(ctx)
	if err != nil {
		// retireReuseLock keeps a lock whose readers cannot be searched for.
		return ctx.Err() == nil, ctx.Err()
	}
	if len(mentions.readers) != 1 || mentions.readers[0] != reuseWorkflowFile {
		return len(mentions.readers) > 0, nil
	}
	gate, _, err := observeAdoptionInput(ctx, s, reuseWorkflowFile)
	if err != nil {
		return false, err
	}
	unedited, err := isReuseRendering(gate)
	return !unedited, err
}

// removeReuseLock removes the lock holding actual and names the declarations that still list it.
// The removal is bound to the bytes read, so a copy edited in between is kept. A dry run records
// the removal it would make.
func (s *adoptSession) removeReuseLock(ctx context.Context, actual []byte, declarations []string) error {
	if !s.opts.DryRun {
		full, err := repoFile(s.repoPath, reuseRequirementsFile)
		if err != nil {
			return err
		}
		if err := contextopt.RemoveSnapshot(ctx, full, actual); err != nil {
			return fmt.Errorf("remove %s: %w", reuseRequirementsFile, err)
		}
	}
	s.planDryRunRemoval(reuseRequirementsFile)
	s.report.recordReconciledAs(reuseRequirementsFile, actionRemove,
		"Removed the REUSE requirements lock: the licence check runs from the pinned image")
	if len(declarations) > 0 {
		s.report.addWarning("%s still name(s) the removed %s: drop that entry",
			strings.Join(declarations, ", "), reuseRequirementsFile)
	}
	return nil
}
