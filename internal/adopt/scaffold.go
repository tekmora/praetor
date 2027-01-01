package adopt

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/gating"
	"github.com/cordanaLLM/praetor/internal/util"
)

// Action values recorded in ActionDetail.
const (
	actionCreate    = "create"
	actionReconcile = "reconcile"
	actionMerge     = "merge"
	actionAppend    = "append"
	actionReplace   = "replace"
	actionRemove    = "remove"
	actionSkip      = "skip"
)

// recordCreated lists path as created (or planned in dry-run mode).
func (r *AdoptReport) recordCreated(path, details string) {
	r.CreatedFiles = append(r.CreatedFiles, path)
	r.ActionDetails = append(r.ActionDetails, ActionDetail{Path: path, Action: actionCreate, Details: details})
}

// recordReconciled lists path as reconciled with the default reconcile action.
func (r *AdoptReport) recordReconciled(path, details string) {
	r.recordReconciledAs(path, actionReconcile, details)
}

// recordReconciledAs lists path as reconciled with an explicit action (merge, append).
func (r *AdoptReport) recordReconciledAs(path, action, details string) {
	if (path == baselineFile || path == gating.ReadmeBaselineFile) && r.mergeBaselineAction(path, action, details) {
		return
	}
	r.ReconciledFiles = append(r.ReconciledFiles, path)
	r.ActionDetails = append(r.ActionDetails, ActionDetail{Path: path, Action: action, Details: details})
}

// mergeBaselineAction keeps a migration and its later verdict on one file action.
func (r *AdoptReport) mergeBaselineAction(path, action, details string) bool {
	for i := 0; i < len(r.ActionDetails) && i < maxReportActions; i++ {
		entry := &r.ActionDetails[i]
		if entry.Path == path && (entry.Action == action || entry.Action == actionCreate) {
			entry.Details += "; " + details
			return true
		}
	}
	return false
}

// recordReplaced lists path as reconciled with the replace action: existing bytes that were
// neither current nor earlier Praetor text were overwritten (replaceExisting).
func (r *AdoptReport) recordReplaced(path, details string) {
	r.recordReconciledAs(path, actionReplace, details)
}

// maxReportActions bounds a walk over a report's action entries (HISS-02); a run records a few
// hundred at most.
const maxReportActions = 1 << 16

// Replaced returns the replace entries of the report, in the order they were recorded: the
// existing files whose adopter bytes adoption overwrote, or plans to overwrite in a dry run.
func (r *AdoptReport) Replaced() []ActionDetail {
	replaced := make([]ActionDetail, 0)
	for i := 0; i < len(r.ActionDetails) && i < maxReportActions; i++ {
		if r.ActionDetails[i].Action == actionReplace {
			replaced = append(replaced, r.ActionDetails[i])
		}
	}
	return replaced
}

// ReconciledNotReplaced returns the reconciled files that have no replace entry, in report
// order: the files adoption verified, merged or refreshed without overwriting adopter bytes.
// Every report surface (CLI, MCP) lists these apart from Replaced, so a replaced file shows
// once, with its line delta and backup, and never beside a file that was only verified.
func (r *AdoptReport) ReconciledNotReplaced() []string {
	replaced := r.Replaced()
	skip := make(map[string]bool, len(replaced))
	for _, entry := range replaced {
		skip[entry.Path] = true
	}
	kept := make([]string, 0, len(r.ReconciledFiles))
	for i := 0; i < len(r.ReconciledFiles) && i < maxReportActions; i++ {
		if !skip[r.ReconciledFiles[i]] {
			kept = append(kept, r.ReconciledFiles[i])
		}
	}
	return kept
}

// recordSkipped records a deliberate safety skip as both an action and a warning.
func (r *AdoptReport) recordSkipped(path, details string) {
	r.recordNotApplicable(path, details)
	r.Warnings = append(r.Warnings, path+": "+details)
}

// recordNotApplicable records a surface the manifest's selection leaves out. It is an action,
// not a warning: nothing was refused for safety, the repository declared it does not use it.
func (r *AdoptReport) recordNotApplicable(path, details string) {
	r.ActionDetails = append(r.ActionDetails, ActionDetail{Path: path, Action: actionSkip, Details: details})
}

// addError records a non-fatal failure that the caller must surface.
func (r *AdoptReport) addError(format string, args ...any) {
	r.Errors = append(r.Errors, fmt.Sprintf(format, args...))
}

// addWarning records advisory information that does not fail the adoption.
func (r *AdoptReport) addWarning(format string, args ...any) {
	r.Warnings = append(r.Warnings, fmt.Sprintf(format, args...))
}

// scaffold describes one file that adoption creates when it is missing.
type scaffold struct {
	rel     string      // repository-relative path
	perm    os.FileMode // file mode
	content []byte      // payload written when the file is created
	// verifiedExecutable requests the exact script mode: a verified checkpoint source, the commit-msg script.
	verifiedExecutable bool
	// executeAsRead adds execute bits where the file has read bits, when its owner may not run it: the interceptor and the engine
	// launcher, whose other bits stay as the repository has them, also behind a linked folder of the repository. A script with a #!
	// line and without that bit is a finding of linters (EXE001).
	executeAsRead bool
	// formerMode is the mode an executeAsRead script had before its text was replaced, 0 when it was not.
	formerMode os.FileMode
	// auditLocked marks a file whose bytes praetorctl audit compares with the scaffold: the
	// managed asset families (managed_family.go) and the branch ruleset while the policy
	// requires one (RulesetRequired). Audit fails until such a file holds the scaffold, so
	// --force may overwrite a drifted copy (replaceExisting). Every other scaffold is generated
	// but not audit-verified: a drifted copy is the repository's and is kept, --force included,
	// with a warning; deleting it and re-running adopt regenerates it.
	auditLocked bool
	created     string // action detail when the file is (or would be) written
	verified    string // action detail when an existing file matches content
	// confined writes through contextopt.WriteSnapshotIn, the writer compile-context uses, which
	// follows no symlink below the repository, and refreshes an earlier text through
	// contextopt.ReplaceSnapshotIn. It is set for the files compile-context also reads (the
	// canonical personas). Verified executable scripts also use the root-pinned replacement.
	confined bool
	// prior holds the digest (priorRendering) of every text a Praetor release wrote at rel,
	// keyed to what produced it. An existing file holding one of them, in one consistent
	// line-ending style, is Praetor output nobody edited, so adoption refreshes it to content
	// in that style without --force, as it migrates an earlier lefthook.yml
	// (isPriorLefthookConfig). An edited copy matches no digest and keeps the contract above. A
	// set may hold the current text too: a file that already holds content is verified, never
	// refreshed. A rendered scaffold computes its one earlier text at run time instead, such as
	// the branch ruleset of the repository as the run found it (forge.PriorRulesetDigests).
	prior map[string]string
	// refreshed is the action detail when an earlier Praetor text is refreshed.
	refreshed string
}

// priorRendering reports whether data is one of the earlier Praetor texts digests names, and
// whether data is its CRLF checkout. Every earlier-text set in adoption (labels, lefthook.yml,
// the pinned catalog) is read with it, and the managed asset families' Prior with the same
// util.LookupCanonicalText: a key is util.CanonicalTextDigest of the recorded LF text, so a
// checkout that converted it to CRLF (core.autocrlf on Windows) is still recognised, while an
// edit, a lost final newline or mixed line endings match nothing (HISS-21).
func priorRendering(data []byte, digests map[string]string) (known, crlf bool) {
	_, known, crlf = util.LookupCanonicalText(data, digests)
	return known, crlf
}

// isPriorRendering reports whether data is one of the earlier Praetor texts digests names, in
// either consistent line-ending style (priorRendering).
func isPriorRendering(data []byte, digests map[string]string) bool {
	known, _ := priorRendering(data, digests)
	return known
}

// scaffoldState is what scaffoldFile did with one file, or what it found there.
type scaffoldState int

const (
	// scaffoldWritten: the file was created, refreshed from an earlier Praetor text, or replaced
	// under --force (planned in a dry run).
	scaffoldWritten scaffoldState = iota + 1
	// scaffoldIdentical: an existing file matches the scaffold, line endings aside.
	scaffoldIdentical
	// scaffoldDrifted: an existing file differs from the scaffold and was preserved.
	scaffoldDrifted
	// scaffoldUnverified: an existing file could not be read for comparison and was preserved.
	scaffoldUnverified
)

// write persists data unless the session is a dry run.
func (s *adoptSession) write(path string, data []byte, perm os.FileMode) error {
	if s.opts.DryRun {
		return nil
	}
	return writeRepoFile(path, data, perm)
}

// scaffoldFile creates sc.rel when it is missing. An existing file is compared with sc.content
// first: an earlier Praetor text of it is refreshed, a match is reported as sc.verified, and a
// difference is reported as drift rather than overwritten or passed off as verified. Only when
// Force is set and audit locks the scaffold (auditLocked) is a drifted file overwritten, through
// replaceExisting, so the report lists it as replaced with its line delta and backup, never as
// created.
func (s *adoptSession) scaffoldFile(ctx context.Context, sc scaffold) (scaffoldState, error) {
	full, err := repoFile(s.repoPath, sc.rel)
	if err != nil {
		return 0, err
	}
	if fileExists(full) {
		refreshed, err := s.refreshPriorScaffold(ctx, full, sc)
		if err != nil || refreshed {
			return scaffoldWritten, err
		}
		return s.recordExistingScaffold(ctx, full, sc)
	}
	if err := s.writeScaffold(ctx, full, sc); err != nil {
		return 0, err
	}
	if sc.executeAsRead && !s.opts.DryRun {
		if _, err := s.restoreScaffoldMode(ctx, sc, sc.content); err != nil {
			return 0, fmt.Errorf("mode of %s: %w", sc.rel, err)
		}
	}
	s.planDryRunWrite(sc.rel, sc.content)
	if sc.executeAsRead {
		sc.created += " (executable)"
	}
	s.report.recordCreated(sc.rel, sc.created)
	return scaffoldWritten, nil
}

// refreshPriorScaffold replaces an existing file holding an earlier Praetor text of sc with
// sc.content in the file's own line-ending style (replacePriorText), and reports whether it did. A file that already holds sc.content, line endings aside, is left to
// recordExistingScaffold to verify, and one that cannot be read to report as unverified. A dry
// run reports the refresh it would make.
func (s *adoptSession) refreshPriorScaffold(ctx context.Context, full string, sc scaffold) (bool, error) {
	if len(sc.prior) == 0 {
		return false, nil
	}
	actual, exists, err := contextopt.ObserveSnapshot(ctx, full)
	if err != nil || !exists {
		return false, ctx.Err()
	}
	known, crlf := priorRendering(actual, sc.prior)
	if !known {
		return false, nil
	}
	if current, err := util.CanonicalTextEquivalent(actual, sc.content); err == nil && current {
		return false, nil
	}
	return true, s.replacePriorText(ctx, full, actual, crlf, sc, sc.refreshed)
}

// replacePriorText replaces actual, an unedited earlier Praetor text of sc at full, with
// sc.content in actual's line-ending style (crlf) and records detail. A text file's replacement
// is bound to the observed bytes (publishPriorRefresh), so a file edited in between is not
// overwritten. A dry run records the refresh it would make. It is the one refresh both the
// scaffold earlier-text sets (refreshPriorScaffold) and the managed asset families
// (reconcileManagedFamilyFile) use.
func (s *adoptSession) replacePriorText(ctx context.Context, full string, actual []byte, crlf bool, sc scaffold, detail string) error {
	content := []byte(util.RestoreLineEndings(string(sc.content), crlf))
	gains := sc.executeAsRead && !s.mayRun(full, content)
	if !s.opts.DryRun {
		if err := s.publishPriorRefresh(ctx, full, actual, content, sc); err != nil {
			return fmt.Errorf("refresh %s: %w", sc.rel, err)
		}
		gains = gains && s.mayRun(full, content) // a change of the mode that was refused is a warning
	}
	if gains {
		detail += ", and made it executable"
	}
	s.planDryRunWrite(sc.rel, content)
	s.report.recordReconciled(sc.rel, detail)
	return nil
}

// snapshotModeBits are the permission ceiling for ordinary text snapshots.
const snapshotModeBits os.FileMode = 0o644

// publishPriorRefresh writes content over actual at full. The replacement is bound to actual: it is
// staged beside the file, the bytes are compared again and the stage is renamed over it, so a file
// edited before that comparison is not overwritten and an interrupted run leaves no half a file. A confined
// scaffold goes through the root-pinned writer compile-context uses (contextopt.ReplaceSnapshotIn),
// so a symlink at or below the repository is refused rather than written through, and so does a
// verified checkpoint script, with its distribution mode. The interceptor is published by
// publishInterceptorRefresh.
func (s *adoptSession) publishPriorRefresh(ctx context.Context, full string, actual, content []byte, sc scaffold) error {
	executable := sc.verifiedExecutable || sc.perm&^snapshotModeBits != 0
	options := contextopt.ReplaceOptions{Expected: actual, Exists: true, Mode: sc.perm, VerifiedExecutable: executable}
	switch {
	case sc.confined || sc.verifiedExecutable:
		return contextopt.ReplaceSnapshotIn(ctx, s.repoPath, filepath.FromSlash(sc.rel), content, options)
	case executable:
		if err := s.publishInterceptorRefresh(ctx, full, content, sc, options); err != nil {
			return err
		}
		_, err := s.restoreScaffoldMode(ctx, sc, content)
		return err
	}
	if info, err := os.Stat(full); err == nil && sc.executeAsRead {
		sc.formerMode = info.Mode().Perm() // the writer below takes every execute bit of the engine launcher
	}
	if err := contextopt.ReplaceSnapshot(ctx, full, content, options); err != nil {
		return err
	}
	_, err := s.restoreScaffoldMode(ctx, sc, content)
	return err
}

// mayRun reports whether the script at path, which holds text, can be run as hookRunnable judges it: by the execute bit of its owner, and on
// Windows, which has none, by its #! line. A file it cannot look at counts as one that can.
func (s *adoptSession) mayRun(path string, text []byte) bool {
	info, err := os.Stat(path)
	return err != nil || hookRunnable(info, text, cmp.Or(s.goos, runtime.GOOS)) == nil
}

// publishInterceptorRefresh replaces the interceptor with the reach the earlier write in place had: a symlink that stays inside
// the repository is followed, a file that takes no write is refused and the permission bits are kept up to sc.perm, so 0775
// becomes 0755. A new file is renamed over it only on Linux, where the engine can prove that owner, group, access list and hard
// links stay the same. Elsewhere, where they would change, and in a directory that takes no new file it is rewritten in place, bound to the same
// bytes, and the report warns: such a write is not atomic. A publish that failed later has left a pending file, so its error stands.
func (s *adoptSession) publishInterceptorRefresh(ctx context.Context, full string, content []byte, sc scaffold,
	options contextopt.ReplaceOptions) error {
	root, rel, err := resolvedBelow(s.repoPath, full)
	if err != nil {
		return err
	}
	if err := takesWrite(filepath.Join(root, rel)); err != nil {
		return err
	}
	options.KeepAccess = true
	reason := "a new file could lose its access list, which adoption compares on Linux alone"
	if cmp.Or(s.goos, runtime.GOOS) == "linux" {
		staged := s.stageInterceptor
		if staged == nil {
			staged = contextopt.ReplaceSnapshotIn
		}
		err = staged(ctx, root, rel, content, options)
		switch {
		case errors.Is(err, contextopt.ErrStageRefused):
			reason = "its directory takes no new file"
		case errors.Is(err, contextopt.ErrAccessWouldChange):
			reason = err.Error()
		default:
			return err
		}
	}
	if err := contextopt.RewriteSnapshotIn(ctx, root, rel, content, options); err != nil {
		return interceptorRewriteError(sc.rel, err)
	}
	s.report.addWarning("%s: %s, so it was rewritten in place; an interrupted run could have left it partial", sc.rel, reason)
	return nil
}

// interceptorRewriteError adds the way back to the error of a write in place that was cut off: a later run keeps the partial file
// as an edited one.
func interceptorRewriteError(rel string, err error) error {
	if errors.Is(err, contextopt.ErrPartialRewrite) {
		return fmt.Errorf("%s: %w; delete it and re-run adopt", rel, err)
	}
	return err
}

// resolvedBelow resolves the directory of full and returns the resolved repository and full's place below it, so a writer that
// follows no symlink reaches the file a path through links names. A directory outside the repository is refused.
func resolvedBelow(repoPath, full string) (root, rel string, err error) {
	abs, err := filepath.Abs(repoPath)
	if err != nil {
		return "", "", err
	}
	if root, err = util.ResolveExistingAncestor(abs); err != nil {
		return "", "", err
	}
	dir, err := util.ResolveExistingAncestor(filepath.Dir(full))
	if err != nil {
		return "", "", err
	}
	rel, err = filepath.Rel(root, filepath.Join(dir, filepath.Base(full)))
	if err != nil || !filepath.IsLocal(rel) {
		return "", "", fmt.Errorf("%w: %s leaves the repository", util.ErrPathEscapesRoot, full)
	}
	return root, rel, nil
}

// takesWrite opens path for writing and closes it again, changing nothing. A file the write in place could not open stays refused,
// although a rename over it needs no right on the file itself.
func takesWrite(path string) (err error) {
	// #nosec G304 -- path is the resolved interceptor below the adopted repository (resolvedBelow).
	file, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return fmt.Errorf("the file takes no write, so it is kept: %w", err)
	}
	return file.Close()
}

// writeScaffold persists sc at full unless the session is a dry run, through the root-pinned
// writer when sc is confined.
func (s *adoptSession) writeScaffold(ctx context.Context, full string, sc scaffold) error {
	if sc.verifiedExecutable && !s.opts.DryRun {
		options := contextopt.ReplaceOptions{Mode: sc.perm, VerifiedExecutable: true}
		return contextopt.ReplaceSnapshotIn(ctx, s.repoPath, filepath.FromSlash(sc.rel), sc.content, options)
	}
	if !sc.confined || s.opts.DryRun {
		return s.write(full, sc.content, sc.perm)
	}
	if err := contextopt.WriteSnapshotIn(ctx, s.repoPath, filepath.FromSlash(sc.rel), sc.content, sc.perm); err != nil {
		return fmt.Errorf("write %s: %w", sc.rel, err)
	}
	return nil
}

// recordExistingScaffold classifies an existing file against its scaffold and records the
// result. A file that cannot be read is preserved and reported as unverified: a file that
// exists is not evidence of anything until its content has been compared, and there are no
// bytes to back up. A drifted file is replaced when Force is set and audit locks the scaffold
// (auditLocked), a file with mixed line endings included, since it cannot hold the scaffold's
// text, and preserved otherwise.
func (s *adoptSession) recordExistingScaffold(ctx context.Context, full string, sc scaffold) (scaffoldState, error) {
	actual, _, readErr := contextopt.ObserveSnapshot(ctx, full)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return 0, ctxErr
	}
	identical, err := false, readErr
	if readErr == nil {
		identical, err = util.CanonicalTextEquivalent(actual, sc.content)
	}
	switch {
	case readErr == nil && !identical && sc.auditLocked && s.opts.Force:
		return s.replaceScaffold(ctx, full, sc, actual)
	case err != nil:
		s.report.recordReconciled(sc.rel, "Existing file preserved unverified: "+err.Error())
		s.report.addWarning("%s: existing file preserved but not compared with the scaffold: %v", sc.rel, err)
		return scaffoldUnverified, nil
	case identical:
		return s.verifyScaffoldMode(ctx, sc, actual)
	}
	note := scaffoldDriftNote(sc.auditLocked, actual, sc.content, s.forceCommand())
	s.report.recordReconciled(sc.rel, note)
	s.report.addWarning("%s: %s", sc.rel, lowerFirst(note))
	return scaffoldDrifted, nil
}

// verifyScaffoldMode repairs a matching executable script using its observed checkout bytes.
// Windows has no POSIX execute bit to reconcile.
func (s *adoptSession) verifyScaffoldMode(ctx context.Context, sc scaffold, actual []byte) (scaffoldState, error) {
	mode, err := s.restoreScaffoldMode(ctx, sc, actual)
	if err != nil {
		return 0, fmt.Errorf("verify mode of %s: %w", sc.rel, err)
	}
	if mode != 0 {
		s.planDryRunWrite(sc.rel, actual)
		s.report.recordReconciled(sc.rel, fmt.Sprintf("Restored file mode to %04o", mode))
		return scaffoldWritten, nil
	}
	s.report.recordReconciled(sc.rel, sc.verified)
	return scaffoldIdentical, nil
}

// restoreScaffoldMode gives the script of sc, which holds actual, the mode sc asks for, and returns that mode, 0 when nothing was
// to change. An executeAsRead script that takes no mode change is kept and named in a warning: a hook runs it through its interpreter.
func (s *adoptSession) restoreScaffoldMode(ctx context.Context, sc scaffold, actual []byte) (os.FileMode, error) {
	root, rel := s.repoPath, sc.rel
	if sc.executeAsRead {
		full, err := repoFile(s.repoPath, rel)
		if err != nil {
			return 0, err
		}
		if root, sc.rel, err = resolvedBelow(s.repoPath, full); err != nil {
			return 0, err
		}
	} else if !sc.verifiedExecutable {
		return 0, nil
	}
	mode, err := s.repairScaffoldMode(ctx, root, sc, actual)
	if err != nil && sc.executeAsRead && ctx.Err() == nil {
		s.report.addWarning("%s: starts with #! and could not be made executable: %v", rel, err)
		return 0, nil
	}
	return mode, err
}

// scriptMode returns the mode the script of sc gets that has now. An executeAsRead script keeps its own one when the owner may run it, as a
// link does, and else gets an execute bit for each read bit. After a refresh its own one is that of the file the refresh replaced, up to
// 0755, unless somebody changed the mode since.
func (sc scaffold) scriptMode(now os.FileMode) os.FileMode {
	if !sc.executeAsRead {
		return sc.perm
	}
	if sc.formerMode != 0 && now == sc.formerMode&snapshotModeBits {
		now = sc.formerMode & execPerm
	}
	if now&0o100 == 0 {
		now |= now & 0o444 >> 2
	}
	return now
}

// repairScaffoldMode pins the script's parent below root and serializes repairs with snapshot writers. It returns the mode it set, or would
// set in a dry run, and 0 when nothing was to change.
func (s *adoptSession) repairScaffoldMode(ctx context.Context, root string, sc scaffold, actual []byte) (mode os.FileMode, err error) {
	ctx, cancel := context.WithTimeout(ctx, contextopt.MaxDuration)
	defer cancel()
	rel := filepath.FromSlash(sc.rel)
	dir, err := contextopt.OpenDirectoryIn(ctx, root, filepath.Dir(rel))
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	name := filepath.Base(rel)
	before, err := dir.Lstat(name)
	if err != nil {
		return 0, err
	}
	if mode = sc.scriptMode(before.Mode().Perm()); before.Mode().Perm() == mode {
		return 0, nil // a link to the script has every bit, so it ends here
	}
	if !before.Mode().IsRegular() {
		return 0, errors.New("an executable scaffold must be a regular file")
	}
	if s.opts.DryRun {
		return mode, nil
	}
	unlock, err := contextopt.LockDirectory(ctx, dir)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, unlock()) }()
	// A FIFO swapped in after Lstat must not block the open.
	file, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	return chmodVerifiedScript(ctx, file, before, actual, sc.scriptMode)
}

// chmodVerifiedScript compares the exact checkout bytes and changes only the descriptor it read, to what wanted makes of the mode the file has
// by then: somebody may have changed it since before. It returns that mode.
func chmodVerifiedScript(ctx context.Context, file *os.File, before os.FileInfo, actual []byte, wanted func(now os.FileMode) os.FileMode) (os.FileMode, error) {
	data, err := io.ReadAll(io.LimitReader(file, int64(len(actual))+1))
	if err != nil {
		return 0, err
	}
	if !bytes.Equal(data, actual) {
		return 0, errors.New("checkpoint script changed before mode repair")
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	opened, err := file.Stat()
	if err != nil {
		return 0, err
	}
	if !os.SameFile(before, opened) {
		return 0, errors.New("checkpoint script changed while opening")
	}
	mode := wanted(opened.Mode().Perm())
	return mode, file.Chmod(mode)
}

// replaceScaffold overwrites the drifted file at full, which held actual, with sc.content under
// --force, through the writer that creates the scaffold.
func (s *adoptSession) replaceScaffold(ctx context.Context, full string, sc scaffold, actual []byte) (scaffoldState, error) {
	err := s.replaceExisting(ctx, replacement{
		rel: sc.rel, before: actual, after: sc.content, detail: sc.created,
		publish: func(ctx context.Context) error { return s.writeScaffold(ctx, full, sc) },
	})
	if err != nil {
		return 0, err
	}
	return scaffoldWritten, nil
}

// scaffoldDriftNote says what an operator can do about a drifted file, which holds actual where
// the scaffold writes content: --force regenerates only a file audit locks (auditLocked). Every
// other file is not audit-verified and stays, --force included; the note counts the lines
// regenerating it would remove and add (lineDeltaCounts) and says how to regenerate it. rerun is
// the forced re-adoption that regenerates an audit-locked file (ForceCommand).
func scaffoldDriftNote(auditLocked bool, actual, content []byte, rerun string) string {
	if auditLocked {
		return "Existing file differs from the scaffold adoption writes; preserved, not verified (" + rerun + " regenerates it)"
	}
	counts := lineDeltaCounts(util.LineDeltaOf(string(actual), string(content), 0))
	return "Existing file differs from the scaffold adoption writes (" + counts + "); not audit-verified; kept, " +
		"--force included (delete it and re-run adopt to regenerate it)"
}
