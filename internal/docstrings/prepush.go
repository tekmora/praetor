// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package docstrings

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	maxPrePushBytes     = 1 << 20
	maxPrePushLines     = 4096
	maxPrePushLineBytes = 4096
	maxLsRemoteLines    = 64
	maxLandedBases      = 16
	prePushReadTimeout  = 30 * time.Second
	defaultRemoteName   = "origin"
	checkpointPrefix    = "checkpoint/"
)

// PrePushUpdate represents one non-delete ref update line from git's pre-push stdin protocol.
type PrePushUpdate struct {
	LocalRef  string
	LocalOID  string
	RemoteRef string
	RemoteOID string
}

// DefaultBaseRef resolves the remote default branch reference (<remote>/<branch>) by asking the
// remote first via `git ls-remote --symref <remote> HEAD` and falling back to
// forge.RepositoryDefaultBranch when the remote cannot answer. The second return value names
// which answer was used ("remote" or "local").
func DefaultBaseRef(ctx context.Context, repoDir, remote string) (string, string, error) {
	if ctx == nil {
		return "", "", errors.New("resolving default base ref requires a context")
	}
	if remote == "" {
		remote = defaultRemoteName
	}
	if branch := remoteDefaultBranch(ctx, repoDir, remote); branch != "" {
		return remote + "/" + branch, remoteAnswer, nil
	}
	branch, err := forge.RepositoryDefaultBranch(ctx, repoDir, nil)
	if err != nil {
		return "", "", fmt.Errorf("resolve default branch: %w", err)
	}
	return remote + "/" + branch, "local", nil
}

// remoteAnswer marks a default branch that the remote itself named. Any other one is read from the local copies and may be stale.
const remoteAnswer = "remote"

// DefaultRef is the default branch as <remote>/<branch>, with the answer that named it ("remote" or "local").
type DefaultRef struct{ Name, Source string }

// tracking is the full name of the remote-tracking branch, so that no local branch or tag of the same short name takes its place.
func (d DefaultRef) tracking() string { return "refs/remotes/" + d.Name }

// direct returns the full name of the tracking branch of d when a merge base with it may take work out of the count. It refuses what
// the pre-push hook of this repository refuses as a base (new_branch_base, pin_target and target_default_ref in
// .config/lefthook/scripts/hooks.py): a symbolic ref, which can stand for any history, and a checkpoint branch, whose commits have
// passed no strict gate.
func (d DefaultRef) direct(ctx context.Context, repoDir string) (string, error) {
	ref := d.tracking()
	if _, branch, _ := strings.Cut(d.Name, "/"); strings.HasPrefix(branch, checkpointPrefix) {
		return "", fmt.Errorf("%s is a checkpoint branch", ref)
	}
	// git answers 0 with the target for a symbolic ref, and 1 for a ref of its own and for one that is not there.
	target, err := readGit(ctx, repoDir, "symbolic-ref", "--quiet", "--", ref)
	switch {
	case err == nil:
		return "", fmt.Errorf("%s is a symbolic ref to %s", ref, target)
	case !util.GitAnsweredUnset(ctx, err):
		return "", fmt.Errorf("symbolic ref %s not read: %w", ref, err)
	}
	return ref, nil
}

// AskDefaultRef returns a function that asks remote for its default branch at the first call and keeps the answer. All ranges of one push
// share it, because a remote that does not answer costs the whole limit of a read each time.
func AskDefaultRef(ctx context.Context, repoDir, remote string) func() (DefaultRef, error) {
	return sync.OnceValues(func() (DefaultRef, error) {
		name, source, err := DefaultBaseRef(ctx, repoDir, remote)
		return DefaultRef{Name: name, Source: source}, err
	})
}

// remoteDefaultBranch queries <remote>'s symbolic HEAD via `git ls-remote --symref <remote> HEAD`,
// matching the Python pre-push hook's remote_default_ref. It returns "" when the remote cannot
// answer or reports no symbolic HEAD ref within maxLsRemoteLines.
func remoteDefaultBranch(ctx context.Context, repoDir, remote string) string {
	gitCtx, cancel := context.WithTimeout(ctx, gitReadTimeout)
	defer cancel()
	out, err := util.RunGit(gitCtx, repoDir, "ls-remote", "--symref", remote, "HEAD")
	if err != nil {
		return ""
	}
	return parseRemoteDefaultBranch(out)
}

// parseRemoteDefaultBranch extracts the branch name from `git ls-remote --symref` output,
// inspecting at most maxLsRemoteLines lines.
func parseRemoteDefaultBranch(out string) string {
	lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
	limit := min(len(lines), maxLsRemoteLines)
	for i := 0; i < limit; i++ {
		fields := strings.Fields(lines[i])
		if len(fields) >= 3 && fields[0] == "ref:" && fields[2] == "HEAD" {
			if branch, ok := strings.CutPrefix(fields[1], "refs/heads/"); ok && branch != "" {
				return branch
			}
		}
	}
	return ""
}

// ParsePrePushStdin reads and validates git pre-push ref lines from r under ctx, skipping ref deletions.
func ParsePrePushStdin(ctx context.Context, r io.Reader) ([]PrePushUpdate, error) {
	raw, err := readPrePushBytes(ctx, r)
	if err != nil {
		return nil, err
	}
	text := strings.TrimSuffix(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	if strings.TrimSpace(text) == "" {
		return nil, nil
	}
	lines := strings.Split(text, "\n")
	if len(lines) > maxPrePushLines {
		return nil, fmt.Errorf("pre-push stdin exceeds %d lines", maxPrePushLines)
	}
	updates := make([]PrePushUpdate, 0, len(lines))
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "" {
			continue
		}
		u, err := parsePrePushLine(lines[i])
		if err != nil {
			return nil, err
		}
		if !isZeroOID(u.LocalOID) {
			updates = append(updates, u)
		}
	}
	return updates, nil
}

// readPrePushBytes reads at most maxPrePushBytes+1 bytes from r while obeying ctx's deadline.
func readPrePushBytes(ctx context.Context, r io.Reader) ([]byte, error) {
	if ctx == nil {
		return nil, errors.New("pre-push stdin requires a context")
	}
	if r == nil {
		return nil, errors.New("pre-push stdin reader is nil")
	}
	ctx, cancel := context.WithTimeout(ctx, prePushReadTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("read pre-push stdin timed out: %w", err)
	}
	type readResult struct {
		raw []byte
		err error
	}
	done := make(chan readResult, 1)
	go func() {
		raw, err := io.ReadAll(io.LimitReader(r, maxPrePushBytes+1))
		done <- readResult{raw: raw, err: err}
	}()
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("read pre-push stdin timed out: %w", ctx.Err())
	case res := <-done:
		if res.err != nil {
			return nil, fmt.Errorf("read pre-push stdin: %w", res.err)
		}
		if len(res.raw) > maxPrePushBytes {
			return nil, fmt.Errorf("pre-push stdin exceeds %d bytes", maxPrePushBytes)
		}
		return res.raw, nil
	}
}

// parsePrePushLine parses one "<local ref> <local oid> <remote ref> <remote oid>" line.
func parsePrePushLine(line string) (PrePushUpdate, error) {
	if len(line) > maxPrePushLineBytes {
		return PrePushUpdate{}, fmt.Errorf("pre-push stdin line exceeds %d bytes", maxPrePushLineBytes)
	}
	fields := strings.Fields(line)
	if len(fields) != 4 || !util.ValidGitObjectID(fields[1]) || !util.ValidGitObjectID(fields[3]) {
		return PrePushUpdate{}, fmt.Errorf("malformed pre-push ref input %q: expected <local-ref> <local-oid> <remote-ref> <remote-oid>", line)
	}
	return PrePushUpdate{
		LocalRef:  fields[0],
		LocalOID:  fields[1],
		RemoteRef: fields[2],
		RemoteOID: fields[3],
	}, nil
}

// isZeroOID reports whether oid consists entirely of '0' characters.
func isZeroOID(oid string) bool {
	if len(oid) == 0 {
		return false
	}
	for i := 0; i < len(oid); i++ {
		if oid[i] != '0' {
			return false
		}
	}
	return true
}

// ResolvePrePushBase resolves the base commit OID for a pushed update or returns a skip reason. The replaced remote head is the base when
// git answers that the new head holds it. A new branch, a rewritten one and a question that git did not answer take the merge base with
// the default branch instead: a range from there leaves out only what the default branch holds. defaultRef is called in those cases only.
func ResolvePrePushBase(ctx context.Context, repoDir, localOID, remoteOID string, defaultRef func() (DefaultRef, error)) (string, string) {
	var unread string
	if !isZeroOID(remoteOID) {
		held, err := isAncestorCommit(ctx, repoDir, remoteOID, localOID)
		if held {
			return remoteOID, ""
		}
		if err != nil {
			unread = "; " + err.Error()
		}
	}
	base, reason := defaultBase(ctx, repoDir, localOID, defaultRef)
	if base == "" {
		reason += unread
	}
	return base, reason
}

// defaultBase returns the merge base of localOID with the default branch, or "" and why there is none.
func defaultBase(ctx context.Context, repoDir, localOID string, defaultRef func() (DefaultRef, error)) (string, string) {
	ref, err := defaultRef()
	if err != nil {
		return "", err.Error()
	}
	out, err := readGit(ctx, repoDir, "merge-base", localOID, ref.tracking())
	if err != nil || out == "" {
		return "", noMergeBase(ctx, fmt.Sprintf("no merge base with %s (%s)", ref.Name, ref.Source), err)
	}
	return out, ""
}

// noMergeBase completes the reason why git gave no merge base. A read that failed is named, so it does not pass for two histories
// without a common commit.
func noMergeBase(ctx context.Context, reason string, err error) string {
	if err == nil || util.GitAnsweredUnset(ctx, err) {
		return reason
	}
	return fmt.Sprintf("%s: %v", reason, err)
}

// LandedMerge returns what base..head holds from a merge of the default branch: base as the old head of the range, and every merge base
// of head and the default branch. It does so when the range holds a commit that remote already has and base lacks one of those merge bases.
// A range of new commits alone returns the zero value, and defaultRef, which asks the remote, is not called for it. The note names the
// reason when the merge bases stay unknown, the tracking branch may not vouch for them (direct) or git does not answer whether base holds
// one of them; every changed function of the range counts then.
func LandedMerge(ctx context.Context, repoDir, remote, base, head string, defaultRef func() (DefaultRef, error)) (Landed, string) {
	bases, note := landedBases(ctx, repoDir, remote, base, head, defaultRef)
	for _, merged := range bases {
		held, err := isAncestorCommit(ctx, repoDir, merged, base)
		if err != nil {
			return Landed{}, err.Error()
		}
		if !held {
			return Landed{Old: base, Defaults: bases}, ""
		}
	}
	return Landed{}, note
}

// landedBases returns every merge base of head and the default branch when base..head holds a commit that remote already has, and the
// reason when they stay unknown or are not to be trusted.
func landedBases(ctx context.Context, repoDir, remote, base, head string, defaultRef func() (DefaultRef, error)) (bases []string, note string) {
	all, err := readGit(ctx, repoDir, "rev-list", "--count", base+".."+head)
	if err != nil {
		return nil, fmt.Sprintf("commits of the range unknown: %v", err)
	}
	own, err := readGit(ctx, repoDir, "rev-list", "--count", base+".."+head, "--not", "--remotes="+remote)
	if err != nil {
		return nil, fmt.Sprintf("new commits of the range unknown: %v", err)
	}
	if strings.TrimSpace(all) == strings.TrimSpace(own) {
		return nil, ""
	}
	ref, err := defaultRef()
	if err != nil {
		return nil, err.Error()
	}
	if ref.Source != remoteAnswer {
		return nil, remote + " did not name its default branch"
	}
	tracking, err := ref.direct(ctx, repoDir)
	if err != nil {
		return nil, err.Error()
	}
	out, err := readGit(ctx, repoDir, "merge-base", "--all", head, tracking)
	bases = strings.Fields(out)
	if err != nil || len(bases) == 0 {
		return nil, noMergeBase(ctx, "no merge base with "+ref.Name, err)
	}
	if len(bases) > maxLandedBases {
		return nil, fmt.Sprintf("%d merge bases with %s, more than %d", len(bases), ref.Name, maxLandedBases)
	}
	return bases, ""
}

// readGit runs one local git command with a time limit of its own, so a slow answer of the remote before it takes nothing from it.
func readGit(ctx context.Context, repoDir string, args ...string) (string, error) {
	gitCtx, cancel := context.WithTimeout(ctx, gitReadTimeout)
	defer cancel()
	return util.RunGit(gitCtx, repoDir, args...)
}

// isAncestorCommit tells whether ancestor is a commit reachable from oid, as git answers it: exit status 0 for yes, 1 for no. Every other
// end is no answer and comes back as an error that names the question: a commit that is not held here, such as the remote head that a
// force push replaces, a failed read and a time limit.
func isAncestorCommit(ctx context.Context, repoDir, ancestor, oid string) (bool, error) {
	_, err := readGit(ctx, repoDir, "merge-base", "--is-ancestor", ancestor, oid)
	switch {
	case err == nil:
		return true, nil
	case util.GitAnsweredUnset(ctx, err):
		return false, nil
	}
	return false, fmt.Errorf("whether %s is in %s not read: %w", ancestor, oid, err)
}
