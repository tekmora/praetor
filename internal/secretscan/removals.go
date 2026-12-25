// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package secretscan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/tools/secrets/rules"
)

// verifySecretRemovals requires evidence for each disappearing row. Only a named,
// reasoned prune may retire unreachable debt. All refs count, even foreign remotes.
func verifySecretRemovals(ctx context.Context, opts RecordOptions, previous, current []baseline.Infraction) ([]baseline.Infraction, error) {
	if opts.Prune != "" && strings.TrimSpace(opts.Reason) == "" {
		return nil, errors.New("--prune requires a nonempty --reason")
	}
	candidates := removalCandidates(previous, current)
	if len(candidates) == 0 && opts.Prune == "" {
		return current, nil
	}
	ctx, cancel := context.WithTimeout(ctx, ScanTimeout)
	defer cancel()
	reachable, err := reachableCommits(ctx, opts.Dir)
	if err != nil {
		return nil, err
	}
	if opts.Prune != "" {
		keepUnreachable(candidates, reachable)
		return pruneAllowance(previous, candidates, opts.Prune)
	}
	if err := verifyReachable(ctx, opts.Options, previous, candidates, reachable); err != nil {
		return nil, err
	}
	if len(candidates) > 0 {
		return nil, removalRefusal(previous, candidates)
	}
	return current, nil
}

// keepUnreachable limits explicit pruning to identified commits outside all refs.
func keepUnreachable(candidates map[int]string, reachable map[string]bool) {
	for i, commit := range candidates {
		if commit == "" || reachable[commit] {
			delete(candidates, i)
		}
	}
}

// verifyReachable removes a candidate from the pending set only after a clean direct scan.
func verifyReachable(ctx context.Context, opts Options, previous []baseline.Infraction, candidates map[int]string, reachable map[string]bool) error {
	for i, commit := range candidates {
		if !reachable[commit] {
			continue
		}
		if err := proveBlobClean(ctx, opts, previous[i], commit); err != nil {
			return fmt.Errorf("cannot verify HISS-12 fingerprint %q: %w", previous[i].Fingerprint, err)
		}
		delete(candidates, i)
	}
	return nil
}

// checkOmissions catches a partial history report that included the control but missed known debt.
func checkOmissions(ctx context.Context, opts Options, previous []baseline.Infraction, findings []Finding) error {
	pending := removalCandidates(previous, secretFindingsToInfractions(findings, opts.Dir))
	if len(pending) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, ScanTimeout)
	defer cancel()
	reachable, err := reachableCommits(ctx, opts.Dir)
	if err != nil {
		return err
	}
	return verifyReachable(ctx, opts, previous, pending, reachable)
}

// reachableCommits never consumes partial output, including when RunGit reaches its stream cap.
func reachableCommits(ctx context.Context, dir string) (map[string]bool, error) {
	git := historyGit(ctx)
	if err := rules.VerifyHistory(dir, git); err != nil {
		return nil, err
	}
	history, err := git(dir, "", "rev-list", "--all")
	if err != nil {
		return nil, fmt.Errorf("cannot verify commits with git rev-list (%d MiB output limit per stream): %w", util.MaxCommandOutputBytes>>20, err)
	}
	reachable := make(map[string]bool)
	for line := range strings.Lines(history) {
		id := strings.TrimSpace(line)
		if !util.ValidGitObjectID(id) {
			return nil, errors.New("invalid git rev-list commit ID")
		}
		reachable[id] = true
	}
	return reachable, nil
}

// proveBlobClean ties the proof to the recorded path and rule and reads the original bytes,
// including leading and trailing whitespace. A missing path is not a clean file.
func proveBlobClean(ctx context.Context, opts Options, inf baseline.Infraction, commit string) error {
	key := fmt.Sprintf("%s:%s:%s:%d", commit, inf.FilePath, inf.Message, inf.LineNumber)
	if inf.Fingerprint != key || !rules.ValidPath(inf.FilePath) || inf.Message == "" {
		return errors.New("inconsistent path or rule in fingerprint")
	}
	isolated, err := util.WithGitProbeEnvironment(ctx)
	if err != nil {
		return err
	}
	result, err := util.RunGitBytes(isolated, opts.Dir, util.MaxCommandOutputBytes, "cat-file", "blob", commit+":"+inf.FilePath)
	if err != nil {
		return fmt.Errorf("git cat-file blob: %w", util.CommandDiagnostic(err, result.Stderr))
	}
	if bytes.IndexByte(result.Stdout, 0) >= 0 {
		return errors.New("cannot establish a clean text scan for a binary blob")
	}
	return scanBlob(ctx, opts, inf, result.Stdout)
}

// scanBlob scans an exact, private copy under its original relative path. The file
// control must be detected in this invocation too. Never log historical blob bytes.
func scanBlob(ctx context.Context, opts Options, inf baseline.Infraction, data []byte) (err error) {
	root, err := os.MkdirTemp("", "praetor-blob-*")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(root)) }()
	if err := util.MkdirConfined(root, filepath.Dir(inf.FilePath), util.SecureDirPerm); err != nil {
		return err
	}
	if err := util.WriteFileConfinedExclusive(root, inf.FilePath, data, util.SecureFilePerm); err != nil {
		return err
	}
	if err := util.WriteFileConfinedExclusive(root, rules.CanaryFile, []byte(rules.CanaryLine()), util.SecureFilePerm); err != nil {
		return err
	}
	cfg, err := blobConfig(opts)
	if err != nil {
		return err
	}
	opts.Dir, opts.ConfigPath = root, cfg
	findings, err := scanReport(ctx, opts, rules.GitEnvironment(), "dir", ".")
	if err != nil {
		return err
	}
	findings, err = rules.WithoutCanary(findings, "")
	if err != nil {
		return err
	}
	for _, f := range findings {
		if f.RuleID == inf.Message {
			return fmt.Errorf("rule %q still matches the recorded blob", inf.Message)
		}
	}
	return nil
}

// blobConfig resolves the history scan's config before moving into the private directory.
func blobConfig(opts Options) (string, error) {
	cfg := opts.ConfigPath
	if cfg == "" {
		cfg = DefaultConfig
		if _, err := os.Stat(filepath.Join(opts.Dir, cfg)); errors.Is(err, os.ErrNotExist) {
			return "", nil
		} else if err != nil {
			return "", err
		}
	}
	if !filepath.IsAbs(cfg) {
		cfg = filepath.Join(opts.Dir, cfg)
	}
	return filepath.Abs(cfg)
}

// removalCandidates maps each disappearing row to its commit, or the empty string for a legacy key.
func removalCandidates(previous, current []baseline.Infraction) map[int]string {
	found := make(map[string]int, len(current))
	for _, inf := range current {
		if inf.RuleID == BaselineRuleID && inf.Fingerprint != "" {
			found[inf.Fingerprint]++
		}
	}
	pending := make(map[int]string)
	for i, inf := range previous {
		if inf.RuleID != BaselineRuleID {
			continue
		}
		if found[inf.Fingerprint] > 0 {
			found[inf.Fingerprint]--
			continue
		}
		commit, _, ok := strings.Cut(inf.Fingerprint, ":")
		if !ok || !util.ValidGitObjectID(commit) {
			commit = ""
		}
		pending[i] = strings.ToLower(commit)
	}
	return pending
}

// allowanceKey uses the ratchet's file and line key when the original fingerprint is empty.
func allowanceKey(inf baseline.Infraction) string {
	single := []baseline.Infraction{inf}
	baseline.AssignFingerprints(single)
	return single[0].Fingerprint
}

// removalRefusal names every unverified entry and the command that can retire it.
func removalRefusal(previous []baseline.Infraction, pending map[int]string) error {
	var reasons []string
	for i, inf := range previous {
		commit, missing := pending[i]
		if !missing {
			continue
		}
		why := "outside the scanned history"
		if commit == "" {
			why = "without a commit ID"
		}
		reasons = append(reasons, fmt.Sprintf("HISS-12 fingerprint %q %s", allowanceKey(inf), why))
	}
	return fmt.Errorf("cannot verify %s: restore the missing refs or correct missing commit IDs; only for unreachable commits use go run ./tools/secrets/cmd/prune --path=<repository> --prune=<fingerprint> --reason=<why> from a Praetor checkout", strings.Join(reasons, ", "))
}

// pruneAllowance keeps every other secret entry, even one a normal re-record would remove.
func pruneAllowance(previous []baseline.Infraction, pending map[int]string, key string) ([]baseline.Infraction, error) {
	kept := make([]baseline.Infraction, 0, len(previous))
	removed := false
	for i, inf := range previous {
		if inf.RuleID != BaselineRuleID {
			continue
		}
		if allowanceKey(inf) != key {
			kept = append(kept, inf)
			continue
		}
		if removed {
			return nil, fmt.Errorf("ambiguous --prune=%q: multiple entries match", key)
		}
		if _, ok := pending[i]; !ok {
			return nil, fmt.Errorf("--prune=%q is reachable, still reported or lacks a commit ID", key)
		}
		removed = true
	}
	if !removed {
		return nil, fmt.Errorf("--prune=%q names no HISS-12 allowance", key)
	}
	return kept, nil
}
