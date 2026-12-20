// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/cordanaLLM/praetor/internal/mergecheck"
)

// mergeCheckTimeout bounds the entire merge-check command (HISS-02).
const mergeCheckTimeout = 2 * time.Minute

// runMergeCheck executes praetorctl merge-check [--staged [--stage-fixed] | --range <a>..<b>].
// Order: engine-dropped-hunk-gate-20261027.
func runMergeCheck(args []string) error {
	fs := flag.NewFlagSet("merge-check", flag.ContinueOnError)
	commitRange := fs.String("range", "", "Commit range to inspect (default origin default branch..HEAD)")
	repoDir := fs.String("dir", ".", "Repository root directory")
	staged := fs.Bool("staged", false, "Inspect staged merge index against HEAD and MERGE_HEAD")
	stageFixed := fs.Bool("stage-fixed", false, "Overlay pre-commit stage_fixed working-tree outputs onto a shadow index")
	rest, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(rest) > 1 || (len(rest) == 1 && *commitRange != "") {
		return fmt.Errorf("merge-check accepts at most one range argument, got %q", rest)
	}
	if len(rest) == 1 {
		*commitRange = rest[0]
	}
	if *stageFixed && !*staged {
		return errors.New("merge-check: --stage-fixed requires --staged")
	}
	if *staged && *commitRange != "" {
		return errors.New("merge-check: --staged cannot be combined with --range")
	}

	ctx, cancel := context.WithTimeout(context.Background(), mergeCheckTimeout)
	defer cancel()

	opts := mergecheck.Options{
		RepoDir:    *repoDir,
		Range:      *commitRange,
		Staged:     *staged,
		StageFixed: *stageFixed,
	}
	res, err := mergecheck.Check(ctx, opts)
	if err != nil {
		return fmt.Errorf("merge-check: %w", err)
	}

	return emitMergeCheckResult(res, *staged)
}

// emitMergeCheckResult prints findings, notices, and summary status for a merge-check run.
func emitMergeCheckResult(res *mergecheck.Result, staged bool) error {
	for i := 0; i < len(res.Notices) && i < mergecheck.DefaultMaxMerges; i++ {
		fmt.Println(res.Notices[i])
	}
	if res.MergesCount == 0 {
		if !staged && len(res.Notices) == 0 {
			fmt.Printf("merge-check: no merge commits in range %s\n", res.Range)
		}
		return nil
	}
	if len(res.Findings) > 0 {
		for i := 0; i < len(res.Findings) && i < mergecheck.DefaultMaxMerges; i++ {
			fmt.Println(mergecheck.FormatFinding(res.Findings[i]))
		}
		fmt.Fprintln(os.Stderr, "Fix: resolve inside conflict markers, re-merge.")
		return exitStatusError{code: 1}
	}
	if verified := res.MergesCount - len(res.Notices); verified > 0 {
		fmt.Printf("[PASS] merge-check: %d merge commit(s) verified in %s: clean\n", verified, res.Range)
	}
	return nil
}
