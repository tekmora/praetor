// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

// The hosted gate and the reuse-lint hook go into every repository that declares REUSE, unless its
// manifest declines reuse-gate. Adoption does not try to recognise a licence gate of the
// repository's own: a wrong guess there took the licence check away. Where a workflow or a script
// of the repository holds the word reuse, one warning says two gates may run and how to keep one.

// reuseWordPaths are where a licence gate of the repository's own would be written or called
// from: workflows, composite actions and scripts.
var reuseWordPaths = []string{
	".github/workflows", ".github/actions",
	":(glob)**/*.sh", ":(glob)**/*.bash", ":(glob)**/*.ps1", ":(glob)**/scripts/**", ":(glob)**/ci/**",
	":(glob)**/Makefile", ":(glob)**/*.mk", ":(glob)**/justfile", ":(glob)**/package.json",
}

// ownedByAdoption reports whether rel is a file of the managed inventory (managedArtifacts).
func ownedByAdoption(patterns []string, rel string) bool {
	return slices.ContainsFunc(patterns, func(pattern string) bool {
		pattern = strings.TrimPrefix(pattern, "/")
		if strings.HasSuffix(pattern, "/") {
			return strings.HasPrefix(rel, pattern)
		}
		matched, err := path.Match(pattern, rel)
		return err == nil && matched
	})
}

// gitFilesHolding returns, sorted, the files of the checkout that git grep with args names: the tracked ones, and the untracked
// ones outside the ignore rules. git grep --untracked alone skips a tracked file an ignore rule matches. A file git cannot read is an
// error: git names it on standard error and answers as if it held nothing.
func gitFilesHolding(ctx context.Context, repoPath string, args ...string) ([]string, error) {
	var files []string
	for _, untracked := range [2]bool{false, true} {
		command := []string{"grep", "-l", "-z", "--fixed-strings"}
		if untracked {
			command = append(command, "--untracked")
		}
		answer, status, err := util.RunGitProbeStatus(ctx, repoPath, util.MaxCommandOutputBytes, append(command, args...)...)
		if err != nil {
			return nil, err
		}
		if said := strings.TrimSpace(string(answer.Stderr)); said != "" {
			first, _, _ := strings.Cut(said, "\n")
			return nil, fmt.Errorf("git grep did not read every file: %s", first)
		}
		if status == 0 {
			files = append(files, strings.Split(strings.TrimSuffix(string(answer.Stdout), "\x00"), "\x00")...)
		}
	}
	slices.Sort(files)
	return slices.Compact(files), nil
}

// filesHoldingReuse returns the files of reuseWordPaths that hold the word reuse in any case,
// those adoption writes apart. The Makefile counts: adoption owns a block of it, not the whole.
func (s *adoptSession) filesHoldingReuse(ctx context.Context) ([]string, error) {
	holding, err := gitFilesHolding(ctx, s.repoPath, append([]string{"-I", "-i", "-w", "-e", "reuse", "--"}, reuseWordPaths...)...)
	if err != nil || len(holding) == 0 {
		return nil, err
	}
	owned, err := sessionManagedArtifacts(ctx, s)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, name := range holding {
		if name == makefileName || !ownedByAdoption(owned, name) {
			files = append(files, name)
		}
	}
	return files, nil
}

// warnOwnReuseFiles adds the one warning about the files that may hold a second licence gate.
func (s *adoptSession) warnOwnReuseFiles(ctx context.Context) error {
	files, err := s.filesHoldingReuse(ctx)
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case err != nil:
		s.report.addWarning("whether a licence gate of your own runs beside %s was not searched: %v", reuseWorkflowFile, err)
	case len(files) > 0:
		s.report.addWarning("two licence gates now, where %s run(s) one of its own (the word reuse stands there) beside %s "+
			"and the %s hook: to keep yours only, add %s to %s in %s; to keep this one only, remove yours",
			strings.Join(files, ", "), reuseWorkflowFile, reuseLintJob, reuseGateStep, "adoption.decline", manifestFile)
	}
	return nil
}
