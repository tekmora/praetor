// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/tools/secrets/rules"
)

// A shell script or sh/bash run: block that was not read (hiss.UnreadUnit) has no finding, so a gate that lets a change to it
// pass certifies text no rule saw. This file is the one judgement of that case: praetorctl audit, the MCP standards_audit and the
// dogfood public-checkout verification call it. The gate's HISS stage does not: it takes no base, and a run that certifies
// refuses a dirty tree, so it has no change of its own to judge.

const (
	// maxNamedUnread bounds the touched units one list of the verdict names (HISS-02).
	maxNamedUnread = 20
	// unreadShellGate starts every [FAIL] line of the gate.
	unreadShellGate = "[FAIL] Unread shell"
	// unreadExampleCategory is the category of the example entry a failure shows.
	unreadExampleCategory = "C"
)

// UnreadShellVerdict is what the unread touched shell gate says about one scan.
type UnreadShellVerdict struct {
	// Notices are the [UNSCANNED] lines of the touched units a live exceptions entry excuses.
	Notices []string
	// Failures are the [FAIL] lines: the touched units no live entry excuses, and the entries that excuse nothing.
	Failures []string
	// Held counts the entries of the change set that hold an unread unit, which no verdict line may call clean.
	Held int
}

// Err returns the failures as one error, nil when there are none.
func (v UnreadShellVerdict) Err() error {
	if len(v.Failures) == 0 {
		return nil
	}
	return errors.New(strings.Join(v.Failures, "\n"))
}

// JudgeUnreadShell judges the units no shell rule ran over (unread, as hiss.Scan lists them) against the change set touched, paths
// relative to the scanned root, and the shell-unread entries of exceptions on today. A touched unit passes only under a live entry
// naming its file; a unit outside the change set passes; an entry whose file holds no unread unit fails, as it excuses nothing.
// Paths are compared with the separators of the platform read as slashes, so a backslash in a Unix file name stays part of it.
func JudgeUnreadShell(unread []hiss.UnreadUnit, touched []string, exceptions []Exception, today time.Time) UnreadShellVerdict {
	entries := ExceptionsFor(exceptions, ExceptionRuleShellUnread)
	used := make([]bool, len(entries))
	changed := make(map[string]bool, len(touched))
	for _, path := range touched {
		changed[filepath.ToSlash(path)] = true
	}
	held := make(map[string]bool)
	var excused, failing []string
	first := ""
	for _, unit := range unread {
		path := filepath.ToSlash(unit.Path)
		live, expired := ExceptionFor(entries, path, today, used)
		if !changed[path] {
			continue
		}
		held[path] = true
		if live != nil {
			excused = append(excused, unreadUnitLine("[UNSCANNED]", path, unit)+
				fmt.Sprintf(" Excused until %s: %s", live.Expires, live.Reason))
			continue
		}
		if first == "" {
			first = path
		}
		failing = append(failing, unreadUnitLine(unreadShellGate+":", path, unit)+expiredUnreadNote(expired))
	}
	verdict := UnreadShellVerdict{
		Notices:  boundUnreadLines(excused, "[UNSCANNED] %d more excused touched unit(s) not read."),
		Failures: boundUnreadLines(failing, unreadShellGate+": %d more touched unit(s) not read without a live exception."),
		Held:     countNamed(touched, held),
	}
	if first != "" {
		verdict.Failures = append(verdict.Failures, unreadShellRemedy(first, today))
	}
	verdict.Failures = append(verdict.Failures, staleUnreadLines(entries, used)...)
	return verdict
}

// JudgeUnreadShellInWorktree is JudgeUnreadShell over the change set praetorctl audit judges when it is given neither --touched
// nor --base: the uncommitted changes of the repository that holds root, and every unread unit HEAD does not hold as it lies on
// disk (UnreadShellChangeSet). The MCP standards_audit takes no change set of its own and calls this. The set is read whatever
// the scan found, so that one past its bound is refused here as praetorctl audit refuses it.
func JudgeUnreadShellInWorktree(ctx context.Context, root string, unread []hiss.UnreadUnit, exceptions []Exception,
	today time.Time) (UnreadShellVerdict, error) {
	touched, err := util.GitChangeSet(ctx, root, "")
	if err != nil {
		return UnreadShellVerdict{}, fmt.Errorf("%s: list the changed files of %s: %w", unreadShellGate, root, err)
	}
	touched, err = UnreadShellChangeSet(ctx, root, "", unread, touched)
	if err != nil {
		return UnreadShellVerdict{}, err
	}
	return JudgeUnreadShell(unread, touched, exceptions, today), nil
}

// UnreadShellChangeSet returns the change set the unread units below root are held against: touched, what Git lists as changed,
// and the file of each unread unit that is not shown unchanged. A list made of several reads can miss a file, such as a new
// script staged between two of them, so a unit counts as changed unless the commit the change set is held against, HEAD or with
// baseRef the merge base, holds what its file holds on disk (util.GitUnchangedSince). Before the first commit there is nothing
// to compare with, so every unread unit is new. A file both name counts once, and the set with those files in it is held to
// util.MaxChangedFiles.
// Outside a repository no file is new, and touched is returned as it is; a repository Git cannot read is an error.
func UnreadShellChangeSet(ctx context.Context, root, baseRef string, unread []hiss.UnreadUnit, touched []string) ([]string, error) {
	if len(unread) == 0 {
		return touched, nil
	}
	_, found, err := util.GitRepositoryRoot(ctx, root)
	if err != nil {
		return nil, fmt.Errorf("%s: find the repository of %s: %w", unreadShellGate, root, err)
	}
	if !found {
		return touched, nil
	}
	changed, err := changedUnreadPaths(ctx, root, baseRef, unread)
	if err != nil {
		return nil, fmt.Errorf("%s: find the changed files of %s: %w", unreadShellGate, root, err)
	}
	return withNewPaths(touched, changed)
}

// changedUnreadPaths returns the files of unread that are not shown unchanged in the repository holding root, and before the
// first commit all of them.
func changedUnreadPaths(ctx context.Context, root, baseRef string, unread []hiss.UnreadUnit) ([]string, error) {
	paths := make([]string, 0, len(unread))
	for _, unit := range unread {
		paths = append(paths, filepath.ToSlash(unit.Path))
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)
	committed, err := util.GitHeadCommitted(ctx, root)
	if err != nil {
		return nil, err
	}
	if !committed {
		return paths, nil
	}
	base, err := util.GitChangeBase(ctx, root, baseRef)
	if err != nil {
		return nil, err
	}
	unchanged, err := util.GitUnchangedSince(ctx, root, base, paths)
	if err != nil {
		return nil, err
	}
	proven := make(map[string]bool, len(unchanged))
	for _, path := range unchanged {
		proven[path] = true
	}
	return slices.DeleteFunc(paths, func(path string) bool { return proven[path] }), nil
}

// withNewPaths returns touched and, after it, the paths of added it does not hold, refused past util.MaxChangedFiles.
func withNewPaths(touched, added []string) ([]string, error) {
	listed := make(map[string]bool, len(touched))
	for _, path := range touched {
		listed[filepath.ToSlash(path)] = true
	}
	combined := slices.Clone(touched)
	for _, path := range added {
		if !listed[path] {
			combined = append(combined, path)
		}
	}
	if err := util.CheckChangeSetBound(len(combined)); err != nil {
		return nil, fmt.Errorf("%s: %w", unreadShellGate, err)
	}
	return combined, nil
}

// unreadUnitLine names one unit: its file, the line its cause starts on where it has one, and the cause.
func unreadUnitLine(prefix, path string, unit hiss.UnreadUnit) string {
	if unit.Line > 0 {
		path = fmt.Sprintf("%s:%d", path, unit.Line)
	}
	return fmt.Sprintf("%s touched %s: %s; no shell rule ran over it, so it is not verified.", prefix, path, unit.Cause)
}

// expiredUnreadNote says that the entry for a failing unit has expired, "" when there is none.
func expiredUnreadNote(expired *Exception) string {
	if expired == nil {
		return ""
	}
	return fmt.Sprintf(" The exceptions entry (rule %s, %s) expired on %s, so it excuses nothing.",
		expired.Rule, expired.Path, expired.Expires)
}

// boundUnreadLines keeps the first maxNamedUnread lines and counts the rest with more.
func boundUnreadLines(lines []string, more string) []string {
	if len(lines) <= maxNamedUnread {
		return lines
	}
	return append(lines[:maxNamedUnread:maxNamedUnread], fmt.Sprintf(more, len(lines)-maxNamedUnread))
}

// countNamed counts the entries of touched that held names.
func countNamed(touched []string, held map[string]bool) int {
	count := 0
	for _, path := range touched {
		if held[filepath.ToSlash(path)] {
			count++
		}
	}
	return count
}

// unreadShellRemedy names the ways out of a failure: a rewrite, or an entry for path that validates on today. No entry can name
// a path with a backslash or a glob character (exceptionCanName), so such a file is offered a new name instead.
func unreadShellRemedy(path string, today time.Time) string {
	if !exceptionCanName(path) {
		return fmt.Sprintf("%s: rewrite the construct so the shell reader follows it, or rename the file: no entry of the "+
			"exceptions list can name %q.", unreadShellGate, path)
	}
	days, _ := rules.CategoryDays(unreadExampleCategory)
	day := ExceptionDay(today)
	return fmt.Sprintf("%s: rewrite the construct so the shell reader follows it, or declare the file, or renew its entry, in the "+
		"exceptions list of %s (docs/guides/adoption-verification.md), for example:\n"+
		"  - rule: %s\n    path: %q\n    category: %s\n    entered: %q\n    expires: %q\n"+
		"    reason: \"why the construct cannot be rewritten yet\"",
		unreadShellGate, ManifestFileName, ExceptionRuleShellUnread, path, unreadExampleCategory,
		day.Format(ExceptionDateLayout), day.AddDate(0, 0, days).Format(ExceptionDateLayout))
}

// staleUnreadLines fails each entry that no unread unit of the scan used.
func staleUnreadLines(entries []Exception, used []bool) []string {
	var lines []string
	for i := 0; i < len(entries) && i < MaxExceptions; i++ {
		if !used[i] {
			lines = append(lines, fmt.Sprintf("%s: the exceptions entry (rule %s, %s) excuses nothing, because no shell unit "+
				"of that file is unread; remove it.", unreadShellGate, entries[i].Rule, entries[i].Path))
		}
	}
	return lines
}
