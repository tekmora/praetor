// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/adopt"
	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/generated"
	"github.com/cordanaLLM/praetor/internal/hiss"
)

// exceptionsGate names the step on every line it prints.
const exceptionsGate = "Exceptions"

// applyHISSExceptions removes only live, matching scanner findings and reports scanner-routed
// declarations that match no finding as stale. Entries delegated to another decider or targeting
// a rule/language cell outside the HISS scanner stay with their own gates.
func applyHISSExceptions(scan *hiss.ScanReport, entries []config.Exception, today time.Time) ([]hiss.InvariantViolation, error) {
	entries = scannerExceptionEntries(entries, scan)
	violations := scan.Violations
	used := make([]bool, len(entries))
	remaining := make([]hiss.InvariantViolation, 0, len(violations))
	for i := 0; i < len(violations); i++ {
		entry, live := matchingHISSException(violations[i], entries, today, used)
		if live {
			printExcusedHISSFinding(violations[i], *entry)
			continue
		}
		remaining = append(remaining, violations[i])
	}
	if err := unusedHISSException(entries, used); err != nil {
		return nil, err
	}
	return remaining, nil
}

// scannerExceptionEntries selects the entries owned by the scanner that claimed each file.
func scannerExceptionEntries(entries []config.Exception, scan *hiss.ScanReport) []config.Exception {
	var selected []config.Exception
	for i := 0; i < len(entries) && i < config.MaxExceptions; i++ {
		if entries[i].AppliesToHISSScanner(scan.ClaimedContentLanguage) {
			selected = append(selected, entries[i])
		}
	}
	return selected
}

// matchingHISSException selects the best live scanner exception matching violation and marks
// every matching scanner entry (live or expired) as used.
func matchingHISSException(violation hiss.InvariantViolation, entries []config.Exception, today time.Time, used []bool) (*config.Exception, bool) {
	var selected *config.Exception
	for i := 0; i < len(entries) && i < config.MaxExceptions; i++ {
		entry := &entries[i]
		if !hissExceptionMatches(violation, entry) {
			continue
		}
		used[i] = true
		selected = preferLiveHISSException(selected, entry, today)
	}
	return selected, selected != nil
}

// hissExceptionMatches reports whether entry is a HISS scanner exception covering violation's
// rule, slash-normalized file path, and optional function scope.
func hissExceptionMatches(violation hiss.InvariantViolation, entry *config.Exception) bool {
	return entry.Rule == violation.RuleID &&
		entry.Path == filepath.ToSlash(violation.FilePath) &&
		violationMatchesFunction(violation, entry.Function)
}

// violationMatchesFunction checks whether violation belongs to fn when function scope is set,
// matching either the violation's explicit Symbol or its fn:<name> function anchor.
func violationMatchesFunction(violation hiss.InvariantViolation, fn string) bool {
	if fn == "" || violation.Symbol == fn {
		return true
	}
	anchored, ok := strings.CutPrefix(violation.Anchor, "fn:")
	return ok && anchored == fn
}

// preferLiveHISSException keeps a live candidate over none or over a file-wide live entry when
// candidate narrows the match to a function.
func preferLiveHISSException(selected, candidate *config.Exception, today time.Time) *config.Exception {
	if candidate.Expired(today) {
		return selected
	}
	if selected == nil || (selected.Function == "" && candidate.Function != "") {
		return candidate
	}
	return selected
}

// printExcusedHISSFinding prints an audit notice for a scanner finding waived by entry.
func printExcusedHISSFinding(violation hiss.InvariantViolation, entry config.Exception) {
	finding := fmt.Sprintf("[EXCUSED] %s %s:%d", violation.RuleID, baseline.NormalizePath(violation.FilePath), violation.LineNumber)
	if fn := excusedFunctionLabel(violation, entry); fn != "" {
		finding += " function " + fn
	}
	fmt.Printf("%s: %s; exception until %s.\n", finding, entry.Reason, entry.Expires)
}

// excusedFunctionLabel returns the function name printed for an excused finding, if known.
func excusedFunctionLabel(violation hiss.InvariantViolation, entry config.Exception) string {
	if violation.Symbol != "" {
		return violation.Symbol
	}
	if entry.Function != "" {
		return entry.Function
	}
	return ""
}

// unusedHISSException fails the first HISS scanner exception that matched no scanner finding.
func unusedHISSException(entries []config.Exception, used []bool) error {
	for i := 0; i < len(entries) && i < config.MaxExceptions; i++ {
		if !used[i] {
			return fmt.Errorf("[FAIL] %s: HISS exception (rule %s, %s) is unused; no matching finding in its file/function, so remove the stale entry",
				exceptionsGate, entries[i].Rule, entries[i].Target())
		}
	}
	return nil
}

// auditExceptionsExpiry warns when any declared exception in the manifest expires within
// its warning window (entry.WarningDays(), up to 14 days) of today (Issue #798), and fails every entry whose
// path or glob names no file in the repository at rootDir, the same way a gate fails an expired
// entry (#1259): a stale entry would otherwise outlive the file it was written for.
func auditExceptionsExpiry(ctx context.Context, manifest *config.Manifest, rootDir string, today time.Time) error {
	if manifest == nil {
		return nil
	}
	warnExceptionsExpiring(manifest.Exceptions, today)
	return auditExceptionTargets(ctx, manifest.Exceptions, rootDir, today)
}

// auditExpiredExceptions fails every entry that expired before today, whatever its rule. It runs
// after every gate, so a gate that owns a rule reports its own finding for the entry first; an
// entry no gate refuses (a backlog cap under its cap, a reported-only rule) still fails here.
func auditExpiredExceptions(manifest *config.Manifest, today time.Time) error {
	if manifest == nil {
		return nil
	}
	failures := expiredExceptionLines(manifest.Exceptions, today)
	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "\n"))
	}
	return nil
}

// expiredExceptionLines returns a [FAIL] line per entry that expired before today, whatever its
// rule (config.ExpiredExceptions): no rule relies on its own gate alone to refuse an expired entry.
func expiredExceptionLines(entries []config.Exception, today time.Time) []string {
	expired := config.ExpiredExceptions(entries, today)
	lines := make([]string, 0, len(expired))
	for index := 0; index < len(expired); index++ {
		entry := expired[index]
		when := "has no valid expiry date"
		if daysLeft, err := entry.DaysLeft(today); err == nil {
			when = fmt.Sprintf("expired on %s (%d days ago)", entry.Expires, -daysLeft)
		}
		lines = append(lines, fmt.Sprintf("[FAIL] %s: the exceptions entry (rule %s, %s) %s; an expired exception "+
			"excuses nothing, whatever its rule: renew it with a new expiry and reason, or remove it and fix what it "+
			"excused.", exceptionsGate, entry.Rule, entry.Target(), when))
	}
	return lines
}

// warnExceptionsExpiring prints a warning for each entry expiring within
// its warning window (entry.WarningDays()).
func warnExceptionsExpiring(entries []config.Exception, today time.Time) {
	for index := 0; index < len(entries) && index < config.MaxExceptions; index++ {
		entry := entries[index]
		if entry.ExpiringWithin(today, entry.WarningDays()) {
			daysLeft, err := entry.DaysLeft(today)
			if err != nil {
				continue
			}
			fmt.Printf("[WARN] Exceptions: the exceptions entry (rule %s, %s) expires on %s (%s): %s\n",
				entry.Rule, entry.Target(), entry.Expires, config.FormatDaysLeft(daysLeft), entry.Reason)
		}
	}
}

// exceptionTargets reads, once each and only when an entry needs it, what the existence check
// compares against: the repository's files for glob entries and the release workflow a HISS-11
// entry may name before it exists.
type exceptionTargets struct {
	ctx           context.Context
	root          string
	files         []string
	listed        bool
	planned       string
	plannedLoaded bool
}

// auditExceptionTargets fails every path entry whose file does not exist below rootDir and every
// glob entry that matches no repository file, naming the entry, the missing target and, when the
// entry has also expired, its expiry. A tool entry names no file and is not checked. The one
// planned file is a live HISS-11 entry naming the release workflow adoption records while a workflow
// can publish an artifact and none writes provenance (adopt.PlannedReleaseWorkflow): it is not stale, so a live one
// passes with a line saying so and an expired one is left to the HISS-11 gate, which fails it by
// its expiry. Once a workflow writes provenance it fails like any stale entry.
func auditExceptionTargets(ctx context.Context, entries []config.Exception, rootDir string, today time.Time) error {
	targets := &exceptionTargets{ctx: ctx, root: rootDir}
	var failures []string
	for index := 0; index < len(entries) && index < config.MaxExceptions; index++ {
		line, err := targets.judge(entries[index], today)
		if err != nil {
			return fmt.Errorf("[FAIL] %s: %w", exceptionsGate, err)
		}
		if line != "" {
			failures = append(failures, line)
		}
	}
	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "\n"))
	}
	return nil
}

// judge returns the [FAIL] line for an entry naming no file, or "" for one that names a file,
// a planned file, no file at all (a tool entry) or a HISS-12 history path.
func (t *exceptionTargets) judge(entry config.Exception, today time.Time) (string, error) {
	found, err := t.names(entry)
	if err != nil || found {
		return "", err
	}
	if entry.Rule == config.ExceptionRuleSecrets {
		// A HISS-12 entry excuses a finding in history, whose file the tree may no longer hold
		// (order engine-secretscan-foreign-remote-refs-20261025). The secret gate judges it
		// against the scanned history and fails an entry no finding uses (secretscan
		// Report.Unused, the gate's stale entries), so the tree says nothing about it.
		return "", nil
	}
	expired := entry.Expired(today)
	if entry.Rule == config.ExceptionRuleSupplyChain {
		planned, err := t.plannedReleaseWorkflow()
		if err != nil {
			return "", err
		}
		if planned != "" && entry.Path == planned {
			// A planned file is not stale; its expiry stays the HISS-11 gate's to judge.
			if !expired {
				fmt.Printf("[INFO] %s: the exceptions entry (rule %s, %s) names a planned file, not stale: the release "+
					"workflow still to be added while no workflow writes provenance; it holds until %s.\n",
					exceptionsGate, entry.Rule, entry.Path, entry.Expires)
			}
			return "", nil
		}
	}
	return missingTargetEntry(entry, expired), nil
}

// names reports whether the entry names an existing file: its path exists below the root, or its
// glob matches a repository file. A tool entry reports true, since it names no file to check.
func (t *exceptionTargets) names(entry config.Exception) (bool, error) {
	switch {
	case entry.Path != "":
		_, err := os.Lstat(filepath.Join(t.root, filepath.FromSlash(entry.Path)))
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("check the path of the exceptions entry (rule %s, %s): %w", entry.Rule, entry.Path, err)
		}
		return true, nil
	case entry.Glob != "":
		files, err := t.repositoryFiles()
		if err != nil {
			return false, err
		}
		return entry.MatchesAny(files), nil
	}
	return true, nil
}

// repositoryFiles lists the repository's files once, through the same git listing the generated
// artefact checks read (generated.DirTree).
func (t *exceptionTargets) repositoryFiles() ([]string, error) {
	if !t.listed {
		files, err := generated.DirTree(t.root).Files(t.ctx)
		if err != nil {
			return nil, fmt.Errorf("list the repository files a glob entry is matched against: %w", err)
		}
		t.files, t.listed = files, true
	}
	return t.files, nil
}

// plannedReleaseWorkflow asks adoption, once, which release workflow a HISS-11 entry may name
// before it exists ("" once a workflow writes provenance).
func (t *exceptionTargets) plannedReleaseWorkflow() (string, error) {
	if !t.plannedLoaded {
		planned, err := adopt.PlannedReleaseWorkflow(t.ctx, t.root)
		if err != nil {
			return "", err
		}
		t.planned, t.plannedLoaded = planned, true
	}
	return t.planned, nil
}

// missingTargetEntry is the [FAIL] line for an entry whose path or glob names no file, with the
// expiry when the entry has also expired.
func missingTargetEntry(entry config.Exception, expired bool) string {
	kind := "path"
	if entry.Path == "" {
		kind = "glob"
	}
	line := fmt.Sprintf("[FAIL] %s: the exceptions entry (rule %s, %s) names the %s %s, which matches no file in the "+
		"repository, so it excuses nothing; remove the entry, or restore the file it was written for.",
		exceptionsGate, entry.Rule, entry.Target(), kind, entry.Target())
	if expired {
		line += fmt.Sprintf(" The entry also expired on %s.", entry.Expires)
	}
	return line
}
