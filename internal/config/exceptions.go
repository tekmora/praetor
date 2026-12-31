// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	slashpath "path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/hisscatalog"
	"github.com/cordanaLLM/praetor/internal/rulearrival"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/tools/secrets/rules"
)

// ExceptionRuleClangTidyCoverage is the rule of the clang-tidy translation-unit coverage gate
// (internal/tidycoverage): an entry excuses a tracked translation unit that no declared
// clang-tidy lane reads.
const ExceptionRuleClangTidyCoverage = "clang-tidy-coverage"

// ExceptionRuleCredits is the rule of the credits gate (internal/supplychain,
// CheckUpstreamCredits): an entry excuses a docs/credits.yaml entry whose license could not be
// verified upstream and is written unknown, when the entry names the excused path.
const ExceptionRuleCredits = "credits"

// ExceptionRuleSupplyChain is the rule of the HISS-11 supply-chain gate
// (internal/adopt.AuditSupplyChain): an entry names the release workflow whose measured SLSA
// Build level, cosign signing or SBOM generation falls short of what the policy declares. The
// gate prints the declared and measured values with the entry's reason and expiry and passes,
// so the gap stays visible until the entry expires.
const ExceptionRuleSupplyChain = "HISS-11"

// ExceptionRuleWorkflowTriggers is the rule of the HISS-18 workflow trigger check
// (internal/forge.AuditWorkflowTriggers): an entry names one workflow that must run on every
// branch push or on a draft pull request. The check prints the workflow's findings with the
// entry's reason and expiry instead of reporting them, until the entry expires.
const ExceptionRuleWorkflowTriggers = "HISS-18"

// ExceptionRuleBuildWarnings is the rule of the HISS-10 build-warnings gate
// (internal/adopt.AuditBuildWarnings): an entry names a workflow whose build lanes cannot run
// with warnings as errors yet. The gate prints each excused lane with the entry's reason and
// expiry and passes, so the lanes stay visible until the entry expires.
const ExceptionRuleBuildWarnings = "HISS-10"

// ExceptionRuleRootLicenseNotice is the rule of the one-root-licence gate
// (supplychain.CheckRootLicense): an entry keeps one file at the repository root that is named
// like a licence, such as an upstream COPYING, beside the root LICENSE. It names that file by
// path, one entry per file.
const ExceptionRuleRootLicenseNotice = "root-license-notice"

// ExceptionRuleReuseAnnotationOrder is the rule of the REUSE.toml annotation order gate
// (praetorctl audit, supplychain.ReuseShadowedPaths): an entry names the root REUSE.toml whose
// path globs need more comparison steps than the gate's bound, so the gate reports the order as
// not checked, with the entry's reason and expiry, instead of failing. A file the gate checks in
// full makes the entry stale.
const ExceptionRuleReuseAnnotationOrder = "reuse-annotation-order"

// ExceptionRuleDedupe is the rule of the HISS-19 deduplication gate (internal/dedupe): an entry
// excuses duplicate blocks in one repository file, optionally scoped by hash or start line.
const ExceptionRuleDedupe = "HISS-19"

// ExceptionRuleSecrets is the rule of the HISS-12 secret scan gate (internal/secretscan): an entry
// excuses one file by path and one gitleaks rule id by tool, with an optional fingerprint pinning
// one finding.
const ExceptionRuleSecrets = "HISS-12"

// ExceptionRuleDeclaredLinters is the rule of the declared-linters gate
// (internal/adopt.AuditDeclaredLinters): an entry excuses one declared linter
// that is not run by any CI workflow, naming the tool by tool.
const ExceptionRuleDeclaredLinters = "declared-linters"

// ExceptionRuleReleaseToken is the rule of the release-token gate
// (internal/adopt.AuditReleaseToken): an entry excuses one workflow
// whose release-please step does not take its token from a GitHub App token step.
const ExceptionRuleReleaseToken = "release-token"

// ExceptionRuleTestTimeout names the test-timeout rule.
const ExceptionRuleTestTimeout = "test-timeout"

// ExceptionRuleJobTimeout names the job-timeout rule.
const ExceptionRuleJobTimeout = "job-timeout"

// ExceptionRuleMutants is the rule for tracked mutation-tool configuration exclusions.
const ExceptionRuleMutants = "mutants"

// ExceptionRuleBacklogCapsDefects is the rule of the defects backlog cap gate.
const ExceptionRuleBacklogCapsDefects = "backlog.caps.defects"

// ExceptionRuleBacklogCapsTasks is the rule of the tasks backlog cap gate.
const ExceptionRuleBacklogCapsTasks = "backlog.caps.tasks"

// ExceptionRuleBacklogCapsQuestions is the rule of the questions backlog cap gate.
const ExceptionRuleBacklogCapsQuestions = "backlog.caps.questions"

// ExceptionRuleBacklogCapsForgeAlerts is the rule of the forge alerts backlog cap gate.
const ExceptionRuleBacklogCapsForgeAlerts = "backlog.caps.forge_alerts"

// ExceptionRulePlatformNeutrality is the rule of the HISS-21 platform neutrality gate.
const ExceptionRulePlatformNeutrality = "HISS-21"

// ExceptionRuleCodespell is the rule of the codespell exception gate.
const ExceptionRuleCodespell = "codespell"

// ExceptionRuleUILatencySource is the rule of the UI latency source gate: an entry excuses
// a missing ui.input_latency_source when a categorized exception names the owner who supplies it.
const ExceptionRuleUILatencySource = "ui-latency-source"

// ExceptionRuleRuffS603 is the ruff rule S603 (subprocess call, check for execution of untrusted
// input): an entry names one hook script by path, never by glob (as for HISS-11, one
// entry per file: a glob would excuse every file it matches under one reason and one expiry),
// whose single process start carries the dated "# noqa: S603" line (see
// docs/guides/git-hooks.md#the-hook-scripts-themselves-run-on-windows), so the waiver has a
// reviewed record with an expiry in this list.
// TestRuffS603WaiversHaveLiveEntries (ruff_s603_waivers_test.go) reads the entries: every tracked
// Python file with such a noqa comment needs a live entry for its path, so an expired or missing
// entry fails like any other exception, and an entry for a path without the comment is stale and
// fails too. Ruff itself decides whether a call is flagged; the entry records and bounds the waiver.
const ExceptionRuleRuffS603 = "S603"

// ExceptionRuleSemgrepSubprocessAudit is the Semgrep registry rule that reports a subprocess call
// whose program is not a literal: an entry names one hook script by path, never by glob (as for
// S603), whose single process start carries the dated nosemgrep comment naming this rule (see
// docs/guides/git-hooks.md#the-hook-scripts-themselves-run-on-windows), so the suppression has a
// reviewed record with an expiry in this list.
// TestSemgrepSubprocessWaiversHaveLiveEntries (semgrep_subprocess_waivers_test.go) reads the
// entries: a tracked Python file needs a live entry for its path when a comment of it holds the
// word Semgrep reads as a suppression, unless that comment plainly suppresses another rule, and an
// entry for a path without such a comment is stale and fails too.
const ExceptionRuleSemgrepSubprocessAudit = "python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit"

// ExceptionRuleShellUnread is the rule of the unread touched shell gate (JudgeUnreadShell): an entry names one shell script or
// workflow file, by path, whose shell units no shell rule runs over. Without a live entry, touching such a file fails.
const ExceptionRuleShellUnread = "shell-unread"

// ExceptionRuleRenovateBumps is the rule of the Renovate audit gate (renovate-engine-bumps): an entry names one Renovate
// configuration whose findings the adopter keeps on purpose.
const ExceptionRuleRenovateBumps = "renovate-engine-bumps"

// exceptionRules lists rules an exceptions entry may name. HISS IDs come from the single HISS
// registry; the other entries are the non-HISS gates that read this list.
var exceptionRules = append(hisscatalog.RuleIDs(),
	ExceptionRuleAPICompatibility, ExceptionRuleClangTidyCoverage, ExceptionRuleCredits,
	ExceptionRuleRootLicenseNotice, ExceptionRuleReuseAnnotationOrder, ExceptionRuleDeclaredLinters, ExceptionRuleReleaseToken, ExceptionRuleTestTimeout, ExceptionRuleJobTimeout, ExceptionRuleMutants,
	ExceptionRuleBacklogCapsDefects, ExceptionRuleBacklogCapsTasks, ExceptionRuleBacklogCapsQuestions, ExceptionRuleBacklogCapsForgeAlerts,
	ExceptionRuleCodespell, ExceptionRuleGosec, ExceptionRuleNodeAudit, ExceptionRuleUILatencySource, ExceptionRuleGoTestNetns,
	ExceptionRuleRuffS603, ExceptionRuleSemgrepSubprocessAudit, ExceptionRuleShellUnread, ExceptionRuleRenovateBumps,
)

// workflowRuleExamples maps workflow-scoped rules to the example workflow a refusal names.
// The test-timeout rule also permits the root Makefile.
var workflowRuleExamples = map[string]string{
	ExceptionRuleBuildWarnings:    "ci.yml",
	ExceptionRuleWorkflowTriggers: "release.yml",
	ExceptionRuleTestTimeout:      "portability.yml",
	ExceptionRuleJobTimeout:       "ci.yml",
	ExceptionRuleReleaseToken:     "release.yml",
}

// Bounds of the exceptions list (HISS-02).
const (
	// MaxExceptions bounds the entries one manifest declares.
	MaxExceptions = 1024
	// MaxExceptionDays bounds uncategorized entries; categorized entries use their interval.
	MaxExceptionDays = rules.MaxExceptionDays
	// CategoryRequiredFrom is the YYYY-MM-DD entered date from which every exception requires a category.
	CategoryRequiredFrom = rules.CategoryRequiredFrom
	// UncategorizedGraceUntil is the latest YYYY-MM-DD expires date allowed for an exception with neither category nor entered.
	UncategorizedGraceUntil = rules.UncategorizedGraceUntil
	// ExceptionExpiryWarningDays is how many days before an expiry the audit begins warning.
	ExceptionExpiryWarningDays = 14
	// MaxExceptionReasonBytes bounds one entry's reason.
	MaxExceptionReasonBytes = 1024
	// maxExceptionPathSegments bounds the segments of a path an entry is matched against.
	maxExceptionPathSegments = 256
)

// ExceptionDateLayout is the form of an entry's expires date.
const ExceptionDateLayout = "2006-01-02"

// globCharacters are the characters util.MatchGlobSegments reads as pattern syntax. A path
// entry names one file, so it may carry none of them.
const globCharacters = "*?[]\\"

// Exception is one entry of the manifest's exceptions list: one standard (Rule) waived for one
// file (Path) or for the files one glob matches (Glob), with the reason and the day after
// which the waiver stops holding (Expires, YYYY-MM-DD). The gate that owns Rule reads the
// entry; an expired entry excuses nothing, so the gate fails on its files as if the entry were
// missing (AGENTS.md rule 14).
type Exception struct {
	Rule        string   `yaml:"rule" json:"rule"`
	GosecRules  []string `yaml:"gosec_rules,omitempty" json:"gosec_rules,omitempty"`
	GHSA        string   `yaml:"ghsa,omitempty" json:"ghsa,omitempty"`
	Path        string   `yaml:"path,omitempty" json:"path,omitempty"`
	Glob        string   `yaml:"glob,omitempty" json:"glob,omitempty"`
	Function    string   `yaml:"function,omitempty" json:"function,omitempty"`
	Tool        string   `yaml:"tool,omitempty" json:"tool,omitempty"`
	Fingerprint string   `yaml:"fingerprint,omitempty" json:"fingerprint,omitempty"`
	Lines       string   `yaml:"lines,omitempty" json:"lines,omitempty"`
	Reason      string   `yaml:"reason" json:"reason"`
	Expires     string   `yaml:"expires" json:"expires"`
	Category    string   `yaml:"category,omitempty" json:"category,omitempty"`
	Entered     string   `yaml:"entered,omitempty" json:"entered,omitempty"`
	// Arrived names the row of the arrival register (internal/rulearrival) the entry was written
	// for: a rule newer than the engine pinned before, dated on the day praetorctl adopt ran. An
	// engine from before the field refuses it.
	Arrived string `yaml:"arrived,omitempty" json:"arrived,omitempty"`
	// SHA256 is the digest of an arrival entry's file on the day of the update
	// with its engine pin values blanked (ghworkflow.WindowDigest): the window holds while the rest
	// of the file is that text.
	SHA256 string `yaml:"sha256,omitempty" json:"sha256,omitempty"`
}

// Target returns the path, glob or tool the entry names.
func (e Exception) Target() string {
	if e.Path != "" {
		return e.Path
	}
	if e.Glob != "" {
		return e.Glob
	}
	return e.Tool
}

// Expired reports whether the entry stopped holding before today; it still holds on its
// expires day. An expires value that is no date counts as expired, so an entry that slipped
// past validation excuses nothing.
func (e Exception) Expired(today time.Time) bool {
	expires, err := time.Parse(ExceptionDateLayout, e.Expires)
	return err != nil || expires.Before(ExceptionDay(today))
}

// Matches reports whether the entry names the slash-separated repository path rel: the same
// path, or a glob that matches it in full under util.MatchGlobSegments ("*" stays inside one
// segment, a "**" segment spans any number).
func (e Exception) Matches(rel string) bool {
	if e.Path != "" {
		return e.Path == rel
	}
	segments := strings.Split(rel, "/")
	if e.Glob == "" || len(segments) > maxExceptionPathSegments {
		return false
	}
	return util.MatchGlobSegments(strings.Split(e.Glob, "/"), segments)
}

// MatchesAny reports whether the entry's glob matches at least one of files, the repository's
// files as slash paths (#1259). A glob that matches no file excuses nothing, like a path that
// names no file. An entry without a glob reports false: a path is checked on disk by the caller,
// and a tool names no file.
func (e Exception) MatchesAny(files []string) bool {
	if e.Glob == "" {
		return false
	}
	for index := 0; index < len(files); index++ {
		if e.Matches(files[index]) {
			return true
		}
	}
	return false
}

// MatchesSecret reports whether the exception excuses finding: its rule must be HISS-12,
// its path must match findingPath, its tool must match ruleID, and if its fingerprint
// is set, it must match fingerprint.
func (e Exception) MatchesSecret(findingPath, ruleID, fingerprint string) bool {
	if e.Rule != ExceptionRuleSecrets {
		return false
	}
	entry := rules.Entry{
		Path:        e.Path,
		RuleID:      e.Tool,
		Fingerprint: e.Fingerprint,
	}
	return entry.MatchesFinding(findingPath, ruleID, fingerprint)
}

// ExceptionDay returns the calendar day of t, in t's location, as midnight UTC: the form an
// entry's expires date parses to, so the two compare as days.
func ExceptionDay(t time.Time) time.Time {
	year, month, day := t.Date()
	return time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
}

// LoadExceptionsFor loads the repository manifest at root/.standards.yaml and returns the
// entries declaring rule. When root has no manifest, LoadExceptionsFor returns nil, nil.
func LoadExceptionsFor(ctx context.Context, root, rule string) ([]Exception, error) {
	if ctx == nil {
		return nil, errors.New("load exceptions requires a context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	manifest, err := LoadManifest(filepath.Join(root, ManifestFileName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return ExceptionsFor(manifest.Exceptions, rule), nil
}

// ExceptionsFor returns the entries of entries that name rule, in declaration order: what the
// gate owning rule reads from the manifest's exceptions list.
func ExceptionsFor(entries []Exception, rule string) []Exception {
	var selected []Exception
	for index := 0; index < len(entries) && index < MaxExceptions; index++ {
		if entries[index].Rule == rule {
			selected = append(selected, entries[index])
		}
	}
	return selected
}

// ManifestExceptions returns the exceptions list of the policy's manifest, nil for a nil policy or one without a manifest.
func (p *EffectivePolicy) ManifestExceptions() []Exception {
	if p == nil || p.Manifest == nil {
		return nil
	}
	return p.Manifest.Exceptions
}

// ExceptionFor returns what entries, the entries of one rule, say about the slash-separated
// repository path rel on today: the last live entry that names it (nil for none) and the first
// expired one that does (nil for none). A gate excuses rel when live is set, and otherwise fails
// on it, naming the expired entry when there is one. Every entry naming rel, live or expired, is
// marked in used, so the gate reports an entry no path marked as stale and an expired one only
// through its path. An entry beyond len(used) is judged but not marked.
func ExceptionFor(entries []Exception, rel string, today time.Time, used []bool) (live, expired *Exception) {
	return exceptionForMatch(entries, today, used, func(e Exception) bool { return e.Matches(rel) })
}

// DedupeExceptionFor judges HISS-19 entries for one clone location. A fingerprint narrows
// the path to a group hash prefix; lines narrows it to an inclusive start-line range.
// Both scopes must match when both are set. Only matching entries are marked in used.
func DedupeExceptionFor(entries []Exception, rel, hash string, line int, today time.Time, used []bool) (live, expired *Exception) {
	return exceptionForMatch(entries, today, used, func(e Exception) bool {
		return e.Rule == ExceptionRuleDedupe && e.Matches(rel) && e.matchesDedupeScope(hash, line)
	})
}

// DedupeExceptionForForeign judges HISS-19 entries for jscpd clone groups. A fingerprint is
// required; path-only entries never excuse a foreign group. Go duplicates keep DedupeExceptionFor.
func DedupeExceptionForForeign(entries []Exception, rel, hash string, line int, today time.Time, used []bool) (live, expired *Exception) {
	return DedupeExceptionForForeignHashes(entries, rel, []string{hash}, line, today, used)
}

// DedupeExceptionForForeignHashes judges a foreign clone against the current hash and the
// readable legacy hashes. A fingerprint matching any supplied hash is one exception use.
func DedupeExceptionForForeignHashes(entries []Exception, rel string, hashes []string, line int, today time.Time, used []bool) (live, expired *Exception) {
	return exceptionForMatch(entries, today, used, func(e Exception) bool {
		if e.Rule != ExceptionRuleDedupe || e.Fingerprint == "" || !e.Matches(rel) {
			return false
		}
		for i := 0; i < len(hashes) && i < 2; i++ {
			if e.matchesDedupeScope(hashes[i], line) {
				return true
			}
		}
		return false
	})
}

func (e Exception) matchesDedupeScope(hash string, line int) bool {
	if !strings.HasPrefix(strings.ToLower(hash), strings.ToLower(e.Fingerprint)) {
		return false
	}
	if e.Lines == "" {
		return true
	}
	start, end, ok := parseExceptionLines(e.Lines)
	return ok && line >= start && line <= end
}

func exceptionForMatch(entries []Exception, today time.Time, used []bool, matches func(Exception) bool) (live, expired *Exception) {
	for index := 0; index < len(entries) && index < MaxExceptions; index++ {
		if !matches(entries[index]) {
			continue
		}
		if index < len(used) {
			used[index] = true
		}
		switch {
		case !entries[index].Expired(today):
			live = &entries[index]
		case expired == nil:
			expired = &entries[index]
		}
	}
	return live, expired
}

// BacklogCapRule returns the exception rule for category, e.g. "backlog.caps.defects" for "defects".
func BacklogCapRule(category string) string {
	return "backlog.caps." + category
}

// IsBacklogCapRule reports whether rule is one of the backlog cap exception rules.
func IsBacklogCapRule(rule string) bool {
	switch rule {
	case ExceptionRuleBacklogCapsDefects, ExceptionRuleBacklogCapsTasks,
		ExceptionRuleBacklogCapsQuestions, ExceptionRuleBacklogCapsForgeAlerts:
		return true
	}
	return false
}

// BacklogExceptionFor returns the live and expired exceptions for category on today.
func BacklogExceptionFor(entries []Exception, category string, today time.Time) (live, expired *Exception) {
	rule := BacklogCapRule(category)
	for index := 0; index < len(entries) && index < MaxExceptions; index++ {
		if entries[index].Rule != rule {
			continue
		}
		switch {
		case !entries[index].Expired(today):
			live = &entries[index]
		case expired == nil:
			expired = &entries[index]
		}
	}
	return live, expired
}

// ValidateExceptions refuses an exceptions list a gate could not apply as written: more than
// MaxExceptions entries, an unknown rule, an entry naming both or neither of path and glob, a
// path that is not one clean repository-relative file, a glob outside the StyleExclusionProblem
// rules, an empty or multi-line reason, an invalid expiry or one beyond its category interval
// (MaxExceptionDays when uncategorized), and a repeated entry. An expired entry is valid: the gate
// that owns its rule fails on its files instead, and the audit's last step fails every expired
// entry whatever its rule (ExpiredExceptions).
func ValidateExceptions(entries []Exception, today time.Time) error {
	if len(entries) > MaxExceptions {
		return fmt.Errorf("exceptions has %d entries; maximum is %d", len(entries), MaxExceptions)
	}
	seen := make(map[[9]string]int, len(entries))
	for index := 0; index < len(entries) && index < MaxExceptions; index++ {
		entry := entries[index]
		if problem := entry.problem(today); problem != "" {
			return fmt.Errorf("exceptions[%d] %s", index, problem)
		}
		// An arrival entry and an ordinary one may name one file: they excuse different findings.
		key := [9]string{entry.Rule, entry.Path, entry.Glob, entry.Function, entry.Tool, entry.Fingerprint, entry.Lines, entry.GHSA, entry.Arrived}
		if first, repeated := seen[key]; repeated {
			return fmt.Errorf("exceptions[%d] repeats exceptions[%d] (rule %s, %s)", index, first, entry.Rule, entry.Target())
		}
		seen[key] = index
	}
	return nil
}

// problem names why one entry is refused, or returns "".
func (e Exception) problem(today time.Time) string {
	if !slices.Contains(exceptionRules, e.Rule) {
		return fmt.Sprintf("rule %q is not a rule any gate reads from this list (known: %s)", e.Rule, strings.Join(exceptionRules, ", "))
	}
	if problem := e.targetProblem(); problem != "" {
		return problem
	}
	if problem := e.workflowTargetProblem(); problem != "" {
		return problem
	}
	if problem := e.rootLicenseTargetProblem(); problem != "" {
		return problem
	}
	if problem := e.moduleTargetProblem(); problem != "" {
		return problem
	}
	if problem := e.dedupeTargetProblem(); problem != "" {
		return problem
	}
	if problem := e.scannerExceptionProblem(); problem != "" {
		return problem
	}
	if problem := e.functionProblem(); problem != "" {
		return problem
	}
	if problem := exceptionReasonProblem(e.Reason); problem != "" {
		return "reason " + problem
	}
	return cmp.Or(e.arrivedProblem(today), exceptionCategoryExpiryProblem(e, today))
}

// arrivedProblem refuses an arrival entry that is not bounded: an id the register holds no row of,
// another rule, a category longer than the row's, no digest of its file and days that do not bound
// its window.
func (e Exception) arrivedProblem(today time.Time) string {
	if e.Arrived == "" {
		if e.SHA256 != "" {
			return "sha256 is only valid for an arrived entry"
		}
		return ""
	}
	row, err := rulearrival.Find(e.Arrived)
	if err != nil {
		return fmt.Sprintf("arrived %q: %v (%s)", e.Arrived, err, rulearrival.Path)
	}
	if row.Rule != e.Rule {
		return fmt.Sprintf("arrived %q is an arrival of rule %s, not of %s", e.Arrived, row.Rule, e.Rule)
	}
	days, known := rules.CategoryDays(e.Category)
	if !known || days > row.Days() {
		return fmt.Sprintf("arrived %q: rule %s has category %s in %s; set category %s with expires at most %d days after entered, "+
			"or delete the entry and fix the file", e.Arrived, row.Rule, row.Category, rulearrival.Path, row.Category, row.Days())
	}
	if !sha256Pattern.MatchString(e.SHA256) {
		return fmt.Sprintf("arrived %q requires sha256, the digest of the file on the day of the update: 64 lower-case hexadecimal characters", e.Arrived)
	}
	return e.arrivedDaysProblem(days, today)
}

// arrivedDaysProblem refuses, naming the arrival, a window that does not start by today and end
// within days of its start. Both days compare in UTC, so one manifest reads alike on every machine.
func (e Exception) arrivedDaysProblem(days int, today time.Time) string {
	entered, err := time.Parse(ExceptionDateLayout, e.Entered)
	if err != nil {
		return fmt.Sprintf("arrived %q requires entered, the day the window started, as YYYY-MM-DD; got %q", e.Arrived, e.Entered)
	}
	if entered.After(ExceptionDay(today.UTC())) {
		return fmt.Sprintf("arrived %q: entered %s is later than today (UTC)", e.Arrived, e.Entered)
	}
	expires, err := time.Parse(ExceptionDateLayout, e.Expires)
	if err != nil {
		return fmt.Sprintf("arrived %q: expires %q must be a YYYY-MM-DD date", e.Arrived, e.Expires)
	}
	if last := entered.AddDate(0, 0, days); expires.After(last) {
		return fmt.Sprintf("arrived %q: expires %s is more than %d days after entered %s; the last day allowed is %s",
			e.Arrived, e.Expires, days, e.Entered, last.Format(ExceptionDateLayout))
	}
	return ""
}

// ArrivalNotice is the deadline of a live arrival entry as a gate prints it under its warning:
// the days left, the wanted change and the day after which the gate fails.
func (e Exception) ArrivalNotice(today time.Time) string {
	change := e.Reason
	if row, err := rulearrival.Find(e.Arrived); err == nil {
		change = row.Change
	}
	left := "unreadable last day"
	if days, err := e.DaysLeft(today); err == nil {
		left = FormatDaysLeft(days)
	}
	return fmt.Sprintf("rule %s arrived with an engine pin update (%s): %s before %s, after which this fails",
		e.Arrived, left, change, e.Expires)
}

// moduleTargetProblem checks the module-specific target rules in their validation order.
func (e Exception) moduleTargetProblem() string {
	if problem := e.apiModuleTargetProblem(); problem != "" {
		return problem
	}
	return e.goTestNetnsTargetProblem()
}

func exceptionCategoryExpiryProblem(e Exception, today time.Time) string {
	e.Category = e.expiryCategory()
	if e.Category == "" {
		return uncategorizedExceptionExpiryProblem(e, today)
	}
	return categorizedExceptionExpiryProblem(e, today)
}

func uncategorizedExceptionExpiryProblem(e Exception, today time.Time) string {
	if e.Rule != ExceptionRuleMutants {
		return rules.CategoryExpiryProblem("", e.Entered, e.Expires, today)
	}
	if _, err := time.Parse(ExceptionDateLayout, e.Expires); err == nil {
		return ""
	}
	return fmt.Sprintf("expires %q must be a YYYY-MM-DD date", e.Expires)
}

func categorizedExceptionExpiryProblem(e Exception, today time.Time) string {
	return rules.CategoryExpiryProblem(e.Category, e.Entered, e.Expires, today)
}

// ExpiryCategory returns the entry's category: Category if non-empty, or the prefix in Reason.
func (e Exception) ExpiryCategory() string {
	return e.expiryCategory()
}

// expiryCategory prefers the field, then a case-insensitive category prefix in the reason (rules.ResolveCategory, the
// parser the emitted secrets gate shares).
func (e Exception) expiryCategory() string {
	return rules.ResolveCategory(e.Category, e.Reason)
}

// ExceptionCategoryDays returns the default duration for category, and whether it is valid.
// Category A states its own expiry, at most MaxExceptionDays after entered or today.
func ExceptionCategoryDays(category string) (int, bool) {
	return rules.CategoryDays(category)
}

// Problem reports why e is refused as an exception entry, or "".
func (e Exception) Problem(today time.Time) string {
	return e.problem(today)
}

// AppliesToHISSScanner reports whether e is routed to the internal/hiss invariant scanner: its
// entry sets no delegating tool and names a target in a rule/language cell the scanner decides.
func (e Exception) AppliesToHISSScanner(contentLanguage func(string) string) bool {
	return e.Tool == "" && hisscatalog.ScannerDecides(e.Rule, e.Target(), contentLanguage)
}

// functionProblem validates optional function scoping on HISS scanner exceptions.
func (e Exception) functionProblem() string {
	if e.Function == "" {
		return ""
	}
	if !e.AppliesToHISSScanner(hiss.ContentCandidateLanguage) {
		return e.nonScannerFunctionProblem()
	}
	if e.Path == "" || e.Glob != "" {
		return "function requires one file path and no glob"
	}
	if len(e.Function) > 256 || strings.TrimSpace(e.Function) != e.Function || strings.ContainsAny(e.Function, "\r\n\t") {
		return "function must be a single name of at most 256 bytes"
	}
	return ""
}

// nonScannerFunctionProblem explains why function scope is refused on an entry outside the HISS
// scanner route.
func (e Exception) nonScannerFunctionProblem() string {
	if e.Tool != "" && hisscatalog.IsScannerRule(e.Rule) {
		return fmt.Sprintf("function is only valid for a HISS scanner rule, got %s delegated to %s", e.Rule, e.Tool)
	}
	if hisscatalog.IsScannerRule(e.Rule) {
		return fmt.Sprintf("function is only valid for a HISS scanner rule in a language it scans, got %s on %s", e.Rule, e.Target())
	}
	return fmt.Sprintf("function is only valid for a HISS scanner rule, got %s", e.Rule)
}

// targetProblem validates tool, path and glob targets for the entry's rule.
func (e Exception) targetProblem() string {
	if e.Rule == ExceptionRuleMutants {
		if e.Tool != "" || e.Glob != "" || e.Path == "" {
			return "rule mutants must name one mutation-tool configuration file by path"
		}
		return e.pathOrGlobTargetProblem()
	}
	if e.Rule == ExceptionRuleDeclaredLinters {
		return e.declaredLintersTargetProblem()
	}
	if IsBacklogCapRule(e.Rule) {
		return e.backlogCapTargetProblem()
	}
	if e.Rule == ExceptionRuleSecrets {
		return e.secretsTargetProblem()
	}
	if e.Rule == ExceptionRuleUILatencySource {
		return e.uiLatencySourceProblem()
	}
	if problem := e.delegatedHISSToolProblem(); problem != "" {
		return problem
	}
	return e.pathOrGlobTargetProblem()
}

// delegatedHISSToolProblem validates tool when set outside the dedicated tool gates: only HISS
// scanner rules may name another decider (such as golangci-lint or semgrep) to delegate an entry.
func (e Exception) delegatedHISSToolProblem() string {
	if e.Tool == "" {
		return ""
	}
	if !hisscatalog.IsScannerRule(e.Rule) {
		return fmt.Sprintf("rule %s must not set tool", e.Rule)
	}
	if len(e.Tool) > 64 || strings.TrimSpace(e.Tool) != e.Tool || strings.ContainsAny(e.Tool, " \t\r\n") {
		return "tool must be a single decider name of at most 64 bytes without whitespace"
	}
	if strings.EqualFold(e.Tool, "hiss") || strings.EqualFold(e.Tool, "internal/hiss") {
		return "omit tool for a HISS scanner exception; set tool only when delegating to another decider"
	}
	return ""
}

func (e Exception) uiLatencySourceProblem() string {
	if e.Rule != ExceptionRuleUILatencySource {
		return ""
	}
	if e.expiryCategory() == "" {
		return "rule ui-latency-source requires a category"
	}
	if e.Glob != "" {
		return "rule ui-latency-source must not set glob"
	}
	if e.Tool != "" {
		return "rule ui-latency-source must not set tool"
	}
	if e.Path != "" && e.Path != ManifestFileName {
		return fmt.Sprintf("rule ui-latency-source path must be %s when set", ManifestFileName)
	}
	return ""
}

func (e Exception) secretsTargetProblem() string {
	return rules.ValidateHISS12Target(e.Path, e.Tool, e.Fingerprint, e.Glob)
}

func (e Exception) backlogCapTargetProblem() string {
	if e.Tool != "backlog" {
		return "rule " + e.Rule + " must name tool: backlog"
	}
	if e.Path != "" || e.Glob != "" {
		return "rule " + e.Rule + " must not set path or glob"
	}
	return ""
}

func (e Exception) declaredLintersTargetProblem() string {
	if e.Tool == "" {
		return "rule declared-linters must name one tool"
	}
	if e.Path != "" || e.Glob != "" {
		return "rule declared-linters must not set path or glob"
	}
	return ""
}

// pathOnlyRules are the rules whose entry names one file by path, never a glob: the gate reads
// each file's entry on its own, so one glob entry would excuse every file it matches under one
// reason and one expiry. HISS-11 names one release workflow, S603 and the Semgrep subprocess audit
// rule one hook script each, shell-unread one script or workflow.
var pathOnlyRules = []string{ExceptionRuleSupplyChain, ExceptionRuleRuffS603, ExceptionRuleSemgrepSubprocessAudit, ExceptionRuleShellUnread}

// ExceptionCanName reports whether the path of an entry can name the repository file rel.
func ExceptionCanName(rel string) bool {
	return ValidRepositoryPath(rel) && !strings.ContainsAny(rel, globCharacters)
}

// pathOrGlobTargetProblem checks that path and glob are mutually exclusive and well-formed,
// enforcing single-file path targets on HISS scanner entries and the pathOnlyRules.
func (e Exception) pathOrGlobTargetProblem() string {
	if slices.Contains(pathOnlyRules, e.Rule) && (e.Path == "" || e.Glob != "") {
		return fmt.Sprintf("rule %s must name one file by path, not a glob", e.Rule)
	}
	if (e.Path == "") == (e.Glob == "") {
		return "must name exactly one of path and glob"
	}
	if e.Path != "" {
		if !ExceptionCanName(e.Path) {
			return fmt.Sprintf("path %q must be one clean repository-relative file path of at most %d bytes, without glob characters",
				e.Path, maxRepositoryPath)
		}
		return ""
	}
	if problem := StyleExclusionProblem(e.Glob); problem != "" {
		return fmt.Sprintf("glob %q %s", e.Glob, problem)
	}
	return e.scannerGlobProblem()
}

// scannerGlobProblem requires an exact path when an undelegated glob could cover a scanner
// cell. A wildcard in the extension (or in a basename without one) cannot fix a language.
func (e Exception) scannerGlobProblem() string {
	if e.Tool != "" || !hisscatalog.IsScannerRule(e.Rule) {
		return ""
	}
	dir, name := slashpath.Split(e.Glob)
	suffix := slashpath.Ext(name)
	if suffix == "" {
		suffix = name
	}
	if strings.ContainsAny(suffix, globCharacters) {
		return fmt.Sprintf("rule %s glob %q has an ambiguous language: name one file by path or delegate with tool", e.Rule, e.Glob)
	}
	if e.AppliesToHISSScanner(hiss.ContentCandidateLanguage) || e.globCoversWorkflowCell(dir, name) {
		return fmt.Sprintf("rule %s must name one file by path, not a glob (%q)", e.Rule, e.Glob)
	}
	return ""
}

// globCoversWorkflowCell checks the workflow scanner when a directory pattern can reach it.
func (e Exception) globCoversWorkflowCell(dir, name string) bool {
	return ghworkflow.IsYAMLName(name) &&
		util.MatchGlobSegments(strings.Split(strings.TrimSuffix(dir, "/"), "/"), strings.Split(ghworkflow.Dir, "/")) &&
		hisscatalog.ScannerDecides(e.Rule, ghworkflow.Dir+"/"+name, hiss.ContentCandidateLanguage)
}

// rootLicenseTargetProblem requires a root-license-notice or reuse-annotation-order entry to name
// one file at the repository root by path, the file the root licence gate keeps or the REUSE.toml
// the order gate excuses, one entry per file.
func (e Exception) rootLicenseTargetProblem() string {
	if (e.Rule == ExceptionRuleRootLicenseNotice || e.Rule == ExceptionRuleReuseAnnotationOrder) &&
		(e.Glob != "" || strings.Contains(e.Path, "/")) {
		return "rule " + e.Rule + " must name one file at the repository root by path, one entry per file"
	}
	return ""
}

// dedupeTargetProblem checks HISS-19 file targets and optional clone scopes.
func (e Exception) dedupeTargetProblem() string {
	if e.Rule != ExceptionRuleDedupe {
		if e.Lines != "" {
			return "lines is only valid for rule HISS-19"
		}
		return ""
	}
	if e.Glob != "" {
		return "rule " + e.Rule + " must name one repository file by path, one entry per file"
	}
	if e.Fingerprint != "" && (len(e.Fingerprint) < 8 || len(e.Fingerprint) > 64 ||
		strings.Trim(e.Fingerprint, "0123456789abcdefABCDEF") != "") {
		return "fingerprint for HISS-19 must be a group hash prefix of 8 to 64 hexadecimal characters"
	}
	if e.Lines != "" {
		if _, _, ok := parseExceptionLines(e.Lines); !ok {
			return "lines must be START-END with positive 1-based integers and START <= END"
		}
	}
	return ""
}

func parseExceptionLines(lines string) (int, int, bool) {
	// Two signed-64-bit decimal integers plus the separator fit within 39 bytes.
	if len(lines) > 39 || strings.Trim(lines, "0123456789-") != "" {
		return 0, 0, false
	}
	first, last, found := strings.Cut(lines, "-")
	if !found {
		return 0, 0, false
	}
	start, startErr := strconv.Atoi(first)
	end, endErr := strconv.Atoi(last)
	return start, end, startErr == nil && endErr == nil && start > 0 && end >= start
}

// codespellProblem requires a codespell entry to name one file by path and declare a category.
func (e Exception) codespellProblem() string {
	if e.Rule != ExceptionRuleCodespell {
		return ""
	}
	if e.expiryCategory() == "" {
		return "rule codespell requires a category"
	}
	if e.Path == "" || e.Glob != "" {
		return "rule codespell must name one file by path, not a glob"
	}
	return ""
}

// workflowTargetProblem requires workflow-scoped entries to name one workflow document
// directly in .github/workflows. Only test-timeout also accepts the root Makefile.
func (e Exception) workflowTargetProblem() string {
	if e.Rule == ExceptionRuleTestTimeout && e.Path == "Makefile" {
		return ""
	}
	example, scoped := workflowRuleExamples[e.Rule]
	if !scoped || ghworkflow.IsWorkflowPath(e.Path) {
		return ""
	}
	return fmt.Sprintf("rule %s must name one workflow file directly in %s by path, such as %s/%s",
		e.Rule, ghworkflow.Dir, ghworkflow.Dir, example)
}

// exceptionReasonProblem requires one non-empty line of at most MaxExceptionReasonBytes.
func exceptionReasonProblem(reason string) string {
	switch {
	case strings.TrimSpace(reason) == "":
		return "must say why the standard cannot hold for the file"
	case len(reason) > MaxExceptionReasonBytes:
		return fmt.Sprintf("exceeds %d bytes", MaxExceptionReasonBytes)
	case strings.ContainsFunc(reason, unicode.IsControl):
		return "must be one line without control characters"
	}
	return ""
}

// exceptionExpiryProblem requires a YYYY-MM-DD date at most MaxExceptionDays after today.
func exceptionExpiryProblem(expires string, today time.Time) string {
	return rules.ExpiryProblem(expires, today)
}

// DaysLeft returns how many calendar days remain until e expires, judged against today:
// 0 on the expires day itself, positive before, and negative after. If e.Expires is not a
// valid date, DaysLeft returns a negative number and the parsing error.
func (e Exception) DaysLeft(today time.Time) (int, error) {
	expires, err := time.Parse(ExceptionDateLayout, e.Expires)
	if err != nil {
		return -1, fmt.Errorf("expires %q must be a YYYY-MM-DD date: %w", e.Expires, err)
	}
	return int(expires.Sub(ExceptionDay(today)).Hours() / 24), nil
}

// ExpiringWithin reports whether the entry expires within days from today (including today,
// when 0 days remain) and has not already expired.
func (e Exception) ExpiringWithin(today time.Time, days int) bool {
	daysLeft, err := e.DaysLeft(today)
	if err != nil {
		return false
	}
	return daysLeft >= 0 && daysLeft <= days
}

// WarningDays returns how many days before an expiry the audit begins warning for e.
// Uncategorized entries warn for ExceptionExpiryWarningDays (14 days). Categorized
// entries warn for min(ExceptionExpiryWarningDays, interval/2), where interval is the
// category's duration in days (B: 3 -> 1, C: 10 -> 5, D: 120 -> 14). For category A,
// interval is the days from entered to expires when both parse; if either does not
// parse, WarningDays falls back to ExceptionExpiryWarningDays (14 days).
func (e Exception) WarningDays() int {
	e.Category = e.expiryCategory()
	if e.Category == "" {
		return ExceptionExpiryWarningDays
	}
	if e.Category == "A" {
		entered, err := time.Parse(ExceptionDateLayout, e.Entered)
		if err != nil {
			return ExceptionExpiryWarningDays
		}
		expires, err := time.Parse(ExceptionDateLayout, e.Expires)
		if err != nil {
			return ExceptionExpiryWarningDays
		}
		interval := max(0, int(expires.Sub(entered).Hours()/24)) // an expiry before entry warns for 0 days, never less
		return min(ExceptionExpiryWarningDays, interval/2)
	}
	interval, ok := rules.CategoryDays(e.Category)
	if !ok {
		return ExceptionExpiryWarningDays
	}
	return min(ExceptionExpiryWarningDays, interval/2)
}

// FormatDaysLeft formats the remaining days into human-readable text.
func FormatDaysLeft(days int) string {
	switch {
	case days == 1:
		return "1 day left"
	case days >= 0:
		return fmt.Sprintf("%d days left", days)
	case days == -1:
		return "expired 1 day ago (-1 days left)"
	default:
		return fmt.Sprintf("expired %d days ago (%d days left)", -days, days)
	}
}

// ExpiredExceptions returns the entries that stopped holding before today, whatever their rule.
// An expired exception fails like a missing one: a gate that judges its own rule's entries only
// when a finding needs them leaves an expired entry standing while its finding is absent (an
// expired backlog.caps.forge_alerts entry under the cap passed the audit with rc 0, measured on an
// adopter 2026-10-18), so the audit and praetorctl exceptions fail every expired entry themselves.
func ExpiredExceptions(entries []Exception, today time.Time) []Exception {
	var expired []Exception
	for index := 0; index < len(entries) && index < MaxExceptions; index++ {
		if entries[index].Expired(today) {
			expired = append(expired, entries[index])
		}
	}
	return expired
}

// FilterExceptionsExpiringWithin returns the entries of entries whose expiry is at or before
// today + days (daysLeft <= days).
func FilterExceptionsExpiringWithin(entries []Exception, today time.Time, days int) ([]Exception, error) {
	var filtered []Exception
	for index := 0; index < len(entries) && index < MaxExceptions; index++ {
		daysLeft, err := entries[index].DaysLeft(today)
		if err != nil {
			return nil, err
		}
		if daysLeft <= days {
			filtered = append(filtered, entries[index])
		}
	}
	return filtered, nil
}
