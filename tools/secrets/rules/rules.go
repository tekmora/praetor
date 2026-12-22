// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

// Package rules implements the single standard-library rule logic for secret scanning exceptions,
// finding matching, category intervals, and lifecycle checks under HISS-12.
package rules

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxExceptionDays bounds an uncategorized exception.
	MaxExceptionDays = 90
	// CategoryRequiredFrom is the YYYY-MM-DD entered date from which every exception requires a category.
	CategoryRequiredFrom = "2026-10-29"
	// UncategorizedGraceUntil is the latest YYYY-MM-DD expires date allowed for an exception with neither category nor entered.
	UncategorizedGraceUntil = "2026-11-28"
	// DateLayout is the YYYY-MM-DD date format used for entered and expires fields.
	DateLayout = "2006-01-02"
	// MaxPathBytes bounds the length of a relative file path.
	MaxPathBytes = 256
	// MaxRuleIDBytes bounds the length of a gitleaks rule id.
	MaxRuleIDBytes = 128
	// MaxFingerprintBytes bounds the length of a finding fingerprint.
	MaxFingerprintBytes = 512
	// MaxReasonBytes bounds the length of an exception reason.
	MaxReasonBytes = 1024
	// MaxJudgedFindings bounds findings evaluated in one scan.
	MaxJudgedFindings = 10000
	// MaxJudgedEntries bounds exception entries evaluated in one scan.
	MaxJudgedEntries = 500
)

// Entry represents one HISS-12 secret exception.
type Entry struct {
	Path        string `json:"path"`
	RuleID      string `json:"rule_id"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Reason      string `json:"reason"`
	Expires     string `json:"expires"`
	Category    string `json:"category,omitempty"`
	Entered     string `json:"entered,omitempty"`
}

// Finding represents one secret finding in a gitleaks report.
type Finding struct {
	RuleID      string  `json:"RuleID"`
	Description string  `json:"Description,omitempty"`
	StartLine   int     `json:"StartLine"`
	EndLine     int     `json:"EndLine,omitempty"`
	StartColumn int     `json:"StartColumn,omitempty"`
	EndColumn   int     `json:"EndColumn,omitempty"`
	Match       string  `json:"Match,omitempty"`
	Secret      string  `json:"Secret,omitempty"`
	File        string  `json:"File"`
	SymlinkFile string  `json:"SymlinkFile,omitempty"`
	Commit      string  `json:"Commit"`
	Entropy     float32 `json:"Entropy,omitempty"`
	Author      string  `json:"Author,omitempty"`
	Email       string  `json:"Email,omitempty"`
	Date        string  `json:"Date,omitempty"`
	Message     string  `json:"Message,omitempty"`
	Fingerprint string  `json:"Fingerprint"`
}

// Result holds the classified findings and exception entries from Judge.
type Result struct {
	Allowed    []Finding
	Blocking   []Finding
	Stale      []Entry
	Expired    []Entry
	StaleIdx   []int
	ExpiredIdx []int
}

// Failed reports whether any finding is blocking or any exception is stale or expired.
func (r Result) Failed() bool {
	return len(r.Blocking) > 0 || len(r.Stale) > 0 || len(r.Expired) > 0
}

// CategoryDays returns the default duration in days for an exception category.
// Category A states its own expiry in the entry, at most MaxExceptionDays after its base date.
func CategoryDays(category string) (int, bool) {
	switch category {
	case "A":
		return MaxExceptionDays, true
	case "B":
		return 3, true
	case "C":
		return 10, true
	case "D":
		return 120, true
	default:
		return 0, false
	}
}

// ResolveCategory returns an exception's expiry category: category when set, otherwise the category a reason opens
// with as "category X" (case-insensitive word, trailing ",:;." trimmed) when X is A, B, C or D, otherwise "". It is
// the one prefix parser praetorctl audit, the adoption renderer and the emitted CI gate share (order
// engine-secrets-category-prefix-shared-20261130).
func ResolveCategory(category, reason string) string {
	if category != "" {
		return category
	}
	words := strings.Fields(reason)
	if len(words) < 2 || !strings.EqualFold(words[0], "category") {
		return ""
	}
	prefixed := strings.ToUpper(strings.TrimRight(words[1], ",:;."))
	if _, valid := CategoryDays(prefixed); valid {
		return prefixed
	}
	return ""
}

// Day returns midnight UTC for the calendar day of t.
func Day(t time.Time) time.Time {
	year, month, day := t.Date()
	return time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
}

// ExpiryProblem reports why expires is invalid on today, or returns "".
func ExpiryProblem(expires string, today time.Time) string {
	return expiryProblem(expires, Day(today), "today")
}

func expiryProblem(expires string, base time.Time, reference string) string {
	date, err := time.Parse(DateLayout, expires)
	if err != nil {
		return fmt.Sprintf("expires %q must be a YYYY-MM-DD date", expires)
	}
	return checkExpiryCap(expires, date, base, reference)
}

func checkExpiryCap(expires string, date, base time.Time, reference string) string {
	latest := base.AddDate(0, 0, MaxExceptionDays)
	if date.After(latest) {
		return fmt.Sprintf("expires %s is more than %d days after %s; the latest date allowed is %s",
			expires, MaxExceptionDays, reference, latest.Format(DateLayout))
	}
	return ""
}

// CategoryExpiryProblem reports why a category/entered/expires combination is invalid, or returns "".
func CategoryExpiryProblem(category, entered, expires string, today time.Time) string {
	base, reference := Day(today), "today"
	if entered != "" {
		var err error
		base, err = time.Parse(DateLayout, entered)
		if err != nil {
			return fmt.Sprintf("entered %q must be a YYYY-MM-DD date", entered)
		}
		reference = "entered " + entered
	}
	if category == "" {
		return uncategorizedExpiryProblem(entered, expires, base, reference)
	}
	return categorizedExpiryProblem(category, expires, base, reference)
}

func uncategorizedExpiryProblem(entered, expires string, base time.Time, reference string) string {
	date, err := time.Parse(DateLayout, expires)
	if err != nil {
		return fmt.Sprintf("expires %q must be a YYYY-MM-DD date", expires)
	}
	if entered != "" {
		if entered >= CategoryRequiredFrom {
			return missingCategoryProblem(fmt.Sprintf("entered %s is on or after %s", entered, CategoryRequiredFrom))
		}
	} else if expires > UncategorizedGraceUntil {
		return missingCategoryProblem(fmt.Sprintf("entered is omitted and expires %s is after %s", expires, UncategorizedGraceUntil))
	}
	return checkExpiryCap(expires, date, base, reference)
}

func missingCategoryProblem(detail string) string {
	return fmt.Sprintf("category is required (%s; exceptions with entered >= %s or without entered expiring after %s must declare a category): allowed categories are A (stated interval, at most %d days), B (3 days), C (10 days), D (120 days); set category or prefix reason with \"category A|B|C|D\"",
		detail, CategoryRequiredFrom, UncategorizedGraceUntil, MaxExceptionDays)
}

func categorizedExpiryProblem(category, expires string, base time.Time, reference string) string {
	days, valid := CategoryDays(category)
	if !valid {
		return fmt.Sprintf("category %q must be A, B, C or D", category)
	}
	date, err := time.Parse(DateLayout, expires)
	if err != nil {
		return fmt.Sprintf("expires %q must be a YYYY-MM-DD date", expires)
	}
	latest := base.AddDate(0, 0, days)
	if date.After(latest) {
		return fmt.Sprintf("category %s requires expires on or before %s (%d days after %s); got %s",
			category, latest.Format(DateLayout), days, reference, expires)
	}
	return ""
}

// ValidPath reports whether path is a clean repository-relative file path.
func ValidPath(value string) bool {
	return value != "" && len(value) <= MaxPathBytes && !strings.ContainsAny(value, "\\\x00\r\n") &&
		!strings.HasPrefix(value, "/") && path.Clean(value) == value && value != "." &&
		value != ".." && !strings.HasPrefix(value, "../")
}

// ValidateHISS12Target validates the path, ruleID, fingerprint, and glob fields of a HISS-12 entry.
func ValidateHISS12Target(p, ruleID, fingerprint, glob string) string {
	if glob != "" {
		return "rule HISS-12 must name one file by path, not a glob"
	}
	if p == "" {
		return "rule HISS-12 must name one file by path"
	}
	if !ValidPath(p) || strings.ContainsAny(p, "*?[]\\") {
		return fmt.Sprintf("path %q must be one clean repository-relative file path of at most %d bytes, without glob characters",
			p, MaxPathBytes)
	}
	return validateRuleAndFingerprint(ruleID, fingerprint)
}

func validateRuleAndFingerprint(ruleID, fingerprint string) string {
	if ruleID == "" {
		return "rule HISS-12 must name one gitleaks rule in tool"
	}
	if len(ruleID) > MaxRuleIDBytes || strings.TrimSpace(ruleID) != ruleID || strings.ContainsAny(ruleID, " \t\r\n") {
		return "rule HISS-12 tool must be one rule id of at most 128 bytes"
	}
	if fingerprint != "" {
		if len(fingerprint) > MaxFingerprintBytes || strings.TrimSpace(fingerprint) != fingerprint || strings.ContainsAny(fingerprint, " \t\r\n") {
			return "rule HISS-12 fingerprint must be at most 512 bytes without whitespace"
		}
	}
	return ""
}

// MatchesFinding reports whether the entry matches a finding's path, ruleID, and fingerprint.
func (e Entry) MatchesFinding(findingPath, ruleID, fingerprint string) bool {
	if e.Path != findingPath {
		return false
	}
	if e.RuleID != ruleID {
		return false
	}
	if e.Fingerprint != "" && e.Fingerprint != fingerprint {
		return false
	}
	return true
}

// Expired reports whether the entry has expired on or before today.
func (e Entry) Expired(today time.Time) bool {
	date, err := time.Parse(DateLayout, e.Expires)
	return err != nil || date.Before(Day(today))
}

// NormalizeFindingPath normalizes a finding's file path relative to repoDir.
func NormalizeFindingPath(filePath, repoDir string) string {
	clean := filepath.ToSlash(filepath.Clean(filePath))
	if filepath.IsAbs(clean) && repoDir != "" {
		if rel, err := filepath.Rel(repoDir, clean); err == nil {
			return filepath.ToSlash(filepath.Clean(rel))
		}
	}
	return strings.TrimPrefix(clean, "./")
}

// Judge classifies findings against exceptions on today.
func Judge(findings []Finding, entries []Entry, dir string, today time.Time) Result {
	result := Result{}
	used := make([]bool, len(entries))
	for fIdx := 0; fIdx < len(findings) && fIdx < MaxJudgedFindings; fIdx++ {
		f := findings[fIdx]
		rel := NormalizeFindingPath(f.File, dir)
		if matchFinding(rel, f.RuleID, f.Fingerprint, entries, today, used) {
			result.Allowed = append(result.Allowed, f)
		} else {
			result.Blocking = append(result.Blocking, f)
		}
	}
	for eIdx := 0; eIdx < len(entries) && eIdx < MaxJudgedEntries; eIdx++ {
		if entries[eIdx].Expired(today) {
			result.Expired = append(result.Expired, entries[eIdx])
			result.ExpiredIdx = append(result.ExpiredIdx, eIdx)
		}
		if !used[eIdx] {
			result.Stale = append(result.Stale, entries[eIdx])
			result.StaleIdx = append(result.StaleIdx, eIdx)
		}
	}
	return result
}

func matchFinding(rel, ruleID, fingerprint string, entries []Entry, today time.Time, used []bool) bool {
	var excused bool
	for i := 0; i < len(entries) && i < MaxJudgedEntries; i++ {
		if entries[i].MatchesFinding(rel, ruleID, fingerprint) {
			used[i] = true
			if !entries[i].Expired(today) {
				excused = true
			}
		}
	}
	return excused
}

// LogOpts selects local branches, tags, origin and the checked-out revision.
// Only a verified unborn HEAD may be omitted. Git must produce plain, unfiltered patches.
const LogOpts = "--full-history --branches --tags --remotes=origin -m --no-color --no-ext-diff --no-textconv --no-decorate --format=medium --date-order HEAD --"

// Git runs a bounded plumbing command in a specified directory with literal standard input.
type Git func(dir, input string, args ...string) (string, error)

// HistoryScan runs the scanner with the supplied log options and child environment overrides.
type HistoryScan func(logOpts string, env []string) ([]Finding, error)

// ScannerEnvironment isolates Git from runtime configuration and repository overrides.
// Keep only the program search path and platform runtime directories.
func ScannerEnvironment(settings []string) []string {
	env := slices.Clone(settings)
	for _, key := range []string{"PATH", "SystemRoot", "TMP", "TEMP", "TMPDIR"} {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	return env
}

// GitEnvironment fixes Git's configuration sources, diagnostics and object lookup.
func GitEnvironment() []string {
	return []string{"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1", "GIT_ATTR_NOSYSTEM=1",
		"GIT_NO_REPLACE_OBJECTS=1", "GIT_NO_LAZY_FETCH=1", "GIT_OPTIONAL_LOCKS=0", "LC_ALL=C"}
}

// VerifyHistory checks every ref, including refs outside the finding scope and detached HEAD.
// Git's --all includes HEAD when it exists and accepts a repository with no commits.
func VerifyHistory(dir string, git Git) error {
	shallow, err := git(dir, "", "rev-parse", "--is-shallow-repository")
	if err != nil {
		return fmt.Errorf("git rev-parse --is-shallow-repository failed: %w", err)
	}
	if shallow != "false" {
		return fmt.Errorf("incomplete history: shallow repository (git reported %q), fetch full history and retry", shallow)
	}
	if _, err := git(dir, "", "rev-list", "--objects", "--missing=error", "--quiet", "--all"); err != nil {
		return fmt.Errorf("git rev-list object walk failed: fetch or repair missing history and retry: %w", err)
	}
	return nil
}

// historyOptions omits HEAD only when the symbolic target is demonstrably absent.
func historyOptions(dir string, git Git) (string, error) {
	if _, err := git(dir, "", "rev-parse", "--verify", "--quiet", "HEAD"); err == nil {
		return LogOpts, nil
	}
	ref, err := git(dir, "", "symbolic-ref", "--quiet", "HEAD")
	if err != nil {
		return "", fmt.Errorf("cannot verify detached HEAD: %w", err)
	}
	_, err = git(dir, "", "show-ref", "--exists", ref)
	if err == nil {
		return "", fmt.Errorf("HEAD target %q exists but cannot be resolved", ref)
	}
	var status interface{ ExitCode() int }
	if !errors.As(err, &status) || status.ExitCode() != 2 {
		return "", fmt.Errorf("cannot verify unborn HEAD at %q: %w", ref, err)
	}
	return strings.Replace(LogOpts, " HEAD --", " --", 1), nil
}

// CanaryFile names the synthetic control path in both scan modes.
const CanaryFile = "praetor-scan-canary.py"

// CanaryLine generates an inert high-entropy assignment for the default generic-api-key rule.
func CanaryLine() string {
	hash := sha256.Sum256([]byte("praetor synthetic history scan control"))
	return fmt.Sprintf("api_key = %q\n", base64.RawURLEncoding.EncodeToString(hash[:])[:40])
}

// plantCanary creates an independent root in a disposable object database of the same format.
// Its tree contains no attributes. Its early timestamp puts the control behind ordinary history.
func plantCanary(dir, tmp string, git Git) (string, error) {
	format, err := git(dir, "", "rev-parse", "--show-object-format")
	if err != nil {
		return "", err
	}
	if _, err = git(tmp, "", "init", "--bare", "--quiet", "--template=", "--object-format="+format); err != nil {
		return "", err
	}
	blob, err := git(tmp, CanaryLine(), "hash-object", "-w", "--stdin")
	if err != nil {
		return "", err
	}
	tree, err := git(tmp, "100644 blob "+blob+"\t"+CanaryFile+"\n", "mktree")
	if err != nil {
		return "", err
	}
	const identity = "Control <control@example.invalid> 1 +0000\n"
	commit := "tree " + tree + "\nauthor " + identity + "committer " + identity + "\n" + filepath.Base(tmp) + "\n"
	return git(tmp, commit, "hash-object", "-t", "commit", "-w", "--stdin")
}

const logTraceName = "log-events"

// ScanHistory requires the synthetic finding and Git's own successful log exit in the same scan.
func ScanHistory(dir string, git Git, scan HistoryScan) (findings []Finding, err error) {
	if err := VerifyHistory(dir, git); err != nil {
		return nil, err
	}
	opts, err := historyOptions(dir, git)
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "praetor-history-*")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(tmp)) }()
	root, err := os.OpenRoot(tmp)
	if err != nil {
		return nil, fmt.Errorf("open history scan directory: %w", err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	commit, err := plantCanary(dir, tmp, git)
	if err != nil {
		return nil, fmt.Errorf("plant history canary: %w", err)
	}
	trace := filepath.Join(tmp, logTraceName)
	env := append(GitEnvironment(), "GIT_ALTERNATE_OBJECT_DIRECTORIES="+strconv.Quote(filepath.Join(tmp, "objects")),
		"GIT_ATTR_SOURCE="+commit, "GIT_TRACE2_EVENT="+trace)
	findings, err = scan(strings.TrimSuffix(opts, " --")+" "+commit+" --", env)
	if err != nil {
		return nil, err
	}
	findings, err = WithoutCanary(findings, commit)
	if err != nil {
		return nil, err
	}
	if err = verifyLogExit(root); err != nil {
		return nil, err
	}
	return findings, nil
}

// WithoutCanary removes just the control finding, never an identically named file in another commit.
func WithoutCanary(findings []Finding, commit string) ([]Finding, error) {
	for i, f := range findings {
		if f.Commit == commit && f.File == CanaryFile && f.RuleID == "generic-api-key" && f.StartLine == 1 {
			return slices.Delete(findings, i, i+1), nil
		}
	}
	return nil, errors.New("incomplete scan: synthetic generic-api-key canary not found; check scanner, rules and git log")
}

// logExit records Git's log session independently of other child commands.
type logExit struct {
	session  string
	complete bool
}

// observe pairs Git Trace2 command and exit events by session ID.
func (log *logExit) observe(line []byte) error {
	var event struct {
		Event, Name, SID string
		Code             *int
	}
	if err := json.Unmarshal(line, &event); err != nil {
		return fmt.Errorf("invalid git log trace: %w", err)
	}
	if event.Event == "cmd_name" && event.Name == "log" {
		if log.session != "" || event.SID == "" {
			return errors.New("ambiguous git log completion trace")
		}
		log.session = event.SID
	}
	if event.Event == "exit" && log.session != "" && event.SID == log.session {
		log.complete = event.Code != nil && *event.Code == 0
	}
	return nil
}

// openLogTrace rejects links and confines the open even if the entry changes after Lstat.
func openLogTrace(root *os.Root) (*os.File, error) {
	info, err := root.Lstat(logTraceName)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular file")
	}
	return root.Open(logTraceName)
}

// verifyLogExit requires positive completion even if Git emitted the canary before dying.
func verifyLogExit(root *os.Root) (err error) {
	file, err := openLogTrace(root)
	if err != nil {
		return fmt.Errorf("missing git log completion trace: %w", err)
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	input := &io.LimitedReader{R: file, N: 16 << 20}
	lines := bufio.NewScanner(input)
	var log logExit
	for i := 0; i < 100000 && lines.Scan(); i++ {
		if err := log.observe(lines.Bytes()); err != nil {
			return err
		}
	}
	if err := lines.Err(); err != nil {
		return fmt.Errorf("read git log trace: %w", err)
	}
	if input.N == 0 || lines.Scan() || !log.complete {
		return errors.New("incomplete git log: missing successful exit or oversized trace")
	}
	return nil
}

// ParseScanReport rejects incomplete scans even when gitleaks wrote partial findings.
// Gitleaks 8.30.1 can report a failed git log only through its logger (sources/git.go).
func ParseScanReport(data []byte, runErr error, diagnostics string) ([]Finding, error) {
	if strings.Contains(diagnostics, "stderr is not empty") || strings.Contains(diagnostics, "[git] ") {
		return nil, errors.New("gitleaks git log failed (stderr is not empty): repair or fetch missing history and retry")
	}
	var findings []Finding
	decodeErr := json.Unmarshal(data, &findings)
	if runErr != nil && (len(findings) == 0 || !findingsExit(runErr)) {
		return nil, fmt.Errorf("gitleaks did not complete: %w", runErr)
	}
	if decodeErr != nil {
		return nil, fmt.Errorf("unmarshal gitleaks report: %w", decodeErr)
	}
	if findings == nil || len(findings) > MaxJudgedFindings {
		return nil, fmt.Errorf("invalid gitleaks report: expected an array of at most %d findings", MaxJudgedFindings)
	}
	return findings, nil
}

// findingsExit accepts the default gitleaks finding status only for an uninterrupted run.
func findingsExit(err error) bool {
	var exit interface{ ExitCode() int }
	return errors.As(err, &exit) && exit.ExitCode() == 1 &&
		!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}
