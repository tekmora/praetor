//go:build secretsgate

// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

// Command gate is the emitted standalone secrets history scan gate.
// It executes pinned gitleaks with full history and merge commits (-m), reads
// HISS-12 exceptions from SECRETS_EXCEPTIONS, and evaluates them with standard-library rules.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	scanTimeout    = 12 * time.Minute // full history of every ref; see secretscan.ScanTimeout
	defaultConfig  = ".gitleaks.toml"
	exitPass       = 0
	exitIncomplete = 2
	exitFinding    = 3
)

func main() {
	exitCode := runGate(os.Args[1:], os.Stdout, os.Stderr)
	os.Exit(exitCode)
}

// runGate parses the gate options and reports the verdict for the selected repository.
func runGate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("secrets-gate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoPath := fs.String("path", ".", "Path to repository root")
	configPath := fs.String("config", "", "Path to .gitleaks.toml")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitPass
		}
		return exitIncomplete
	}

	entries, err := loadEnvironmentExceptions(time.Now())
	if err != nil {
		return writeGateStatus(stderr, exitIncomplete, "secrets gate: invalid exceptions: %v\n", err)
	}

	cfg := *configPath
	if cfg == "" {
		cfg = filepath.Join(*repoPath, defaultConfig)
	}

	ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
	defer cancel()

	findings, err := executeGitleaks(ctx, *repoPath, cfg)
	if err != nil {
		return writeGateStatus(stderr, exitIncomplete, "secrets gate: %v\n", err)
	}

	today := Day(time.Now())
	result := Judge(findings, entries, *repoPath, today)
	return reportGateResult(result, stdout, stderr)
}

// loadEnvironmentExceptions reads SECRETS_EXCEPTIONS and refuses any entry with an invalid target or with an expiry
// its category (the field, or a reason prefix through ResolveCategory) does not allow on today.
func loadEnvironmentExceptions(today time.Time) ([]Entry, error) {
	raw := os.Getenv("SECRETS_EXCEPTIONS")
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	var entries []Entry
	if err := decoder.Decode(&entries); err != nil {
		return nil, fmt.Errorf("parse SECRETS_EXCEPTIONS JSON: %w", err)
	}
	if len(entries) > MaxJudgedEntries {
		return nil, fmt.Errorf("exceptions count %d exceeds maximum %d", len(entries), MaxJudgedEntries)
	}
	for i := 0; i < len(entries) && i < MaxJudgedEntries; i++ {
		e := entries[i]
		if prob := ValidateHISS12Target(e.Path, e.RuleID, e.Fingerprint, ""); prob != "" {
			return nil, fmt.Errorf("entry[%d]: %s", i, prob)
		}
		if prob := CategoryExpiryProblem(ResolveCategory(e.Category, e.Reason), e.Entered, e.Expires, today); prob != "" {
			return nil, fmt.Errorf("entry[%d]: %s", i, prob)
		}
	}
	return entries, nil
}

// executeGitleaks uses the same object checks, control and completion proof as the engine.
func executeGitleaks(ctx context.Context, dir, cfg string) ([]Finding, error) {
	return ScanHistory(dir, gateGit(ctx), func(logOpts string, env []string) ([]Finding, error) {
		return gateScan(ctx, dir, cfg, logOpts, env)
	})
}

// gateGit retains the failing command's diagnostic without mixing it with object IDs.
func gateGit(ctx context.Context) Git {
	return func(dir, input string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		cmd.Env = ScannerEnvironment(GitEnvironment())
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.Output()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return "", fmt.Errorf("%w: %q", err, strings.TrimSpace(string(exit.Stderr)))
		}
		return strings.TrimSpace(string(out)), err
	}
}

// gateScan runs the installed scanner and reads its private report.
func gateScan(ctx context.Context, dir, cfg, logOpts string, env []string) (findings []Finding, err error) {
	if _, err := exec.LookPath("gitleaks"); err != nil {
		return nil, fmt.Errorf("gitleaks not found on PATH: %w", err)
	}
	reportFile, err := os.CreateTemp("", "gitleaks-gate-*.json")
	if err != nil {
		return nil, fmt.Errorf("create temp report: %w", err)
	}
	reportPath := reportFile.Name()
	if closeErr := reportFile.Close(); closeErr != nil {
		return nil, errors.Join(fmt.Errorf("close temp report: %w", closeErr), os.Remove(reportPath))
	}
	defer func() { err = errors.Join(err, os.Remove(reportPath)) }()

	cmdArgs := []string{
		"git", "--no-banner", "--redact", "--config", cfg,
		"--log-opts=" + logOpts, "--report-format", "json", "--report-path", reportPath,
	}
	cmd := exec.CommandContext(ctx, "gitleaks", cmdArgs...)
	cmd.Dir = dir
	cmd.Env = ScannerEnvironment(env)
	out, runErr := cmd.CombinedOutput()

	data, readErr := os.ReadFile(reportPath)
	if readErr != nil {
		if runErr != nil {
			return nil, fmt.Errorf("gitleaks execution failed: %w: %s", runErr, out)
		}
		return nil, fmt.Errorf("read gitleaks report: %w", readErr)
	}
	return ParseScanReport(data, runErr, string(out))
}

// writeGateStatus returns the requested status only if the final message reached its writer.
func writeGateStatus(w io.Writer, status int, format string, args ...any) int {
	if _, err := fmt.Fprintf(w, format, args...); err != nil {
		return exitIncomplete
	}
	return status
}

// reportGateResult reports allowed findings before the pass summary or failure details.
func reportGateResult(res Result, stdout, stderr io.Writer) int {
	for i := 0; i < len(res.Allowed) && i < MaxJudgedFindings; i++ {
		f := res.Allowed[i]
		if _, err := fmt.Fprintf(stdout, "secrets: allowed: commit %s: %s:%d [%s] (%s)\n", f.Commit, f.File, f.StartLine, f.RuleID, f.Fingerprint); err != nil {
			return exitIncomplete
		}
	}
	if !res.Failed() {
		summary := formatGatePassSummary(len(res.Allowed))
		return writeGateStatus(stdout, exitPass, "secrets: PASS: %s\n", summary)
	}
	return reportGateFailures(res, stderr)
}

// reportGateFailures reports blocking findings and unusable exceptions before the failure summary.
func reportGateFailures(res Result, stderr io.Writer) int {
	for i := 0; i < len(res.Blocking) && i < MaxJudgedFindings; i++ {
		f := res.Blocking[i]
		if _, err := fmt.Fprintf(stderr, "secrets: finding: commit %s: %s:%d [%s] (%s)\n", f.Commit, f.File, f.StartLine, f.RuleID, f.Fingerprint); err != nil {
			return exitIncomplete
		}
	}
	for i := 0; i < len(res.Stale) && i < MaxJudgedEntries; i++ {
		s := res.Stale[i]
		if _, err := fmt.Fprintf(stderr, "secrets: exceptions entry (path %s, rule %s): excuses no finding: remove it\n", s.Path, s.RuleID); err != nil {
			return exitIncomplete
		}
	}
	for i := 0; i < len(res.Expired) && i < MaxJudgedEntries; i++ {
		e := res.Expired[i]
		if _, err := fmt.Fprintf(stderr, "secrets: exceptions entry (path %s, rule %s): expired on %s: remove or update it\n", e.Path, e.RuleID, e.Expires); err != nil {
			return exitIncomplete
		}
	}
	return writeGateStatus(stderr, exitFinding, "secrets: FAIL: %s\n", formatGateFailSummary(res))
}

func formatGatePassSummary(allowedCount int) string {
	if allowedCount == 0 {
		return "zero secret findings in history"
	}
	return fmt.Sprintf("zero blocking secret findings (%d allowed by unexpired exceptions)", allowedCount)
}

func formatGateFailSummary(res Result) string {
	var parts []string
	if len(res.Blocking) > 0 {
		parts = append(parts, fmt.Sprintf("%d blocking secret finding(s)", len(res.Blocking)))
	}
	if len(res.Stale) > 0 {
		parts = append(parts, fmt.Sprintf("%d unused exception(s)", len(res.Stale)))
	}
	if len(res.Expired) > 0 {
		parts = append(parts, fmt.Sprintf("%d expired exception(s)", len(res.Expired)))
	}
	return strings.Join(parts, ", ")
}
