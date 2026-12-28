// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/flavor"
	"github.com/cordanaLLM/praetor/internal/gating"
	"github.com/cordanaLLM/praetor/internal/govuln"
	"github.com/cordanaLLM/praetor/internal/secretscan"
	"github.com/cordanaLLM/praetor/internal/util"
	apiassets "github.com/cordanaLLM/praetor/tools/apicompat"
)

const (
	// securityUsage is the security command's synopsis.
	securityUsage = "usage: praetorctl security <govuln|secrets> [--path=.] [-- scanner command...]"
	// govulnFindingExit is the exit status of a scan with an advisory that fails the gate.
	govulnFindingExit = 1
	// govulnIncompleteExit is the exit status of a scan, an OpenVEX document or a command line
	// that gave no verdict: never 0, and distinct from a finding.
	govulnIncompleteExit = 2
	// secretsFindingExit is the exit status of a secret scan finding that is not excused.
	secretsFindingExit = 3
	// secretsIncompleteExit is the exit status of an incomplete secret scan or invalid options.
	secretsIncompleteExit = 2
)

// runSecurity is `praetorctl security`: the security gates (govuln, secrets).
func runSecurity(args []string) error {
	return dispatchSecurity(args, util.RunCommand, os.Stdout, os.Stderr)
}

// dispatchSecurity runs the security subcommand args name. A missing or unknown one is a usage
// error, which exits 2 like every command line the gate cannot run (securityUsageError).
func dispatchSecurity(args []string, run govuln.Runner, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return securityUsageError(stderr, errors.New("the security command runs govuln or secrets"))
	}
	switch args[0] {
	case "govuln":
		return runSecurityGovuln(args[1:], run, stdout, stderr)
	case "secrets":
		return runSecuritySecrets(args[1:], run, stdout, stderr)
	default:
		return securityUsageError(stderr, fmt.Errorf("unknown security subcommand %q", args[0]))
	}
}

// securityUsageError reports a command line the gate cannot run on stderr, with the synopsis, and
// returns exit status 2: no verdict, never 1, which a caller reads as a failing advisory, so a
// misspelled flag in a CI step cannot pass for a vulnerability. flag.ErrHelp is returned as it is:
// the flag set already printed the help, and main exits 0 on it.
func securityUsageError(stderr io.Writer, err error) error {
	if errors.Is(err, flag.ErrHelp) {
		return err
	}
	return writeWithStatus(stderr, "security: no verdict: "+err.Error()+"\n"+securityUsage+"\n", govulnIncompleteExit)
}

// runSecuritySecrets scans history with gitleaks, reading merge commits and judging findings against
// HISS-12 exceptions and .standards-baseline.json (order engine-hiss-unenforced-checks-20261027).
// It exits 3 on an unexcused finding and 2 on an incomplete scan.
func runSecuritySecrets(args []string, run govuln.Runner, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("security secrets", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoPath := fs.String("path", ".", "Root of the repository to scan; its .standards.yaml names the exceptions")
	configPath := fs.String("config", "", "Path to .gitleaks.toml configuration (default is <path>/.gitleaks.toml)")
	pushHead := fs.String("push-head", "", "Scan outgoing commits up to this full commit ID")
	pushBase := fs.String("push-base", "", "Exclude commits reachable from this full base ID, only with --push-head")
	recordBaseline := fs.Bool("record-baseline", false, "Record current unexcused secret findings as HISS-12 entries in .standards-baseline.json")
	reason := fs.String("reason", "", "Rationale stored in .standards-baseline.json when --record-baseline raises the count")
	scanner, err := parseInterspersed(fs, args)
	if err != nil {
		return securitySecretsUsageError(stderr, err)
	}
	if !*recordBaseline && strings.TrimSpace(*reason) != "" {
		return securitySecretsUsageError(stderr, errors.New("--reason requires --record-baseline"))
	}
	ctx, cancel := commandContext(secretscan.ScanTimeout + time.Minute)
	defer cancel()
	opts := secretscan.Options{
		Dir:        *repoPath,
		ConfigPath: *configPath,
		Scanner:    scanner,
		Run:        secretscan.Runner(run),
	}
	outgoing, err := outgoingFlags(fs, *pushHead, *pushBase, *recordBaseline)
	if err != nil {
		return securitySecretsUsageError(stderr, err)
	}
	if outgoing {
		return reportOutgoing(ctx, opts, *pushBase, *pushHead, stdout, stderr)
	}
	if *recordBaseline {
		return runSecuritySecretsRecord(ctx, opts, *reason, stdout, stderr)
	}
	report, err := secretscan.Check(ctx, opts)
	if err != nil {
		return writeWithStatus(stderr, fmt.Sprintf("secrets: no verdict: %v\n", err), secretsIncompleteExit)
	}
	return reportSecrets(report, stdout, stderr)
}

// outgoingFlags distinguishes an omitted base from an empty argument.
func outgoingFlags(fs *flag.FlagSet, head, base string, record bool) (bool, error) {
	var headSet, baseSet bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "push-head":
			headSet = true
		case "push-base":
			baseSet = true
		}
	})
	switch {
	case !headSet && !baseSet:
		return false, nil
	case head == "":
		return false, errors.New("outgoing scans need a nonempty --push-head")
	case baseSet && base == "":
		return false, errors.New("omit --push-base to check all ancestors")
	case record:
		return false, errors.New("outgoing scans cannot record baselines")
	}
	return true, nil
}

// reportOutgoing discloses only the count. Even a path can contain credentials.
func reportOutgoing(ctx context.Context, opts secretscan.Options, base, head string, stdout, stderr io.Writer) error {
	count, err := secretscan.Outgoing(ctx, opts, base, head)
	if err != nil {
		return writeWithStatus(stderr, "secrets: no verdict: "+err.Error()+"\n", secretsIncompleteExit)
	}
	if count != 0 {
		return writeWithStatus(stderr, fmt.Sprintf("secrets: %d outgoing finding(s), inspect before pushing\n", count), secretsFindingExit)
	}
	return writeWithStatus(stdout, "secrets: outgoing commits passed\n", 0)
}

func runSecuritySecretsRecord(ctx context.Context, opts secretscan.Options, reason string, stdout, stderr io.Writer) error {
	repo, commit, err := baselineIdentity(ctx, opts.Dir)
	if err != nil {
		repo, commit = "", ""
	}
	res, err := secretscan.RecordBaseline(ctx, secretscan.RecordOptions{
		Options:    opts,
		Reason:     reason,
		Repository: repo,
		CommitSHA:  commit,
	})
	if err != nil {
		return writeWithStatus(stderr, fmt.Sprintf("secrets: no verdict: %v\n", err), secretsIncompleteExit)
	}
	msg := fmt.Sprintf("secrets: recorded %d HISS-12 finding(s) in %s (total %d infractions)\n", res.Recorded, res.Path, res.Next.Count())
	return writeWithStatus(stdout, msg, 0)
}

func securitySecretsUsageError(stderr io.Writer, err error) error {
	if errors.Is(err, flag.ErrHelp) {
		return err
	}
	return writeWithStatus(stderr, "secrets: no verdict: "+err.Error()+"\n"+securityUsage+"\n", secretsIncompleteExit)
}

func reportSecrets(report *secretscan.Report, stdout, stderr io.Writer) error {
	for i := 0; i < len(report.Allowed); i++ {
		f := report.Allowed[i]
		msg := fmt.Sprintf("secrets: allowed: commit %s: %s:%d [%s] (%s)\n", f.Commit, f.File, f.StartLine, f.RuleID, f.Fingerprint)
		if writeErr := writeWithStatus(stdout, msg, 0); writeErr != nil {
			return writeErr
		}
	}
	for i := 0; i < len(report.StaleBaseline); i++ {
		inf := report.StaleBaseline[i]
		msg := fmt.Sprintf("secrets: stale baseline entry: %s:%d [%s] (%s)\n", inf.FilePath, inf.LineNumber, inf.Message, inf.Fingerprint)
		if writeErr := writeWithStatus(stdout, msg, 0); writeErr != nil {
			return writeErr
		}
	}
	if report.Failed() {
		return reportFailedSecrets(report, stderr)
	}
	msg := fmt.Sprintf("secrets: PASS: %s\n", report.Summary())
	return writeWithStatus(stdout, msg, 0)
}

func reportFailedSecrets(report *secretscan.Report, stderr io.Writer) error {
	for i := 0; i < len(report.Blocking); i++ {
		f := report.Blocking[i]
		msg := fmt.Sprintf("secrets: finding: commit %s: %s:%d [%s] (%s)\n", f.Commit, f.File, f.StartLine, f.RuleID, f.Fingerprint)
		if writeErr := writeWithStatus(stderr, msg, 0); writeErr != nil {
			return writeErr
		}
	}
	for i := 0; i < len(report.Unused); i++ {
		e := report.Unused[i]
		msg := fmt.Sprintf("secrets: exceptions entry (rule %s, %s, tool %s): excuses no finding: remove it\n", e.Rule, e.Path, e.Tool)
		if writeErr := writeWithStatus(stderr, msg, 0); writeErr != nil {
			return writeErr
		}
	}
	msg := fmt.Sprintf("secrets: FAIL: %s\n", report.Summary())
	return writeWithStatus(stderr, msg, secretsFindingExit)
}

// runSecurityGovuln scans the module at --path with the scanner command after "--" (govulncheck
// from PATH when none is given) through run, and reports the verdicts: covered advisories and
// unused statements on stdout, failing advisories on stderr. It exits 1 on a failing advisory and
// 2 when the scan or the OpenVEX document gave no verdict or the command line does not parse.
func runSecurityGovuln(args []string, run govuln.Runner, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("security govuln", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoPath := fs.String("path", ".", "Root of the Go module to scan; its .standards.yaml names the OpenVEX document (security.go_vex)")
	scanner, err := parseInterspersed(fs, args)
	if err != nil {
		return securityUsageError(stderr, err)
	}
	// The scan bounds itself by govuln.ScanTimeout; the margin covers reading the document.
	ctx, cancel := commandContext(govuln.ScanTimeout + time.Minute)
	defer cancel()
	modules, err := securityModules(ctx, *repoPath)
	if err != nil {
		return writeWithStatus(stderr, "govuln: no verdict: "+err.Error()+"\n", govulnIncompleteExit)
	}
	if len(modules) == 0 {
		return writeWithStatus(stdout, "govuln: no tracked Go modules, skipping\n", 0)
	}
	return reportGovulnModules(ctx, *repoPath, modules, scanner, run, stdout, stderr)
}

func securityModules(ctx context.Context, repoPath string) ([]string, error) {
	modules, err := apiassets.TrackedModuleFiles(ctx, repoPath)
	if err != nil {
		return nil, err
	}
	if len(modules) > apiassets.MaxTrackedModules {
		return nil, fmt.Errorf("%w: found %d, maximum %d", apiassets.ErrTooManyModules,
			len(modules), apiassets.MaxTrackedModules)
	}
	return modules, nil
}

func reportGovulnModules(ctx context.Context, root string, modules []string, scanner []string,
	run govuln.Runner, stdout, stderr io.Writer) error {
	status := 0
	for index := 0; index < len(modules) && index < apiassets.MaxTrackedModules; index++ {
		code, err := reportGovulnModule(ctx, root, modules[index], scanner, run, stdout, stderr)
		if err != nil {
			return err
		}
		status = max(status, code)
	}
	return statusError(status)
}

func reportGovulnModule(ctx context.Context, root, module string, scanner []string,
	run govuln.Runner, stdout, stderr io.Writer) (int, error) {
	start := time.Now()
	run = moduleCacheRetry(run, stdout, "govuln", module)
	dir := filepath.Join(root, filepath.Dir(filepath.FromSlash(module)))
	count, err := gating.ModulePackageCount(ctx, run, dir)
	if err != nil {
		writeErr := writeWithStatus(stderr, fmt.Sprintf("govuln: %s: no verdict: %s\n", module, err), 0)
		return govulnIncompleteExit, writeErr
	}
	if count == 0 {
		return 0, writeWithStatus(stdout, fmt.Sprintf("govuln: SKIP: %s (module: %s)\n", gating.NoPackagesNote, module), 0)
	}
	report, err := govuln.Check(ctx, govuln.Options{Dir: dir, VEXRoot: root, Scanner: scanner, Run: run})
	elapsed := time.Since(start).Round(time.Millisecond)
	if err != nil {
		writeErr := writeWithStatus(stderr, fmt.Sprintf("govuln: %s: no verdict: %s (%v)\n%s", module, err, elapsed, installAdvice(root, scanner, err)), 0)
		return govulnIncompleteExit, writeErr
	}
	if report.Failed() {
		if writeErr := writeWithStatus(stdout, prefixedLines("govuln: ", report.Lines(true)), 0); writeErr != nil {
			return govulnFindingExit, writeErr
		}
		text := prefixedLines("govuln: ", report.Lines(false)) +
			fmt.Sprintf("govuln: FAIL: %s (module: %s, elapsed: %v)\n", report.Summary(), module, elapsed)
		return govulnFindingExit, writeWithStatus(stderr, text, 0)
	}
	notes := prefixedLines("govuln: ", report.Lines(true)) + prefixedLines("govuln: note: ", report.UnusedLines())
	text := notes + fmt.Sprintf("govuln: PASS: %s (module: %s, elapsed: %v)\n", report.Summary(), module, elapsed)
	return 0, writeWithStatus(stdout, text, 0)
}

// installAdvice names the default scanner and how to install it where it is not on PATH, with the
// command on a line of its own; "" for any other failure. The generated pre-push job leaves that
// refusal to this command, which needs the scanner only where Git tracks Go packages (#2251).
func installAdvice(root string, scanner []string, err error) string {
	byName := len(scanner) == 0 || (len(scanner) == 1 && scanner[0] == govuln.DefaultScanner)
	if !byName || !errors.Is(err, exec.ErrNotFound) {
		return ""
	}
	return "govuln: " + govuln.DefaultScanner + " is not installed. Install it, in the directory of this run, with:\n" +
		flavor.ScannerInstallGuide(root, govuln.DefaultScanner, flavor.GovulnInstallGuide) + "\n"
}

// moduleCacheRetry reports at most one retry note per module, including failed retries
// (order engine-gate-private-gocache-20261025). The list and scanner share this runner.
func moduleCacheRetry(run govuln.Runner, out io.Writer, label, module string) govuln.Runner {
	noted := false
	return govuln.RetryCacheMiss(run, func(string) error {
		if noted {
			return nil
		}
		noted = true
		return writeWithStatus(out, fmt.Sprintf("%s: note: %s: %s\n", label, govuln.CacheMissNote, module), 0)
	})
}

func statusError(code int) error {
	if code == 0 {
		return nil
	}
	return exitStatusError{code: code}
}

// writeWithStatus writes text to out and returns the exit status code as an exitStatusError, nil
// for 0. A failed write keeps the status, which is then the only report left.
func writeWithStatus(out io.Writer, text string, code int) error {
	var status error
	if code != 0 {
		status = exitStatusError{code: code}
	}
	if _, err := io.WriteString(out, text); err != nil {
		return errors.Join(status, fmt.Errorf("write the govuln report: %w", err))
	}
	return status
}

// prefixedLines renders each line behind prefix, newline-terminated.
func prefixedLines(prefix string, lines []string) string {
	var b strings.Builder
	for i := 0; i < len(lines); i++ {
		b.WriteString(prefix + lines[i] + "\n")
	}
	return b.String()
}
