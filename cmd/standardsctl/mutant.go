// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/mutantrun"
	"github.com/cordanaLLM/praetor/internal/util"
)

const mutantUsage = "usage: praetorctl mutant run --spec FILE --repo DIR [--json]"

// runMutant dispatches the subcommands of `praetorctl mutant`. It prints the usage for a help word and refuses a missing or unknown
// subcommand.
func runMutant(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("missing subcommand (%s)", mutantUsage)
	}
	sub := args[0]
	switch sub {
	case "-h", "--help", "help":
		fmt.Println(mutantUsage)
		return flag.ErrHelp
	case "run":
		return runMutantRun(args[1:])
	default:
		return fmt.Errorf("unknown mutant subcommand %q (%s)", sub, mutantUsage)
	}
}

// runMutantRun runs `mutant run` with the default runner, which uses the real sandbox, on the standard streams of the process.
func runMutantRun(args []string) error {
	return executeMutantRun(args, mutantrun.Runner{}, os.Stdout, os.Stderr)
}

type mutantRunFlags struct {
	specPath string
	repoDir  string
	asJSON   bool
}

// parseMutantRunFlags reads --spec, --repo and --json. A help word prints the usage; a positional argument, a missing spec and an empty
// repository folder are refused.
func parseMutantRunFlags(args []string, stdout, stderr io.Writer) (mutantRunFlags, error) {
	fs := flag.NewFlagSet("mutant run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {} // the usage goes to stdout below, and a wrong flag is named by its error
	var opts mutantRunFlags
	fs.StringVar(&opts.specPath, "spec", "", "Path to mutant specification JSON (required)")
	fs.StringVar(&opts.repoDir, "repo", ".", "Repository root directory")
	fs.BoolVar(&opts.asJSON, "json", false, "Emit mutant report as JSON")
	rest, err := parseInterspersed(fs, args)
	// The parser knows which word is the value of a flag, so a folder named help is no call for help.
	if errors.Is(err, flag.ErrHelp) || (err == nil && slices.ContainsFunc(rest, isHelpToken)) {
		if _, err := fmt.Fprintln(stdout, mutantUsage); err != nil {
			return mutantRunFlags{}, fmt.Errorf("write mutant usage: %w", err)
		}
		return mutantRunFlags{}, flag.ErrHelp
	}
	if err != nil {
		return mutantRunFlags{}, fmt.Errorf("mutant run flags: %w", err)
	}
	if len(rest) > 0 {
		return mutantRunFlags{}, fmt.Errorf("mutant run accepts no positional arguments, got %v", rest)
	}
	if strings.TrimSpace(opts.specPath) == "" {
		return mutantRunFlags{}, errors.New("mutant run requires --spec FILE")
	}
	if strings.TrimSpace(opts.repoDir) == "" {
		return mutantRunFlags{}, errors.New("mutant run requires a non-empty --repo DIR")
	}
	return opts, nil
}

// executeMutantRun loads the spec, runs it within a time budget that grows with the number of cases and writes the report. A run that
// leaves a mutant alive or fails returns exit status 1, a missing box status 97, and a signal 128 and its number.
func executeMutantRun(args []string, runner mutantrun.Runner, stdout, stderr io.Writer) error {
	opts, err := parseMutantRunFlags(args, stdout, stderr)
	if err != nil {
		return err
	}
	spec, err := mutantrun.LoadSpec(opts.specPath)
	if err != nil {
		return reportMutantError(stdout, stderr, opts.asJSON, mutantrun.ExitFailed, err)
	}
	budget := time.Duration(len(spec.Cases)*2+2)*(time.Duration(spec.TimeoutSeconds)*time.Second+mutantrun.CopyTimeout) + 30*time.Second
	ctx, cancel := commandContext(budget)
	defer cancel()

	report, err := runner.Run(ctx, opts.repoDir, spec)
	if err != nil {
		if len(report.Cases) > 0 { // the results stand, a scratch folder stayed
			err = errors.Join(err, mutantrun.WriteReport(stderr, report, false))
		}
		return reportMutantError(stdout, stderr, opts.asJSON, mutantFailureCode(ctx, err), err)
	}
	if err := mutantrun.WriteReport(stdout, report, opts.asJSON); err != nil {
		return err
	}
	if report.ExitCode != mutantrun.ExitOK {
		return exitStatusError{code: report.ExitCode}
	}
	return nil
}

// mutantFailureCode is the exit status of a run that ended without a report: 128 and the number of the signal that ended it, 97 without a
// box, and else 1.
func mutantFailureCode(ctx context.Context, err error) int {
	var interrupted *util.SignalError
	switch {
	case errors.As(context.Cause(ctx), &interrupted):
		return interrupted.ExitCode()
	case errors.Is(err, mutantrun.ErrNoBox):
		return mutantrun.ExitNoBox
	}
	return mutantrun.ExitFailed
}

type mutantErrorEnvelope struct {
	ExitCode int    `json:"exit_code"`
	Error    string `json:"error"`
}

// reportMutantError prints runErr on standard error, also as a JSON object on standard output when asJSON is set, and returns an error that
// carries the exit code.
func reportMutantError(stdout, stderr io.Writer, asJSON bool, code int, runErr error) error {
	if _, err := fmt.Fprintf(stderr, "Error: %v\n", runErr); err != nil {
		return exitStatusError{code: code}
	}
	if asJSON {
		if err := json.NewEncoder(stdout).Encode(mutantErrorEnvelope{ExitCode: code, Error: runErr.Error()}); err != nil {
			return exitStatusError{code: code}
		}
	}
	return exitStatusError{code: code}
}
