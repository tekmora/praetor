// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package gating

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// The declared-verification stage (#1218) runs the repository's own verification entry point
// where no toolchain stage applies. A repository declares it as the Makefile target verify-all:
// adoption writes or preserves that target (internal/adopt), the managed README names it as the
// configured verification cascade, and admittedUnsupportedNote points to it. Without it, a root
// holding neither go.mod nor Cargo.lock was admitted with none of its own checks run.
const (
	// declaredVerifyTarget is the Makefile target a repository declares its verification in.
	declaredVerifyTarget = "verify-all"
	// DeclaredVerifyGuardEnv is set in the command's environment, so a verify-all that itself
	// runs `gate run` does not run verify-all again inside it. It also signals to state audit
	// that it is running inside the isolated stage worktree where the git-ignored ledger is absent.
	DeclaredVerifyGuardEnv = "PRAETOR_GATE_DECLARED_VERIFY"
	// maxMakefileBytes bounds the Makefile read to find the target (HISS-02).
	maxMakefileBytes = 4 << 20
	// maxDeclaredVerifyDiagnostic bounds the end of one stream that a failed stage's reason quotes;
	// the command's own streams are bounded by util.RunCommand.
	maxDeclaredVerifyDiagnostic = 2048
	// maxDeclaredVerifyReason bounds the whole quote of a failed stage's reason: the end of each of the two streams,
	// the exit status, the labels and the note of a passed capture cap.
	maxDeclaredVerifyReason = 2*maxDeclaredVerifyDiagnostic + 512
	// maxVerifyStatusBytes bounds the exit status, or the reason there is none, before the standard error.
	maxVerifyStatusBytes = 256
)

// makefileNames are the names GNU Make reads a makefile under, in the order it tries them.
var makefileNames = []string{"GNUmakefile", "makefile", "Makefile"}

// declaredVerifyCommand is the command line the stage runs and every reason names.
var declaredVerifyCommand = "make " + declaredVerifyTarget

// makeJobs finds the one flag of an inherited MAKEFLAGS that the stage hands on: how much make runs at once.
var makeJobs = regexp.MustCompile(`(?:^| )(-j[0-9]+)(?: |$)`)

// declaredVerifyEnvironment is what the stage sets on top of the inherited environment. Flags that make takes from it could keep the
// recipe from running (-n, -t, -q) or drop its failure (-i, -k), and a makefile it names could replace the target, so none is handed on.
func declaredVerifyEnvironment(makeFlags string) []string {
	jobs := ""
	if found := makeJobs.FindStringSubmatch(makeFlags); found != nil {
		jobs = found[1]
	}
	return []string{DeclaredVerifyGuardEnv + "=1", "MAKEFLAGS=" + jobs, "MFLAGS=", "GNUMAKEFLAGS=", "MAKEFILES="}
}

// runDeclaredVerifyStage runs `make verify-all` when the root holds no toolchain marker and its
// makefile declares the target. Like the test suites it runs in an isolated worktree of HEAD
// under the race stage's bound (inStageWorktree), so it checks what is pushed and leaves the
// working tree as it was. A non-zero exit fails the stage, which refuses the push and names the
// command and its exit code; exit 0 passes it. It does not count toward a receipt. Under
// RunOptions.RequireDeclaredVerify a stage that ran nothing fails with its reason. That HEAD did not
// move meanwhile is what the receipt stage checks (confirmTreeUnchanged).
func runDeclaredVerifyStage(ctx context.Context, cfg *stageConfig) (string, error) {
	message, err := declaredVerifyStage(ctx, cfg)
	var idle *stageSkip
	if cfg.requireDeclaredVerify && errors.As(err, &idle) {
		return "", fmt.Errorf("--%s asks for a %s that ran and passed on this HEAD, and it did not run: %s", RequireDeclaredVerifyFlag, declaredVerifyCommand, idle.reason)
	}
	return message, err
}

func declaredVerifyStage(ctx context.Context, cfg *stageConfig) (string, error) {
	reason, err := declaredVerifyNotApplicable(ctx, cfg)
	if err != nil {
		return "", err
	}
	if reason != "" {
		return "", notApplicable(reason)
	}
	if cfg.dryRun {
		return "", skipped("dry run: " + declaredVerifyCommand + " not run")
	}
	if _, err := cfg.lookPath("make"); err != nil {
		return "", skipped(declaredVerifyCommand + " is declared but make is not on PATH, so it did not run")
	}
	budget, err := stageBudget(ctx, cfg.repoDir)
	if err != nil {
		return "", err
	}
	bound := budget.StageBound
	origin := budget.BoundOrigin
	if origin == "" {
		origin = "default"
	}
	stageErr := inStageWorktree(ctx, cfg, bound, origin, func(tCtx context.Context, dir string) error {
		return executeDeclaredVerify(tCtx, cfg, dir, bound, origin)
	})
	if stageErr != nil {
		return "", stageErr
	}
	cfg.declaredVerified = true
	return declaredVerifyCommand + " exited 0", nil
}

// declaredVerifyNotApplicable says why the stage runs nothing, or returns "" when it applies.
func declaredVerifyNotApplicable(ctx context.Context, cfg *stageConfig) (string, error) {
	if os.Getenv(DeclaredVerifyGuardEnv) != "" {
		return "running inside " + declaredVerifyCommand + " (" + DeclaredVerifyGuardEnv + "); not run again", nil
	}
	markers, err := toolchainMarkers(ctx, cfg)
	if err != nil {
		return "", err
	}
	if len(markers) > 0 {
		return "a tracked " + strings.Join(markers, " and ") + " is present: the toolchain stages verify this repository", nil
	}
	if !declaresVerifyTarget(cfg.repoDir) {
		return "no verification command declared: the makefile itself has no " + declaredVerifyTarget + " target (one in an included file is not seen)", nil
	}
	return "", nil
}

// declaresVerifyTarget reports whether the makefile GNU Make would read at repoDir declares
// verify-all. An unreadable or oversized makefile declares nothing.
func declaresVerifyTarget(repoDir string) bool {
	for _, name := range makefileNames {
		path := filepath.Join(repoDir, name)
		if !util.FileExists(path) {
			continue
		}
		data, err := util.ReadFileLimited(path, maxMakefileBytes)
		return err == nil && util.MakefileHasTarget(string(data), declaredVerifyTarget)
	}
	return false
}

// declaredVerifyFailure names the command, its exit code or why it has none, and the end of
// what it reported (declaredVerifyDiagnostic).
func declaredVerifyFailure(ctx context.Context, bound time.Duration, origin, stdout string, err error) error {
	outcome := "failed to run"
	var exit interface{ ExitCode() int }
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		outcome = fmt.Sprintf("did not finish within %s (%s)", bound, origin)
	case errors.As(err, &exit):
		outcome = fmt.Sprintf("exited %d", exit.ExitCode())
	}
	return fmt.Errorf("declared verification %s %s: %s", declaredVerifyCommand, outcome, declaredVerifyDiagnostic(stdout, err))
}

// The labels of the two streams in a reason that quotes both. The exit status stands before the label of standard
// error, so a tail that leaves out the start of that stream never takes the status with it; make's own report of the
// failed recipe stays the last line.
const (
	verifyStdoutLabel = "stdout:\n"
	verifyStderrLabel = "\nstderr:\n"
	// tailMark stands before a tail whose start was left out.
	tailMark = "..."
)

// declaredVerifyDiagnostic quotes the end of err, and of stdout where the command wrote any, since a test run names
// its failed test on either stream. Each stream has its own maxDeclaredVerifyDiagnostic bytes, so output on one never
// takes room from the other; the whole quote stays within maxDeclaredVerifyReason. A stream past the capture cap is
// named first: what is quoted is then the last that was captured.
func declaredVerifyDiagnostic(stdout string, err error) string {
	note := ""
	var over *util.OutputLimitError
	if errors.As(err, &over) {
		note = over.Error() + ", so what followed was not captured; last captured lines: "
	}
	if stdout == "" {
		return note + tail(err.Error(), maxDeclaredVerifyDiagnostic)
	}
	status, stderr := util.FailureParts(err)
	quote := note + verifyStdoutLabel + tail(stdout, maxDeclaredVerifyDiagnostic) + "\n" + tail(status, maxVerifyStatusBytes)
	if stderr != "" {
		quote += verifyStderrLabel + tail(stderr, maxDeclaredVerifyDiagnostic)
	}
	return quote
}

// tail keeps the last limit bytes of text, where a failing command's final report usually is. The cut falls between
// runes, as in util.TruncateOutput.
func tail(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	return tailMark + strings.ToValidUTF8(text[len(text)-limit:], "")
}
