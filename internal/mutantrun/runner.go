// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mutantrun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/sandbox"
	"github.com/cordanaLLM/praetor/internal/util"
)

// excerptBytes bounds what a report line shows of the output. The end stays, where a test says why it fails.
const excerptBytes = 400

// CopyTimeout bounds one copy of at most maxCopyBytes.
const CopyTimeout = 2 * time.Minute

// Runner executes mutation specs strictly through sandbox.Runner with per-case scratch copies.
type Runner struct {
	Sandbox          sandbox.Runner
	TempDir          string
	HostPIDNamespace func() (string, error)
	ProbeHome        func() (string, error)
	runSandbox       func(ctx context.Context, spec sandbox.Spec, stdout, stderr io.Writer) error
}

// Run validates spec and repoDir, probes the Linux mutant box, verifies each distinct command on
// an unchanged scratch copy, and evaluates each mutation case in its own fresh scratch folder.
func (r Runner) Run(ctx context.Context, repoDir string, spec Spec) (report Report, err error) {
	if ctx == nil {
		return Report{}, errors.New("mutant run requires a context")
	}
	if err := ValidateSpec(spec); err != nil {
		return Report{}, err
	}
	if err := closeDescriptorsOnExec(); err != nil {
		return Report{}, &NoBoxError{Reason: "keep open files out of the box", Cause: err}
	}
	if err := checkDevices(spec.Devices); err != nil {
		return Report{}, err
	}
	absRepo, err := ValidateRepoPaths(ctx, repoDir, spec)
	if err != nil {
		return Report{}, err
	}
	scratchBase, err := createScratchBase(r.TempDir)
	if err != nil {
		return Report{}, err
	}
	defer func() {
		if rmErr := removeScratch(scratchBase); rmErr != nil {
			err = errors.Join(err, fmt.Errorf("remove mutant scratch root: %w", rmErr))
		}
	}()
	if err := r.probeBox(ctx, scratchBase); err != nil {
		return Report{}, err
	}
	if err := r.runControls(ctx, absRepo, scratchBase, spec); err != nil {
		return Report{}, err
	}
	results, err := r.runMutants(ctx, absRepo, scratchBase, spec)
	if err != nil {
		return Report{}, err
	}
	report = summarizeCases(results)
	report.Devices = slices.Clone(spec.Devices)
	return report, nil
}

// checkDevices refuses a name of the specification that is no character device here: a missing node, a folder, a link, or a block device,
// through which a mutated command could write to a disk. ValidateSpec judged the names.
func checkDevices(devices []string) error {
	for i := 0; i < len(devices) && i < sandbox.MaxDevices; i++ {
		info, err := os.Lstat(devices[i])
		if err != nil {
			return fmt.Errorf("mutant spec devices[%d]: %w", i, err)
		}
		if info.Mode()&os.ModeCharDevice == 0 {
			return fmt.Errorf("mutant spec devices[%d]: %q is no character device", i, devices[i])
		}
	}
	return nil
}

// removeScratch removes a folder of the runner. A command may have taken the right to write from a folder in it, so where the first try
// fails each folder gets it back. Links are not followed.
func removeScratch(dir string) error {
	if os.RemoveAll(dir) == nil {
		return nil
	}
	walkErr := reopenFolders(dir)
	if err := os.RemoveAll(dir); err != nil {
		return errors.Join(err, walkErr)
	}
	return nil
}

// maxScratchFolders bounds the folders that one removal opens again. A copy of maxCopyBytes and what a command adds stay far below it.
const maxScratchFolders = 1 << 20

// reopenFolders gives the owner every right to dir and each folder in it. All names are read inside the folder that holds dir, so no link
// leads out of it, and dir itself may be closed for reading. A folder that cannot be opened is reported, and the others still are. The
// names go through no fs.FS, which refuses one that is no UTF-8.
func reopenFolders(dir string) error {
	root, err := os.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return err
	}
	var failed []error
	folders := []string{filepath.Base(dir)}
	for i := 0; i < len(folders) && i < maxScratchFolders; i++ {
		inner, err := reopenFolder(root, folders[i])
		if err != nil {
			failed = append(failed, err)
		}
		folders = append(folders, inner...)
	}
	return errors.Join(errors.Join(failed...), root.Close())
}

// reopenFolder gives the owner every right to one folder below root and returns the folders in it.
func reopenFolder(root *os.Root, path string) ([]string, error) {
	info, err := root.Lstat(path)
	if err != nil || !info.IsDir() {
		return nil, err
	}
	if err := root.Chmod(path, info.Mode().Perm()|util.SecureDirPerm); err != nil {
		return nil, err
	}
	folder, err := root.Open(path)
	if err != nil {
		return nil, err
	}
	entries, err := folder.ReadDir(-1)
	var inner []string
	for _, entry := range entries {
		if entry.IsDir() {
			inner = append(inner, filepath.Join(path, entry.Name()))
		}
	}
	return inner, errors.Join(err, folder.Close())
}

// freeScratch gives back the space of one command at once. What stays is removed, or named, with the scratch root at the end of the run,
// so it costs no result.
func freeScratch(dir string) {
	if err := removeScratch(dir); err != nil {
		return
	}
}

// execBox runs spec in the sandbox, or through runSandbox where a test sets it.
func (r Runner) execBox(ctx context.Context, spec sandbox.Spec, stdout, stderr io.Writer) error {
	if r.runSandbox != nil {
		return r.runSandbox(ctx, spec, stdout, stderr)
	}
	return r.Sandbox.Run(ctx, spec, nil, stdout, stderr)
}

// createScratchBase creates the scratch root of one run below baseDir, or the system temporary folder when baseDir is empty, and returns it
// with symlinks resolved.
func createScratchBase(baseDir string) (string, error) {
	raw, err := os.MkdirTemp(baseDir, "praetor-mutant-*")
	if err != nil {
		return "", fmt.Errorf("create mutant scratch directory: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(raw)
	if err != nil {
		return raw, fmt.Errorf("resolve mutant scratch directory: %w", errors.Join(err, os.RemoveAll(raw)))
	}
	return resolved, nil
}

// distinctCommands returns each command of the cases once, in the order of first use.
func distinctCommands(cases []Case) [][]string {
	commands := make([][]string, 0, len(cases))
	for i := 0; i < len(cases) && i < MaxCases; i++ {
		cmd := cases[i].Command
		seen := false
		for j := 0; j < len(commands) && j < MaxCases; j++ {
			if slices.Equal(commands[j], cmd) {
				seen = true
				break
			}
		}
		if !seen {
			commands = append(commands, slices.Clone(cmd))
		}
	}
	return commands
}

// runControls runs each distinct command on an unmutated copy and stops at the first that fails or times out. A box that does not start
// gives ErrNoBox.
func (r Runner) runControls(ctx context.Context, absRepo, scratchBase string, spec Spec) error {
	commands := distinctCommands(spec.Cases)
	for i := 0; i < len(commands) && i < MaxCases; i++ {
		controlDir := filepath.Join(scratchBase, fmt.Sprintf("control-%02d", i))
		err := r.runOneControl(ctx, absRepo, controlDir, spec, commands[i])
		freeScratch(controlDir)
		var startErr *boxStartError
		if errors.As(err, &startErr) {
			return &NoBoxError{Reason: startErr.Error() + withDevices(spec.Devices), Cause: startErr.cause}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// runOneControl fills controlDir with an unchanged copy, runs command there and returns an error unless it exits 0 within its timeout.
func (r Runner) runOneControl(ctx context.Context, absRepo, controlDir string, spec Spec, command []string) error {
	if err := util.MkdirSecure(controlDir, 0); err != nil {
		return fmt.Errorf("create control workspace: %w", err)
	}
	if err := copyWorkspace(ctx, absRepo, controlDir, spec.Copy); err != nil {
		return fmt.Errorf("populate control workspace: %w", err)
	}
	status, code, detail, err := r.executeCaseCommand(ctx, controlDir, command, spec)
	if err != nil {
		return err
	}
	if status == StatusTimeout {
		return fmt.Errorf("unchanged control command %v%s timed out after %ds", command, withDevices(spec.Devices), spec.TimeoutSeconds)
	}
	if status != StatusSurvived {
		return fmt.Errorf("unchanged control command %v%s failed (exit %d): %s", command, withDevices(spec.Devices), code, detail)
	}
	return nil
}

// withDevices names the devices of a run behind its command, for an error that no report follows.
func withDevices(devices []string) string {
	if len(devices) == 0 {
		return ""
	}
	return fmt.Sprintf(" with devices %q", devices)
}

// copyWorkspace fills the folder of one command. Its time is its own: a slow copy is no timeout of the command.
func copyWorkspace(ctx context.Context, absRepo, dir string, copyList []string) error {
	copyCtx, cancel := context.WithTimeout(ctx, CopyTimeout)
	defer cancel()
	return copyPathsToScratch(copyCtx, absRepo, dir, copyList)
}

// runMutants runs the cases in order, each in a fresh folder. A box lost before any case command starts gives ErrNoBox; lost later, it
// marks that case and the rest as box_failure.
func (r Runner) runMutants(ctx context.Context, absRepo, scratchBase string, spec Spec) ([]CaseResult, error) {
	results := make([]CaseResult, 0, len(spec.Cases))
	started := false
	for i := 0; i < len(spec.Cases) && i < MaxCases; i++ {
		caseDir := filepath.Join(scratchBase, fmt.Sprintf("case-%02d", i))
		res, err := r.runOneMutant(ctx, absRepo, caseDir, spec, spec.Cases[i])
		freeScratch(caseDir)
		if err != nil {
			var startErr *boxStartError
			if errors.As(err, &startErr) {
				if !started {
					return nil, &NoBoxError{Reason: startErr.Error() + withDevices(spec.Devices), Cause: startErr.cause}
				}
				return appendBoxFailureResults(results, spec.Cases[i:], startErr.Error()), nil
			}
			return nil, err
		}
		results = append(results, res)
		started = started || res.Status != StatusInvalid
	}
	return results, nil
}

// appendBoxFailureResults adds a box_failure result with the given reason for each remaining case, up to MaxCases results in all.
func appendBoxFailureResults(results []CaseResult, cases []Case, reason string) []CaseResult {
	limit := min(len(cases), MaxCases-len(results))
	for i := 0; i < limit; i++ {
		results = append(results, CaseResult{Name: cases[i].Name, File: cases[i].File,
			Command: slices.Clone(cases[i].Command), Status: StatusBoxFailure, Reason: reason})
	}
	return results
}

// runOneMutant copies the paths into caseDir, applies the mutation of c and runs its command. A mutation that cannot be applied gives
// status invalid and runs nothing.
func (r Runner) runOneMutant(ctx context.Context, absRepo, caseDir string, spec Spec, c Case) (CaseResult, error) {
	if err := util.MkdirSecure(caseDir, 0); err != nil {
		return CaseResult{}, fmt.Errorf("create case workspace %q: %w", c.Name, err)
	}
	if err := copyWorkspace(ctx, absRepo, caseDir, spec.Copy); err != nil {
		return CaseResult{}, fmt.Errorf("populate case workspace %q: %w", c.Name, err)
	}
	invalidReason, err := applyMutation(caseDir, c)
	if err != nil {
		return CaseResult{}, err
	}
	base := CaseResult{Name: c.Name, File: c.File, Command: slices.Clone(c.Command)}
	if invalidReason != "" {
		base.Status = StatusInvalid
		base.Reason = invalidReason
		return base, nil
	}
	status, code, detail, err := r.executeCaseCommand(ctx, caseDir, c.Command, spec)
	if err != nil {
		return CaseResult{}, err
	}
	base.Status = status
	base.ExitCode = code
	base.Reason = detail
	return base, nil
}

// applyMutation replaces the one occurrence of c.Old with c.New in the copied file. It returns a reason, not an error, when the old text is
// empty, equals the new one or does not occur exactly once.
func applyMutation(caseDir string, c Case) (string, error) {
	if c.Old == "" {
		return "old text must not be empty", nil
	}
	if c.Old == c.New {
		return "old and new text are identical", nil
	}
	rel, err := cleanRelativePath(c.File, false) // the same spelling as the check of the repository reads
	if err != nil {
		return "", fmt.Errorf("mutant target: %w", err)
	}
	nativeRel := filepath.FromSlash(rel)
	confined, err := util.ConfinePath(caseDir, nativeRel)
	if err != nil {
		return "", fmt.Errorf("confine mutant target %q: %w", c.File, err)
	}
	info, err := os.Lstat(confined)
	if err != nil {
		return "", fmt.Errorf("stat mutant target %q: %w", c.File, err)
	}
	data, err := util.ReadConfinedLimited(caseDir, nativeRel, maxCopyFileBytes)
	if err != nil {
		return "", fmt.Errorf("read mutant target %q: %w", c.File, err)
	}
	text := string(data)
	if count := strings.Count(text, c.Old); count != 1 {
		return fmt.Sprintf("old text found %d times in %s (want 1)", count, c.File), nil
	}
	mutated := strings.Replace(text, c.Old, c.New, 1)
	if err := writeCopy(caseDir, nativeRel, []byte(mutated), info.Mode()); err != nil {
		return "", fmt.Errorf("write mutant target %q: %w", c.File, err)
	}
	return "", nil
}

type exitCodeError interface {
	error
	ExitCode() int
}

// cpuSecondsForTimeout raises the CPU time limit to twice the timeout where that exceeds the default, and keeps the default for a timeout
// out of bounds.
func cpuSecondsForTimeout(defaultCPU uint64, timeoutSec int) uint64 {
	if timeoutSec < MinTimeoutSeconds || timeoutSec > MaxTimeoutSeconds {
		return defaultCPU
	}
	return max(defaultCPU, uint64(timeoutSec)*2)
}

// executeCaseCommand runs command in a mutant box over workspace, with the timeout and the devices of spec, and classifies its end. A box that gives no start proof
// is an error, not a verdict.
func (r Runner) executeCaseCommand(ctx context.Context, workspace string, command []string, spec Spec) (Status, int, string, error) {
	timeoutSec := spec.TimeoutSeconds
	boxSpec, err := sandbox.LaneProfile("mutant", nil)
	if err != nil {
		return "", 0, "", &NoBoxError{Reason: "mutant sandbox profile", Cause: err}
	}
	boxSpec.Workspace = workspace
	boxSpec.Devices = slices.Clone(spec.Devices)
	boxSpec.Limits.CPUSeconds = cpuSecondsForTimeout(boxSpec.Limits.CPUSeconds, timeoutSec)

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()
	proof, err := newStartProof()
	if err != nil {
		return "", 0, "", &boxStartError{reason: "prepare start proof", cause: err}
	}
	boxSpec.Command = proof.command(command)
	stdout, stderr := &util.TailBuffer{Limit: maxOutputBytes}, proof.watch(&util.TailBuffer{Limit: maxOutputBytes})
	runErr := r.execBox(runCtx, boxSpec, stdout, stderr)
	if ctx.Err() != nil {
		return "", 0, "", fmt.Errorf("mutant command cancelled: %w", ctx.Err())
	}
	if !stderr.started {
		return "", 0, "", &boxStartError{reason: probeFailureReason(runErr, stderr.text()), cause: runErr}
	}
	status, code, detail, err := classifyExecution(runCtx, runErr, timeoutSec, stdout.String(), stderr.text(), command)
	if (status == StatusKilled || status == StatusLimit) && !stderr.ended {
		detail += "; " + boxParentEnded
	}
	return status, code, detail, err
}

// classifyExecution maps the end of a started command to survived, timeout, killed or limit, and returns an error for a failure that
// carries no exit status.
func classifyExecution(runCtx context.Context, runErr error, timeoutSec int, stdout, stderr string, command []string) (Status, int, string, error) {
	if runErr == nil {
		return StatusSurvived, 0, "command exited 0", nil
	}
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) || errors.Is(runErr, context.DeadlineExceeded) {
		return StatusTimeout, 0, fmt.Sprintf("exceeded %ds timeout", timeoutSec), nil
	}
	var exitErr exitCodeError
	if errors.As(runErr, &exitErr) && exitErr.ExitCode() != 0 {
		status, code, reason := classifyExit(exitErr.ExitCode(), stdout, stderr)
		return status, code, reason, nil
	}
	return "", 0, "", fmt.Errorf("execute boxed command %v: %w", command, runErr)
}

// classifyExit turns a non-zero exit code into killed or limit, with an excerpt from both ends of the output in the reason.
func classifyExit(code int, stdout, stderr string) (Status, int, string) {
	excerpt := singleLine(util.TruncateOutput(strings.TrimSpace(stdout+"\n"+stderr), excerptBytes))
	if isLimitExitCode(code) {
		return StatusLimit, code, limitReason(code, excerpt)
	}
	if excerpt == "" {
		excerpt = fmt.Sprintf("command exited %d", code)
	}
	return StatusKilled, code, excerpt
}
