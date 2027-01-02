package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/cordanaLLM/praetor/internal/agenthook"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

// exitStatusError carries an exit code a command has already explained on stderr. The
// hook dialects need it: a native client reads exit 2 as a deny and exit 1 as a fault.
type exitStatusError struct{ code int }

func (e exitStatusError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

// commandExitCode reports a command failure and returns the process exit code. An
// exitStatusError is silent because its command wrote the diagnostic itself; a zero
// status inside an error is a plain failure, never a silent success. A command a signal
// cancelled (util.SignalError) exits with the shell's 128+signal status, so a caller can
// tell an interrupted gate run from a rejected one.
func commandExitCode(stderr io.Writer, err error) int {
	var status exitStatusError
	if errors.As(err, &status) && status.code != 0 {
		return status.code
	}
	code := 1
	var interrupted *util.SignalError
	if errors.As(err, &interrupted) {
		code = interrupted.ExitCode()
	}
	if _, writeErr := fmt.Fprintf(stderr, "Error: %v\n", err); writeErr != nil {
		return code // stderr is gone; the exit code is the only report left
	}
	return code
}

// hookTimeout bounds hook dispatch including settings resolution (HISS-02, BUG-060).
const hookTimeout = 2 * time.Minute

// runHook is `praetorctl hook <client> <event>`: the one string a client registration
// contains. It takes no flags, so the registration needs no shell features; the operator's
// hooks section (command policy deny patterns, scope, interpreter candidates) is instead
// resolved the way S1 designed it, through PRAETOR_FLEET_CONFIG / PRAETOR_WORKSTATION_CONFIG
// and the install manifest (defaultOperatorSettingsFlags): an explicit document named by the
// environment first, the manifest's recorded documents after, the built-in defaults when
// neither names one. hook takes no flags (3.1 of the rollout spec), so only the environment
// and the manifest apply here; audit and gate deliberately never read operator settings
// (install_manifest.go).
func runHook(args []string) error {
	started := time.Now()
	client, event := "", ""
	if len(args) == 2 {
		client, event = args[0], args[1]
	}
	ctx, cancel := commandContext(hookTimeout)
	defer cancel()
	settings, settingsErr := loadHookSettings(ctx)
	policy, err := hookPolicy(settings.Hooks, event)
	if err != nil {
		return err
	}
	workDir, err := os.Getwd()
	if err != nil {
		workDir = ""
	}
	response := agenthook.Run(ctx, agenthook.Invocation{
		Now:    func() time.Time { return started },
		Client: client, Event: event, Stdin: os.Stdin, Getenv: os.Getenv, WorkDir: workDir,
		Policy: policy, Settings: settings.Hooks, IssueClaims: hookIssueClaims(settings.Forge),
		Forge: &settings.Forge, SettingsError: settingsErr,
	})
	return writeHookResponse(os.Stdout, os.Stderr, response)
}

// hookPolicy compiles the command policy of the hooks section. A compaction event uses none
// and never fails its client, so a section that does not compile leaves it the built-in one.
func hookPolicy(hooks config.HookSettings, event string) (*agenthook.Policy, error) {
	policy, err := agenthook.BuildPolicy(hooks)
	if err != nil && agenthook.CompactionEvent(event) {
		return agenthook.BuildPolicy(config.HookSettings{})
	}
	return policy, err
}

// loadHookSettings loads the selected operator settings and resolves a relative
// hooks.compaction.instructions_file against the file that set it. One that cannot be resolved
// stays relative, and the compaction hook states that it did not use it.
func loadHookSettings(ctx context.Context) (config.OperatorSettings, error) {
	policy, err := defaultOperatorSettingsFlags().loadPolicy(ctx)
	if err != nil {
		return config.OperatorSettings{}, err
	}
	settings := policy.OperatorSettings()
	file := &settings.Hooks.Compaction.InstructionsFile
	if resolved, resolveErr := policy.ResolveOperatorPath("hooks.compaction.instructions_file", *file); resolveErr == nil {
		*file = resolved
	}
	return settings, nil
}

// runAdmissionCheckCommand is `praetorctl admission-check`, a command of its own so `hook` keeps
// taking any <client> <event> pair (order engine-hook-build-scope-gate-20261027).
func runAdmissionCheckCommand(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("usage: praetorctl admission-check < command-text")
	}
	return runAdmissionCheck(os.Stdin, os.Stderr)
}

// runAdmissionCheck is `praetorctl admission-check`: reads a proposed command from stdin,
// evaluates hooks.admission, and exits 0 on allow or 2 on refusal with the refusal on stderr
// (order engine-hook-build-scope-gate-20261027).
func runAdmissionCheck(stdin io.Reader, stderr io.Writer) error {
	data, err := io.ReadAll(io.LimitReader(stdin, agenthook.MaxInputBytes+1))
	if err != nil || len(data) > agenthook.MaxInputBytes {
		return writeAdmissionRefusal(stderr, "[BLOCKED BY HISS] admission-check input invalid or over bound")
	}
	ctx, cancel := commandContext(hookTimeout)
	defer cancel()
	settings, err := defaultOperatorSettingsFlags().load(ctx)
	if err != nil {
		return writeAdmissionRefusal(stderr, fmt.Sprintf("[BLOCKED BY HISS] admission-check settings unavailable: %v", err))
	}
	verdict, err := agenthook.CheckAdmission(settings.Hooks.Admission, string(data))
	if err != nil {
		return writeAdmissionRefusal(stderr, fmt.Sprintf("[BLOCKED BY HISS] admission-check policy invalid: %v", err))
	}
	if verdict.Outcome == agenthook.Deny {
		return writeAdmissionRefusal(stderr, verdict.Reason)
	}
	return nil
}

func writeAdmissionRefusal(stderr io.Writer, reason string) error {
	return writeHookResponse(io.Discard, stderr, agenthook.Response{Stderr: []byte(reason + "\n"), ExitCode: 2})
}

// writeHookResponse emits the dialect's bytes. A deny keeps its exit code even when a
// stream is closed: the code is the verdict, the text only explains it. An allow whose
// bytes cannot be delivered is a failure, so silence is never read as a delivered allow.
func writeHookResponse(stdout, stderr io.Writer, response agenthook.Response) error {
	_, diagnosticErr := stderr.Write(response.Stderr)
	n, responseErr := stdout.Write(response.Stdout)
	if responseErr == nil && n != len(response.Stdout) {
		responseErr = io.ErrShortWrite
	}
	if response.ExitCode != 0 {
		return exitStatusError{code: response.ExitCode}
	}
	if err := errors.Join(diagnosticErr, responseErr); err != nil {
		return fmt.Errorf("write hook response: %w", err)
	}
	if response.AfterWrite != nil && n > 0 {
		if err := response.AfterWrite(); err != nil {
			_, diagnosticErr = fmt.Fprintf(stderr, "restore acknowledgment failed, tasks may repeat: %v\n", err)
			return diagnosticErr
		}
	}
	return nil
}
