// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package gating

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/admission"
	"github.com/cordanaLLM/praetor/internal/sentinel"
)

const (
	// DefaultRaceScopeMemoryHigh is the MemoryHigh bound of the race stage's transient scope.
	DefaultRaceScopeMemoryHigh = "16G"
	// DefaultRaceScopeMemoryMax is the MemoryMax bound of the race stage's transient scope.
	DefaultRaceScopeMemoryMax = "20G"
	// DefaultRaceScopeMemorySwapMax is the MemorySwapMax bound of the race stage's transient scope.
	DefaultRaceScopeMemorySwapMax = "4G"

	// GateScopeEnv overrides or disables scope execution for the race stage (set to "off").
	GateScopeEnv = "PRAETOR_GATE_SCOPE"
	// GateAdmissionEnv set to "off" skips the race stage's wait for host memory, swap and load.
	// The wait only delays the stage, it never decides it, so skipping it changes no verdict; the
	// stage log says it was skipped.
	GateAdmissionEnv = "PRAETOR_GATE_ADMISSION"
	// GateScopeMemoryHighEnv overrides DefaultRaceScopeMemoryHigh.
	GateScopeMemoryHighEnv = "PRAETOR_GATE_SCOPE_MEMORY_HIGH"
	// GateScopeMemoryMaxEnv overrides DefaultRaceScopeMemoryMax.
	GateScopeMemoryMaxEnv = "PRAETOR_GATE_SCOPE_MEMORY_MAX"
	// GateScopeSwapMaxEnv overrides DefaultRaceScopeMemorySwapMax.
	GateScopeSwapMaxEnv = "PRAETOR_GATE_SCOPE_SWAP_MAX"
)

type raceScopeConfig struct {
	useScope bool
	reason   string
	limits   admission.Limits
}

func resolveScopeLimits() (admission.Limits, error) {
	limits := admission.Limits{
		MemoryHigh:    DefaultRaceScopeMemoryHigh,
		MemoryMax:     DefaultRaceScopeMemoryMax,
		MemorySwapMax: DefaultRaceScopeMemorySwapMax,
	}
	if high := os.Getenv(GateScopeMemoryHighEnv); high != "" {
		limits.MemoryHigh = high
		if err := (admission.Limits{MemoryHigh: high, MemoryMax: "1G", MemorySwapMax: "0"}).Check(); err != nil {
			return limits, fmt.Errorf("invalid %s=%q: %w", GateScopeMemoryHighEnv, high, err)
		}
	}
	if max := os.Getenv(GateScopeMemoryMaxEnv); max != "" {
		limits.MemoryMax = max
		if err := (admission.Limits{MemoryHigh: "1G", MemoryMax: max, MemorySwapMax: "0"}).Check(); err != nil {
			return limits, fmt.Errorf("invalid %s=%q: %w", GateScopeMemoryMaxEnv, max, err)
		}
	}
	if swap := os.Getenv(GateScopeSwapMaxEnv); swap != "" {
		limits.MemorySwapMax = swap
		if err := (admission.Limits{MemoryHigh: "1G", MemoryMax: "1G", MemorySwapMax: swap}).Check(); err != nil {
			return limits, fmt.Errorf("invalid %s=%q: %w", GateScopeSwapMaxEnv, swap, err)
		}
	}
	if err := limits.Check(); err != nil {
		return limits, err
	}
	return limits, nil
}

func resolveRaceScope(ctx context.Context, cfg *stageConfig) (raceScopeConfig, error) {
	limits, err := resolveScopeLimits()
	if err != nil {
		return raceScopeConfig{}, err
	}
	if os.Getenv(GateScopeEnv) == "off" {
		return raceScopeConfig{useScope: false, reason: GateScopeEnv + "=off", limits: limits}, nil
	}
	// In a devcontainer the race tests run through the container's runner, where no systemd-run
	// exists; the host probe below would answer for the wrong machine.
	if cfg.container != nil {
		return raceScopeConfig{useScope: false, reason: "the race tests run in the devcontainer, outside the caller's session scope", limits: limits}, nil
	}
	ok, why := cfg.scopesAvailableFunc()(ctx)
	if !ok {
		return raceScopeConfig{useScope: false, reason: why, limits: limits}, nil
	}
	return raceScopeConfig{useScope: true, limits: limits}, nil
}

// waitRaceAdmission holds the race stage until the host can take it: first by the limits of the admitted step it runs in, and
// where no lease gives any, or no longer does, by the default capped by the host. The log says which, and why.
func waitRaceAdmission(ctx context.Context, cfg *stageConfig) error {
	if os.Getenv(GateAdmissionEnv) == "off" {
		return logRace(cfg, fmt.Sprintf("skipped (%s=off)", GateAdmissionEnv))
	}
	ctx, cancel := raceWaitBudget(ctx)
	defer cancel()
	first, err := cfg.hostReaderFunc()(ctx)
	if err != nil {
		return fmt.Errorf("admission race: read the host: %w", err)
	}
	policy := admission.HostCappedPolicy(first)
	policy.Landing = admission.LandingEnvironment()
	err = waitRaceByLease(ctx, cfg, policy)
	var unusable raceLeaseError
	if !errors.As(err, &unusable) {
		return err
	}
	// This wait looks for no lease, so a new one in the slot of the holder that ended cannot change its limits.
	if err := logRace(cfg, "host default limits: "+strings.ReplaceAll(unusable.Error(), "\n", "; ")); err != nil {
		return err
	}
	return waitRace(ctx, cfg, policy, cfg.hostReaderFunc())
}

// raceWaitBudget gives both waits of the stage one deadline: the caller's, or TestStageTimeout from now without one.
func raceWaitBudget(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, TestStageTimeout)
}

// raceLeaseError says why there is no admission lease the stage can wait by, or none any more.
type raceLeaseError struct{ cause error }

func (e raceLeaseError) Error() string { return e.cause.Error() }

func (e raceLeaseError) Unwrap() error { return e.cause }

// raceLease returns the limits beside the admission lease this process runs in, or a raceLeaseError. A lookup that the end of
// ctx cut short says nothing about the lease, so it is an error of another kind.
func raceLease(ctx context.Context) (admission.Policy, error) {
	policy, err := admission.InheritedLocalPolicy(ctx, os.Getenv(admission.LocalLeaseEnv))
	if err == nil {
		return policy, nil
	}
	if ended := ctx.Err(); ended != nil {
		return admission.Policy{}, fmt.Errorf("look up the admission lease: %w", ended)
	}
	return admission.Policy{}, raceLeaseError{cause: err}
}

// waitRaceByLease waits by the limits the admitted local step around this process was admitted under, taken from its
// verified admission lease: by another limit an admitted push would wait a second time while it holds a builder slot. The
// holder of the lease can end during the wait, and its slot goes to another step. So the lease is checked before every
// reading and once more after the last one, and without it the wait ends with a raceLeaseError. host is the default of this
// host, for Policy.Within.
//
// The other readers of that default take no lease's limits: the agent hook (internal/agenthook) judges a command before
// any admission covers it and refuses instead of waiting, and a scheduled dogfood run (internal/dogfood) reports a held
// host instead of waiting. Neither leaves a slot idle.
func waitRaceByLease(ctx context.Context, cfg *stageConfig, host admission.Policy) error {
	outer, err := raceLease(ctx)
	if err != nil {
		return fmt.Errorf("admission race: %w", err)
	}
	policy := host.Within(outer)
	if err := logRace(cfg, "limits of the admitted step it runs in: "+policy.LimitsText()); err != nil {
		return err
	}
	read := cfg.hostReaderFunc()
	err = waitRace(ctx, cfg, policy, func(ctx context.Context) (sentinel.HostStats, error) {
		if _, err := raceLease(ctx); err != nil {
			return sentinel.HostStats{}, err
		}
		return read(ctx)
	})
	if err != nil {
		return err
	}
	if _, err := raceLease(ctx); err != nil {
		return fmt.Errorf("admission race: %w", err)
	}
	return nil
}

// logRace writes one line that says what the stage waits by, or that it does not wait.
func logRace(cfg *stageConfig, note string) error {
	if _, err := fmt.Fprintf(cfg.admissionLogWriter(), "admission race: %s\n", note); err != nil {
		return fmt.Errorf("admission race: write the log: %w", err)
	}
	return nil
}

// waitRace waits until policy admits a reading of read, at most until the deadline of ctx.
func waitRace(ctx context.Context, cfg *stageConfig, policy admission.Policy, read func(context.Context) (sentinel.HostStats, error)) error {
	deadline, _ := ctx.Deadline()
	waiter := admission.Waiter{
		Policy:  policy,
		MaxWait: time.Until(deadline),
		Poll:    cfg.admissionPollDuration(),
		Read:    read,
		Sleep:   cfg.admissionSleepFunc(),
		Log:     cfg.admissionLogWriter(),
	}
	verdict, err := waiter.Wait(ctx, "race")
	if err != nil {
		if verdict.Reason != "" && !strings.Contains(err.Error(), verdict.Reason) {
			return fmt.Errorf("admission race held (%s): %w", verdict.Reason, err)
		}
		return fmt.Errorf("admission race: %w", err)
	}
	return nil
}

// raceTestCommand builds the test execution command line and descriptive message, prefixing wrapper when set and wrapping in systemd-run if scoped.
func raceTestCommand(module goModule, bound time.Duration, scopeCfg raceScopeConfig, packages, wrapper []string, execFlag string) (string, []string, string) {
	if packages == nil {
		packages = []string{"./..."}
	}
	goArgv := []string{"go", "test", "-race", "-timeout", bound.String()}
	if execFlag != "" {
		goArgv = append(goArgv, "-exec", execFlag)
	}
	goArgv = append(goArgv, packages...)
	argv := slices.Concat(wrapper, goArgv)
	if !scopeCfg.useScope {
		return argv[0], argv[1:], fmt.Sprintf("race tests ran unscoped: %s", scopeCfg.reason)
	}
	unit := admission.UnitName(fmt.Sprintf("race-%s", module.file), time.Now())
	scopeArgs := admission.ScopeArgs(unit, scopeCfg.limits, argv)
	msg := fmt.Sprintf("race tests ran in scope %s (MemoryHigh=%s, MemoryMax=%s, MemorySwapMax=%s)",
		unit, scopeCfg.limits.MemoryHigh, scopeCfg.limits.MemoryMax, scopeCfg.limits.MemorySwapMax)
	return "systemd-run", scopeArgs, msg
}
