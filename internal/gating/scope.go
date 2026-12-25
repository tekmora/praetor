// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package gating

import (
	"context"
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

func waitRaceAdmission(ctx context.Context, cfg *stageConfig) error {
	if os.Getenv(GateAdmissionEnv) == "off" {
		if _, err := fmt.Fprintf(cfg.admissionLogWriter(), "admission race: skipped (%s=off)\n", GateAdmissionEnv); err != nil {
			return fmt.Errorf("admission race: write the log: %w", err)
		}
		return nil
	}
	// The holder of the lease can end during the wait, and its slot goes to another step. Its limits count no longer then,
	// so the stage waits once more, by the default.
	for range 2 {
		leased, err := waitRaceOnce(ctx, cfg)
		if err != nil || !leased {
			return err
		}
		if _, err := admission.InheritedLocalPolicy(ctx, os.Getenv(admission.LocalLeaseEnv)); err == nil {
			return nil
		}
	}
	return nil
}

// waitRaceOnce waits by the limits racePolicy finds and says whether they came from an admission lease.
func waitRaceOnce(ctx context.Context, cfg *stageConfig) (bool, error) {
	first, err := cfg.hostReaderFunc()(ctx)
	if err != nil {
		return false, fmt.Errorf("admission race: read the host: %w", err)
	}
	policy, leased, err := racePolicy(ctx, cfg, first)
	if err != nil {
		return leased, err
	}
	maxWait := TestStageTimeout
	if deadline, ok := ctx.Deadline(); ok {
		if left := time.Until(deadline); left > 0 {
			maxWait = left
		}
	}
	waiter := admission.Waiter{
		Policy:  policy,
		MaxWait: maxWait,
		Poll:    cfg.admissionPollDuration(),
		Read:    cfg.hostReaderFunc(),
		Sleep:   cfg.admissionSleepFunc(),
		Log:     cfg.admissionLogWriter(),
	}
	verdict, err := waiter.Wait(ctx, "race")
	if err != nil {
		if verdict.Reason != "" && !strings.Contains(err.Error(), verdict.Reason) {
			return leased, fmt.Errorf("admission race held (%s): %w", verdict.Reason, err)
		}
		return leased, fmt.Errorf("admission race: %w", err)
	}
	return leased, nil
}

// racePolicy is what the race stage waits by. Inside an admitted local step it takes the limits that step was admitted
// under, from the verified admission lease: without them an admitted push waits a second time, by another limit, while it
// holds a builder slot. Everywhere else it is the default capped by the host. The log says which, and why; the second result
// says whether a lease gave them.
//
// The other readers of that default take no lease's limits: the agent hook (internal/agenthook) judges a command before
// any admission covers it and refuses instead of waiting, and a scheduled dogfood run (internal/dogfood) reports a held
// host instead of waiting. Neither leaves a slot idle.
func racePolicy(ctx context.Context, cfg *stageConfig, host sentinel.HostStats) (admission.Policy, bool, error) {
	policy := admission.HostCappedPolicy(host)
	policy.Landing = admission.LandingEnvironment()
	outer, err := admission.InheritedLocalPolicy(ctx, os.Getenv(admission.LocalLeaseEnv))
	leased := err == nil
	var note string
	if !leased {
		note = "host default limits: " + strings.ReplaceAll(err.Error(), "\n", "; ")
	} else {
		policy = policy.Within(outer)
		note = "limits of the admitted step it runs in: " + policy.LimitsText()
	}
	if _, err := fmt.Fprintf(cfg.admissionLogWriter(), "admission race: %s\n", note); err != nil {
		return policy, leased, fmt.Errorf("admission race: write the log: %w", err)
	}
	return policy, leased, nil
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
