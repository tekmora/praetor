// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

// Package admission holds a heavy step (a build, a test suite, a gate, a landing, a local-model
// job, a background session start) until the host can take it, then runs it in its own memory-
// limited systemd scope, so the out-of-memory daemon reclaims from the step instead of from the
// editor's scope every agent session runs in (#1131). Memory, swap and load are read through
// internal/sentinel; the policy refuses on a failed reading, and a platform that offers no
// reading is admitted with that said, never silently.
package admission

import (
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"time"

	"github.com/cordanaLLM/praetor/internal/sentinel"
)

const gib = 1 << 30

const defaultMaxLoadPerCore = 1.25

// Policy is what a host must show before a heavy step starts.
type Policy struct {
	// MinAvailableBytes is the least MemAvailable the host must report.
	MinAvailableBytes uint64
	// MinSwapFreeBytes is the least SwapFree the host must report, where swap is measured.
	MinSwapFreeBytes uint64
	// MaxLoad1 is the highest one-minute load average admitted, and the highest number of threads that run
	// or wait for a CPU, where these are measured.
	MaxLoad1 float64
	// MinWorkspaceFreeBytes is the least room the work folder of a remote executor must have; 0 judges none.
	MinWorkspaceFreeBytes uint64
	// Landing marks a step that pushes or lands a change (LandingStep). It is judged by the running threads
	// alone, and it goes before every other step that waits for a local slot: work that is done holds up
	// more than work that starts.
	Landing bool
}

// DefaultPolicy is the fleet's memory rule (12 GiB available, 15 GiB swap free), a load bound
// of 1.25 times the host's CPUs, the 40 on 32 cores the landing queue admits at, and 6 GiB of room
// in the work folder of a remote executor.
func DefaultPolicy() Policy {
	return Policy{MinAvailableBytes: 12 * gib, MinSwapFreeBytes: 15 * gib, MaxLoad1: defaultMaxLoadPerCore * float64(runtime.NumCPU()),
		MinWorkspaceFreeBytes: workspaceFloorBytes}
}

// HostCappedPolicy is the fleet's admission policy capped by the host it reads: at most a quarter of
// the host's memory must be available and at most half of its swap free. The fleet bounds (12
// GiB, 15 GiB) hold on a host large enough for them; on a smaller host or a CI runner with a few
// GiB of swap a fixed bound would hold the stage until its deadline on every run.
func HostCappedPolicy(stats sentinel.HostStats) Policy {
	policy := DefaultPolicy()
	if stats.RAMTotalBytes > 0 {
		policy.MinAvailableBytes = min(policy.MinAvailableBytes, stats.RAMTotalBytes/4)
	}
	if stats.SwapMeasured {
		policy.MinSwapFreeBytes = min(policy.MinSwapFreeBytes, stats.SwapTotalBytes/2)
	}
	return policy
}

// Verdict is one admission decision and the reason it names.
type Verdict struct {
	Admit  bool
	Reason string
}

// Judge decides on one reading. A reading with no memory figure (a platform without a source)
// admits and says so; every measured figure below its bound holds the step.
func Judge(stats sentinel.HostStats, p Policy) Verdict {
	if stats.RAMTotalBytes == 0 {
		return Verdict{Admit: true, Reason: "memory is not measurable on " + runtime.GOOS + "; admitted unjudged"}
	}
	if stats.RAMFreeBytes < p.MinAvailableBytes {
		return Verdict{Reason: fmt.Sprintf("available %.1f GiB < %.1f GiB", gibs(stats.RAMFreeBytes), gibs(p.MinAvailableBytes))}
	}
	if stats.SwapMeasured && stats.SwapFreeBytes < p.MinSwapFreeBytes {
		return Verdict{Reason: fmt.Sprintf("swap free %.1f GiB < %.1f GiB", gibs(stats.SwapFreeBytes), gibs(p.MinSwapFreeBytes))}
	}
	if reason := busyCPU(stats, p); reason != "" {
		return Verdict{Reason: reason}
	}
	return Verdict{Admit: true, Reason: fmt.Sprintf("available %.1f GiB, swap free %s, load %s",
		gibs(stats.RAMFreeBytes), swapText(stats), loadText(stats))}
}

// busyCPU names the figure that keeps a step waiting for a CPU, or "". The load average holds a new build,
// and a landing step only where nothing better was measured.
func busyCPU(stats sentinel.HostStats, p Policy) string {
	switch {
	case p.MaxLoad1 <= 0:
		return ""
	case stats.RunningMeasured && stats.RunningThreads > p.MaxLoad1:
		return fmt.Sprintf("%.0f threads running > %.1f", stats.RunningThreads, p.MaxLoad1)
	case p.Landing && stats.RunningMeasured:
		return ""
	case stats.CPULoadMeasured && stats.CPULoad1Min > p.MaxLoad1:
		return fmt.Sprintf("load %.1f > %.1f", stats.CPULoad1Min, p.MaxLoad1)
	}
	return ""
}

func gibs(b uint64) float64 { return float64(b) / gib }

// ReadingsText formats the available memory and free swap readings of stats
// (order engine-hook-build-scope-gate-20261027).
func ReadingsText(stats sentinel.HostStats) string {
	return fmt.Sprintf("available %.1f GiB, swap free %s", gibs(stats.RAMFreeBytes), swapText(stats))
}

func swapText(stats sentinel.HostStats) string {
	if !stats.SwapMeasured {
		return "unmeasured"
	}
	return fmt.Sprintf("%.1f GiB", gibs(stats.SwapFreeBytes))
}

func loadText(stats sentinel.HostStats) string {
	if !stats.CPULoadMeasured {
		return "unmeasured"
	}
	if !stats.RunningMeasured {
		return fmt.Sprintf("%.1f", stats.CPULoad1Min)
	}
	return fmt.Sprintf("%.1f, %.0f threads running", stats.CPULoad1Min, stats.RunningThreads)
}

// Waiter holds a step until the host admits it. Read and Sleep are the host; tests plant their
// own. Log receives one line per held reading and must be set.
type Waiter struct {
	Policy Policy
	// MaxWait bounds the wait (HISS-02); a step still held then is refused.
	MaxWait time.Duration
	// Poll is the time between readings.
	Poll  time.Duration
	Read  func(context.Context) (sentinel.HostStats, error)
	Sleep func(context.Context, time.Duration) error
	Log   io.Writer
}

// maxPolls bounds the wait loop however small Poll is (HISS-02).
const maxPolls = 100000

// Wait reads the host until Judge admits, writing one line per held reading. A failed reading
// refuses at once (fail closed); a wait past MaxWait refuses with the last reason.
func (w Waiter) Wait(ctx context.Context, label string) (Verdict, error) {
	return w.wait(ctx, label, w.readHost)
}

// readHost evaluates the host policy once, failing closed on a missing reading.
func (w Waiter) readHost(ctx context.Context) (Verdict, error) {
	stats, err := w.Read(ctx)
	if err != nil {
		return Verdict{}, fmt.Errorf("host reading failed, refused: %w", err)
	}
	return Judge(stats, w.Policy), ctx.Err()
}

// wait polls one admission decision until it succeeds or the wait budget expires.
func (w Waiter) wait(ctx context.Context, label string, read func(context.Context) (Verdict, error)) (Verdict, error) {
	ctx, cancel := context.WithTimeout(ctx, w.MaxWait)
	defer cancel()
	deadline, _ := ctx.Deadline()
	var verdict Verdict
	for range maxPolls {
		if err := ctx.Err(); err != nil {
			return verdict, fmt.Errorf("admission %s: still held (%s): %w", label, verdict.Reason, err)
		}
		current, err := read(ctx)
		if err != nil {
			return refusedReading(label, verdict, current, err)
		}
		verdict = current
		if verdict.Admit {
			return admittedBeforeDeadline(ctx, deadline, label, verdict)
		}
		if err := w.waitHeld(ctx, label, verdict, deadline); err != nil {
			return verdict, err
		}
	}
	return verdict, fmt.Errorf("admission %s: more than %d readings, refused (%s)", label, maxPolls, verdict.Reason)
}

// refusedReading ends a wait whose reading current failed. A wait that ran out names what held the step: the reading
// before, or this one when it was the first and used up the wait.
func refusedReading(label string, before, current Verdict, err error) (Verdict, error) {
	held := before
	if held.Reason == "" && !current.Admit {
		held = current
	}
	if errors.Is(err, context.DeadlineExceeded) && held.Reason != "" {
		return held, fmt.Errorf("admission %s: still held (%s): %w", label, held.Reason, err)
	}
	return current, fmt.Errorf("admission %s: %w", label, err)
}

// admittedBeforeDeadline checks the clock as well as cancellation after the last I/O.
func admittedBeforeDeadline(ctx context.Context, deadline time.Time, label string, verdict Verdict) (Verdict, error) {
	if err := ctx.Err(); err != nil {
		return Verdict{}, fmt.Errorf("admission %s: %w", label, err)
	}
	if !time.Now().Before(deadline) {
		return Verdict{}, fmt.Errorf("admission %s: %w", label, context.DeadlineExceeded)
	}
	return verdict, nil
}

// waitHeld sleeps at most the remaining budget and keeps the last refusal reason on timeout.
func (w Waiter) waitHeld(ctx context.Context, label string, verdict Verdict, deadline time.Time) error {
	if remaining := time.Until(deadline); remaining > 0 {
		if _, err := fmt.Fprintf(w.Log, "%s admission wait %s: %s\n", time.Now().Format("15:04:05"), label, verdict.Reason); err != nil {
			return err
		}
		err := w.Sleep(ctx, min(w.Poll, remaining))
		if err != nil {
			return fmt.Errorf("admission %s: still held (%s): %w", label, verdict.Reason, err)
		}
		if time.Now().Before(deadline) {
			return nil
		}
	}
	cause := ctx.Err()
	if cause == nil {
		cause = context.DeadlineExceeded // the clock passed it before the context's timer did
	}
	return fmt.Errorf("admission %s: still held after %s (%s), refused: %w", label, w.MaxWait, verdict.Reason, cause)
}

// HostReader reads the live host through internal/sentinel; path names the disk sentinel reads. The count of
// the running threads, the only part that takes time by itself, ends with its context.
func HostReader(path string) func(context.Context) (sentinel.HostStats, error) {
	return func(ctx context.Context) (sentinel.HostStats, error) {
		stats, err := sentinel.ReadHostStats(path)
		if err != nil {
			return stats, err
		}
		stats.RunningThreads, stats.RunningMeasured = sentinel.RunningThreads(ctx)
		return stats, nil
	}
}

// SleepContext sleeps for d or until ctx ends.
func SleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
