// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/admission"
	"github.com/cordanaLLM/praetor/internal/lightcommit"
	"github.com/cordanaLLM/praetor/internal/util"
)

// admitUsage is the usage line `admit` prints on a malformed call.
const admitUsage = "usage: praetorctl admit [--local | --remote] [--landing] [--max-local-builders N] [--max-light-commits N] " +
	"[--fallback MODE] [--label L] [--memory-high 16G] [--memory-max 24G] [--memory-swap-max 4G] [--min-available-gib 12] " +
	"[--min-swap-free-gib 15] [--min-workspace-free-gib 6] [--step-workspace-gib N] [--max-load N] [--wait 6h] [--timeout 6h] " +
	"-- <command> [args...], or praetorctl admit --list to read the queue of the workstation"

const admitExecutorEnv = "PRAETOR_ADMIT_EXECUTOR"
const admitExecutorsEnv = "PRAETOR_ADMIT_EXECUTORS"
const admitBuilderLimitEnv = "PRAETOR_ADMIT_MAX_LOCAL_BUILDERS"
const admitLightLimitEnv = "PRAETOR_ADMIT_MAX_LIGHT_COMMITS"
const admitLocalLeaseEnv = "PRAETOR_ADMIT_LOCAL_LEASE_PID"

// maxAdmitGiB bounds the memory thresholds a call may ask for, far above any workstation.
const maxAdmitGiB = 1 << 20

// admitOptions are the flags of one `admit` call.
type admitOptions struct {
	label            string
	policy           admission.Policy
	limits           admission.Limits
	wait, poll       time.Duration
	timeout          time.Duration
	argv             []string
	remoteArgv       []string // argv without the memory scope in front, for an executor
	local            bool
	remote           bool
	defaultLoad      bool
	builderLimit     string
	lightLimit       string
	fallbackMode     string
	stepWorkspaceGiB *uint64
}

// runAdmit is `praetorctl admit`: it holds a heavy step until the host has the memory, swap and
// load the fleet's rule asks for (internal/admission), then runs it in its own memory-limited
// systemd scope, and exits with the step's own status (#1131). Run it in the background: it
// returns when the step ends, and prints one line when it is admitted.
func runAdmit(args []string) error {
	if len(args) == 1 && slices.Contains([]string{"--list", "-list"}, args[0]) {
		return listAdmitQueue(rootContext(), os.Stdout)
	}
	opts, err := parseAdmit(args)
	if err != nil {
		return err
	}
	if err := opts.selectMode(os.Getenv(admitExecutorEnv)); err != nil {
		return err
	}
	ctx := rootContext()
	waitCtx, cancel := context.WithTimeout(ctx, opts.wait)
	defer cancel()
	nested, err := admission.InheritedLocalLease(waitCtx, os.Getenv(admitLocalLeaseEnv))
	if err != nil {
		if waitCtx.Err() != nil {
			return waitStatus(ctx, waitCtx, err)
		}
		return fmt.Errorf("admit: inspect inherited local lease: %w", err)
	}
	if opts.local || (nested && !opts.remote) {
		return runLocalAdmit(ctx, waitCtx, opts, nested)
	}
	return routeAdmit(ctx, waitCtx, opts, os.Getenv(admitExecutorsEnv))
}

// selectMode gives explicit flags precedence over the environment.
func (o *admitOptions) selectMode(mode string) error {
	switch {
	case o.local && o.remote:
		return admitStatus(2, errors.New("--local and --remote are mutually exclusive"))
	case o.local || o.remote:
	case mode == "local":
		o.local = true
	case mode != "":
		return fmt.Errorf("invalid %s=%q, use local or leave it unset", admitExecutorEnv, mode)
	}
	if o.remote && o.fallbackMode != "" {
		return admitStatus(2, errors.New("--remote cannot be combined with --fallback=local"))
	}
	return nil
}

// routeAdmit decides once, before reading an executor inventory or starting a step. A scope that bounds the
// step in a way an executor would not keeps it here, and --remote cannot send it.
func routeAdmit(ctx, waitCtx context.Context, opts admitOptions, path string) error {
	podBytes, err := admission.LimitsMemoryMaxBytes(opts.limits)
	if err != nil {
		return err
	}
	step, unkept := admission.UnscopedStep(opts.argv), admission.UnenforcedScopeLimit(opts.argv, podBytes)
	var why string
	switch {
	case unkept != "":
		why = "the scope sets " + unkept + ", which an executor does not enforce"
		if opts.remote {
			return admitStatus(2, errors.New("--remote: "+why))
		}
	case !opts.remote:
		why = keptHere(waitCtx, step)
	}
	if why == "" {
		opts.remoteArgv = step
		return runRemoteAdmit(ctx, waitCtx, opts, path)
	}
	if err := waitCtx.Err(); err != nil {
		return waitStatus(ctx, waitCtx, err)
	}
	if _, err := parseLocalBuilderLimit(opts.builderLimit); err == nil {
		if err := opts.checkProgram(); err != nil {
			return err // without the line below, which advises --remote for a word that may be no program anywhere
		}
	}
	if _, err := fmt.Fprintf(os.Stderr, "may need the workstation: %s; %s\n", logWord(admission.StepName(step)), why); err != nil {
		return err
	}
	return runLocalAdmit(ctx, waitCtx, opts, false)
}

// keptHere says why a step nobody sent with --remote stays on the workstation, or returns "".
func keptHere(ctx context.Context, step []string) string {
	send, outside := admission.AutomaticRemote(ctx, step)
	if send {
		return ""
	}
	if outside != "" {
		outside = logWord(outside) + "; " // a name in it can come from a file of the user
	}
	return outside + "pass --remote to send it"
}

// logWord keeps caller-supplied names and diagnostics on one terminal-safe line.
func logWord(word string) string {
	quoted := strconv.Quote(word)
	return quoted[1 : len(quoted)-1]
}

// runLocalAdmit waits for local host admission and holds the slot until the step exits.
func runLocalAdmit(ctx, waitCtx context.Context, opts admitOptions, nested bool) (resultErr error) {
	if err := admission.CheckLocalPlatform(); err != nil {
		return err
	}
	limit, err := opts.localSlots()
	if err != nil {
		return err
	}
	label := opts.label + " on local (named)"
	waiter := opts.localWaiter()
	var verdict admission.Verdict
	if nested {
		verdict, err = waiter.Wait(waitCtx, label)
	} else {
		if ran, err := runLightAdmit(ctx, waitCtx, opts, &waiter); ran || err != nil {
			return err
		}
		var release func() error
		verdict, release, err = waiter.WaitLocal(waitCtx, label, limit)
		if release != nil {
			defer func() { resultErr = errors.Join(resultErr, release()) }()
		}
	}
	if err != nil {
		return waitStatus(ctx, waitCtx, err)
	}
	if err := waitCtx.Err(); err != nil {
		return waitStatus(ctx, waitCtx, fmt.Errorf("admission %s: %w", label, err))
	}
	if err := logAdmitted(label, verdict); err != nil {
		return err
	}
	stepCtx, stepCancel := context.WithTimeout(ctx, opts.timeout)
	defer stepCancel()
	return opts.runLocalStep(stepCtx, admission.DefaultStep(label, opts.argv, opts.limits), nested)
}

// localWaiter judges this host by the policy of the call.
func (o admitOptions) localWaiter() admission.Waiter {
	return admission.Waiter{Policy: o.policy, MaxWait: o.wait, Poll: o.poll,
		Read: admission.HostReader("."), Sleep: admission.SleepContext, Log: os.Stderr}
}

// withLanding tells the step that it lands a change, where it does (admission.LandingEnv).
func (o admitOptions) withLanding(ctx context.Context) (context.Context, error) {
	if !o.policy.Landing {
		return ctx, nil
	}
	return util.WithCommandEnvironmentEntry(ctx, admission.LandingEnv, "1")
}

// judgeLightCommit says why a step is no light commit; tests replace it.
var judgeLightCommit = lightcommit.Judge

// runLightAdmit runs a commit whose hooks start no compiler, no test and no container in the lane of light commits, and reports whether it
// did. Any other step, and every step while the lane is closed, is left to the builders. The hooks and the staged files can change during
// the wait, so the step is judged again once it has its place. It publishes no lease of a builder: what such a hook admits after all waits
// for a slot of its own.
func runLightAdmit(ctx, waitCtx context.Context, opts admitOptions, builder *admission.Waiter) (ran bool, resultErr error) {
	limit, err := parseLightLimit(opts.lightLimit)
	if err != nil || limit == 0 {
		return false, err
	}
	argv := admission.UnscopedStep(opts.argv)
	label := opts.label + " on local (light)"
	if why := judgeLightCommit(waitCtx, argv); why != "" {
		explainBuilderWait(builder, argv, "", why)
		return false, nil
	}
	limits, ok := opts.lightLimits(argv)
	if !ok {
		explainBuilderWait(builder, argv, "", "the caller's scope must be kept")
		return false, nil
	}
	if ok, why := admission.ScopesAvailable(waitCtx); !ok {
		explainBuilderWait(builder, argv, "", why)
		return false, nil
	}
	verdict, release, err := opts.localWaiter().WaitLight(waitCtx, label, limit)
	if err != nil {
		return true, waitStatus(ctx, waitCtx, err)
	}
	defer func() { resultErr = errors.Join(resultErr, release()) }()
	if why := judgeLightCommit(waitCtx, argv); why != "" {
		explainBuilderWait(builder, argv, " after all", why)
		return false, nil
	}
	if _, err := remainingWait(waitCtx); err != nil { // the second judgement can outlast the budget without a word
		return true, waitStatus(ctx, waitCtx, err)
	}
	if err := logAdmitted(label, verdict); err != nil {
		return true, err
	}
	stepCtx, stepCancel := context.WithTimeout(ctx, opts.timeout)
	defer stepCancel()
	if stepCtx, err = opts.withLanding(stepCtx); err != nil {
		return true, err
	}
	// Start the scope directly. If the manager disappears after the check, Run's unscoped fallback would lose the bound.
	args := admission.ScopeArgs(admission.UnitName(label, time.Now()), limits, argv)
	return true, childExitStatus(util.RunCommandPassthrough(stepCtx, "", "systemd-run", os.Stdin, os.Stdout, os.Stderr, args...))
}

// explainBuilderWait emits the reason once, on the first held reading of a local commit.
func explainBuilderWait(w *admission.Waiter, argv []string, suffix, why string) {
	if !lightcommit.Candidate(argv) {
		return
	}
	sleep := w.Sleep
	w.Sleep = func(ctx context.Context, delay time.Duration) error {
		if why != "" {
			if _, err := fmt.Fprintf(w.Log, "waits for a builder%s: %s: %s\n", suffix, logWord(admission.StepName(argv)), logWord(why)); err != nil {
				return err
			}
			why = ""
		}
		return sleep(ctx, delay)
	}
}

// lightLimits combines the lane, admit flags and properties of the wrapper already validated by UnscopedStep.
// A scope with other resource controls stays intact on the builder path.
func (o admitOptions) lightLimits(argv []string) (admission.Limits, bool) {
	limits := admission.LightLimits()
	limits.MemoryHigh = tighterLimit(limits.MemoryHigh, o.limits.MemoryHigh)
	limits.MemoryMax = tighterLimit(limits.MemoryMax, o.limits.MemoryMax)
	limits.MemorySwapMax = tighterLimit(limits.MemorySwapMax, o.limits.MemorySwapMax)
	for _, word := range o.argv[:len(o.argv)-len(argv)] {
		property := strings.TrimPrefix(strings.TrimPrefix(word, "--property="), "-p")
		name, value, set := strings.Cut(property, "=")
		if !set {
			continue
		}
		switch name {
		case "MemoryHigh":
			limits.MemoryHigh = tighterLimit(limits.MemoryHigh, value)
		case "MemoryMax":
			limits.MemoryMax = tighterLimit(limits.MemoryMax, value)
		case "MemorySwapMax":
			limits.MemorySwapMax = tighterLimit(limits.MemorySwapMax, value)
		case "--expand-environment":
		default:
			return limits, false
		}
	}
	return limits, limits.Check() == nil
}

// tighterLimit compares validated scope sizes, including unlimited properties and zero swap.
func tighterLimit(current, requested string) string {
	if requested == "infinity" || current == "0" {
		return current
	}
	if requested == "0" {
		return requested
	}
	size := func(value string) (uint64, error) {
		return admission.LimitsMemoryMaxBytes(admission.Limits{MemoryHigh: value, MemoryMax: value, MemorySwapMax: "0"})
	}
	want, err := size(requested)
	have, currentErr := size(current)
	if err != nil || currentErr != nil {
		return "" // lightLimits refuses the scope
	}
	if want < have {
		return requested
	}
	return current
}

// parseLightLimit reads the number of light commits at a time.
func parseLightLimit(value string) (int, error) {
	limit, err := strconv.Atoi(value)
	if err == nil {
		err = admission.CheckLightLimit(limit)
	}
	if err != nil {
		return 0, fmt.Errorf("--max-light-commits (%s) %q: %w", admitLightLimitEnv, value, err)
	}
	return limit, nil
}

// runLocalStep publishes the lease owner only to its child. Nested steps retain the
// original owner and execute directly so their processes remain in the outer scope.
func (o admitOptions) runLocalStep(ctx context.Context, step admission.Step, nested bool) error {
	ctx, err := o.withLanding(ctx)
	if err != nil {
		return err
	}
	step.InheritScope = nested
	if !nested {
		marked, err := util.WithCommandEnvironmentEntry(ctx, admitLocalLeaseEnv, strconv.Itoa(os.Getpid()))
		if err != nil {
			return err
		}
		ctx = marked
	}
	return childExitStatus(admission.Run(ctx, step))
}

// readExecutorList loads the remote executor list; tests slow it down to plant a late admission.
var readExecutorList = admission.ReadExecutors

// admitExecutorLease reserves a remote executor lease; tests delay its return past the wait budget.
var admitExecutorLease = admission.AdmitExecutorLease

// runRemoteAdmit loads the remote executor list, then waits for an admitted host and reserves its lease within what
// is left of the --wait budget in waitCtx (the inherited-lease check and the list read may have spent part of it), and
// executes the step remotely under ctx.
func runRemoteAdmit(ctx, waitCtx context.Context, opts admitOptions, path string) error {
	if path == "" {
		return fmt.Errorf("%s must name the remote executor list, or use --local", admitExecutorsEnv)
	}
	executors, err := readExecutorList(path)
	if err != nil {
		return fmt.Errorf("load %s=%q: %w", admitExecutorsEnv, path, err)
	}
	remaining, err := remainingWait(waitCtx)
	if err != nil {
		return waitStatus(ctx, waitCtx, err)
	}
	waiter := admission.RemoteWaiter{Executors: executors, Policy: opts.policy, MaxWait: remaining, Poll: opts.poll,
		DefaultLoad: opts.defaultLoad, Log: os.Stderr}
	executor, info, verdict, err := waiter.Wait(waitCtx, opts.label)
	if err != nil {
		return waitStatus(ctx, waitCtx, err)
	}
	if opts.stepWorkspaceGiB != nil {
		executor.StepWorkspaceGiB = opts.stepWorkspaceGiB
	}
	return runAdmittedRemoteStep(ctx, waitCtx, opts, executor, info, verdict)
}

// unfitStatus is EX_UNAVAILABLE of sysexits.h: a program the service needs is not there.
const unfitStatus = 69

// waitStatus refuses with status 75 when no host was admitted or the wait budget ran out while the run
// itself was not cancelled, and with status 69 when no executor has what a step starts with; any other error
// passes through.
func waitStatus(ctx, waitCtx context.Context, err error) error {
	if errors.Is(err, admission.ErrExecutorUnfit) {
		return admitStatus(unfitStatus, err)
	}
	if ctx.Err() == nil && (errors.Is(err, admission.ErrNoExecutor) || waitCtx.Err() != nil ||
		errors.Is(err, context.DeadlineExceeded)) {
		return admitStatus(75, err)
	}
	return err
}

// remainingWait is what is left of the --wait budget in waitCtx; a spent budget refuses.
func remainingWait(waitCtx context.Context) (time.Duration, error) {
	if err := waitCtx.Err(); err != nil {
		return 0, fmt.Errorf("admit: --wait budget spent before admission: %w", err)
	}
	deadline, ok := waitCtx.Deadline()
	if !ok {
		return 0, errors.New("admit: --wait budget has no deadline")
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		// The deadline can pass before the context's timer marks it done.
		return 0, fmt.Errorf("admit: --wait budget spent before admission: %w", context.DeadlineExceeded)
	}
	return remaining, nil
}

// runAdmittedRemoteStep acquires an executor lease within the wait budget, calculates job parallelism, and executes the
// step on the admitted remote host under ctx.
func runAdmittedRemoteStep(ctx, waitCtx context.Context, opts admitOptions, executor admission.Executor,
	info admission.RemoteAdmitInfo, verdict admission.Verdict,
) (resultErr error) {
	concurrent, releaseLease, err := admitExecutorLease(waitCtx, executor.Name, 0)
	if err != nil {
		return waitStatus(ctx, waitCtx, err)
	}
	defer func() {
		resultErr = errors.Join(resultErr, releaseLease())
	}()
	if err := executor.RecordRunFolder(waitCtx); err != nil {
		return waitStatus(ctx, waitCtx, fmt.Errorf("executor %s: record run folder: %w", executor.Name, err))
	}
	// The budget can run out while the reservation closes its roots; nothing starts after it.
	if _, err := remainingWait(waitCtx); err != nil {
		return waitStatus(ctx, waitCtx, err)
	}
	info.Concurrent = concurrent
	info.Jobs = admission.StepParallelismJobs(info.Cores, concurrent)
	if err := logAdmittedRemote(opts.label, executor.Name, info, verdict); err != nil {
		return err
	}
	memoryMax, err := admission.LimitsMemoryMaxBytes(opts.limits)
	if err != nil {
		return err
	}
	if opts.remote {
		if _, err := fmt.Fprintln(os.Stderr, admission.RemoteSummary(ctx)); err != nil {
			return err
		}
	}
	step := admission.DefaultStep(opts.label, opts.remoteArgv, opts.limits)
	step.Landing = opts.policy.Landing
	step.Automatic = !opts.remote
	code, err := admission.RunRemote(ctx, executor, step, opts.timeout, info.Jobs, memoryMax)
	if reason := rerunHere(err, opts.fallbackMode, executor.Name); reason != "" {
		if _, werr := fmt.Fprintf(os.Stderr, "%s admission fallback: running on local after %s\n", time.Now().Format("15:04:05"), reason); werr != nil {
			return werr
		}
		fallbackCtx, fallbackCancel := context.WithTimeout(ctx, opts.wait)
		defer fallbackCancel()
		return errors.Join(releaseLease(), runLocalAdmit(ctx, fallbackCtx, opts, false))
	}
	return admitStatus(code, err)
}

// rerunHere returns why the workstation has to run the step after all, or "".
func rerunHere(err error, fallback, executor string) string {
	switch {
	case errors.Is(err, admission.ErrCheckoutChanged):
		return "the checkout changed while the step waited"
	case errors.Is(err, admission.ErrExecutorLost) && fallback == "local":
		return "executor " + executor + " lost the step mid-run"
	}
	return ""
}

// logAdmitted writes the local admission timestamp, label, and verdict reason to standard error.
func logAdmitted(label string, verdict admission.Verdict) error {
	_, err := fmt.Fprintf(os.Stderr, "%s admitted %s: %s\n", time.Now().Format("15:04:05"), label, verdict.Reason)
	return err
}

// logAdmittedRemote writes the remote admission details, core count source, and concurrency parameters to standard error.
func logAdmittedRemote(label, executor string, info admission.RemoteAdmitInfo, verdict admission.Verdict) error {
	line := fmt.Sprintf("%s admitted %s on %s: %s; cores %d from %s; %d concurrent step(s); -j%d GOMAXPROCS=%d",
		time.Now().Format("15:04:05"), label, executor, verdict.Reason, info.Cores, info.CoreSource, info.Concurrent, info.Jobs, info.Jobs)
	_, err := fmt.Fprintln(os.Stderr, line)
	return err
}

// admitStatus converts a non-zero exit code into an exitStatusError, logging and joining any accompanying error.
func admitStatus(code int, err error) error {
	if code == 0 {
		return err
	}
	status := exitStatusError{code: code}
	if err == nil {
		return status
	}
	_, writeErr := fmt.Fprintln(os.Stderr, err)
	return errors.Join(status, err, writeErr)
}

// parseAdmit reads the flags and the command after `--`; everything past `--` is the command,
// whatever it looks like.
func parseAdmit(args []string) (admitOptions, error) {
	fs := flag.NewFlagSet("admit", flag.ContinueOnError)
	label := fs.String("label", "", "name of the step in admission lines and its scope (default: the command's name)")
	local := fs.Bool("local", false, "run on the workstation explicitly")
	remote := fs.Bool("remote", false, "require a remote executor even for an unknown kind of step")
	landing := fs.Bool("landing", false, "the step pushes or lands a change: "+
		"it goes before builds and is judged by the running threads (git push, git commit and gh pr merge are known)")
	limitText := fs.String("max-local-builders", localBuilderDefault(), "maximum concurrent local builders (default from "+admitBuilderLimitEnv+")")
	lightText := fs.String("max-light-commits", cmp.Or(os.Getenv(admitLightLimitEnv), "0"),
		"local commits with listed hook jobs beside the builders, 0 closes the lane (default from "+admitLightLimitEnv+")")
	fs.BoolFunc("list", "alone: show the running builders and the waiting steps of the workstation, without a place in the queue",
		func(string) error { return errors.New("--list takes no other flag and no command") })
	fallback := fs.String("fallback", "", "when a remote executor loses a step mid-run, run on the workstation if MODE is local")
	high := fs.String("memory-high", "16G", "MemoryHigh of the step's scope: above it the kernel reclaims from the step")
	limit := fs.String("memory-max", "24G", "MemoryMax of the step's scope: above it the kernel swaps the step out")
	swapMax := fs.String("memory-swap-max", "4G", "MemorySwapMax of the step's scope: "+
		"past MemoryMax plus this the step alone is killed; 0 keeps it out of swap")
	wait := fs.Duration("wait", 6*time.Hour, "longest the step is held before it is refused")
	poll := fs.Duration("poll", time.Minute, "time between host readings while held")
	timeout := fs.Duration("timeout", 6*time.Hour, "longest the step runs once admitted")
	policy := admission.DefaultPolicy()
	var opts admitOptions
	fs.Func("step-workspace-gib", "expected size of this remote run folder in GiB (overrides the executor setting)", opts.setStepWorkspace)
	minAvail := fs.Uint64("min-available-gib", policy.MinAvailableBytes>>30, "least MemAvailable, in GiB, the host must report")
	minSwap := fs.Uint64("min-swap-free-gib", policy.MinSwapFreeBytes>>30, "least SwapFree, in GiB, the host must report")
	minRoom := fs.Uint64("min-workspace-free-gib", policy.MinWorkspaceFreeBytes>>30, "least room, in GiB, "+
		"the work folder of a remote executor must have; 0 judges none")
	maxLoad := fs.Float64("max-load", policy.MaxLoad1, "highest one-minute load average and number of running threads admitted "+
		"(default 1.25 per CPU); a landing step is judged by the threads")
	argv, err := parseInterspersed(fs, args)
	if err != nil {
		return admitOptions{}, err
	}
	if len(argv) == 0 {
		return admitOptions{}, errors.New(admitUsage)
	}
	policy, err = admitPolicy(*minAvail, *minSwap, *minRoom, *maxLoad)
	if err != nil {
		return admitOptions{}, err
	}
	policy.Landing = *landing || admission.LandingStep(argv) || admission.LandingEnvironment()
	if *fallback != "" && *fallback != "local" {
		return admitOptions{}, fmt.Errorf("--fallback %q is invalid, use local", *fallback)
	}
	opts = admitOptions{label: *label, policy: policy, limits: admission.Limits{MemoryHigh: *high, MemoryMax: *limit, MemorySwapMax: *swapMax},
		builderLimit: *limitText, lightLimit: *lightText, wait: *wait, poll: *poll, timeout: *timeout, argv: argv, local: *local, remote: *remote,
		defaultLoad: true, fallbackMode: *fallback, stepWorkspaceGiB: opts.stepWorkspaceGiB}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "max-load" {
			opts.defaultLoad = false
		}
	})
	if opts.label == "" {
		opts.label = admission.StepName(admission.UnscopedStep(argv))
	}
	opts.label = logWord(opts.label)
	return opts, opts.validate()
}

// setStepWorkspace rejects each invalid occurrence, even if a later flag would replace it.
func (o *admitOptions) setStepWorkspace(value string) error {
	size, err := strconv.ParseUint(value, 10, 64)
	if err != nil || size == 0 || size > maxAdmitGiB {
		return fmt.Errorf("must be 1 to %d", maxAdmitGiB)
	}
	o.stepWorkspaceGiB = &size
	return nil
}

// parseLocalBuilderLimit applies the same scan bound to the flag and its environment default.
func parseLocalBuilderLimit(value string) (int, error) {
	limit, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("--max-local-builders (%s) requires a positive integer: %w", admitBuilderLimitEnv, err)
	}
	if err := admission.CheckLocalBuilderLimit(limit); err != nil {
		return 0, fmt.Errorf("--max-local-builders (%s) %q: %w", admitBuilderLimitEnv, value, err)
	}
	return limit, nil
}

// localBuilderDefault supplies the fleet cap unless the operator configured a default.
func localBuilderDefault() string {
	if value, exists := os.LookupEnv(admitBuilderLimitEnv); exists {
		return value
	}
	return "3"
}

// admitPolicy constructs an admission policy from GiB thresholds and load average, refusing values exceeding maxAdmitGiB or negative loads.
func admitPolicy(minAvail, minSwap, minRoom uint64, maxLoad float64) (admission.Policy, error) {
	if max(minAvail, minSwap, minRoom) > maxAdmitGiB || maxLoad < 0 || math.IsNaN(maxLoad) || math.IsInf(maxLoad, 0) {
		return admission.Policy{}, fmt.Errorf("--min-available-gib, --min-swap-free-gib and --min-workspace-free-gib "+
			"must be at most %d, --max-load finite and at least 0", maxAdmitGiB)
	}
	return admission.Policy{MinAvailableBytes: minAvail << 30, MinSwapFreeBytes: minSwap << 30, MaxLoad1: maxLoad,
		MinWorkspaceFreeBytes: minRoom << 30}, nil
}

// validate checks that durations are positive, timeout does not exceed MaxRemoteStepTimeout, and resource limits are valid.
func (o admitOptions) validate() error {
	if o.wait <= 0 || o.poll <= 0 || o.timeout <= 0 {
		return errors.New("--wait, --poll and --timeout must be positive")
	}
	if o.timeout > admission.MaxRemoteStepTimeout {
		return errors.New("--timeout exceeds the supported duration")
	}
	return o.limits.Check()
}
