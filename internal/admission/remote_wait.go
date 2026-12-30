// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/sentinel"
	"github.com/cordanaLLM/praetor/internal/util"
)

// executorProbeTimeout bounds one probe: the SSH connection and then its readings, among them a wait of up to six seconds
// for a new reading of the work folder.
const executorProbeTimeout = 10 * time.Second

// ErrNoExecutor identifies a transient refusal after the executor readings were exhausted.
var ErrNoExecutor = errors.New("no remote executor admitted")

// ErrExecutorUnfit identifies an executor that lacks a program every step starts with. Waiting does not change that.
var ErrExecutorUnfit = errors.New("the executor lacks a program every step needs")

// RemoteWaiter applies the admission policy to the live readings of a configured executor list.
type RemoteWaiter struct {
	Executors     []Executor
	Policy        Policy
	DefaultLoad   bool // use the default load limit per executor core when --max-load was omitted
	MaxWait, Poll time.Duration
	Log           io.Writer
}

type executorReading struct {
	stats      sentinel.HostStats
	cores      int
	coreSource string
	cpuStall   float64 // pod cpu.pressure some avg10, percent
	disk       workspaceReading
	leaseErr   error // the steps that run there could not be counted
	err        error
}

// Wait returns the admitted executor with the largest memory headroom, then the lowest
// load per core. A final tie follows the inventory order.
func (w RemoteWaiter) Wait(ctx context.Context, label string) (Executor, RemoteAdmitInfo, Verdict, error) {
	if err := w.validate(); err != nil {
		return Executor{}, RemoteAdmitInfo{}, Verdict{}, fmt.Errorf("admission %s: %w", label, err)
	}
	waitCtx, cancel := context.WithTimeout(ctx, w.MaxWait)
	defer cancel()
	var last string
	for range maxPolls {
		readings := probeExecutors(waitCtx, w.Executors, w.Policy.MinWorkspaceFreeBytes)
		if err := w.countRunningSteps(waitCtx, readings); err != nil {
			return Executor{}, RemoteAdmitInfo{}, Verdict{}, fmt.Errorf("admission %s: %w", label, err)
		}
		selected, info, verdict, skipped := w.choose(readings)
		last = strings.Join(skipped, "; ")
		if err := ctx.Err(); err != nil {
			return Executor{}, RemoteAdmitInfo{}, Verdict{}, waitEnded(ctx, err, label, last)
		}
		if unfit(readings) {
			return Executor{}, RemoteAdmitInfo{}, Verdict{}, fmt.Errorf("admission %s: REFUSED: %w: %s; run it with --local or install what is named",
				label, ErrExecutorUnfit, last)
		}
		if verdict.Admit {
			return selected, info, verdict, logExecutorWait(w.Log, label, last)
		}
		if err := logExecutorWait(w.Log, label, last); err != nil {
			return Executor{}, RemoteAdmitInfo{}, Verdict{}, err
		}
		if !waitForNextReading(waitCtx, w.Poll) {
			break
		}
	}
	return Executor{}, RemoteAdmitInfo{}, Verdict{}, noExecutorError(ctx, label, last)
}

// waitEnded turns the end of the caller's context into the refusal of the wait. A wait budget that ran out is the same
// refusal as this waiter's own MaxWait, with the reasons; anything else is its own error.
func waitEnded(ctx context.Context, err error, label, last string) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return noExecutorError(ctx, label, last)
	}
	return fmt.Errorf("admission %s: %w", label, err)
}

// unfit reports that no executor of readings can run a step, however long admission waits.
func unfit(readings []executorReading) bool {
	return !slices.ContainsFunc(readings, func(reading executorReading) bool { return !errors.Is(reading.err, ErrExecutorUnfit) })
}

// noExecutorError refuses with ErrNoExecutor and the skip reasons, keeping the caller's context error as a second cause
// when the caller's budget ran out.
func noExecutorError(ctx context.Context, label, last string) error {
	err := ctx.Err()
	if deadline, ok := ctx.Deadline(); err == nil && ok && !time.Now().Before(deadline) {
		err = context.DeadlineExceeded // passed before the context's timer marked it done
	}
	if err != nil {
		return fmt.Errorf("admission %s: %w: %s: %w", label, ErrNoExecutor, last, err)
	}
	return fmt.Errorf("admission %s: %w: %s", label, ErrNoExecutor, last)
}

// RemoteAdmitInfo names how many cores and jobs the admitted step will use on the executor.
type RemoteAdmitInfo struct {
	Cores      int
	CoreSource string
	Concurrent int
	Jobs       int
}

// validate checks that the RemoteWaiter has valid executors, positive intervals, and a log writer, and refuses at once a
// wait that no reading can end (neverFits).
func (w RemoteWaiter) validate() error {
	if len(w.Executors) == 0 || len(w.Executors) > maxExecutors || w.Poll <= 0 || w.MaxWait <= 0 || w.Log == nil {
		return errors.New("invalid remote admission waiter")
	}
	return w.neverFits()
}

// waitForNextReading sleeps for the polling interval or until context cancellation, reporting whether time remains.
func waitForNextReading(ctx context.Context, poll time.Duration) bool {
	deadline, _ := ctx.Deadline()
	remaining := time.Until(deadline)
	return remaining > 0 && SleepContext(ctx, min(poll, remaining)) == nil && time.Until(deadline) > 0
}

// logExecutorWait writes formatted admission retry reasons to the provided log writer.
func logExecutorWait(log io.Writer, label, reasons string) error {
	if reasons == "" {
		return nil
	}
	_, err := fmt.Fprintf(log, "%s admission %s: %s\n", time.Now().Format("15:04:05"), label, reasons)
	return err
}

// choose selects the eligible executor offering the most memory headroom, breaking ties with load per core.
func (w RemoteWaiter) choose(readings []executorReading) (Executor, RemoteAdmitInfo, Verdict, []string) {
	var selected Executor
	var best Verdict
	var bestInfo RemoteAdmitInfo
	var bestMemory uint64
	var bestLoad float64
	var skipped []string
	for i := 0; i < len(readings) && i < maxExecutors; i++ {
		e, reading := w.Executors[i], readings[i]
		if why := unjudged(reading); why != "" {
			skipped = append(skipped, fmt.Sprintf("%s skipped: %s", e.Name, why))
			continue
		}
		verdict, load := w.judgeRemote(e, reading)
		if !verdict.Admit {
			skipped = append(skipped, fmt.Sprintf("%s held: %s (%s)", e.Name, verdict.Reason, ReadingsText(reading.stats)))
			continue
		}
		memory := reading.stats.RAMFreeBytes - w.Policy.MinAvailableBytes
		if !best.Admit || memory > bestMemory || memory == bestMemory && load < bestLoad {
			selected = e
			best = verdict
			bestInfo = RemoteAdmitInfo{Cores: reading.cores, CoreSource: reading.coreSource, Jobs: StepParallelismJobs(reading.cores, 1), Concurrent: 1}
			bestMemory, bestLoad = memory, load
		}
	}
	return selected, bestInfo, best, skipped
}

// unjudged says why the reading of an executor cannot be judged, "" when it can.
func unjudged(reading executorReading) string {
	switch {
	case reading.err != nil:
		return fmt.Sprintf("probe failed: %q", reading.err.Error())
	case reading.leaseErr != nil:
		return fmt.Sprintf("lease count failed: %q", reading.leaseErr.Error())
	case reading.cores < 1:
		return `"no core count"`
	}
	return ""
}

// judgeRemote applies the memory policy to one executor reading and gates its CPU on the pod cgroup: the node's load
// average is not judged, the pod's cpu.pressure is (podCPUGate), and an executor without swap (SwapTotal 0, as a
// container on a swapless node reports) skips the swap floor (order engine-admit-remote-swap-gate-20261130). The work
// folder is gated too (workspaceGate). The verdict names them. The node load per core stays the tie-breaker among
// admitted executors: a preference, not a gate.
func (w RemoteWaiter) judgeRemote(e Executor, reading executorReading) (Verdict, float64) {
	policy := w.Policy
	perCore := defaultMaxLoadPerCore
	if !w.DefaultLoad && reading.cores > 0 {
		perCore = policy.MaxLoad1 / float64(reading.cores)
	}
	stats := reading.stats
	stats.CPULoadMeasured = false
	var notes []string
	if stats.SwapMeasured && stats.SwapTotalBytes == 0 {
		policy.MinSwapFreeBytes = 0
		notes = append(notes, "swap floor skipped (executor has no swap)")
	}
	verdict := Judge(stats, policy)
	cpuOK, cpuText := podCPUGate(reading.cpuStall, reading.cores, perCore)
	verdict, notes = withGate(verdict, notes, cpuOK, cpuText, cpuText+" over its allowance")
	diskOK, diskText := workspaceGate(e.WorkspaceGiB, reading.disk, policy.MinWorkspaceFreeBytes)
	verdict, notes = withGate(verdict, notes, diskOK, diskText, diskText)
	if len(notes) > 0 {
		verdict.Reason += "; " + strings.Join(notes, "; ")
	}
	return verdict, reading.stats.CPULoad1Min / float64(reading.cores)
}

// withGate adds one executor gate to the verdict: the first gate that fails names the hold, and every other reading
// is a note.
func withGate(verdict Verdict, notes []string, ok bool, note, hold string) (Verdict, []string) {
	if verdict.Admit && !ok {
		return Verdict{Reason: hold}, notes
	}
	return verdict, append(notes, note)
}

// probeExecutors queries all configured remote executors concurrently to obtain system statistics.
func probeExecutors(ctx context.Context, executors []Executor, floor uint64) []executorReading {
	ctx, cancel := context.WithTimeout(ctx, executorProbeTimeout)
	defer cancel()
	results := make([]chan executorReading, len(executors))
	for i := 0; i < len(executors) && i < maxExecutors; i++ {
		result := make(chan executorReading, 1)
		results[i] = result
		go func(e Executor) { result <- probeExecutor(ctx, e, floor) }(executors[i])
	}
	readings := make([]executorReading, len(executors))
	for i := 0; i < len(results) && i < maxExecutors; i++ {
		readings[i] = receiveReading(ctx, results[i])
	}
	return readings
}

// receiveReading retrieves an executor reading from a channel or returns context expiration errors.
func receiveReading(ctx context.Context, result <-chan executorReading) executorReading {
	select {
	case reading := <-result:
		return reading
	case <-ctx.Done():
		select {
		case reading := <-result:
			return reading
		default:
			return executorReading{err: ctx.Err()}
		}
	}
}

// probeExecutor connects to a remote executor via SSH to collect resource statistics, cgroup limits and the state of
// its work folder, as far as the floor needs it.
func probeExecutor(ctx context.Context, e Executor, floor uint64) executorReading {
	const procOutputLimit = 64 << 10
	if err := e.validate(); err != nil {
		return executorReading{err: err}
	}
	args, err := e.sshArgs(ctx, remoteProbeCommand(e, floor))
	if err != nil {
		return executorReading{err: err}
	}
	out, err := util.RunCommandBytes(ctx, "", "ssh", procOutputLimit, args...)
	if err != nil {
		return executorReading{err: util.CommandDiagnostic(err, out.Stderr)}
	}
	sections, err := parseRemoteProbeSections(out.Stdout)
	if err != nil {
		return executorReading{err: err}
	}
	return readingFromSections(e, sections)
}

// readingFromSections turns the probe sections (load, meminfo, memory.max, memory.current, cpu.max, cpu.pressure,
// memory.stat, lacking programs, df, published limit, usage) into one executor reading; a lacking program and an unreadable
// counter of the middle four fail closed by name. An unread work folder figure stays in the reading, where workspaceGate
// holds on it.
func readingFromSections(e Executor, sections [][]byte) executorReading {
	if lacking := strings.TrimSpace(string(sections[7])); lacking != "" {
		return executorReading{err: fmt.Errorf("executor %s: %w: %s", e.Name, ErrExecutorUnfit, lacking)}
	}
	for _, section := range sections[2:6] {
		if bytes.Contains(section, []byte("__MISSING__")) {
			return executorReading{err: fmt.Errorf("executor %s: pod cgroup counters unreadable", e.Name)}
		}
	}
	stall, err := parseCPUPressureSome(sections[5])
	if err != nil {
		return executorReading{err: fmt.Errorf("executor %s: %w", e.Name, err)}
	}
	stats, err := sentinel.ReadLinuxAdmissionStats(bytes.NewReader(sections[0]), bytes.NewReader(sections[1]))
	if err != nil {
		return executorReading{err: err}
	}
	headroom, err := remoteExecutorHeadroom(e.Name, stats, sections[2], sections[3], sections[6])
	if err != nil {
		return executorReading{err: err}
	}
	stats.RAMFreeBytes = headroom
	cores, source, err := measuredExecutorCores(e.Name, e.Cores, sections[4])
	if err != nil {
		return executorReading{err: err}
	}
	return executorReading{stats: stats, cores: cores, coreSource: source, cpuStall: stall,
		disk: readWorkspace(e.WorkspaceRoot, sections[8], sections[9], sections[10])}
}

// sshArgs constructs standard hardened SSH command-line arguments for remote executor execution: the inventory's
// port, and its pinned known_hosts line in place of the user's known_hosts files when one is declared. A pinned
// executor also turns off VerifyHostKeyDNS, so a DNSSEC-validated SSHFP record cannot stand in for the pin when the
// user's ssh_config enables it; an unpinned executor keeps the user's settings.
func (e Executor) sshArgs(ctx context.Context, command string) ([]string, error) {
	pinned, err := e.pinnedKnownHosts(ctx)
	if err != nil {
		return nil, err
	}
	args := []string{"-T", "-oBatchMode=yes", "-oConnectTimeout=2", "-oConnectionAttempts=1",
		"-oStrictHostKeyChecking=yes", "-oClearAllForwardings=yes", "-oForwardAgent=no", "-oControlPath=none",
		"-oServerAliveInterval=5", "-oServerAliveCountMax=2", "-oStdinNull=no", "-oEscapeChar=none",
		"-oPermitLocalCommand=no", "-oForkAfterAuthentication=no"}
	if pinned != "" {
		args = append(args, "-oUserKnownHostsFile="+sshConfigValue(pinned), "-oGlobalKnownHostsFile=/dev/null",
			"-oKnownHostsCommand=none", "-oVerifyHostKeyDNS=no")
	}
	if e.SSHPort > 0 {
		args = append(args, "-p", strconv.Itoa(e.SSHPort))
	}
	return append(args, "-l", e.SSHUser, "--", e.SSHHost, command), nil
}
