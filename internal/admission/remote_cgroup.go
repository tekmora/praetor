// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"bytes"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/sentinel"
)

const cgroupSectionEnd = "__PRAETOR_CGROUP_END__\n"

// LimitsMemoryMaxBytes is the step MemoryMax in cgroup byte counts (systemd K/M/G/T, base 1024).
func LimitsMemoryMaxBytes(l Limits) (uint64, error) {
	if err := l.Check(); err != nil {
		return 0, err
	}
	scale, ok := memoryUnitScale(l.MemoryMax[len(l.MemoryMax)-1])
	if !ok {
		return 0, fmt.Errorf("memory limit %q", l.MemoryMax)
	}
	n, err := strconv.ParseUint(l.MemoryMax[:len(l.MemoryMax)-1], 10, 64)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("memory limit %q", l.MemoryMax)
	}
	return n * scale, nil
}

// memoryUnitScale returns the byte multiplier corresponding to a single-letter memory unit suffix.
func memoryUnitScale(unit byte) (uint64, bool) {
	switch unit {
	case 'K', 'k':
		return 1 << 10, true
	case 'M', 'm':
		return 1 << 20, true
	case 'G', 'g':
		return 1 << 30, true
	case 'T', 't':
		return 1 << 40, true
	default:
		return 0, false
	}
}

// parseCgroupBytes reads a cgroup memory counter line (a decimal byte count or "max").
func parseCgroupBytes(raw []byte) (uint64, bool, error) {
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return 0, false, errorsMissing("empty cgroup value")
	}
	if text == "max" {
		return 0, true, nil
	}
	value, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0, false, fmt.Errorf("cgroup counter %q", text)
	}
	return value, false, nil
}

// errorsMissing constructs an error indicating a missing or unreadable cgroup metric.
func errorsMissing(msg string) error { return fmt.Errorf("%s", msg) }

// parseCPUMaxCores turns cgroup cpu.max "quota period" into a core count, or reports unlimited.
func parseCPUMaxCores(raw []byte) (int, bool, error) {
	text := strings.TrimSpace(string(raw))
	if text == "__MISSING__" {
		return 0, false, errorsMissing("pod cpu.max unreadable")
	}
	if text == "" || text == "max" {
		return 0, true, nil
	}
	fields := strings.Fields(text)
	if len(fields) != 2 {
		return 0, false, fmt.Errorf("cpu.max %q", text)
	}
	period, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || period <= 0 {
		return 0, false, fmt.Errorf("cpu.max period %q", fields[1])
	}
	if fields[0] == "max" {
		return 0, true, nil
	}
	quota, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || quota <= 0 {
		return 0, false, fmt.Errorf("cpu.max quota %q", fields[0])
	}
	return max(1, int(quota/period)), false, nil
}

// measuredExecutorCores is the lesser of the list cores and the pod cpu.max when both exist.
func measuredExecutorCores(name string, listCores *int, cpuMax []byte) (int, string, error) {
	cgroupCores, cgroupMax, err := parseCPUMaxCores(cpuMax)
	if err != nil {
		return 0, "", fmt.Errorf("executor %s: %w", name, err)
	}
	switch {
	case listCores != nil && *listCores >= 1 && !cgroupMax:
		return min(*listCores, cgroupCores), "list and pod cpu.max", nil
	case listCores != nil && *listCores >= 1 && cgroupMax:
		return *listCores, "list cores", nil
	case listCores == nil && !cgroupMax:
		return cgroupCores, "pod cpu.max", nil
	default:
		return 0, "", fmt.Errorf("executor %s: no core count (list cores missing, cpu.max unlimited)", name)
	}
}

// remoteExecutorHeadroom is min(MemAvailable, memory.max − use); a bad cgroup read fails closed. The use is what
// memoryInUse makes of memory.current and memory.stat.
func remoteExecutorHeadroom(name string, stats sentinel.HostStats, memoryMax, memoryCurrent, memoryStat []byte) (uint64, error) {
	maxBytes, maxUnlimited, err := parseCgroupBytes(memoryMax)
	if err != nil {
		return 0, fmt.Errorf("executor %s: pod memory.max: %w", name, err)
	}
	current, currentUnlimited, err := parseCgroupBytes(memoryCurrent)
	if err != nil || currentUnlimited {
		return 0, fmt.Errorf("executor %s: pod memory.current: invalid cgroup counter", name)
	}
	use := memoryInUse(current, memoryStat)
	cgroupFree := uint64(0)
	if maxUnlimited {
		cgroupFree = math.MaxUint64
	} else if maxBytes >= use {
		cgroupFree = maxBytes - use
	}
	return min(stats.RAMFreeBytes, cgroupFree), nil
}

// memoryInUse is memory.current without inactive_file: file cache the kernel gives back before it kills anything, so a
// pod full of finished build caches is free. The two come from two files, memory.current first, and cache that grows
// between the reads would make memory in use look free. So the same difference is taken inside one read of memory.stat as
// well, and the larger one counts. That sum leaves out a part of memory.current, such as swap cache no process maps, or
// hugetlb pages where the cgroup mount counts them; the first difference has it. So growing cache can still show too much
// room, by no more than the smaller of its growth and that part. A memory.stat that lacks a counter leaves the whole of
// memory.current in use.
func memoryInUse(current uint64, memoryStat []byte) uint64 {
	counters := map[string]uint64{}
	for line := range strings.Lines(string(memoryStat)) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		if !slices.Contains(memoryUseCounters, name) {
			continue
		}
		amount, err := strconv.ParseUint(value, 10, 64)
		if err != nil || amount > math.MaxInt64/8 { // no sum of the counters overflows
			return current
		}
		counters[name] = amount
	}
	if len(counters) != len(memoryUseCounters) {
		return current
	}
	inactive := counters["inactive_file"]
	counted := counters["anon"] + counters["file"] + counters["kernel"] + counters["sock"]
	return max(current-min(current, inactive), counted-min(counted, inactive))
}

// memoryUseCounters are the counters of memory.stat that memoryInUse reads. kernel came with Linux 5.18; it holds the
// compressed swap (zswap) too.
var memoryUseCounters = []string{"anon", "file", "kernel", "sock", "inactive_file"}

// lackingPrograms names, on one line, what the executor does not have of the programs that start a step and that keep the
// reading of its work folder to one at a time.
const lackingPrograms = `lacking=; for name in setsid flock; do command -v "$name" >/dev/null 2>&1 || lacking="$lacking $name (util-linux)"; done; ` +
	`env --default-signal=INT,QUIT true 2>/dev/null || lacking="$lacking env --default-signal (GNU coreutils 8.31)"; echo "${lacking# }"; `

// remoteProbeCommand constructs the shell command for reading load, memory, cgroup and work folder metrics of an
// executor, and the programs it lacks; the floor says how much of the work folder is read.
func remoteProbeCommand(e Executor, floor uint64) string {
	return "timeout --kill-after=1s 8s sh -c '" +
		`cgroup=${PRAETOR_ADMIT_CGROUP_DIR:-/sys/fs/cgroup}; ` +
		`for f in /proc/loadavg /proc/meminfo "$cgroup/memory.max" "$cgroup/memory.current" "$cgroup/cpu.max" "$cgroup/cpu.pressure" "$cgroup/memory.stat"; do` +
		` cat "$f" 2>/dev/null || echo __MISSING__; echo ` + cgroupSectionEnd +
		` done; ` + lackingPrograms + `echo ` + cgroupSectionEnd + workspaceProbeScript + `' praetor-probe ` + probeWords(e, floor)
}

// parseRemoteProbeSections splits probe output into sections for load, memory, cgroup and work folder metrics.
func parseRemoteProbeSections(out []byte) ([][]byte, error) {
	chunks := bytes.Split(out, []byte(cgroupSectionEnd))
	if len(chunks) < 12 {
		return nil, errorsMissing("remote probe output too short")
	}
	return chunks[:11], nil
}

// parseCPUPressureSome reads the "some avg10=" share (percent of wall time some task of the pod waited for CPU) from
// a cgroup cpu.pressure file; a missing or malformed file fails closed (the pod's contention is then unknown).
func parseCPUPressureSome(raw []byte) (float64, error) {
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "some" || !strings.HasPrefix(fields[1], "avg10=") {
			continue
		}
		value, err := strconv.ParseFloat(strings.TrimPrefix(fields[1], "avg10="), 64)
		if err != nil || value < 0 || value > 100 || math.IsNaN(value) {
			return 0, fmt.Errorf("cpu.pressure some avg10 %q", fields[1])
		}
		return value, nil
	}
	return 0, errorsMissing("pod cpu.pressure unreadable")
}

// podCPUGate holds a remote executor whose pod CPU stall exceeds the load bound's oversubscription allowance: the
// waiting cores (stall share times the pod's cores) may not pass (maxLoadPerCore - 1) times its cores. The node's
// /proc/loadavg, which counts every pod on the node, does not gate a remote executor (order
// engine-admit-remote-load-from-pod-20261130); the local host gate is unchanged.
func podCPUGate(stallPercent float64, cores int, maxLoadPerCore float64) (bool, string) {
	waiting := stallPercent / 100 * float64(cores)
	allowed := max(0, maxLoadPerCore-1) * float64(cores)
	text := fmt.Sprintf("pod cpu pressure %.1f%% (%.1f of %.1f waiting cores allowed)", stallPercent, waiting, allowed)
	return waiting <= allowed+podCPUTolerance, text
}

// podCPUTolerance absorbs binary rounding between the two sides of the inclusive allowance: with --max-load 14.4 on 12
// cores a 20 % stall computes 2.4000000000000004 waiting against 2.3999999999999995 allowed.
const podCPUTolerance = 1e-9

// StepParallelismJobs is cores divided by concurrent admitted steps, at least 1.
func StepParallelismJobs(cores, concurrent int) int {
	if cores < 1 {
		cores = 1
	}
	if concurrent < 1 {
		concurrent = 1
	}
	jobs := cores / concurrent
	if jobs < 1 {
		jobs = 1
	}
	return jobs
}
