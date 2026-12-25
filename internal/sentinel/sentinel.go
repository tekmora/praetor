package sentinel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
)

// Invariant configuration constants for host resource protection.
const (
	MinReservedRAMBytes  uint64  = 4 * 1024 * 1024 * 1024  // 4 GB
	RAMReserveRatio      float64 = 0.20                    // 20% of total RAM
	MinReservedDiskBytes uint64  = 10 * 1024 * 1024 * 1024 // 10 GB
	DiskReserveRatio     float64 = 0.15                    // 15% of total disk
	RAMPressureThreshold float64 = 0.85                    // 85% RAM utilization
	MaxScanLines         int     = 1000                    // Upper bound for bounded loops
)

// Package-level configurable paths and hooks for testability and cross-platform execution.
var (
	defaultMeminfoPath = "/proc/meminfo"
	loadavgPath        = "/proc/loadavg"
	procStatPath       = "/proc/stat"
)

// HostStats holds measured system metrics for memory, disk, and CPU load.
type HostStats struct {
	RAMTotalBytes  uint64  `json:"ram_total_bytes"`
	RAMFreeBytes   uint64  `json:"ram_free_bytes"`
	DiskTotalBytes uint64  `json:"disk_total_bytes"`
	DiskFreeBytes  uint64  `json:"disk_free_bytes"`
	CPULoad1Min    float64 `json:"cpu_load_1min"`
	CPULoad5Min    float64 `json:"cpu_load_5min"`
	CPULoad15Min   float64 `json:"cpu_load_15min"`
	// CPULoadMeasured is false where the platform has no load average this package can read. The
	// three loads are then zero, which an idle Linux host can also report, so zero alone cannot
	// say whether anything was measured.
	CPULoadMeasured bool `json:"cpu_load_measured"`
	// RunningThreads is the mean number of threads that ran or waited for a CPU over 75 ms, without the one
	// that reads it and without the share of niced ones. The load average also counts threads blocked on a
	// disk and follows a change slowly.
	// RunningMeasured is false where nothing read it (RunningThreads, Linux).
	RunningThreads  float64 `json:"running_threads"`
	RunningMeasured bool    `json:"running_measured"`
	// SwapTotalBytes and SwapFreeBytes are meminfo's SwapTotal and SwapFree; SwapMeasured is false
	// where the platform has no such source (macOS, Windows), as CPULoadMeasured is for the load.
	SwapTotalBytes uint64 `json:"swap_total_bytes"`
	SwapFreeBytes  uint64 `json:"swap_free_bytes"`
	SwapMeasured   bool   `json:"swap_measured"`
}

// HostReport summarizes health evaluations, invariant checks, and throttling directives.
type HostReport struct {
	Healthy                   bool      `json:"healthy"`
	Stats                     HostStats `json:"stats"`
	RAMPressure               bool      `json:"ram_pressure"`
	RAMUtilizationPercent     float64   `json:"ram_utilization_percent"`
	DiskUtilizationPercent    float64   `json:"disk_utilization_percent"`
	ViolatedInvariants        []string  `json:"violated_invariants"`
	ThrottlingRecommendations []string  `json:"throttling_recommendations"`
}

// CheckHostHealth inspects host memory, disk capacity, and CPU load, evaluating health invariants.
func CheckHostHealth(path string) (*HostReport, error) {
	if path == "" {
		path = "."
	}

	stats, err := ReadHostStats(path)
	if err != nil {
		return nil, fmt.Errorf("sentinel: failed to read host stats: %w", err)
	}

	report := EvaluateHostStats(stats)
	return report, nil
}

// ReadHostStats gathers current hardware metrics across memory, disk, and CPU subsystems.
func ReadHostStats(path string) (HostStats, error) {
	var stats HostStats

	ramTotal, ramFree, err := readHostMemory()
	if err != nil {
		return stats, fmt.Errorf("read memory stats: %w", err)
	}
	stats.RAMTotalBytes = ramTotal
	stats.RAMFreeBytes = ramFree

	diskTotal, diskFree, err := readHostDisk(path)
	if err != nil {
		return stats, fmt.Errorf("read disk stats: %w", err)
	}
	stats.DiskTotalBytes = diskTotal
	stats.DiskFreeBytes = diskFree

	l1, l5, l15, measured, err := readHostCPULoad()
	if err != nil {
		return stats, fmt.Errorf("read cpu load stats: %w", err)
	}
	stats.CPULoadMeasured = measured
	stats.CPULoad1Min = l1
	stats.CPULoad5Min = l5
	stats.CPULoad15Min = l15

	swapTotal, swapFree, swapMeasured, err := readHostSwap()
	if err != nil {
		return stats, fmt.Errorf("read swap stats: %w", err)
	}
	stats.SwapTotalBytes, stats.SwapFreeBytes, stats.SwapMeasured = swapTotal, swapFree, swapMeasured

	return stats, nil
}

// CalculateRAMReservation computes required free RAM: max(4 GB, 0.20 * RAM_total).
func CalculateRAMReservation(total uint64) uint64 {
	ratioBytes := uint64(float64(total) * RAMReserveRatio)
	if ratioBytes > MinReservedRAMBytes {
		return ratioBytes
	}
	return MinReservedRAMBytes
}

// CalculateDiskReservation computes required free disk: max(10 GB, 0.15 * Disk_total).
func CalculateDiskReservation(total uint64) uint64 {
	ratioBytes := uint64(float64(total) * DiskReserveRatio)
	if ratioBytes > MinReservedDiskBytes {
		return ratioBytes
	}
	return MinReservedDiskBytes
}

// EvaluateHostStats verifies host reservation invariants and checks memory pressure.
func EvaluateHostStats(stats HostStats) *HostReport {
	report := &HostReport{
		Healthy:                   true,
		Stats:                     stats,
		ViolatedInvariants:        make([]string, 0),
		ThrottlingRecommendations: make([]string, 0),
	}

	checkRAMInvariants(stats, report)
	checkDiskInvariants(stats, report)

	if len(report.ViolatedInvariants) > 0 || report.RAMPressure {
		report.Healthy = false
	}
	return report
}

// checkRAMInvariants verifies RAM reservation and detects memory pressure above 85%.
func checkRAMInvariants(stats HostStats, report *HostReport) {
	// An unmeasured host yields no RAM verdict. Deciding pressure from zero bytes would read as
	// a machine under no load at all, which is the opposite of the truth and worse than silence.
	if stats.RAMTotalBytes == 0 {
		report.ViolatedInvariants = append(report.ViolatedInvariants,
			"RAM unavailable: no readable source on this platform; memory checks skipped")
		return
	}

	requiredRAM := CalculateRAMReservation(stats.RAMTotalBytes)
	if stats.RAMFreeBytes < requiredRAM {
		msg := fmt.Sprintf("RAM reservation invariant violated: free %d bytes < required %d bytes",
			stats.RAMFreeBytes, requiredRAM)
		report.ViolatedInvariants = append(report.ViolatedInvariants, msg)
	}

	var ramUsed uint64
	if stats.RAMTotalBytes >= stats.RAMFreeBytes {
		ramUsed = stats.RAMTotalBytes - stats.RAMFreeBytes
	}
	utilRatio := float64(ramUsed) / float64(stats.RAMTotalBytes)
	report.RAMUtilizationPercent = utilRatio * 100.0

	if utilRatio > RAMPressureThreshold {
		report.RAMPressure = true
		rec := "Memory pressure exceeds 85%: throttle background tasks and defer model loads to protect IDE and browser processes"
		report.ThrottlingRecommendations = append(report.ThrottlingRecommendations, rec)
	}
}

// checkDiskInvariants verifies disk reservation invariant.
func checkDiskInvariants(stats HostStats, report *HostReport) {
	if stats.DiskTotalBytes == 0 {
		report.ViolatedInvariants = append(report.ViolatedInvariants, "Disk total cannot be zero")
		return
	}

	requiredDisk := CalculateDiskReservation(stats.DiskTotalBytes)
	if stats.DiskFreeBytes < requiredDisk {
		msg := fmt.Sprintf("Disk reservation invariant violated: free %d bytes < required %d bytes",
			stats.DiskFreeBytes, requiredDisk)
		report.ViolatedInvariants = append(report.ViolatedInvariants, msg)
	}

	var diskUsed uint64
	if stats.DiskTotalBytes >= stats.DiskFreeBytes {
		diskUsed = stats.DiskTotalBytes - stats.DiskFreeBytes
	}
	report.DiskUtilizationPercent = (float64(diskUsed) / float64(stats.DiskTotalBytes)) * 100.0
}

// CanAllocateModel evaluates whether a model requiring vramRequiredGB can safely be loaded
// without violating the host reservation invariant. The reservation is the only guard: it
// keeps at least RAMReserveRatio (20%) of total RAM free after the load, so utilization
// after an admitted load is at most 80% and can never reach RAMPressureThreshold (85%).
// A separate utilization check could not reject anything the reservation admits.
func CanAllocateModel(stats *HostStats, vramRequiredGB float64) bool {
	// Without a consistent memory reading admission is refused rather than decided against
	// unknown headroom (MemoryMeasured).
	if !MemoryMeasured(stats) || vramRequiredGB <= 0 || vramRequiredGB > 100000 {
		return false
	}
	reqBytes := uint64(vramRequiredGB * 1024 * 1024 * 1024)
	if reqBytes > stats.RAMFreeBytes {
		return false
	}
	return stats.RAMFreeBytes-reqBytes >= CalculateRAMReservation(stats.RAMTotalBytes)
}

// MemoryMeasured reports whether stats hold a consistent memory reading: a non-nil report with a
// non-zero total (zero means memory was never measured) and free RAM not above total (more free
// than total is an inconsistent reading). CanAllocateModel, MeetsHeadroom and praetorctl sentinel
// --min-free-mb refuse to decide without one, through this one predicate.
func MemoryMeasured(stats *HostStats) bool {
	return stats != nil && stats.RAMTotalBytes != 0 && stats.RAMFreeBytes <= stats.RAMTotalBytes
}

// MaxHeadroomMB bounds a free-RAM headroom request in MiB: 1 PiB, above any host, and low enough
// that the byte conversion in MeetsHeadroom cannot overflow.
const MaxHeadroomMB uint64 = 1 << 30

// MeetsHeadroom reports whether measured free RAM is at least headroomMB MiB. Like
// CanAllocateModel it refuses rather than decides: an unmeasured host (zero total), an
// inconsistent reading (free above total) and a request outside 1..MaxHeadroomMB all return false.
func MeetsHeadroom(stats *HostStats, headroomMB uint64) bool {
	if !MemoryMeasured(stats) || headroomMB == 0 || headroomMB > MaxHeadroomMB {
		return false
	}
	return stats.RAMFreeBytes >= headroomMB*1024*1024
}

// meminfoPath is a variable so the absent-source path can be exercised on a host that does have
// /proc/meminfo. Without this the regression is only reachable on macOS or Windows, which is
// precisely where nobody runs the tests -- and a test that cannot run where the bug was introduced
// does not defend against it.
var meminfoPath = defaultMeminfoPath

// readMeminfoMemory reports host memory from meminfoPath, and whether it could be read at all.
// It is the source readHostMemory uses on every platform except Windows, which has no
// /proc/meminfo and is read through its own API instead.
//
// It previously returned a hardcoded 16 GB total and 8 GB free wherever /proc/meminfo was absent --
// every macOS and Windows host -- with a nil error, so no caller could tell the numbers were
// invented. The "free" figure was worse than a constant: it was derived from runtime.MemStats,
// which measures this Go process's heap rather than the machine. RAM pressure, the reserve ratio
// and model admission were all decided from that.
//
// There is no estimate now. Where the platform exposes no source this repository can read, the
// figures are zero -- a total no real machine reports -- and every decision that would have used
// them is skipped and reported as unavailable.
func readMeminfoMemory() (total uint64, free uint64, resultErr error) {
	f, err := os.Open(meminfoPath)
	if err != nil {
		// Unreadable, not zero-sized. Callers distinguish the two by the total being zero,
		// which no real machine reports.
		return 0, 0, nil
	}
	defer func() { resultErr = errors.Join(resultErr, f.Close()) }()

	return parseMeminfo(f)
}

// readMeminfoSwap reads SwapTotal and SwapFree from /proc/meminfo; measured is false where the
// file cannot be opened, as readMeminfoMemory reports an absent source.
func readMeminfoSwap() (total, free uint64, measured bool, resultErr error) {
	f, err := os.Open(meminfoPath)
	if err != nil {
		return 0, 0, false, nil
	}
	defer func() { resultErr = errors.Join(resultErr, f.Close()) }()
	return parseSwap(f)
}

// ReadLinuxAdmissionStats reads the Linux measurements required to admit a remote step.
// A missing field is an error. A reported zero is a measurement, including on a host without swap.
func ReadLinuxAdmissionStats(loadavg, meminfo io.Reader) (HostStats, error) {
	stats, err := admissionMemory(meminfo)
	if err != nil {
		return HostStats{}, err
	}
	l1, l5, l15, err := parseLoadavg(loadavg)
	if err != nil {
		return HostStats{}, err
	}
	if !validLoadAverage(l1) || !validLoadAverage(l5) || !validLoadAverage(l15) {
		return HostStats{}, errors.New("invalid loadavg measurement")
	}
	stats.CPULoad1Min, stats.CPULoad5Min, stats.CPULoad15Min, stats.CPULoadMeasured = l1, l5, l15, true
	return stats, nil
}

// validLoadAverage reports whether load is non-negative and finite.
func validLoadAverage(load float64) bool {
	return load >= 0 && !math.IsInf(load, 0)
}

// admissionMemory parses required RAM and swap fields from meminfo for admission decisions.
func admissionMemory(meminfo io.Reader) (HostStats, error) {
	values, err := meminfoValues(meminfo)
	if err != nil {
		return HostStats{}, err
	}
	total := values["MemTotal"]
	available, hasAvailable := values["MemAvailable"]
	swap, hasSwap := values["SwapTotal"]
	swapFree, hasSwapFree := values["SwapFree"]
	if total == 0 || !hasAvailable || available > total || !hasSwap || !hasSwapFree || swapFree > swap {
		return HostStats{}, errors.New("invalid or missing MemTotal, MemAvailable, SwapTotal or SwapFree in meminfo")
	}
	return HostStats{RAMTotalBytes: total, RAMFreeBytes: available, SwapTotalBytes: swap, SwapFreeBytes: swapFree, SwapMeasured: true}, nil
}

// parseSwap parses SwapTotal and SwapFree from meminfo. A meminfo without SwapTotal is no swap
// reading; a host without swap reports SwapTotal 0, which is measured.
func parseSwap(r io.Reader) (total, free uint64, measured bool, err error) {
	values, err := meminfoValues(r)
	if err != nil {
		return 0, 0, false, err
	}
	total, measured = values["SwapTotal"]
	return total, values["SwapFree"], measured, nil
}

// meminfoValues returns the meminfo fields memoryField reads, in bytes.
func meminfoValues(r io.Reader) (map[string]uint64, error) {
	scanner := bufio.NewScanner(r)
	values := make(map[string]uint64)
	for i := 0; i < MaxScanLines && scanner.Scan(); i++ {
		key, value, ok := memoryField(scanner.Text())
		if ok {
			values[key] = value
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scanner error in meminfo: %w", err)
	}
	return values, nil
}

// parseMeminfo parses MemTotal, MemAvailable, MemFree, Buffers, and Cached fields from meminfo.
func parseMeminfo(r io.Reader) (uint64, uint64, error) {
	values, err := meminfoValues(r)
	if err != nil {
		return 0, 0, err
	}
	total, found := values["MemTotal"]
	if !found {
		return 0, 0, fmt.Errorf("meminfo missing MemTotal field")
	}
	free := values["MemAvailable"]
	if free == 0 {
		free = values["MemFree"] + values["Buffers"] + values["Cached"]
	}
	return total, free, nil
}

// memoryField parses a single kB meminfo key-value line, returning its name and byte value.
func memoryField(line string) (string, uint64, bool) {
	parts := strings.Fields(line)
	if len(parts) != 3 || parts[2] != "kB" {
		return "", 0, false
	}
	key := strings.TrimSuffix(parts[0], ":")
	switch key {
	case "MemTotal", "MemFree", "MemAvailable", "Buffers", "Cached", "SwapTotal", "SwapFree":
	default:
		return "", 0, false
	}
	value, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil || value > ^uint64(0)/1024 {
		return "", 0, false
	}
	return key, value * 1024, true
}

// readHostCPULoad inspects /proc/loadavg. Where it cannot be opened -- macOS and Windows have no
// procfs -- the loads are zero and measured is false, so a caller can say the load is unknown
// instead of presenting zero as an idle machine.
func readHostCPULoad() (load1, load5, load15 float64, measured bool, resultErr error) {
	f, err := os.Open(loadavgPath)
	if err != nil {
		return 0, 0, 0, false, nil
	}
	defer func() { resultErr = errors.Join(resultErr, f.Close()) }()

	load1, load5, load15, resultErr = parseLoadavg(f)
	return load1, load5, load15, resultErr == nil, resultErr
}

// On a host at a load of 45, 25 such means had a standard deviation of 7.5, single readings one of 17.
const (
	runningSamples = 16
	runningPause   = 5 * time.Millisecond
)

// RunningThreads reads the mean of HostStats.RunningThreads; measured is false on a platform without it
// and on a line it does not know. When ctx ends, the mean is that of the readings made until then.
//
// Threads with a nice value above 0 give way to others, so they hold nobody. The kernel does not count them
// apart, but it books their time in user mode apart, and the mean is reduced by the share of that time. The
// time in the kernel is booked for all threads together and counts as that of the others. On busy CPUs niced
// threads get less time than their number, so some of them still count.
func RunningThreads(ctx context.Context) (mean float64, measured bool) {
	sum, readings := 0, 0
	before, known := readCPUTimes()
	for i := range runningSamples {
		if i > 0 && !pause(ctx, runningPause) {
			break
		}
		running, ok := readRunning()
		if !ok {
			return 0, false
		}
		sum += max(running-1, 0) // the thread that reads the line runs as well
		readings++
	}
	mean = float64(sum) / float64(readings)
	if after, still := readCPUTimes(); known && still {
		mean *= after.othersSince(before)
	}
	return mean, true
}

// readRunning reads the number of threads that run or wait for a CPU, the reading one among them.
func readRunning() (int, bool) {
	line, err := os.ReadFile(loadavgPath)
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(line))
	if len(fields) < 4 {
		return 0, false
	}
	text, _, split := strings.Cut(fields[3], "/")
	running, err := strconv.Atoi(text)
	return running, split && err == nil && running >= 0
}

// cpuTimes holds the time all CPUs spent on threads, in clock ticks: niced ones in user mode, and all else.
type cpuTimes struct{ others, niced uint64 }

// othersSince returns the share, 0 to 1, that threads without a nice value had since before.
func (c cpuTimes) othersSince(before cpuTimes) float64 {
	if c.others < before.others || c.niced < before.niced {
		return 1
	}
	others, niced := c.others-before.others, c.niced-before.niced
	if others+niced == 0 {
		return 1
	}
	return float64(others) / float64(others+niced)
}

// readCPUTimes reads the first line of /proc/stat: "cpu", the time in user mode without niced threads, that of
// niced ones, the time in the kernel.
func readCPUTimes() (cpuTimes, bool) {
	data, err := os.ReadFile(procStatPath)
	if err != nil {
		return cpuTimes{}, false
	}
	line, _, _ := strings.Cut(string(data), "\n")
	fields := strings.Fields(line)
	if len(fields) < 4 || fields[0] != "cpu" {
		return cpuTimes{}, false
	}
	var ticks [3]uint64
	for i := range ticks {
		if ticks[i], err = strconv.ParseUint(fields[i+1], 10, 64); err != nil {
			return cpuTimes{}, false
		}
	}
	return cpuTimes{others: ticks[0] + ticks[2], niced: ticks[1]}, true
}

// pause waits for d and reports whether ctx still stands.
func pause(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// parseLoadavg extracts 1, 5, and 15-minute load averages from reader.
func parseLoadavg(r io.Reader) (float64, float64, float64, error) {
	scanner := bufio.NewScanner(r)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return 0, 0, 0, fmt.Errorf("loadavg scan error: %w", err)
		}
		return 0, 0, 0, fmt.Errorf("loadavg is empty")
	}
	fields := strings.Fields(scanner.Text())
	if len(fields) < 3 {
		return 0, 0, 0, fmt.Errorf("invalid loadavg format")
	}

	l1, err1 := strconv.ParseFloat(fields[0], 64)
	l5, err2 := strconv.ParseFloat(fields[1], 64)
	l15, err3 := strconv.ParseFloat(fields[2], 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, 0, fmt.Errorf("failed to parse loadavg floats")
	}
	return l1, l5, l15, nil
}
