// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/sentinel"
)

// remoteReading is a 12-core executor reading with ample memory and disk, the given swap and node load, and pod stall
// percent.
func remoteReading(swapTotal, swapFree uint64, nodeLoad, stall float64) executorReading {
	stats := sentinel.HostStats{RAMTotalBytes: 64 * gib, RAMFreeBytes: 48 * gib, SwapTotalBytes: swapTotal,
		SwapFreeBytes: swapFree, SwapMeasured: true, CPULoad1Min: nodeLoad, CPULoadMeasured: true}
	return executorReading{stats: stats, cores: 12, coreSource: "pod cpu.max", cpuStall: stall, disk: workspaceReading{free: 50 * gib}}
}

// TestJudgeRemote_SwapFloor proves an executor without swap skips the swap floor and says so, an executor with swap
// below the floor is held, and one exactly at the floor is admitted (order engine-admit-remote-swap-gate-20261130).
func TestJudgeRemote_SwapFloor(t *testing.T) {
	w := RemoteWaiter{Policy: DefaultPolicy(), DefaultLoad: true}
	e := Executor{Name: "build-executor-0"}
	verdict, _ := w.judgeRemote(e, remoteReading(0, 0, 1, 0))
	if !verdict.Admit || !strings.Contains(verdict.Reason, "swap floor skipped (executor has no swap)") {
		t.Errorf("no swap (positive): %+v", verdict)
	}
	verdict, _ = w.judgeRemote(e, remoteReading(32*gib, 15*gib-1, 1, 0))
	if verdict.Admit || !strings.Contains(verdict.Reason, "swap free") {
		t.Errorf("swap below the floor (negative): %+v", verdict)
	}
	verdict, _ = w.judgeRemote(e, remoteReading(32*gib, 15*gib, 1, 0))
	if !verdict.Admit || strings.Contains(verdict.Reason, "swap floor skipped") {
		t.Errorf("swap exactly at the floor (boundary): %+v", verdict)
	}
}

// TestJudgeRemote_PodCPU proves the node load average no longer holds a remote executor whose pod is idle, a pod whose
// CPU stall exceeds the allowance is held, and a stall exactly at the allowance (25 percent of 12 cores = 3 waiting
// cores at the default 1.25 load per core) is admitted (order engine-admit-remote-load-from-pod-20261130).
func TestJudgeRemote_PodCPU(t *testing.T) {
	w := RemoteWaiter{Policy: DefaultPolicy(), DefaultLoad: true}
	e := Executor{Name: "build-executor-1"}
	verdict, _ := w.judgeRemote(e, remoteReading(0, 0, 40, 0))
	if !verdict.Admit || !strings.Contains(verdict.Reason, "pod cpu pressure 0.0%") {
		t.Errorf("node load 40, idle pod (positive): %+v", verdict)
	}
	verdict, _ = w.judgeRemote(e, remoteReading(0, 0, 1, 30))
	if verdict.Admit || !strings.Contains(verdict.Reason, "over its allowance") {
		t.Errorf("pod stall 30%% over the allowance (negative): %+v", verdict)
	}
	verdict, _ = w.judgeRemote(e, remoteReading(0, 0, 1, 25))
	if !verdict.Admit || !strings.Contains(verdict.Reason, "3.0 of 3.0 waiting cores allowed") {
		t.Errorf("pod stall exactly at the allowance (boundary): %+v", verdict)
	}
	explicit := RemoteWaiter{Policy: Policy{MinAvailableBytes: gib, MinSwapFreeBytes: gib, MaxLoad1: 12}}
	verdict, _ = explicit.judgeRemote(e, remoteReading(0, 0, 1, 1))
	if verdict.Admit {
		t.Errorf("explicit --max-load equal to the cores allows no waiting core: %+v", verdict)
	}
	fractional := RemoteWaiter{Policy: Policy{MinAvailableBytes: gib, MinSwapFreeBytes: gib, MaxLoad1: 14.4}}
	verdict, _ = fractional.judgeRemote(e, remoteReading(0, 0, 1, 20))
	if !verdict.Admit || !strings.Contains(verdict.Reason, "2.4 of 2.4 waiting cores allowed") {
		t.Errorf("explicit --max-load 14.4 on 12 cores, stall exactly at the allowance (boundary): %+v", verdict)
	}
}

// TestParseCPUPressureSome proves the some avg10 share is read and a missing or malformed file fails closed.
func TestParseCPUPressureSome(t *testing.T) {
	got, err := parseCPUPressureSome([]byte("some avg10=12.50 avg60=3.00 avg300=1.00 total=99\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"))
	if err != nil || got != 12.5 {
		t.Errorf("valid pressure: %v %v", got, err)
	}
	for _, raw := range []string{"", "full avg10=1.00 avg60=0 avg300=0 total=0", "some avg10=abc avg60=0", "some avg10=101.00"} {
		if _, err := parseCPUPressureSome([]byte(raw)); err == nil {
			t.Errorf("pressure %q: want an error", raw)
		}
	}
}

// TestJudgeRemote_FirstGateNamesTheHold proves that where several gates fail the first one names the hold and the later
// ones follow it: memory before CPU before the work folder.
func TestJudgeRemote_FirstGateNamesTheHold(t *testing.T) {
	w := RemoteWaiter{Policy: DefaultPolicy(), DefaultLoad: true}
	e := Executor{Name: "build-executor-0", WorkspaceGiB: 20}
	reading := remoteReading(0, 0, 1, 30)
	reading.disk = workspaceReading{used: 17 * gib, free: 50 * gib}
	verdict, _ := w.judgeRemote(e, reading)
	if verdict.Admit || !strings.HasPrefix(verdict.Reason, "pod cpu pressure 30.0%") || !strings.Contains(verdict.Reason, "; workspace room 3.0 GiB") {
		t.Errorf("cpu and work folder: %+v", verdict)
	}
	reading.stats.RAMFreeBytes = gib
	verdict, _ = w.judgeRemote(e, reading)
	if verdict.Admit || !strings.HasPrefix(verdict.Reason, "available 1.0 GiB") || !strings.Contains(verdict.Reason, "; pod cpu pressure") ||
		!strings.Contains(verdict.Reason, "; workspace room 3.0 GiB") {
		t.Errorf("memory, cpu and work folder: %+v", verdict)
	}
}
