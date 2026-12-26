// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package gating

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/admission"
	"github.com/cordanaLLM/praetor/internal/sentinel"
	"github.com/cordanaLLM/praetor/internal/util"
)

// The race stage inside an admitted step (order engine-inner-race-lease-limit-20261225). A lease counts only for the
// descendants of its holder, so each case holds one in this process and runs the stage's wait in a child test binary.
// The cases use only what the parent commit has, so this file can be planted there.

const (
	raceGuestRootEnv   = "PRAETOR_TEST_RACE_LEASE_ROOT"
	raceGuestMarkerEnv = "PRAETOR_TEST_RACE_LEASE_MARKER"
	raceGuestHostEnv   = "PRAETOR_TEST_RACE_LEASE_HOST"
	raceGuestEndEnv    = "PRAETOR_TEST_RACE_LEASE_ENDS"
	raceHolderRootEnv  = "PRAETOR_TEST_RACE_HOLDER_ROOT"
	leaseMarkerName    = "PRAETOR_ADMIT_LOCAL_LEASE_PID"
)

var errRaceGuestHeld = errors.New("the guest's stage was held")

// raceHost is one host reading; running below zero is an unmeasured thread count.
type raceHost struct {
	load, running                  float64
	totalGiB, freeGiB, swapFreeGiB uint64
}

func (h raceHost) String() string {
	return fmt.Sprintf("%g %g %d %d %d", h.load, h.running, h.totalGiB, h.freeGiB, h.swapFreeGiB)
}

func (h raceHost) stats() sentinel.HostStats {
	return sentinel.HostStats{RAMTotalBytes: h.totalGiB << 30, RAMFreeBytes: h.freeGiB << 30, SwapMeasured: true,
		SwapTotalBytes: 64 << 30, SwapFreeBytes: h.swapFreeGiB << 30, CPULoadMeasured: true, CPULoad1Min: h.load,
		RunningMeasured: h.running >= 0, RunningThreads: max(h.running, 0)}
}

func loadedHost(load float64) raceHost {
	return raceHost{load: load, running: -1, totalGiB: 64, freeGiB: 40, swapFreeGiB: 40}
}

func memoryHost(totalGiB, freeGiB, swapFreeGiB uint64) raceHost {
	return raceHost{running: -1, totalGiB: totalGiB, freeGiB: freeGiB, swapFreeGiB: swapFreeGiB}
}

func outerPolicy(maxLoad float64) admission.Policy {
	return admission.Policy{MinAvailableBytes: 12 << 30, MinSwapFreeBytes: 15 << 30, MaxLoad1: maxLoad}
}

// holdRaceLease admits this process as an outer step under policy, in the lease roots under root.
func holdRaceLease(t *testing.T, root string, policy admission.Policy) {
	t.Helper()
	waiter := admission.Waiter{Policy: policy, MaxWait: 10 * time.Second, Poll: 10 * time.Millisecond,
		Read: func(context.Context) (sentinel.HostStats, error) {
			return sentinel.HostStats{RAMTotalBytes: 64 << 30, RAMFreeBytes: 64 << 30, SwapMeasured: true,
				SwapTotalBytes: 64 << 30, SwapFreeBytes: 64 << 30}, nil
		},
		Sleep: admission.SleepContext, Log: io.Discard}
	_, release, err := waiter.WaitLocal(admission.WithLocalLeaseTempRoot(t.Context(), root), "outer", 3)
	if err != nil {
		t.Fatalf("outer admission: %v", err)
	}
	t.Cleanup(func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	})
}

// TestRaceStageLease_Guest is the stage's wait in a child test binary; without the fixture's variables it does nothing.
func TestRaceStageLease_Guest(t *testing.T) {
	root := os.Getenv(raceGuestRootEnv)
	if root == "" {
		return
	}
	var h raceHost
	if _, err := fmt.Sscan(os.Getenv(raceGuestHostEnv), &h.load, &h.running, &h.totalGiB, &h.freeGiB, &h.swapFreeGiB); err != nil {
		t.Fatal(err)
	}
	t.Setenv(leaseMarkerName, os.Getenv(raceGuestMarkerEnv))
	t.Setenv(GateAdmissionEnv, "")
	cfg, _ := newTestConfig(t, t.TempDir(), false)
	reads := 0
	cfg.hostReader = func(context.Context) (sentinel.HostStats, error) {
		// The first reading chooses the limits, the second one is the wait's.
		if reads++; reads == 2 && os.Getenv(raceGuestEndEnv) != "" {
			dropRaceLeases(t, root)
		}
		return h.stats(), nil
	}
	var log bytes.Buffer
	cfg.admissionLog = &log
	cfg.admissionSleep = func(context.Context, time.Duration) error { return errRaceGuestHeld }
	err := waitRaceAdmission(admission.WithLocalLeaseTempRoot(t.Context(), root), cfg)
	held := errors.Is(err, errRaceGuestHeld)
	if err != nil && !held {
		t.Fatal(err)
	}
	fmt.Printf("\nguest held=%t\n%s", held, log.String())
}

// dropRaceLeases takes the leases under root away, as the end of their holder does.
func dropRaceLeases(t *testing.T, root string) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".lock") {
			return err
		}
		return os.Remove(path)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// raceGuestContext isolates a child from the admission this test run itself may be inside.
func raceGuestContext(t *testing.T, parent context.Context, entries ...string) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, time.Minute)
	t.Cleanup(cancel)
	env := util.FilterEnvironment(os.Environ(), func(name string) bool {
		return name == leaseMarkerName || name == admission.LandingEnv || name == admission.PushLabelEnv
	})
	ctx, err := util.WithCommandEnvironment(ctx, append(env, entries...))
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// runRaceGuest runs the stage's wait in a child that names marker as its lease, and returns whether it was held and
// its admission lines.
func runRaceGuest(t *testing.T, root, marker string, host raceHost, more ...string) (bool, []string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	entries := append([]string{raceGuestRootEnv + "=" + root, raceGuestMarkerEnv + "=" + marker, raceGuestHostEnv + "=" + host.String()}, more...)
	ctx := raceGuestContext(t, t.Context(), entries...)
	out, err := util.RunCommand(ctx, "", self, "-test.run=^TestRaceStageLease_Guest$", "-test.v")
	if err != nil {
		t.Fatalf("guest: %v\n%s", err, out)
	}
	var lines []string
	for line := range strings.Lines(out) {
		if strings.Contains(line, "admission ") {
			lines = append(lines, strings.TrimSpace(line))
		}
	}
	if !strings.Contains(out, "guest held=") {
		t.Fatalf("the guest did not report: %s", out)
	}
	return strings.Contains(out, "guest held=true"), lines
}

// assertRaceWait checks the verdict, that exactly one line says which limits applied, and what a held line names.
func assertRaceWait(t *testing.T, held bool, lines []string, wantHeld bool, limits, reason string) {
	t.Helper()
	var said, waited []string
	for _, line := range lines {
		if strings.Contains(line, "admission race: ") {
			said = append(said, line)
		}
		if strings.Contains(line, "admission wait race: ") {
			waited = append(waited, line)
		}
	}
	if held != wantHeld {
		t.Errorf("held=%t, want %t; lines %q", held, wantHeld, lines)
	}
	if len(said) != 1 || !strings.Contains(said[0], limits) {
		t.Errorf("want one line naming %q, got %q", limits, lines)
	}
	if wantHeld && (len(waited) != 1 || !strings.Contains(waited[0], reason)) {
		t.Errorf("want a held line naming %q, got %q", reason, lines)
	}
}

// TestRaceStageLease_OuterLimitsDecide: inside an admitted step the stage waits by that step's limits, higher or lower
// than the default; of each memory and swap bound the lower of it and the host's cap counts.
func TestRaceStageLease_OuterLimitsDecide(t *testing.T) {
	bound := admission.DefaultPolicy().MaxLoad1
	landing := outerPolicy(bound)
	landing.Landing = true
	small := outerPolicy(bound)
	small.MinAvailableBytes, small.MinSwapFreeBytes = 4<<30, 4<<30
	large := outerPolicy(bound)
	large.MinAvailableBytes, large.MinSwapFreeBytes = 32<<30, 32<<30
	pushHost := loadedHost(10 * bound)
	pushHost.running = 1
	for _, tc := range []struct {
		name   string
		outer  admission.Policy
		host   raceHost
		held   bool
		reason string
	}{
		{"a higher load limit starts at once", outerPolicy(4 * bound), loadedHost(2 * bound), false, ""},
		{"at the outer load limit starts", outerPolicy(2 * bound), loadedHost(2 * bound), false, ""},
		{"no load limit outside, none inside", outerPolicy(0), loadedHost(10 * bound), false, ""},
		{"a lower load limit holds", outerPolicy(bound / 4), loadedHost(bound / 2), true, "load "},
		{"a landing step goes by the running threads", landing, pushHost, false, ""},
		{"a lower memory bound starts", small, memoryHost(64, 6, 6), false, ""},
		{"a lower memory bound still holds below it", small, memoryHost(64, 3, 6), true, "available 3.0 GiB < 4.0 GiB"},
		{"a lower swap bound still holds below it", small, memoryHost(64, 6, 3), true, "swap free 3.0 GiB < 4.0 GiB"},
		{"a small host keeps its cap", outerPolicy(bound), memoryHost(8, 3, 40), false, ""},
		{"a higher outer bound does not lift the host's", large, memoryHost(64, 20, 20), false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			holdRaceLease(t, root, tc.outer)
			held, lines := runRaceGuest(t, root, strconv.Itoa(os.Getpid()), tc.host)
			assertRaceWait(t, held, lines, tc.held, "limits of the admitted step", tc.reason)
		})
	}
}

// TestRaceStageLease_HolderEndsDuringTheWait: the limits of a lease whose holder ended no longer count, so the stage waits
// once more by the default; a holder that stays costs no second wait.
func TestRaceStageLease_HolderEndsDuringTheWait(t *testing.T) {
	bound := admission.DefaultPolicy().MaxLoad1
	for _, tc := range []struct {
		name string
		load float64
		ends []string
		held bool
		want []string
	}{
		{"ended, above the default", 2 * bound, []string{raceGuestEndEnv + "=1"}, true, []string{"limits of the admitted step", "host default limits"}},
		{"ended, below the default", bound / 2, []string{raceGuestEndEnv + "=1"}, false, []string{"limits of the admitted step", "host default limits"}},
		{"stays, above the default", 2 * bound, nil, false, []string{"limits of the admitted step"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			holdRaceLease(t, root, outerPolicy(4*bound))
			held, lines := runRaceGuest(t, root, strconv.Itoa(os.Getpid()), loadedHost(tc.load), tc.ends...)
			if held != tc.held {
				t.Fatalf("held=%t, want %t; lines %q", held, tc.held, lines)
			}
			assertRaceLimits(t, lines, tc.want)
		})
	}
}

// assertRaceLimits: the race stage named the limits of want, each at the start of its own line, in this order and no other.
func assertRaceLimits(t *testing.T, lines, want []string) {
	t.Helper()
	var said []string
	for _, line := range lines {
		if _, limits, ok := strings.Cut(line, "admission race: "); ok {
			said = append(said, limits)
		}
	}
	if len(said) != len(want) {
		t.Fatalf("%d lines name limits, want %d; lines %q", len(said), len(want), lines)
	}
	for i := range want {
		if !strings.HasPrefix(said[i], want[i]) {
			t.Errorf("line %d is %q, want %q", i, said[i], want[i])
		}
	}
}

// spoilRecord replaces the limits beside the one lease under root, or removes them when content is empty.
func spoilRecord(t *testing.T, root, content string) {
	t.Helper()
	dir := filepath.Join(root, fmt.Sprintf("praetor-admit-%d", os.Getuid()), "praetor-admit-leases", "local")
	leases, err := filepath.Glob(filepath.Join(dir, "*.lock"))
	if err != nil || len(leases) != 1 {
		t.Fatalf("want one lease, got %v %v", leases, err)
	}
	record := strings.TrimSuffix(leases[0], ".lock") + ".policy"
	if content == "" {
		if err := os.Remove(record); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		return
	}
	if err := os.WriteFile(record, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestRaceStageLease_WithoutUsableLeaseKeepsTheDefault: a variable without a verified lease, a lease of an earlier
// release and a record that cannot be read each leave the default in force and say so in one line. The outer lease
// would start the stage at once, so a case that took it would not be held.
func TestRaceStageLease_WithoutUsableLeaseKeepsTheDefault(t *testing.T) {
	bound := admission.DefaultPolicy().MaxLoad1
	self := strconv.Itoa(os.Getpid())
	complete := `"min_available_bytes":0,"min_swap_free_bytes":0,"landing":false`
	for _, tc := range []struct {
		name, marker string
		lease        bool
		spoil        func(t *testing.T, root string)
		reason       string
	}{
		{"no variable", "", true, nil, leaseMarkerName + " is unset"},
		{"a malformed variable", "+" + self, true, nil, "names no process"},
		{"a variable without a lease", self, false, nil, "holds no local admission lease"},
		{"a variable naming an exited process", "999999990", true, nil, "is not a running ancestor"},
		{"a lease without limits", self, true, func(t *testing.T, root string) { spoilRecord(t, root, "") }, "records no limits"},
		{"limits that are no JSON", self, true, func(t *testing.T, root string) { spoilRecord(t, root, "{") }, "unreadable"},
		{"limits cut short", self, true, func(t *testing.T, root string) { spoilRecord(t, root, `{"max_load1":100000}`) }, "unreadable"},
		{"a negative load limit", self, true,
			func(t *testing.T, root string) { spoilRecord(t, root, `{`+complete+`,"max_load1":-1}`) }, "unreadable"},
		{"oversized limits", self, true, func(t *testing.T, root string) { spoilRecord(t, root, strings.Repeat(" ", 4096)) }, "unreadable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if tc.lease {
				holdRaceLease(t, root, outerPolicy(100*bound))
			}
			if tc.spoil != nil {
				tc.spoil(t, root)
			}
			held, lines := runRaceGuest(t, root, tc.marker, loadedHost(2*bound))
			assertRaceWait(t, held, lines, true, "host default limits", "load ")
			if !strings.Contains(strings.Join(lines, "\n"), tc.reason) {
				t.Errorf("the line does not name %q: %q", tc.reason, lines)
			}
		})
	}
}

// TestRaceStageLease_Holder holds a lease until its stdin closes; without the fixture's variable it does nothing.
func TestRaceStageLease_Holder(t *testing.T) {
	root := os.Getenv(raceHolderRootEnv)
	if root == "" {
		return
	}
	holdRaceLease(t, root, outerPolicy(100*admission.DefaultPolicy().MaxLoad1))
	fmt.Printf("\nholder pid=%d\n", os.Getpid())
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}

// startRaceHolder starts a lease holder that is no ancestor of any guest and returns its PID.
func startRaceHolder(t *testing.T, root string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	stdin, hold, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	// The holder ends when its stdin closes in the cleanup below, after the context of the test is cancelled.
	ctx := raceGuestContext(t, context.WithoutCancel(t.Context()), raceHolderRootEnv+"="+root)
	output, sink := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := util.RunCommandPassthrough(ctx, "", self, stdin, sink, sink, "-test.run=^TestRaceStageLease_Holder$")
		done <- errors.Join(err, sink.Close())
	}()
	lines := bufio.NewScanner(output)
	pid := ""
	for found := false; !found && lines.Scan(); {
		pid, found = strings.CutPrefix(lines.Text(), "holder pid=")
	}
	drained := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, output)
		drained <- err
	}()
	t.Cleanup(func() {
		if err := errors.Join(hold.Close(), <-done, <-drained, stdin.Close()); err != nil {
			t.Error(err)
		}
	})
	if _, err := strconv.Atoi(pid); err != nil {
		t.Fatalf("the holder reported no PID: %q, %v", pid, lines.Err())
	}
	return pid
}

// TestRaceStageLease_LeaseOfAnotherProcessTree: a live lease whose holder is no ancestor gives nothing.
func TestRaceStageLease_LeaseOfAnotherProcessTree(t *testing.T) {
	root := t.TempDir()
	holder := startRaceHolder(t, root)
	held, lines := runRaceGuest(t, root, holder, loadedHost(2*admission.DefaultPolicy().MaxLoad1))
	assertRaceWait(t, held, lines, true, "host default limits", "load ")
	if !strings.Contains(strings.Join(lines, "\n"), "is not a running ancestor") {
		t.Errorf("the line does not say why: %q", lines)
	}
}
