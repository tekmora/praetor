// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package gating

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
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
	raceGuestScriptEnv = "PRAETOR_TEST_RACE_LEASE_SCRIPT"
	raceGuestSleepsEnv = "PRAETOR_TEST_RACE_LEASE_SLEEPS"
	raceGuestStageEnv  = "PRAETOR_TEST_RACE_LEASE_STAGE"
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

// raceGuest is the host of a guest's stage, and its log. script changes it while the stage waits: words of the form
// "<when>:<act>", where when is the number of a reading or "default", the line that names the host default. act is "end" (the
// holder's lease goes), "back" (a new lease of that process comes, in the same slot and with the same limits), "kill" (the
// holder is killed and leaves its files) or a load that counts from then on. The first reading sizes the default, each
// later one is a poll.
type raceGuest struct {
	t                *testing.T
	root             string
	host             raceHost
	script           []string
	readings, sleeps int
	record           []byte
	log              bytes.Buffer
}

func (g *raceGuest) read(context.Context) (sentinel.HostStats, error) {
	g.readings++
	g.follow(strconv.Itoa(g.readings))
	return g.host.stats(), nil
}

func (g *raceGuest) Write(line []byte) (int, error) {
	if bytes.Contains(line, []byte(saysDefault)) {
		g.follow("default")
	}
	return g.log.Write(line)
}

// follow does what the script says for when.
func (g *raceGuest) follow(when string) {
	g.t.Helper()
	for _, word := range g.script {
		act, due := strings.CutPrefix(word, when+":")
		if !due {
			continue
		}
		switch act {
		case "end", "back":
			g.moveLease(act == "end")
		case "kill":
			killRaceHolder(g.t, os.Getenv(raceGuestMarkerEnv))
		default:
			load, err := strconv.ParseFloat(act, 64)
			if err != nil {
				g.t.Fatal(err)
			}
			g.host.load = load
		}
	}
}

// killRaceHolder kills the process holder names and returns once its parent, the test, has taken its exit status. Before
// that it can still stand above its children, even as a zombie: its threads end one by one.
func killRaceHolder(t *testing.T, holder string) {
	t.Helper()
	pid, err := strconv.Atoi(holder)
	if err != nil || pid <= 1 {
		t.Fatalf("no holder to kill: %q, %v", holder, err)
	}
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	for range 1000 {
		if _, err := os.Stat("/proc/" + holder); errors.Is(err, os.ErrNotExist) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the holder %s still runs", holder)
}

// moveLease takes the one lease under root out of sight, as the end of its holder does, or puts it back with its limits,
// which a scan removes meanwhile. The holder's lock stays on the file.
func (g *raceGuest) moveLease(end bool) {
	g.t.Helper()
	from, to := ".lock", ".gone"
	if !end {
		from, to = to, from
	}
	stem := strings.TrimSuffix(raceLeaseFile(g.t, g.root, from), from)
	var err error
	if end {
		g.record, err = os.ReadFile(stem + ".policy")
	} else {
		err = os.WriteFile(stem+".policy", g.record, 0o600)
	}
	if err := errors.Join(err, os.Rename(stem+from, stem+to)); err != nil {
		g.t.Fatal(err)
	}
}

// raceLeaseFile is the path of the one file under root that ends in suffix, in the directory of the local leases.
func raceLeaseFile(t *testing.T, root, suffix string) string {
	t.Helper()
	dir := filepath.Join(root, fmt.Sprintf("praetor-admit-%d", os.Getuid()), "praetor-admit-leases", "local")
	found, err := filepath.Glob(filepath.Join(dir, "*"+suffix))
	if err != nil || len(found) != 1 {
		t.Fatalf("want one %s file, got %v %v", suffix, found, err)
	}
	return found[0]
}

// TestRaceStageLease_Guest is the stage's wait in a child test binary; without the fixture's variables it does nothing.
func TestRaceStageLease_Guest(t *testing.T) {
	root := os.Getenv(raceGuestRootEnv)
	if root == "" {
		return
	}
	g := &raceGuest{t: t, root: root, script: strings.Fields(os.Getenv(raceGuestScriptEnv))}
	h := &g.host
	if _, err := fmt.Sscan(os.Getenv(raceGuestHostEnv), &h.load, &h.running, &h.totalGiB, &h.freeGiB, &h.swapFreeGiB); err != nil {
		t.Fatal(err)
	}
	t.Setenv(leaseMarkerName, os.Getenv(raceGuestMarkerEnv))
	t.Setenv(GateAdmissionEnv, "")
	cfg, _ := newTestConfig(t, t.TempDir(), false)
	cfg.hostReader, cfg.admissionLog = g.read, g
	if stage := os.Getenv(raceGuestStageEnv); stage != "" {
		g.waitTimed(cfg, stage)
	} else {
		g.waitCounted(cfg)
	}
	fmt.Printf("readings=%d sleeps=%d\n%s", g.readings, g.sleeps, g.log.String())
}

// waitCounted runs the stage's wait and gives it up as held at the sleep after those raceGuestSleepsEnv allows, none by default.
func (g *raceGuest) waitCounted(cfg *stageConfig) {
	g.t.Helper()
	allowed, err := strconv.Atoi(cmp.Or(os.Getenv(raceGuestSleepsEnv), "0"))
	if err != nil {
		g.t.Fatal(err)
	}
	cfg.admissionSleep = func(context.Context, time.Duration) error {
		if g.sleeps == allowed {
			return errRaceGuestHeld
		}
		g.sleeps++
		return nil
	}
	err = waitRaceAdmission(admission.WithLocalLeaseTempRoot(g.t.Context(), g.root), cfg)
	held := errors.Is(err, errRaceGuestHeld)
	if err != nil && !held {
		g.t.Fatal(err)
	}
	fmt.Printf("\nguest held=%t ", held)
}

// waitTimed runs the stage's wait on the clock of a test bubble, one poll a minute, until the deadline of the stage: after
// the time stage names, or "none". It reports how long the wait took.
func (g *raceGuest) waitTimed(cfg *stageConfig, stage string) {
	g.t.Helper()
	cfg.admissionPoll, cfg.admissionSleep = time.Minute, admission.SleepContext
	synctest.Test(g.t, func(t *testing.T) {
		ctx := admission.WithLocalLeaseTempRoot(t.Context(), g.root)
		if stage != "none" {
			bound, err := time.ParseDuration(stage)
			if err != nil {
				t.Fatal(err)
			}
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, bound)
			defer cancel()
		}
		start := time.Now()
		err := waitRaceAdmission(ctx, cfg)
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		fmt.Printf("\nguest held=%t took=%s ", err != nil, time.Since(start))
	})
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
func runRaceGuest(t *testing.T, root, marker string, host raceHost) (bool, []string) {
	t.Helper()
	report, lines := reportRaceGuest(t, root, marker, host)
	return strings.Contains(report, "guest held=true"), lines
}

// reportRaceGuest runs the stage's wait in such a child, with more in its environment, and returns the line in which the
// guest reports its wait, and its admission lines.
func reportRaceGuest(t *testing.T, root, marker string, host raceHost, more ...string) (string, []string) {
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
	return readRaceGuest(t, out)
}

// readRaceGuest finds in the output of a guest the line in which it reports its wait, and its admission lines.
func readRaceGuest(t *testing.T, out string) (report string, lines []string) {
	t.Helper()
	for line := range strings.Lines(out) {
		switch {
		case strings.Contains(line, "admission "):
			lines = append(lines, strings.TrimSpace(line))
		case strings.HasPrefix(line, "guest held="):
			report = strings.TrimSpace(line)
		}
	}
	if report == "" {
		t.Fatalf("the guest did not report: %s", out)
	}
	return report, lines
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
	ten, tenLanding := outerPolicy(10), outerPolicy(10)
	tenLanding.Landing = true
	busy, crowded := loadedHost(20), loadedHost(20)
	busy.running, crowded.running = 1, 20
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
		{"the guide's example: a load of 20 holds a step", ten, busy, true, "load 20.0 > 10.0"},
		{"the guide's example: it does not hold a landing step", tenLanding, busy, false, ""},
		{"the guide's example: 20 threads hold a landing step", tenLanding, crowded, true, "20 threads running > 10.0"},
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

const (
	saysLease   = "limits of the admitted step"
	saysDefault = "host default limits"
)

// TestRaceStageLease_HolderEndsDuringTheWait: the limits of a lease count while its holder lives. Once it ended, before a
// poll or after the last one, the stage goes on by the default and takes no other lease. A holder that stays costs no second
// wait. low is a step whose load limit is below the default, high one whose limit is above it.
func TestRaceStageLease_HolderEndsDuringTheWait(t *testing.T) {
	bound := admission.DefaultPolicy().MaxLoad1
	low, high := bound/4, 4*bound
	for _, tc := range []struct {
		name        string
		outer, load float64
		script      string
		report      string
		want        []string
	}{
		{"ends at the first poll", low, bound / 2, "2:end", "guest held=false readings=3 sleeps=1", []string{saysLease, saysDefault}},
		{"ends at a middle poll", low, bound / 2, "4:end", "guest held=false readings=5 sleeps=3", []string{saysLease, saysDefault}},
		{"ends after the wait, above the default", high, 2 * bound, "2:end", "guest held=true readings=8 sleeps=5", []string{saysLease, saysDefault}},
		{"ends after the wait, below the default", high, bound / 2, "2:end", "guest held=false readings=3 sleeps=0", []string{saysLease, saysDefault}},
		{"a new lease in its slot stays", high, 2 * bound, "2:end 3:back", "guest held=true readings=8 sleeps=5", []string{saysLease, saysDefault}},
		{"a new lease in its slot before the next reading", high, 2 * bound, "2:end default:back", "guest held=true readings=8 sleeps=5", []string{saysLease, saysDefault}},
		{"a new lease in its slot ends too", high, 2 * bound, "2:end 3:back 4:end", "guest held=true readings=8 sleeps=5", []string{saysLease, saysDefault}},
		{"stays, above the default", high, 2 * bound, "", "guest held=false readings=2 sleeps=0", []string{saysLease}},
		{"stays, above its own limit", low, bound / 2, "", "guest held=true readings=7 sleeps=5", []string{saysLease}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			holdRaceLease(t, root, outerPolicy(tc.outer))
			report, lines := reportRaceGuest(t, root, strconv.Itoa(os.Getpid()), loadedHost(tc.load),
				raceGuestScriptEnv+"="+tc.script, raceGuestSleepsEnv+"=5")
			if report != tc.report {
				t.Errorf("got %q, want %q; lines %q", report, tc.report, lines)
			}
			assertRaceLimits(t, lines, tc.want)
		})
	}
}

// TestRaceStageLease_OneDeadlineForBothWaits: a stage held for ten minutes by the limits of its step and then by the
// default ends at its one deadline: the one its caller set, or TestStageTimeout without one.
func TestRaceStageLease_OneDeadlineForBothWaits(t *testing.T) {
	bound := admission.DefaultPolicy().MaxLoad1
	for stage, want := range map[string]time.Duration{"none": TestStageTimeout, "25m": 25 * time.Minute, "12m": 12 * time.Minute} {
		t.Run(stage, func(t *testing.T) {
			root := t.TempDir()
			holdRaceLease(t, root, outerPolicy(4*bound))
			script := fmt.Sprintf("%s=12:%g 12:end", raceGuestScriptEnv, 2*bound)
			report, lines := reportRaceGuest(t, root, strconv.Itoa(os.Getpid()), loadedHost(10*bound), script, raceGuestStageEnv+"="+stage)
			if !strings.HasPrefix(report, fmt.Sprintf("guest held=true took=%s ", want)) {
				t.Errorf("got %q, want held for %s; lines %q", report, want, lines)
			}
			assertRaceLimits(t, lines, []string{saysLease, saysDefault})
		})
	}
}

// TestRaceStageLease_EndedContextIsNoEndedLease: a lookup cut short by the end of the stage says nothing about the lease, so
// the stage ends there and names no limits.
func TestRaceStageLease_EndedContextIsNoEndedLease(t *testing.T) {
	t.Setenv(leaseMarkerName, "")
	t.Setenv(GateAdmissionEnv, "")
	cfg, _ := newTestConfig(t, t.TempDir(), false)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cfg.hostReader = func(context.Context) (sentinel.HostStats, error) {
		cancel()
		return loadedHost(0).stats(), nil
	}
	var log bytes.Buffer
	cfg.admissionLog = &log
	if err := waitRaceAdmission(ctx, cfg); !errors.Is(err, context.Canceled) || log.Len() != 0 {
		t.Fatalf("got %v and the log %q, want the cancellation and no line", err, log.String())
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
	record := strings.TrimSuffix(raceLeaseFile(t, root, ".lock"), ".lock") + ".policy"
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

// TestRaceStageLease_Holder holds a lease until its stdin closes, or runs a guest that kills it where the environment
// describes one; without the fixture's variable it does nothing.
func TestRaceStageLease_Holder(t *testing.T) {
	root := os.Getenv(raceHolderRootEnv)
	if root == "" {
		return
	}
	holdRaceLease(t, root, outerPolicy(100*admission.DefaultPolicy().MaxLoad1))
	if os.Getenv(raceGuestRootEnv) != "" {
		runRaceSurvivor(t)
	}
	fmt.Printf("\nholder pid=%d\n", os.Getpid())
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}

// runRaceSurvivor runs a guest below this process that names it as its holder and outlives it: util ends a child with its
// parent, so a shell stands between the two.
func runRaceSurvivor(t *testing.T) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx := raceGuestContext(t, t.Context(), raceGuestMarkerEnv+"="+strconv.Itoa(os.Getpid()))
	err = util.RunCommandPassthrough(ctx, "", "sh", nil, os.Stdout, os.Stderr, "-c",
		`"$0" -test.v '-test.run=^TestRaceStageLease_Guest$' & wait`, self)
	t.Fatalf("the guest did not kill its holder: %v", err)
}

// TestRaceStageLease_KilledHolder: a holder killed during the wait leaves its lease and its limits behind. The stage, which
// lives on, no longer runs below it and goes on by the default.
func TestRaceStageLease_KilledHolder(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	output, sink, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	ctx := raceGuestContext(t, t.Context(), raceHolderRootEnv+"="+root, raceGuestRootEnv+"="+root,
		raceGuestHostEnv+"="+loadedHost(2*admission.DefaultPolicy().MaxLoad1).String(), raceGuestScriptEnv+"=2:kill", raceGuestSleepsEnv+"=5")
	killed := util.RunCommandPassthrough(ctx, "", self, nil, sink, sink, "-test.run=^TestRaceStageLease_Holder$")
	if err := errors.Join(sink.Close(), output.SetReadDeadline(time.Now().Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(output) // ends with the guest, the last one to hold the pipe
	if err := errors.Join(err, output.Close()); err != nil || killed == nil {
		t.Fatalf("holder: %v, output: %v\n%s", killed, err, out)
	}
	report, lines := readRaceGuest(t, string(out))
	if report != "guest held=true readings=8 sleeps=5" {
		t.Errorf("got %q; lines %q", report, lines)
	}
	assertRaceLimits(t, lines, []string{saysLease, saysDefault})
	if !strings.Contains(strings.Join(lines, "\n"), "is not a running ancestor") {
		t.Errorf("no line says why: %q", lines)
	}
	raceLeaseFile(t, root, ".lock")
	raceLeaseFile(t, root, ".policy")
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
