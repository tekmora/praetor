// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package main

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/admission"
	"github.com/cordanaLLM/praetor/internal/sentinel"
)

// lightFixture is a host whose one builder slot is taken until the returned call, with a lane of limit light commits, and with judge in the
// place of the judgement.
func lightFixture(t *testing.T, limit string, judge func() string) func() {
	t.Helper()
	localBuilderFixture(t, "1")
	scope, err := exec.LookPath("systemd-run") // the stub knows the limits of a builder; this one tells those of a light step as well
	if err != nil {
		t.Fatal(err)
	}
	// Even a mistaken admission must never commit to the caller's repository.
	writeAdmitExecutable(t, filepath.Dir(scope), "git", "#!/bin/sh\necho ran\n")
	writeAdmitExecutable(t, filepath.Dir(scope), "systemd-run", strings.Replace(admitFakeScope, "for i in",
		`case "$*" in *MemoryHigh=3G*MemoryMax=4G*MemorySwapMax=1G*)
	for i in 1 2 3 4 5 6 7 8 9 10 11 12; do [ "$1" = -- ] && break; shift; done
	shift; echo 'light scope limits' >&2; exec "$@" ;; esac
for i in`, 1))
	t.Setenv(admitLightLimitEnv, limit)
	real := judgeLightCommit
	judgeLightCommit = func(context.Context, []string) string { return judge() }
	t.Cleanup(func() { judgeLightCommit = real })
	return holdLocalBuilder(t)
}

// TestAdmitLight_RunsBesideTheBuilders runs a light step while each builder slot is taken, under its own memory limit and without the marker
// of a builder's lease.
func TestAdmitLight_RunsBesideTheBuilders(t *testing.T) {
	defer lightFixture(t, "1", func() string { return "" })()
	out, log, code := runAdmitCaptured(t, localBuilderArgs("2s", "sh", "-c", `echo "light:${PRAETOR_ADMIT_LOCAL_LEASE_PID:-none}"`)...)
	if code != 0 || !strings.Contains(out, "light:none") || !strings.Contains(log, "on local (light)") || !strings.Contains(log, "light scope limits") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, log)
	}
}

// TestAdmitLight_OthersWaitForABuilder leaves a step that is no light commit to the builders and says why.
func TestAdmitLight_OthersWaitForABuilder(t *testing.T) {
	defer lightFixture(t, "1", func() string { return "the command of job \"x\" is not on the list" })()
	out, log, code := runAdmitCaptured(t, localBuilderArgs("300ms", "git", "commit", "-m", "x")...)
	if code == 0 || out != "" || !strings.Contains(log, "waits for a builder: git: the command of job") ||
		!strings.Contains(log, "local builders 1 of 1 busy") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, log)
	}
}

// TestAdmitLight_ClosedLane asks for no judgement and says nothing new while the lane has no place, which is the default.
func TestAdmitLight_ClosedLane(t *testing.T) {
	for _, limit := range []string{"", "0"} {
		stop := lightFixture(t, limit, func() string { t.Error("a closed lane judged the step"); return "" })
		out, log, code := runAdmitCaptured(t, localBuilderArgs("300ms", "sh", "-c", "echo ran")...)
		stop()
		if code == 0 || out != "" || strings.Contains(log, "light") ||
			!strings.Contains(log, "local builders 1 of 1 busy") {
			t.Fatalf("limit %q: exit %d, stdout %q, stderr %q", limit, code, out, log)
		}
	}
}

// TestAdmitLight_ChangedDuringTheWait judges the step again once it has its place, and gives the place back when the hooks changed.
func TestAdmitLight_ChangedDuringTheWait(t *testing.T) {
	calls := 0
	defer lightFixture(t, "1", func() string {
		if calls++; calls%2 == 0 {
			return "hook pre-commit is not the file that this lefthook installs"
		}
		return ""
	})()
	for range 2 {
		_, log, code := runAdmitCaptured(t, localBuilderArgs("300ms", "git", "commit", "-m", "x")...)
		if code == 0 || !strings.Contains(log, "waits for a builder after all: git: hook pre-commit") ||
			!strings.Contains(log, "local builders 1 of 1 busy") {
			t.Fatalf("exit %d, stderr %q", code, log)
		}
	}
}

// TestAdmitLight_BudgetSpentWhileJudging starts nothing when the second judgement ends behind the --wait budget, and gives the place back.
func TestAdmitLight_BudgetSpentWhileJudging(t *testing.T) {
	calls := 0
	defer lightFixture(t, "1", func() string {
		if calls++; calls%2 == 0 {
			time.Sleep(700 * time.Millisecond)
		}
		return ""
	})()
	for range 2 {
		out, log, code := runAdmitCaptured(t, localBuilderArgs("500ms", "sh", "-c", "echo ran")...)
		if code != 75 || out != "" || !strings.Contains(log, "--wait budget spent") {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out, log)
		}
	}
}

// TestAdmitLight_LaneIsBounded holds a second light commit while the only place is taken.
func TestAdmitLight_LaneIsBounded(t *testing.T) {
	defer lightFixture(t, "1", func() string { return "" })()
	waiter := admission.Waiter{Policy: admission.Policy{}, MaxWait: 5e9, Poll: 1e7,
		Read: admission.HostReader("."), Sleep: admission.SleepContext, Log: os.Stderr}
	_, release, err := waiter.WaitLight(rootContext(), "first", 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "XDG_RUNTIME_DIR", "TMPDIR"} { // a caller with other folders meets the same bound
		if name != "" {
			t.Setenv(name, t.TempDir())
		}
		out, log, code := runAdmitCaptured(t, localBuilderArgs("300ms", "sh", "-c", "echo ran")...)
		if code != 75 || out != "" || !strings.Contains(log, "light commits 1 of 1 busy") {
			t.Errorf("other %q: exit %d, stdout %q, stderr %q", name, code, out, log)
		}
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	if out, log, code := runAdmitCaptured(t, localBuilderArgs("2s", "sh", "-c", "echo ran")...); code != 0 || !strings.Contains(out, "ran") {
		t.Errorf("after the release: exit %d, stderr %q", code, log)
	}
}

// TestAdmitLight_NeedsHeadroom holds a light commit while the host has too little free memory, as it holds a builder.
func TestAdmitLight_NeedsHeadroom(t *testing.T) {
	defer lightFixture(t, "1", func() string { return "" })()
	starved := func(context.Context) (sentinel.HostStats, error) {
		return sentinel.HostStats{RAMTotalBytes: 1 << 34, RAMFreeBytes: 1 << 20}, nil
	}
	waiter := admission.Waiter{Policy: admission.Policy{MinAvailableBytes: 1 << 33}, MaxWait: 5e7, Poll: 1e7,
		Read: starved, Sleep: admission.SleepContext, Log: io.Discard}
	if verdict, release, err := waiter.WaitLight(rootContext(), "starved", 1); err == nil || release != nil {
		t.Errorf("admitted: %+v, %v", verdict, err)
	}
}

// TestAdmitLight_Limit refuses a number that is none, below zero or above the bound of the lease folder.
func TestAdmitLight_Limit(t *testing.T) {
	for _, value := range []string{"-1", "257", "many", "1.5"} {
		if _, err := parseLightLimit(value); err == nil || !strings.Contains(err.Error(), admitLightLimitEnv) {
			t.Errorf("%q: %v", value, err)
		}
	}
	if limit, err := parseLightLimit("256"); err != nil || limit != 256 {
		t.Errorf("256: %d, %v", limit, err)
	}
}

// TestAdmitLight_NoWaitMessage keeps the builder log unchanged for unrelated commands and for commits admitted at once.
func TestAdmitLight_NoWaitMessage(t *testing.T) {
	stop := lightFixture(t, "1", func() string { return "unlisted job" })
	_, log, code := runAdmitCaptured(t, localBuilderArgs("300ms", "sh", "-c", "echo busy")...)
	stop()
	if code != 75 || strings.Contains(log, "waits for a builder") {
		t.Errorf("unrelated step: exit %d, log %q", code, log)
	}
	out, log, code := runAdmitCaptured(t, localBuilderArgs("3s", "git", "commit", "-m", "x")...)
	if code != 0 || out != "ran\n" || strings.Contains(log, "waits for a builder") {
		t.Errorf("immediate commit: exit %d, stdout %q, log %q", code, out, log)
	}
}

// TestAdmitLight_Scope keeps the tightest bound from each source, including zero swap and a mixed-unit comparison.
func TestAdmitLight_Scope(t *testing.T) {
	defer lightFixture(t, "1", func() string { return "" })()
	scope, err := exec.LookPath("systemd-run")
	if err != nil {
		t.Fatal(err)
	}
	writeAdmitExecutable(t, filepath.Dir(scope), "systemd-run", `#!/bin/sh
case "$*" in *" true") exit 0 ;; esac
printf '%s\n' "$*"
`)
	args := localBuilderArgs("3s", "systemd-run", "--user", "--scope", "-p", "MemoryHigh=512M",
		"--property=MemoryMax=3G", "-pMemorySwapMax=0", "--", "git", "commit", "-m", "x")
	args = append([]string{"--memory-max=2048M", "--memory-high=2G"}, args...)
	out, log, code := runAdmitCaptured(t, args...)
	if code != 0 || !strings.Contains(out, "MemoryHigh=512M --property=MemoryMax=2048M --property=MemorySwapMax=0 -- git commit") {
		t.Fatalf("exit %d, scope %q, log %q", code, out, log)
	}
}

// TestAdmitLight_NoScope leaves the commit waiting for the occupied builder when a scope cannot start.
func TestAdmitLight_NoScope(t *testing.T) {
	defer lightFixture(t, "1", func() string { return "" })()
	scope, err := exec.LookPath("systemd-run")
	if err != nil {
		t.Fatal(err)
	}
	writeAdmitExecutable(t, filepath.Dir(scope), "systemd-run", "#!/bin/sh\nexit 1\n")
	out, log, code := runAdmitCaptured(t, localBuilderArgs("300ms", "git", "commit", "-m", "x")...)
	if code != 75 || out != "" || !strings.Contains(log, "local builders 1 of 1 busy") || strings.Contains(log, "on local (light)") {
		t.Fatalf("exit %d, stdout %q, log %q", code, out, log)
	}
}

// TestAdmitLight_ScopeGoneAfterTheCheck fails the commit when its scope cannot start after all, and never runs it without the bound.
func TestAdmitLight_ScopeGoneAfterTheCheck(t *testing.T) {
	defer lightFixture(t, "1", func() string { return "" })()
	scope, err := exec.LookPath("systemd-run")
	if err != nil {
		t.Fatal(err)
	}
	writeAdmitExecutable(t, filepath.Dir(scope), "systemd-run", `#!/bin/sh
case "$*" in *" true") test ! -e "$0.checked" && : > "$0.checked"; exit ;; esac
exit 1
`)
	writeAdmitExecutable(t, filepath.Dir(scope), "git", "#!/bin/sh\necho ran\n")
	out, log, code := runAdmitCaptured(t, localBuilderArgs("3s", "git", "commit", "-m", "x")...)
	if code == 0 || out != "" || !strings.Contains(log, "on local (light)") {
		t.Fatalf("exit %d, stdout %q, log %q", code, out, log)
	}
}

// TestAdmitLight_ZeroMatchesBase fixes the output and landing-first order of runLocalAdmit at a7b909353.
// Only the clock and the live host reading vary. A later commit must still pass the waiting build.
func TestAdmitLight_ZeroMatchesBase(t *testing.T) {
	t.Setenv(admitLightLimitEnv, "0")
	t.Setenv(admission.LandingEnv, "")
	t.Setenv(admission.PushLabelEnv, "")
	localBuilderFixture(t, "1")
	scope, err := exec.LookPath("systemd-run")
	if err != nil {
		t.Fatal(err)
	}
	writeAdmitExecutable(t, filepath.Dir(scope), "git", "#!/bin/sh\necho commit >> \"$3\"\necho committed\n")
	dir := t.TempDir()
	path := filepath.Join(dir, "order")
	stop := holdLocalBuilder(t)
	const busy = "admit: local builders 1 of 1 busy"
	build := startLocalBuilder(t, busy, "sh", "-ec", `echo build >> "$1"`, "build", path)
	commit := startLocalBuilder(t, busy, "git", "commit", "-m", path)
	stop()
	commit()
	build()
	if got := readFixtureFile(t, dir, "order"); got != "commit\nbuild\n" {
		t.Fatalf("order %q", got)
	}
	out, log, code := runAdmitCaptured(t, localBuilderArgs("3s", "git", "commit", "-m", path)...)
	normal := regexp.MustCompile(`^[0-9:]+ (admitted .*?): available [^\n]+`).ReplaceAllString(log, "$1")
	if code != 0 || out != "committed\n" || normal != "admitted git on local (named)\nplanted scope limits\n" {
		t.Fatalf("exit %d, stdout %q, log %q", code, out, log)
	}
}

// TestAdmitLight_Properties keeps the lane ceilings and routes resource controls it cannot carry to the builders.
func TestAdmitLight_Properties(t *testing.T) {
	for _, tc := range []struct {
		property, max string
		ok            bool
	}{
		{"MemoryMax=1G --unit=own", "", false},
		{"MemoryMax=1G", "1G", true},
		{"MemoryMax=4G", "4G", true},
		{"MemoryMax=infinity", "4G", true},
		{"TasksMax=5", "", false},
		{"CPUQuota=50%", "", false},
	} {
		t.Run(tc.property, func(t *testing.T) {
			argv := append([]string{"--memory-swap-max=0", "--", "systemd-run", "--user", "--scope", "-p"}, strings.Fields(tc.property)...)
			opts, err := parseAdmit(append(argv, "git", "commit"))
			if err != nil {
				t.Fatal(err)
			}
			limits, ok := opts.lightLimits(admission.UnscopedStep(opts.argv))
			if ok != tc.ok || ok && (limits.MemoryMax != tc.max || limits.MemorySwapMax != "0") {
				t.Errorf("limits %+v, ok %v", limits, ok)
			}
		})
	}
}
