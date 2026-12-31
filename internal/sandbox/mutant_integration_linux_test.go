//go:build linux

// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package sandbox

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// TestMutantLaneProbeProcess is the program that TestSandboxRealMutantLaneContainment runs inside the box. In an ordinary test run it
// returns at once.
func TestMutantLaneProbeProcess(t *testing.T) {
	index := slices.Index(os.Args, "sandbox-mutant-probe")
	if index < 0 {
		return
	}
	wantWorkspace, outsideTmp, hostPIDNS := os.Args[index+1], os.Args[index+2], os.Args[index+3]
	assertMutantBoxFilesystem(t, wantWorkspace, outsideTmp)
	assertMutantBoxEnvironment(t, wantWorkspace)
	assertMutantBoxProcAndNamespaces(t, hostPIDNS)
	if _, err := os.Stdout.WriteString("SANDBOX_MUTANT_PROBE_OK\n"); err != nil {
		t.Fatal(err)
	}
}

// assertMutantBoxFilesystem checks in the box that the workspace is the writable working directory, that writes to a path outside it and to
// /usr fail and that /run and /var/tmp are empty.
func assertMutantBoxFilesystem(t *testing.T, wantWorkspace, outsideTmp string) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil || wd != wantWorkspace {
		t.Fatalf("wd = %q (%v), want %q", wd, err, wantWorkspace)
	}
	if err := os.WriteFile(filepath.Join(wantWorkspace, "inside-ok"), []byte("ok"), 0o600); err != nil {
		t.Fatalf("workspace write failed: %v", err)
	}
	if err := os.WriteFile(outsideTmp, []byte("escaped"), 0o600); err == nil {
		t.Fatalf("write outside workspace at %s succeeded", outsideTmp)
	}
	if err := os.WriteFile("/usr/mutant-ro-check", []byte("escaped"), 0o600); err == nil {
		t.Fatal("write to /usr succeeded")
	}
	for _, emptyDir := range []string{"/run", "/var/tmp"} {
		entries, readErr := os.ReadDir(emptyDir)
		if readErr != nil || len(entries) != 0 {
			t.Fatalf("%s entries = %d (%v), want empty tmpfs", emptyDir, len(entries), readErr)
		}
	}
}

// assertMutantBoxEnvironment checks that the box holds no variable beyond those of the mutant lane and PWD, and that the Go cache and
// temporary folder lie in /tmp.
func assertMutantBoxEnvironment(t *testing.T, wantWorkspace string) {
	t.Helper()
	// bwrap --chdir sets PWD to the target directory after --clearenv.
	allowed := []string{"GOCACHE", "GOTMPDIR", "PATH", "HOME", "LANG", "PWD"}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if !slices.Contains(allowed, key) {
			t.Fatalf("unexpected variable in mutant box: %q", key)
		}
	}
	if got := os.Getenv("GOCACHE"); got != "/tmp/go-cache" {
		t.Fatalf("GOCACHE = %q, want /tmp/go-cache", got)
	}
	if got := os.Getenv("GOTMPDIR"); got != "/tmp" {
		t.Fatalf("GOTMPDIR = %q, want /tmp", got)
	}
	if pwd := os.Getenv("PWD"); pwd != "" && pwd != wantWorkspace {
		t.Fatalf("PWD = %q, want %q", pwd, wantWorkspace)
	}
}

// assertMutantBoxProcAndNamespaces checks that /proc shows 1 to 10 processes and that the PID namespace differs from that of the host.
func assertMutantBoxProcAndNamespaces(t *testing.T, hostPIDNS string) {
	t.Helper()
	procs := countNumericProcEntries(t)
	if procs < 1 || procs > 10 {
		t.Fatalf("visible /proc processes = %d, want 1..10", procs)
	}
	pidNS, err := os.Readlink("/proc/self/ns/pid")
	if err != nil || pidNS == "" || pidNS == hostPIDNS {
		t.Fatalf("pid namespace = %q (%v), host = %q", pidNS, err, hostPIDNS)
	}
}

// countNumericProcEntries counts the process folders in /proc, by names that start with a digit.
func countNumericProcEntries(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	procs := 0
	for i := 0; i < len(entries); i++ {
		name := entries[i].Name()
		if len(name) > 0 && name[0] >= '0' && name[0] <= '9' {
			procs++
		}
	}
	return procs
}

// TestSandboxRealMutantLaneContainment proves with real bwrap that the mutant lane confines the files, environment and PID namespace of a
// process.
func TestSandboxRealMutantLaneContainment(t *testing.T) {
	b := requireMutantBwrap(t)
	ws, outsideFile := mutantProbeDirs(t)
	hostPIDNS, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	spec, err := LaneProfile("mutant", nil)
	if err != nil {
		t.Fatal(err)
	}
	spec.Workspace = ws
	spec.ReadOnlyBinds = []Bind{{Source: executable, Target: "/tmp/probe"}}
	spec.Command = []string{"/tmp/probe", "-test.run=^TestMutantLaneProbeProcess$", "--", "sandbox-mutant-probe", ws, outsideFile, hostPIDNS}
	environ := []string{"PATH=/usr/bin:/bin", "HOME=/tmp", "LANG=C.UTF-8", "GITHUB_TOKEN=secret", "XDG_RUNTIME_DIR=/run/user/1000"}
	inv, err := Build(spec, b, environ)
	if err != nil {
		t.Fatal(err)
	}
	runPrlimitProbe(t, b.Prlimit, inv.Args)
}

// requireMutantBwrap returns the sandbox binaries of this host and skips the test when they are missing or bwrap cannot open a box.
func requireMutantBwrap(t *testing.T) Binaries {
	t.Helper()
	r := Runner{}
	b, err := r.resolve(NetworkNone)
	if err != nil {
		t.Skipf("real mutant containment prerequisite unavailable: %v", err)
	}
	if err := r.probeBwrap(t.Context(), b.Bwrap); err != nil {
		t.Skipf("real bwrap unavailable: %v", err)
	}
	return b
}

// mutantProbeDirs returns a resolved workspace folder and a file path in a second folder that the box must not write.
func mutantProbeDirs(t *testing.T) (ws, outsideFile string) {
	t.Helper()
	ws, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outsideDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return ws, filepath.Join(outsideDir, "outside-write")
}

// runPrlimitProbe runs the invocation from prlimit on, without the systemd-run scope, and requires the OK line of the probe.
func runPrlimitProbe(t *testing.T, prlimit string, args []string) {
	t.Helper()
	start := slices.Index(args, prlimit)
	if start < 0 {
		t.Fatal("profile lost prlimit")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var stdout, stderr bytes.Buffer
	if err := util.RunCommandPassthrough(ctx, "", prlimit, nil, &stdout, &stderr, args[start+1:]...); err != nil {
		t.Fatalf("mutant containment probe failed: %v\n%s\n%s", err, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "SANDBOX_MUTANT_PROBE_OK") {
		t.Fatalf("probe did not report OK: %s %s", stdout.String(), stderr.String())
	}
}
