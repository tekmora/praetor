// SPDX-FileCopyrightText: 2027 lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2

package gating

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/admission"
)

// admittedConfig is devcontainerConfig for a run that praetorctl admit started in a scope with these limits.
func admittedConfig(t *testing.T, runtime *fakeRuntime, limits admission.ScopeLimits, err error) *stageConfig {
	t.Helper()
	repo, _ := devcontainerRepo(t)
	cfg := devcontainerConfig(t, repo, runtime)
	cfg.admittedLimits = func(context.Context) (*admission.ScopeLimits, error) { return &limits, err }
	return cfg
}

// Planted: an admitted push had 24 GiB for its scope, and the container it started ran without any limit beside three other builds.
// Positive: each container of an admitted run gets the memory, swap and cores of the run, and the report says so.
func TestDevcontainerGetsTheLimitsOfTheAdmittedRun(t *testing.T) {
	t.Setenv("GOMAXPROCS", "8")
	runtime := newFakeRuntime("go", "gcc")
	runtime.limits = "1073741824\n4096\n100000 100000\n"
	cfg := admittedConfig(t, runtime, admission.ScopeLimits{Memory: new(uint64(1 << 30)), Swap: new(uint64(4096)), Cores: 1}, nil)
	if err := resolveExecution(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := runPrefetchStage(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if len(runtime.calls) < 3 {
		t.Fatalf("%d containers started, want the probe, the check and the stage", len(runtime.calls))
	}
	for _, call := range runtime.calls {
		line := strings.Join(call.runArgs, " ")
		for _, want := range []string{"--memory 1073741824 --memory-swap 1073745920", "--cpus 1", "--env GOMAXPROCS=1"} {
			if !strings.Contains(line, want) {
				t.Errorf("%s %q runs without %q: %s", call.name, call.args, want, line)
			}
		}
	}
	if got := cfg.rep.Execution.String(); !strings.Contains(got, "with the limits of the admitted run: memory 1073741824 bytes, swap 4096 bytes, 1 CPUs") {
		t.Errorf("the report names no limits: %s", got)
	}
}

// Negative: an admitted run whose limits cannot be read, or that has none, builds no image and starts no container. Nor does it go on where the
// runtime gives a container more than the run has.
func TestDevcontainerRefusesWithoutTheLimits(t *testing.T) {
	gib := admission.ScopeLimits{Memory: new(uint64(1 << 30)), Swap: new(uint64(0)), Cores: 1}
	const drops = "does not hold the devcontainer to the limits of the admitted run"
	for name, tc := range map[string]struct {
		limits admission.ScopeLimits
		err    error
		inside string
		want   string
		starts bool
	}{
		"unreadable":          {err: errors.New("planted: permission denied"), want: "limits cannot be read, so no container is started: planted"},
		"no memory limit":     {limits: admission.ScopeLimits{Cores: 1}, want: "sets no memory limit, so no container is started"},
		"no memory at all":    {limits: admission.ScopeLimits{Memory: new(uint64)}, want: "sets no memory limit, so no container is started"},
		"runtime drops all":   {limits: gib, inside: "max\nmax\nmax 100000\n", want: drops, starts: true},
		"runtime gives more":  {limits: gib, inside: "2147483648\n0\n100000 100000\n", want: drops, starts: true},
		"runtime drops swap":  {limits: gib, inside: "1073741824\nmax\n100000 100000\n", want: drops, starts: true},
		"runtime drops cores": {limits: gib, inside: "1073741824\n0\nmax 100000\n", want: drops, starts: true},
		"more cores":          {limits: gib, inside: "1073741824\n0\n200000 100000\n", want: drops, starts: true},
		"no files inside":     {limits: gib, inside: "missing\nmissing\nmissing\n", want: "shows no memory.max, so its limits cannot be checked", starts: true},
		"no file for swap":    {limits: gib, inside: "1073741824\nmissing\n100000 100000\n", want: drops, starts: true},
		"no file for cores":   {limits: gib, inside: "1073741824\n0\nmissing\n", want: drops, starts: true},
		"another answer":      {limits: gib, inside: "1073741824\n", want: "read the limits inside the devcontainer", starts: true},
	} {
		t.Run(name, func(t *testing.T) {
			runtime := newFakeRuntime("go")
			runtime.limits = tc.inside
			cfg := admittedConfig(t, runtime, tc.limits, tc.err)
			err := resolveExecution(t.Context(), cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) || cfg.container != nil {
				t.Fatalf("err = %v, container %v, want a refusal with %q", err, cfg.container, tc.want)
			}
			if started := len(runtime.calls) > 0; started != tc.starts || len(runtime.built) > 0 != tc.starts {
				t.Errorf("containers started: %v, images built: %d, want %v", started, len(runtime.built), tc.starts)
			}
		})
	}
}

// Boundary: a run outside admission gives no limits and says so. A quota above the CPUs of the host, which docker refuses, becomes their number, and a
// scope without a swap limit hands on none. The check of the limits has the whole start bound of a container to itself.
func TestContainerLimitsBoundary(t *testing.T) {
	outside := newFakeRuntime("go")
	repo, _ := devcontainerRepo(t)
	cfg := devcontainerConfig(t, repo, outside)
	if err := resolveExecution(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if got := cfg.rep.Execution.String(); !strings.Contains(got, outsideAdmission) {
		t.Errorf("the report does not say that there are no limits: %s", got)
	}
	for _, call := range outside.calls {
		if slices.Contains(call.runArgs, "--memory") || slices.Contains(call.runArgs, "--cpus") {
			t.Errorf("limits outside admission: %q", call.runArgs)
		}
	}
	// Planted (review): rootless docker without a delegated cpu controller has no cpu.max, and a run without a quota was refused for that.
	rootless := newFakeRuntime("go")
	rootless.limits = "4096\nmissing\nmissing\n"
	if err := resolveExecution(t.Context(), admittedConfig(t, rootless, admission.ScopeLimits{Memory: new(uint64(4096))}, nil)); err != nil {
		t.Errorf("a container without files for limits nobody asked for: %v", err)
	}
	slow := newFakeRuntime("go")
	slow.limits, slow.startDelay = fmt.Sprintf("4096\nmax\n%d 100000\n", runtime.NumCPU()*100000), 1200*time.Millisecond
	cfg = admittedConfig(t, slow, admission.ScopeLimits{Memory: new(uint64(4096)), Cores: runtime.NumCPU() + 1}, nil)
	cfg.containerStart = 2 * time.Second
	if err := resolveExecution(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if got := cfg.container.limits; got.Memory != 4096 || got.Swap != nil || got.Cores != runtime.NumCPU() {
		t.Errorf("limits %s", got)
	}
}
