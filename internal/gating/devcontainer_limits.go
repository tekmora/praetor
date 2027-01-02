// SPDX-FileCopyrightText: 2027 lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2

package gating

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"runtime"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/admission"
	"github.com/cordanaLLM/praetor/internal/devcontainer"
)

// outsideAdmission is what a run says whose containers get no limits, since no admission gave it any.
const outsideAdmission = "without limits: the run was not started by praetorctl admit"

// containerLimits are the limits a run hands on to its containers, and what the report says of them. The container belongs to the runtime's own
// service and not to the scope of the gate, so the scope does not hold it: a container without limits of its own takes what the machine has, next to
// every other admitted step. A quota above the CPUs of this process limits nothing, and docker refuses one above those of the host.
func containerLimits(ctx context.Context, admitted func(context.Context) (*admission.ScopeLimits, error)) (devcontainer.Limits, string, error) {
	own, err := admitted(ctx)
	if err != nil {
		return devcontainer.Limits{}, "", fmt.Errorf("the run is admitted and its limits cannot be read, so no container is started: %w", err)
	}
	if own == nil {
		return devcontainer.Limits{}, outsideAdmission, nil
	}
	if own.Memory == nil || *own.Memory == 0 {
		return devcontainer.Limits{}, "", errors.New("the run is admitted and its cgroup sets no memory limit, so no container is started: " +
			"praetorctl admit sets none where systemd offers no user scope, and a scope of its own inside the admitted step needs MemoryMax too")
	}
	limits := devcontainer.Limits{Memory: *own.Memory, Swap: own.Swap, Cores: min(own.Cores, runtime.NumCPU())}
	return limits, "with the limits of the admitted run: " + limits.String(), nil
}

// limitFiles are the limits a container is asked for, and limitsCheck prints a line for each with what the shell has built in. A runtime that cannot
// set one may drop it with a mere warning, as rootless docker does without cgroup delegation.
var limitFiles = []string{"memory.max", "memory.swap.max", "cpu.max"}

// noLimitFile stands for a file that is not there.
const noLimitFile = "missing"

const limitsCheck = `for f in memory.max memory.swap.max cpu.max; do v=` + noLimitFile + `; read -r v < "/sys/fs/cgroup/$f"; echo "$v"; done 2> /dev/null`

// limitsHold starts a container of an admitted run and refuses when it has more than the run.
func (d *devcontainerExec) limitsHold(ctx context.Context, base commandRunner, dir string) error {
	if d.limits.Memory == 0 {
		return nil
	}
	out, err := d.runner(base)(ctx, dir, "sh", "-c", limitsCheck)
	if err != nil {
		return fmt.Errorf("read the limits inside the devcontainer: %w", err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	got, err := limitsInside(lines)
	if err != nil {
		return err
	}
	if exceeds(d.limits, got) {
		return fmt.Errorf("%s does not hold the devcontainer to the limits of the admitted run (%s): it has %s in %s",
			d.image.Runtime.Name, d.limits, strings.Join(lines, ", "), strings.Join(limitFiles, ", "))
	}
	return nil
}

// exceeds tells whether a container has more than the limits it was asked for. A limit nobody asked for is not judged: without a CPU quota of the
// run a container may have no cpu.max at all, as under rootless docker.
func exceeds(asked devcontainer.Limits, has admission.ScopeLimits) bool {
	above := func(limit, got *uint64) bool { return limit != nil && (got == nil || *got > *limit) }
	if above(&asked.Memory, has.Memory) || above(asked.Swap, has.Swap) {
		return true
	}
	return asked.Cores > 0 && (has.Cores == 0 || has.Cores > asked.Cores)
}

// limitsInside reads the lines of limitsCheck. A file that is missing sets no limit, but without memory.max nothing of the cgroup shows.
func limitsInside(lines []string) (admission.ScopeLimits, error) {
	if len(lines) != len(limitFiles) {
		return admission.ScopeLimits{}, fmt.Errorf("read the limits inside the devcontainer: %q", lines)
	}
	if lines[0] == noLimitFile {
		return admission.ScopeLimits{}, errors.New("the devcontainer shows no memory.max, so its limits cannot be checked: it needs cgroup v2 and a cgroup namespace of its own, " +
			"which --cgroupns host in its runArgs takes away")
	}
	limits, err := admission.LimitsOf(func(name string) ([]byte, error) {
		if at := slices.Index(limitFiles, name); at >= 0 && lines[at] != noLimitFile {
			return []byte(lines[at]), nil
		}
		return nil, fs.ErrNotExist
	})
	if err != nil {
		return limits, fmt.Errorf("read the limits inside the devcontainer: %w", err)
	}
	return limits, nil
}
