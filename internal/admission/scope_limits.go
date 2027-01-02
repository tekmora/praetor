// SPDX-FileCopyrightText: 2027 lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
)

// LocalLeaseEnv names the variable by which a step started by a local `praetorctl admit` knows it: the process number of the admitting call.
const LocalLeaseEnv = "PRAETOR_ADMIT_LOCAL_LEASE_PID"

// maxCgroupDepth bounds the folders walked from a cgroup up to the root (HISS-02).
const maxCgroupDepth = 64

// ScopeLimits are limits that cgroups set, nil or zero for none. Memory is memory.max, or memory.high in a cgroup that sets that one alone.
type ScopeLimits struct {
	Memory, Swap *uint64
	Cores        int
}

// AdmittedLimits are the limits that hold a run which a local `praetorctl admit` started, nil for any other run. It needs cgroup v2, where one path
// names the cgroup of a process for every resource.
func AdmittedLimits(ctx context.Context) (*ScopeLimits, error) {
	admitted, err := InheritedLocalLease(ctx, os.Getenv(LocalLeaseEnv))
	if err != nil || !admitted {
		return nil, err
	}
	return readScopeLimits(os.DirFS("/proc/self"), os.DirFS("/sys/fs/cgroup"))
}

// readScopeLimits reads the limits of a process over its folder and the root of the cgroup files: for each the least of its own cgroup and of every
// one above it, since the kernel holds it to all of them.
func readScopeLimits(process, cgroups fs.FS) (*ScopeLimits, error) {
	membership, err := fs.ReadFile(process, "cgroup")
	if err != nil {
		return nil, fmt.Errorf("read the cgroup of this process: %w", err)
	}
	folder, err := unifiedCgroup(string(membership))
	if err != nil {
		return nil, err
	}
	limits := &ScopeLimits{}
	for range maxCgroupDepth {
		own, err := LimitsOf(func(name string) ([]byte, error) { return fs.ReadFile(cgroups, path.Join(folder, name)) })
		if err != nil {
			return nil, err
		}
		limits.Memory, limits.Swap = lesser(limits.Memory, own.Memory), lesser(limits.Swap, own.Swap)
		if own.Cores > 0 && (limits.Cores == 0 || own.Cores < limits.Cores) {
			limits.Cores = own.Cores
		}
		if folder == "." {
			return limits, nil
		}
		folder = path.Dir(folder)
	}
	return nil, fmt.Errorf("the cgroup of this process lies %d folders deep or more", maxCgroupDepth)
}

// unifiedCgroup returns the folder that /proc/self/cgroup names for cgroup v2. Where v1 holds memory or cpu, v2 has no files of them, and their
// absence would read as no limit.
func unifiedCgroup(membership string) (string, error) {
	folder := ""
	for line := range strings.Lines(membership) {
		fields := strings.SplitN(strings.TrimSuffix(line, "\n"), ":", 3)
		if len(fields) != 3 {
			return "", fmt.Errorf("cgroup line %q", line)
		}
		if own, rooted := strings.CutPrefix(fields[2], "/"); fields[0] == "0" && rooted {
			folder = path.Clean(own)
		}
		for controller := range strings.SplitSeq(fields[1], ",") {
			if controller == "memory" || controller == "cpu" {
				return "", fmt.Errorf("cgroup v1 holds the %s limit of this process, and only v2 is read", controller)
			}
		}
	}
	if folder == "" || !fs.ValidPath(folder) {
		return "", errors.New("this process has no cgroup v2 path")
	}
	return folder, nil
}

// LimitsOf reads the limits that one cgroup sets through read, which gets the name of a file. One that is not there sets no limit: the root has no
// limits, and a cgroup without a controller has no files of it.
func LimitsOf(read func(name string) ([]byte, error)) (ScopeLimits, error) {
	var limits ScopeLimits
	var high *uint64
	for name, into := range map[string]**uint64{"memory.max": &limits.Memory, "memory.high": &high, "memory.swap.max": &limits.Swap} {
		raw, err := readLimit(read, name)
		if err != nil {
			return ScopeLimits{}, err
		}
		if raw == nil {
			continue
		}
		value, unlimited, err := parseCgroupBytes(raw)
		if err != nil {
			return ScopeLimits{}, fmt.Errorf("read %s: %w", name, err)
		}
		if !unlimited {
			*into = &value
		}
	}
	if limits.Memory == nil {
		limits.Memory = high
	}
	raw, err := readLimit(read, "cpu.max")
	if raw == nil || err != nil {
		return limits, err
	}
	limits.Cores, _, err = parseCPUMaxCores(raw)
	return limits, err
}

// readLimit reads one limit file, nil for one that is not there. An empty one is an error, since the kernel writes none.
func readLimit(read func(name string) ([]byte, error), name string) ([]byte, error) {
	raw, err := read(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("read %s: %w", name, err)
	case strings.TrimSpace(string(raw)) == "":
		return nil, fmt.Errorf("read %s: the file is empty", name)
	}
	return raw, nil
}

// lesser returns the lower of two limits, nil for none.
func lesser(a, b *uint64) *uint64 {
	if a == nil || b != nil && *b < *a {
		return b
	}
	return a
}
