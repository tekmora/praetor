// SPDX-FileCopyrightText: 2027 lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"errors"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

// cgroupFiles are files of a cgroup tree by their path.
func cgroupFiles(files map[string]string) fstest.MapFS {
	tree := fstest.MapFS{}
	for name, text := range files {
		tree[name] = &fstest.MapFile{Data: []byte(text)}
	}
	return tree
}

// deniedFS refuses to open one file.
type deniedFS struct {
	fs.FS
	name string
}

func (d deniedFS) Open(name string) (fs.File, error) {
	if name == d.name {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return d.FS.Open(name)
}

// Positive: the limits of the own cgroup, and the least of it and the ones above. Boundary: no swap at all is a limit, a soft memory limit counts where
// its cgroup sets no hard one, and files that are not there set none.
func TestReadScopeLimits(t *testing.T) {
	process := cgroupFiles(map[string]string{"cgroup": "1:name=systemd:/x\n0::/user.slice/gate.scope\n"})
	own := "user.slice/gate.scope/"
	const gib = uint64(1 << 30)
	for name, tc := range map[string]struct {
		files map[string]string
		want  ScopeLimits
	}{
		"own scope": {map[string]string{own + "memory.max": "25769803776\n", own + "memory.high": "17179869184\n", own + "memory.swap.max": "max\n", own + "cpu.max": "200000 100000\n"},
			ScopeLimits{Memory: new(24 * gib), Cores: 2}},
		"less above": {map[string]string{own + "memory.max": "25769803776\n", "user.slice/memory.max": "1073741824\n", own + "cpu.max": "max 100000\n", "user.slice/cpu.max": "400000 100000\n"},
			ScopeLimits{Memory: new(gib), Cores: 4}},
		"more above":      {map[string]string{own + "memory.max": "1073741824\n", "user.slice/memory.max": "25769803776\n"}, ScopeLimits{Memory: new(gib)}},
		"soft limit":      {map[string]string{own + "memory.max": "max\n", own + "memory.high": "1073741824\n", "user.slice/memory.max": "25769803776\n"}, ScopeLimits{Memory: new(gib)}},
		"soft limit of 0": {map[string]string{own + "memory.high": "0\n", "user.slice/memory.high": "4096\n"}, ScopeLimits{Memory: new(uint64)}},
		"no swap":         {map[string]string{own + "memory.swap.max": "0\n", "user.slice/memory.swap.max": "4096\n"}, ScopeLimits{Swap: new(uint64)}},
		"no limits":       {map[string]string{own + "memory.max": "max\n", own + "cpu.max": "max 100000\n"}, ScopeLimits{}},
		"no such file":    {nil, ScopeLimits{}},
	} {
		if got, err := readScopeLimits(process, cgroupFiles(tc.files)); err != nil || !reflect.DeepEqual(*got, tc.want) {
			t.Errorf("%s: %+v, %v, want %+v", name, got, err, tc.want)
		}
	}
}

// Negative: what cannot be read or understood is an error and never "no limit".
func TestReadScopeLimits_Unreadable(t *testing.T) {
	member := func(text string) fs.FS { return cgroupFiles(map[string]string{"cgroup": text}) }
	memory := cgroupFiles(map[string]string{"a.scope/memory.max": "1024\n"})
	for name, tc := range map[string]struct {
		process, cgroups fs.FS
		want             string
	}{
		"no process file":   {fstest.MapFS{}, memory, "read the cgroup of this process"},
		"cgroup v1":         {member("4:cpuset,memory:/a\n"), memory, "cgroup v1 holds the memory limit"},
		"both versions":     {member("3:cpu,cpuacct:/a\n0::/a.scope\n"), memory, "cgroup v1 holds the cpu limit"},
		"another line":      {member("a.scope\n"), memory, "cgroup line"},
		"no line":           {member(""), memory, "no cgroup v2 path"},
		"path out of it":    {member("0::/../a.scope\n"), memory, "no cgroup v2 path"},
		"refused":           {member("0::/a.scope\n"), deniedFS{memory, "a.scope/memory.max"}, "read memory.max"},
		"not a number":      {member("0::/a.scope\n"), cgroupFiles(map[string]string{"a.scope/memory.max": "much\n"}), "read memory.max"},
		"empty":             {member("0::/a.scope\n"), cgroupFiles(map[string]string{"a.scope/memory.high": "\n"}), "memory.high: the file is empty"},
		"empty CPU quota":   {member("0::/a.scope\n"), cgroupFiles(map[string]string{"a.scope/cpu.max": ""}), "cpu.max: the file is empty"},
		"not a CPU quota":   {member("0::/a.scope\n"), cgroupFiles(map[string]string{"a.scope/cpu.max": "1 2 3\n"}), "cpu.max"},
		"deeper than bound": {member("0::/" + strings.Repeat("a/", maxCgroupDepth-1) + "b\n"), memory, "64 folders deep or more"},
	} {
		if got, err := readScopeLimits(tc.process, tc.cgroups); got != nil || err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %+v, %v, want an error with %q", name, got, err, tc.want)
		}
	}
	if _, err := readScopeLimits(member("0::/a.scope\n"), deniedFS{memory, "a.scope/memory.max"}); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("the cause is lost: %v", err)
	}
}

// Negative: a marker that no live admission of an ancestor stands behind, as one carried along from another host, makes no admitted run.
func TestAdmittedLimits_OtherMarkers(t *testing.T) {
	for _, marker := range []string{"", "x", "999999999"} {
		t.Setenv(LocalLeaseEnv, marker)
		if got, err := AdmittedLimits(t.Context()); got != nil || err != nil {
			t.Errorf("marker %q: %+v, %v", marker, got, err)
		}
	}
}
