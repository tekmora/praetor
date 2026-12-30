// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// TestRemoteProbe_NamesTheLackingPrograms runs the probe an executor runs with only some programs on PATH: it names what a
// step would miss, and admission reads that executor as unfit.
func TestRemoteProbe_NamesTheLackingPrograms(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the probe runs in the Linux pod of an executor")
	}
	const noSetsid, noFlock, oldEnv = "setsid (util-linux)", "flock (util-linux)", "env --default-signal (GNU coreutils 8.31)"
	for _, tc := range []struct{ name, without, want string }{
		{"all there", "", ""},
		{"no setsid", "setsid", noSetsid},
		{"env without the switch", "env", oldEnv},
		{"no flock", "flock", noFlock},
		{"none of them", "setsid flock env", noSetsid + " " + noFlock + " " + oldEnv},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sections := probeWithout(t, tc.without)
			if got := strings.TrimSpace(string(sections[7])); got != tc.want {
				t.Errorf("lacking %q, want %q", got, tc.want)
			}
			reading := readingFromSections(Executor{Name: "home", Cores: listCores(4)}, sections)
			if errors.Is(reading.err, ErrExecutorUnfit) != (tc.want != "") {
				t.Errorf("unfit for %q: %v", tc.want, reading.err)
			}
		})
	}
}

// probeWithout runs the probe with a PATH that holds the programs it starts, without setsid or flock and with an env that knows no
// switch where without names them.
func probeWithout(t *testing.T, without string) [][]byte {
	t.Helper()
	bin := t.TempDir()
	for _, name := range []string{"sh", "timeout", "cat", "true", "env", "setsid", "flock"} {
		found, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("no %s on PATH: %v", name, err)
		}
		switch {
		case !strings.Contains(without, name):
			err = os.Symlink(found, filepath.Join(bin, name))
		case name == "env": // as the env of BusyBox: it refuses the switch
			// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a stub run through PATH needs the owner execute bit
			err = os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\necho 'env: unrecognized option' >&2\nexit 1\n"), 0o700)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ctx, err := util.WithCommandEnvironment(ctx, []string{"PATH=" + bin})
	if err != nil {
		t.Fatal(err)
	}
	out, err := util.RunCommandBytes(ctx, "", filepath.Join(bin, "sh"), 64<<10, "-c", remoteProbeCommand(Executor{WorkspaceRoot: t.TempDir()}, 0))
	if err != nil {
		t.Fatalf("probe: %v %s", err, out.Stderr)
	}
	sections, err := parseRemoteProbeSections(out.Stdout)
	if err != nil {
		t.Fatal(err)
	}
	return sections
}

// TestUnfit refuses only where every executor lacks a program: one that answers another way is still waited for.
func TestUnfit(t *testing.T) {
	lacking, down := executorReading{err: ErrExecutorUnfit}, executorReading{err: errors.New("connection refused")}
	for _, tc := range []struct {
		name     string
		readings []executorReading
		want     bool
	}{
		{"one, lacking", []executorReading{lacking}, true},
		{"all lacking", []executorReading{lacking, lacking}, true},
		{"one unreachable", []executorReading{lacking, down}, false},
		{"one readable", []executorReading{lacking, {cores: 4}}, false},
	} {
		if got := unfit(tc.readings); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
