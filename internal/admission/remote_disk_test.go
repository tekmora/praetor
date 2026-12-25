// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// TestRemoteDiskNeedKiB reads the step's free-disk need: 6 GiB by default, whole GiB from 1 to 1024 from the
// environment, anything else refused.
func TestRemoteDiskNeedKiB(t *testing.T) {
	cases := []struct {
		value   string
		want    uint64
		wantErr bool
	}{
		{"", defaultRemoteDiskGiB << 20, false},
		{"1", 1 << 20, false},
		{"1024", 1024 << 20, false},
		{"0", 0, true},
		{"1025", 0, true},
		{"-1", 0, true},
		{"2.5", 0, true},
		{"six", 0, true},
	}
	for _, tc := range cases {
		t.Setenv(remoteDiskEnv, tc.value)
		got, err := remoteDiskNeedKiB()
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("%s=%q: got (%d, %v), want %d, error %v", remoteDiskEnv, tc.value, got, err, tc.want, tc.wantErr)
		}
	}
}

// TestRemoteCommand_PassesDiskNeed passes the disk need right after the job count, where the script reads ${10}.
func TestRemoteCommand_PassesDiskNeed(t *testing.T) {
	executor := Executor{Name: "build-executor-0", WorkspaceRoot: "/workspace"}
	command := remoteCommand(executor, Step{Argv: []string{"true"}}, gitSnapshot{}, time.Minute, 3, 1, 6291456)
	want := " " + util.QuotePOSIXShellArg("3") + " " + util.QuotePOSIXShellArg("6291456") + " "
	if !strings.Contains(command, want) {
		t.Fatalf("remote command lacks the disk need after the job count %q: %s", want, command)
	}
}

// diskFixture runs the real workspace wrapper with stub Git, a fake df reporting avail KiB under the root, a fake
// cgroup and a live stdin lease; it returns the wrapper's exit code, its combined output and the workspace root.
func diskFixture(t *testing.T, avail, need, step string) (int, string, string) {
	t.Helper()
	skipUnlessWorkspaceHost(t)
	root, fixture, bin := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(fixture, "memory.max"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeDF := "#!/bin/sh\nprintf 'Filesystem 1024-blocks Used Available Capacity Mounted on\\n'\n" +
		"printf '/dev/fixture 100 0 %s 0%% /\\n' \"$FAKE_DF_AVAIL\"\n"
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the df stub needs the owner execute bit.
	if err := os.WriteFile(filepath.Join(bin, "df"), []byte(fakeDF), 0o700); err != nil {
		t.Fatal(err)
	}
	input, lease, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := errors.Join(input.Close(), lease.Close()); err != nil && !errors.Is(err, os.ErrClosed) {
			t.Error(err)
		}
	})
	env := util.FilterEnvironment(os.Environ(), func(name string) bool {
		return strings.HasPrefix(strings.ToUpper(name), "GIT_") || strings.ToUpper(name) == "PATH"
	})
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	ctx, err = util.WithCommandEnvironment(ctx, append(env, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "FAKE_DF_AVAIL="+avail,
		"PRAETOR_ADMIT_CGROUP_DIR="+fixture))
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	err = util.RunCommandPassthrough(ctx, "", "sh", input, &output, &output, "-c", workspaceFixtureDriver,
		"driver", "git() { :; }\n"+remoteWorkspaceScript, "workspace", "fixture", root, "0", "sha1", "head", "tree", ".",
		"1", "1", need, "sh", "-c", step)
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, output.String(), root
	case errors.As(err, &exit):
		return exit.ExitCode(), output.String(), root
	default:
		t.Fatalf("workspace fixture: %v, output %q", err, output.String())
		return 0, "", ""
	}
}

// assertRootEmpty fails when the run left anything under the workspace root.
func assertRootEmpty(t *testing.T, root string) {
	t.Helper()
	if files, err := os.ReadDir(root); err != nil || len(files) != 0 {
		t.Fatalf("workspace root not empty after the run: %v, %v", files, err)
	}
}

// TestRemoteWorkspace_FreeDiskProbe plants order engine-executor-per-run-cache-20261213: free disk below the step's
// need, or an unreadable df answer, refuses by name before the bundle is unpacked and the step never starts; enough
// free disk runs the step.
func TestRemoteWorkspace_FreeDiskProbe(t *testing.T) {
	const marker = "step ran"
	step := "echo '" + marker + "'"
	cases := []struct {
		name, avail, want string
		code              int
	}{
		{"below need", "1023", "free disk under", 1},
		{"unreadable", "n/a", "free disk under", 1},
		{"enough", "4096", marker, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, output, root := diskFixture(t, tc.avail, "1024", step)
			if code != tc.code || !strings.Contains(output, tc.want) {
				t.Fatalf("avail %s KiB, need 1024 KiB: exit %d, output %q; want exit %d naming %q", tc.avail, code, output,
					tc.code, tc.want)
			}
			if tc.code != 0 && strings.Contains(output, marker) {
				t.Fatalf("a refused run started its step: %q", output)
			}
			assertRootEmpty(t, root)
		})
	}
}

// TestRemoteWorkspace_CachesInsideRun puts GOCACHE, GOTMPDIR and PIP_CACHE_DIR inside the run's own directory, beside
// the checkout, and the exit cleanup removes them with it.
func TestRemoteWorkspace_CachesInsideRun(t *testing.T) {
	step := `printf '%s\n%s\n%s\n%s\n' "$GOCACHE" "$GOTMPDIR" "$PIP_CACHE_DIR" "$(pwd -P)"; test -d "$GOTMPDIR"`
	code, output, root := diskFixture(t, "4096", "1024", step)
	if code != 0 {
		t.Fatalf("step exit %d, output %q", code, output)
	}
	lines := strings.Split(output, "\n")
	if len(lines) < 4 {
		t.Fatalf("step output %q", output)
	}
	physicalRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	top := filepath.Dir(filepath.Dir(lines[0]))
	if !strings.HasPrefix(top, filepath.Join(physicalRoot, "praetor-admit.")) && !strings.HasPrefix(top, filepath.Join(root, "praetor-admit.")) {
		t.Fatalf("GOCACHE %q is not inside a run directory under %q", lines[0], root)
	}
	want := []string{filepath.Join(top, "cache", "go-build"), filepath.Join(top, "cache", "tmp"), filepath.Join(top, "cache", "pip")}
	for i, w := range want {
		if lines[i] != w {
			t.Errorf("cache variable %d = %q, want %q", i, lines[i], w)
		}
	}
	if filepath.Base(lines[3]) != "src" || filepath.Base(filepath.Dir(lines[3])) != filepath.Base(top) {
		t.Errorf("step ran in %q, want the checkout %q", lines[3], filepath.Join(top, "src"))
	}
	assertRootEmpty(t, root)
}
