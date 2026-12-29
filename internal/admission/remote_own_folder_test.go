// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// besideForeign runs the workspace script in a root that holds the run folder of someone else, with a folder in it that
// nobody may write. It returns the script's status once it ended, and requires that only the foreign folder is left, as
// it was. With cut the connection goes once the step has made the file $FIXTURE_READY.
func besideForeign(t *testing.T, step string, cut bool) int {
	t.Helper()
	root, fixture := t.TempDir(), t.TempDir()
	foreign := filepath.Join(root, "praetor-admit.foreign")
	sealed := filepath.Join(foreign, "sealed")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(sealed, 0o700); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(foreign, "plain") // a removal that gets this far takes it
	if err := errors.Join(os.WriteFile(filepath.Join(sealed, "kept"), nil, 0o600), os.WriteFile(plain, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a folder nobody may write is the case under test
	if err := os.Chmod(sealed, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the test folder gets its owner bits back so it can be removed
		if err := os.Chmod(sealed, 0o700); err != nil {
			t.Error(err)
		}
	})
	code := runWorkspaceIn(t, root, fixture, step, cut)
	left, err := os.ReadDir(root)
	info, statErr := os.Stat(sealed)
	_, plainErr := os.Stat(plain)
	if err != nil || statErr != nil || plainErr != nil || len(left) != 1 || left[0].Name() != "praetor-admit.foreign" || info.Mode().Perm() != 0o500 {
		t.Errorf("left in the root: %v (%v), the foreign folder %v (%v, %v)", left, err, info, statErr, plainErr)
	}
	return code
}

// runWorkspaceIn runs the workspace script with stub Git and a live lease in root and returns its status.
func runWorkspaceIn(t *testing.T, root, fixture, step string, cut bool) int {
	t.Helper()
	if err := os.WriteFile(filepath.Join(fixture, "memory.max"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	input, lease, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	sendRunWord(t, lease)
	ready := filepath.Join(fixture, "ready")
	env := util.FilterEnvironment(os.Environ(), func(name string) bool { return strings.HasPrefix(strings.ToUpper(name), "GIT_") })
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	ctx, err = util.WithCommandEnvironment(ctx, append(env, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"PRAETOR_ADMIT_CGROUP_DIR="+fixture, "FIXTURE_READY="+ready, "PRAETOR_ADMIT_GOCACHE_KIB=0"))
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- closeWhenReady(ctx, lease, ready, cut) }()
	err = util.RunCommandPassthrough(ctx, "", "sh", input, io.Discard, io.Discard, "-c", "git() { :; }\n"+remoteWorkspaceScript,
		"workspace", "fixture", root, "0", "sha1", "head", "tree", ".", "1", "1", writesWord(false), limitSeconds(time.Minute), "sh", "-c", step)
	cancel()
	if err := errors.Join(<-closed, input.Close(), closeLease(lease)); err != nil {
		t.Fatal(err)
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		return exit.ExitCode()
	}
	t.Fatalf("workspace script: %v", err)
	return 0
}

// closeWhenReady closes the lease, as a lost connection does, once the file ready exists. Without cut it does nothing.
func closeWhenReady(ctx context.Context, lease *os.File, ready string, cut bool) error {
	if !cut {
		return nil
	}
	for range 1000 {
		if _, err := os.Stat(ready); err == nil {
			return closeLease(lease)
		}
		if ctx.Err() != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return errors.New("the step never said it was ready")
}

// TestRemoteWorkspace_OwnFolderOnly ends a run in every way there is: its own folder goes each time, also with folders in
// it that the step left unwritable, and the folder of someone else stays as it was.
func TestRemoteWorkspace_OwnFolderOnly(t *testing.T) {
	eachWorkspaceShell(t, func(t *testing.T) {
		for _, tc := range []struct {
			name, step string
			cut        bool
			want       int
		}{
			{"normal exit", "echo x >made", false, 0},
			{"failed step", "exit 7", false, 7},
			{"cancel", `kill -TERM "$PPID"; sleep 20`, false, 143},
			{"interrupt", `kill -INT "$PPID"; sleep 20`, false, 130},
			{"hang up", `kill -HUP "$PPID"; sleep 20`, false, 129},
			{"cut connection", `: >"$FIXTURE_READY"; sleep 20`, true, 143},
			{"unwritable folders, as a module cache", "mkdir -p m/x && echo x >m/x/f && chmod -R a-w m", false, 0},
			{"a sealed folder", "mkdir -p d/e && chmod 000 d", false, 0},
			{"unwritable folders, failed step", "mkdir -p m/x && chmod -R a-w m && exit 3", false, 3},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := besideForeign(t, tc.step, tc.cut); got != tc.want {
					t.Errorf("status %d, want %d", got, tc.want)
				}
			})
		}
	})
}
