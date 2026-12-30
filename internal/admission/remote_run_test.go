// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// TestRunRemoteSnapshot_CancelClosesLease proves SSH stays open for cleanup after cancellation.
func TestRunRemoteSnapshot_CancelClosesLease(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	var stderr bytes.Buffer
	code, err := runSnapshotOver(ctx, t, cancelLeaseSSH, Step{Stdout: cancelOnSSHReady(cancel), Stderr: &stderr})
	if code != 0 || !errors.Is(err, context.Canceled) || stderr.String() != "remote cleanup complete\n" {
		t.Fatalf("cancelled SSH = (%d, %v), stderr %q", code, err, stderr.String())
	}
}

// runSnapshotOver runs step on a fixture executor that the shell script ssh stands for.
func runSnapshotOver(ctx context.Context, t *testing.T, ssh string, step Step) (int, error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake SSH requires a POSIX shell")
	}
	plantCommand(t, "ssh", ssh)
	bundle, err := os.CreateTemp(t.TempDir(), "bundle")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := bundle.Close(); err != nil {
			t.Error(err)
		}
	})
	executor := Executor{Name: "fixture", SSHHost: "fixture", SSHUser: "fixture"}
	return runRemoteSnapshot(ctx, executor, step, gitSnapshot{}, bundle, time.Minute, 1, 1)
}

var errDiskFull = errors.New("no space left here")

// failingWriter takes nothing of what a step writes.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errDiskFull }

// TestRunRemoteSnapshot_CutTwice names each stream once, and a lost session still says that the note on the checkout may be
// missing beside output that was not taken.
func TestRunRemoteSnapshot_CutTwice(t *testing.T) {
	const green = "IFS= read -r word || exit 3\necho text\necho \"praetor-admit-step-complete $word 0\" >&2"
	_, err := runSnapshotOver(t.Context(), t, green, Step{Stdout: failingWriter{}, Stderr: failingWriter{}})
	if err == nil || strings.Count(err.Error(), "standard output of the step is cut here") != 1 || strings.Count(err.Error(), "standard error of the step is cut here") != 1 {
		t.Errorf("both streams: %v", err)
	}
	for _, tc := range []struct {
		end  string
		note bool
	}{{"", false}, {"\nexit 255", true}} {
		var stderr strings.Builder
		_, err := runSnapshotOver(t.Context(), t, green+tc.end, Step{Stdout: failingWriter{}, Stderr: &stderr})
		if !errors.Is(err, errDiskFull) || strings.Contains(stderr.String(), "the connection ended after the step ended green") != tc.note {
			t.Errorf("end %q: %v, stderr %q", tc.end, err, stderr.String())
		}
	}
}

// TestRunRemoteSnapshot_LocalOutput keeps the status a step reported and says that its output was not taken here, on
// either stream, with SSH ending well and with a connection lost afterwards. A writer that takes all adds nothing.
func TestRunRemoteSnapshot_LocalOutput(t *testing.T) {
	const report = "IFS= read -r word || exit 3\necho text\necho \"praetor-admit-step-complete $word "
	for _, tc := range []struct {
		name, ssh      string
		stdout, stderr io.Writer
		code           int
		cut            bool
	}{
		{"both taken", report + "0\" >&2", io.Discard, io.Discard, 0, false},
		{"stdout cut, green", report + "0\" >&2", failingWriter{}, io.Discard, 0, true},
		{"stderr cut, green", report + "0\" >&2", io.Discard, failingWriter{}, 0, true},
		{"stdout cut, red", report + "7\" >&2\nexit 7", failingWriter{}, io.Discard, 7, true},
		{"stdout cut, green, then lost", report + "0\" >&2\nexit 255", failingWriter{}, io.Discard, 0, true},
		{"taken, green, then lost", report + "0\" >&2\nexit 255", io.Discard, io.Discard, 0, false},
		{"stdout cut, no report", "IFS= read -r word; echo text", failingWriter{}, io.Discard, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, err := runSnapshotOver(t.Context(), t, tc.ssh, Step{Stdout: tc.stdout, Stderr: tc.stderr})
			if code != tc.code || errors.Is(err, errDiskFull) != tc.cut || !tc.cut && err != nil {
				t.Fatalf("(%d, %v), want %d and output cut %v", code, err, tc.code, tc.cut)
			}
			if err != nil && strings.Count(err.Error(), errDiskFull.Error()) != 1 {
				t.Errorf("said more than once: %v", err)
			}
		})
	}
}

type cancelOnSSHReady context.CancelFunc

func (cancel cancelOnSSHReady) Write(p []byte) (int, error) {
	cancel()
	return len(p), nil
}

const cancelLeaseSSH = `IFS= read -r word || exit 3
printf 'ready\n'
if IFS= read -r unexpected; then exit 2; fi
printf 'remote cleanup complete\n' >&2
`

// TestRemoteWorkspace_LeaseEOFInCheckoutPreventsLaunch closes the lease during git read-tree.
func TestRemoteWorkspace_LeaseEOFInCheckoutPreventsLaunch(t *testing.T) {
	script := replaceWorkspaceLine(t, remoteWorkspaceScript, `git read-tree --reset -u "$tree"`,
		"exec </dev/null")
	script = replaceWorkspaceLine(t, script, "setsid env ", "sleep 0.1\nsetsid env ")
	script = replaceWorkspaceLine(t, script, `bash -c 'rc=0; IFS= read`, `bash -c 'sleep 1; rc=0; IFS= read`)
	script = replaceWorkspaceLine(t, script, `runner=$!
born_of "$runner"`, `runner=$!
born_of "$runner"
sleep 0.1`)
	runWorkspaceFixture(t, script, "echo 'step started'; exec sleep 10")
}

// TestRemoteWorkspace_TermDuringPIDPublication checks for live children after wrapper cleanup.
func TestRemoteWorkspace_TermDuringPIDPublication(t *testing.T) {
	for _, child := range []string{"watcher", "runner"} {
		t.Run(child, func(t *testing.T) {
			record := child + "=$!"
			script := replaceWorkspaceLine(t, remoteWorkspaceScript, record,
				`printf '%s\n' "$!" > "$FIXTURE_CHILD_PID"
kill -TERM "$parent"
`+record)
			runWorkspaceFixture(t, script, "exec sleep 10")
		})
	}
}

// TestRemoteWorkspace_CancelDoesNotWaitForTheStep plants a wait for the lease watcher that returns only after the step
// ended, as Bash did when the watcher's TERM interrupted the wait for the step. The step ignores TERM, so it runs on to
// its end unless the cleanup sends KILL before it waits.
func TestRemoteWorkspace_CancelDoesNotWaitForTheStep(t *testing.T) {
	skipUnlessWorkspaceHost(t)
	fixture := t.TempDir()
	release, survived := filepath.Join(fixture, "release"), filepath.Join(fixture, "survived")
	testsupport.MakeFIFO(t, release)
	t.Setenv("FIXTURE_RELEASE", release)
	t.Setenv("FIXTURE_SURVIVED", survived)
	// The step holds the pipe before it cancels, so a release that reaches it alive is never lost.
	runWorkspaceFixture(t, lostWatcherStatus+remoteWorkspaceScript,
		`trap "" TERM; exec 8<>"$FIXTURE_RELEASE"; kill -TERM "$PPID"; read -r unused <&8; : > "$FIXTURE_SURVIVED"`)
	if _, err := os.Stat(survived); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the step ran on after the cancel: %v", err)
	}
}

// TestRemoteWorkspace_StepKeepsSIGPIPE requires SIGPIPE at its default in the step: a shell that ignored the signal would
// pass that on, and a step that writes into a closed pipe would run on.
func TestRemoteWorkspace_StepKeepsSIGPIPE(t *testing.T) {
	eachWorkspaceShell(t, func(t *testing.T) {
		if status := workspaceStatus(t, remoteWorkspaceScript, "kill -PIPE $$; exit 3", nil); status != 141 {
			t.Fatalf("a step that signals itself with SIGPIPE ended with %d, want 141", status)
		}
	})
}

// TestRemoteWorkspace_ClosedStderrRemovesWorkspace closes the reading end of the wrapper's stderr, as a lost SSH session
// does. Wherever the shell then has a message, before the step or after it, the workspace still goes and the exit status
// is the one the wrapper gives with stderr open.
func TestRemoteWorkspace_ClosedStderrRemovesWorkspace(t *testing.T) {
	const folder, checkout = `cd -- "./$prefix"`, `git read-tree --reset -u "$tree"`
	eachWorkspaceShell(t, func(t *testing.T) {
		for _, tc := range []struct{ name, line, replacement, step string }{
			{"refused working directory", folder, "cd -- ..", "exit 7"},
			{"step folder not in the tree", folder, "cd -- ./absent", "exit 7"},
			{"child killed before the step", checkout, "sh -c 'kill -KILL $$'", "exit 7"},
			{"step end", "", "", "exit 7"},
			{"signalled step", "", "", "kill -KILL $$"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				script := remoteWorkspaceScript
				if tc.line != "" {
					script = replaceWorkspaceLine(t, script, tc.line, tc.replacement)
				}
				want := workspaceStatus(t, script, tc.step, nil)
				if got := workspaceStatus(t, script, tc.step, closedPipe(t)); got != want {
					t.Fatalf("exit status %d with stderr closed, %d with it open", got, want)
				}
			})
		}
	})
}

// TestRemoteWorkspace_StatusBeforeListing stops the wrapper where it lists the checkout after the step, as a connection
// that drops then does. The status is out already, except that of a green step that may still be refused.
func TestRemoteWorkspace_StatusBeforeListing(t *testing.T) {
	const listing = `if [ -n "$before" ] && after=$(listing); then`
	eachWorkspaceShell(t, func(t *testing.T) {
		for _, tc := range []struct{ name, writes, step, want string }{
			{"red step", "report", "exit 1", "praetor-admit-step-complete head 1\n"},
			{"green step", "report", "exit 0", "praetor-admit-step-complete head 0\n"},
			{"red step that must not write", "refuse", "exit 1", "praetor-admit-step-complete head 1\n"},
			{"green step that must not write", "refuse", "exit 0", ""},
		} {
			script := replaceWorkspaceLine(t, remoteWorkspaceScript, listing, "kill -TERM $$\n"+listing)
			script = replaceWorkspaceLine(t, script, "writes=$1", "writes="+tc.writes)
			output, err := runWorkspaceWrapper(t, script, tc.step, nil)
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 143 || output != tc.want {
				t.Errorf("%s: %v, output %q, want %q", tc.name, err, output, tc.want)
			}
		}
	})
}

// eachWorkspaceShell runs test with sh being dash and with sh being bash: an executor's sh is one of the two.
func eachWorkspaceShell(t *testing.T, test func(t *testing.T)) {
	t.Helper()
	skipUnlessWorkspaceHost(t)
	for _, name := range []string{"dash", "bash"} {
		t.Run(name, func(t *testing.T) {
			path, err := exec.LookPath(name)
			if err != nil {
				t.Skipf("local shell unavailable: %v", err)
			}
			bin := t.TempDir()
			if err := os.Symlink(path, filepath.Join(bin, "sh")); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			test(t)
		})
	}
}

// workspaceStatus returns the exit status of a wrapper run that has to fail.
func workspaceStatus(t *testing.T, script, step string, stderr io.Writer) int {
	t.Helper()
	_, err := runWorkspaceWrapper(t, script, step, stderr)
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("wrapper ended without an exit status: %v", err)
	}
	return exit.ExitCode()
}

// closedPipe returns the writing end of a pipe whose reading end is closed, as stderr is once SSH is gone.
func closedPipe(t *testing.T) *os.File {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := writer.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	return writer
}

// lostWatcherStatus stands in for the shell's wait: waiting for the watcher first releases the step, if it still
// lives, and returns only after it ended.
const lostWatcherStatus = `wait() {
    if [ "$1" = "$watcher" ] && [ -n "$runner" ]; then
        echo release 1<>"$FIXTURE_RELEASE"
        command wait "$runner" || :
    fi
    command wait "$@"
}
`

// skipUnlessWorkspaceHost skips the full wrapper fixture off its executor platform. The wrapper targets
// Linux executors with GNU coreutils and Bash (docs/guides/admission.md); BSD head refuses the zero-byte
// bundle read (`head -c 0`), so the fixture runs on Linux only, and it needs sh on the PATH.
func skipUnlessWorkspaceHost(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skipf("workspace wrapper targets Linux executors with GNU coreutils, not %s", runtime.GOOS)
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skipf("workspace wrapper requires sh: %v", err)
	}
}

// replaceWorkspaceLine inserts fixture behavior at a specific point in the remote wrapper.
func replaceWorkspaceLine(t *testing.T, script, original, replacement string) string {
	t.Helper()
	if strings.Count(script, original) != 1 {
		t.Fatalf("fixture insertion point not unique: %q", original)
	}
	return strings.Replace(script, original, replacement, 1)
}

// runWorkspaceFixture runs the wrapper for a step that is cancelled: exit status 143 and no output.
func runWorkspaceFixture(t *testing.T, script, step string) {
	t.Helper()
	output, err := runWorkspaceWrapper(t, script, step, nil)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 143 || output != "" {
		t.Fatalf("workspace cancellation: %v, output %q", err, output)
	}
}

// sendRunWord sends the word of a run ahead of its bundle, as the client does: here "head", which the end lines of these
// fixtures name.
func sendRunWord(t *testing.T, lease *os.File) {
	t.Helper()
	if _, err := lease.WriteString("head\n"); err != nil {
		t.Fatal(err)
	}
}

// runWorkspaceWrapper runs the real workspace wrapper with stub Git and a live stdin lease and requires the workspace
// gone. A nil stderr goes into the returned output.
func runWorkspaceWrapper(t *testing.T, script, step string, stderr io.Writer) (string, error) {
	t.Helper()
	skipUnlessWorkspaceHost(t)
	root, fixture := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(fixture, "memory.max"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	input, lease, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := errors.Join(input.Close(), lease.Close()); err != nil {
			t.Error(err)
		}
	})
	sendRunWord(t, lease)
	env := util.FilterEnvironment(os.Environ(), func(name string) bool {
		return strings.HasPrefix(strings.ToUpper(name), "GIT_")
	})
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	ctx, err = util.WithCommandEnvironment(ctx, append(env, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"PRAETOR_ADMIT_CGROUP_DIR="+fixture, "FIXTURE_CHILD_PID="+filepath.Join(fixture, "child.pid"), "PRAETOR_ADMIT_GOCACHE_KIB=0"))
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if stderr == nil {
		stderr = &output
	}
	err = util.RunCommandPassthrough(ctx, "", "sh", input, &output, stderr, "-c", workspaceFixtureDriver,
		"driver", "git() { :; }\n"+script, "workspace", "fixture", root, "0", "sha1", "head", "tree", ".", "1", "1", writesWord(false),
		limitSeconds(time.Minute), "sh", "-c", step)
	if files, readErr := os.ReadDir(root); readErr != nil || len(files) != 0 {
		t.Fatalf("workspace was not cleaned: %v, %v (wrapper: %v)", files, readErr, err)
	}
	return output.String(), err
}

const workspaceFixtureDriver = `
script=$1
shift
sh -c "$script" "$@"
rc=$?
if [ -s "$FIXTURE_CHILD_PID" ]; then
    IFS= read -r pid < "$FIXTURE_CHILD_PID"
    if kill -0 "$pid" 2>/dev/null; then
        kill -KILL "$pid" 2>/dev/null || :
        echo 'fixture child still alive' >&2
        exit 1
    fi
fi
exit "$rc"
`
