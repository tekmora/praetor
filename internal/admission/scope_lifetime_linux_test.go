// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package admission

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// TestScopeMainLifetime plants a held wrapper lease while only a detached child survives.
func TestScopeMainLifetime(t *testing.T) {
	root := openTestRoot(t, t.TempDir())
	plantPeerLease(t, filepath.Join(root.Name(), "100-step.lock"), 0, true)
	proc, _ := useProcFixture(t)
	writeProcStat(t, proc, 101, strings.Replace(statWithParent(101, 1), "fixture", "keyboxd", 1))
	for _, tc := range []struct {
		name, identity string
		want           int
	}{
		{"starting", "", 1}, {"live", "101 0", 1}, {"daemon_only", "102 1", 0}, {"reused_pid", "101 9", 0}, {"malformed", "bad", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.identity != "" {
				if err := root.WriteFile("100-step.main", []byte(tc.identity+"\n0::/admit-test.scope\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for _, sessions := range []map[string]bool{nil, {}} {
				n, err := scanExecutorLeases(t.Context(), localExecutor, "", root, sessions)
				if err != nil || n != tc.want {
					t.Errorf("occupied = %d, %v, want %d", n, err, tc.want)
				}
			}
		})
	}
}

// scopedFixture isolates every executable and resolves GNUPGHOME through the child context.
func scopedFixture(t *testing.T, config, stub string) (context.Context, Step, *bytes.Buffer, string) {
	t.Helper()
	home, bin := t.TempDir(), t.TempDir()
	t.Setenv("GNUPGHOME", t.TempDir())
	t.Setenv("PATH", bin)
	ctx, err := util.WithCommandEnvironmentEntry(t.Context(), "GNUPGHOME", home)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "common.conf"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	scopeStub(t, bin, "systemd-run", `
case "$*" in *" true") exit 0;; esac
printf 'scope\n' >> "$GNUPGHOME/log"
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
 if [ "$1" = -- ]; then shift; exec "$@"; fi
 shift
done
exit 2`)
	if stub != "" {
		scopeStub(t, bin, "gpgconf", `
if [ "$1" = --list-dirs ]; then echo "$GNUPGHOME"; exit 0; fi
printf '%s\n' "$*" >> "$GNUPGHOME/log"
`+stub)
	}
	out := new(bytes.Buffer)
	s := Step{Label: "stub", Argv: []string{"/bin/sh", "-c", `echo job >> "$GNUPGHOME/log"`}, Limits: Limits{"8G", "12G", "0"}, Stderr: out}
	return ctx, s, out, home
}

// TestScopePrelaunch exercises the actual outer runner without invoking GnuPG or a user manager.
func TestScopePrelaunch(t *testing.T) {
	for _, tc := range []struct {
		name, config, stub, launches string
		warning                      bool
	}{
		{"enabled", "# comment\n use-keyboxd \n", "exit 0", "--launch keyboxd\n--launch gpg-agent\n", false},
		{"absent", "use-keyboxd", "", "", false},
		{"no_autostart", "use-keyboxd\nno-autostart", "exit 1", "", false},
		{"disabled", "# use-keyboxd\n", "exit 1", "", false},
		{"failure", "use-keyboxd", "echo private >&2; exit 1", "--launch keyboxd\n--launch gpg-agent\n", true},
		{"hang", "use-keyboxd", "exec /bin/sleep 5", "--launch keyboxd\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, s, out, home := scopedFixture(t, tc.config, tc.stub)
			started := time.Now()
			if err := Run(ctx, s); err != nil {
				t.Fatal(err)
			}
			if elapsed := time.Since(started); elapsed >= 3*time.Second {
				t.Errorf("job delayed by %s", elapsed)
			}
			log, err := os.ReadFile(filepath.Join(home, "log"))
			if err != nil || string(log) != tc.launches+"scope\njob\n" {
				t.Errorf("order %q, error %v", log, err)
			}
			if strings.Contains(out.String(), "private") || strings.Contains(out.String(), "gpgconf") != tc.warning || strings.Count(out.String(), "\n") > 1 {
				t.Errorf("status: %q", out)
			}
		})
	}
}

// TestScopeDaemonSurvives uses a new session and a bounded file handshake so a
// successful launch must still be running after the job has returned.
func TestScopeDaemonSurvives(t *testing.T) {
	if _, err := os.Stat("/usr/bin/setsid"); err != nil {
		t.Skip("fixture requires util-linux setsid")
	}
	ctx, s, out, home := scopedFixture(t, "use-keyboxd", `
if [ "$2" = keyboxd ]; then
 /usr/bin/setsid /bin/sh -c '
  echo ready > "$GNUPGHOME/ready"
  for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
   if [ -f "$GNUPGHOME/returned" ]; then echo alive > "$GNUPGHOME/alive"; exit; fi
   /bin/sleep .05
  done
 ' </dev/null >/dev/null 2>&1 &
 for i in 1 2 3 4 5 6 7 8 9 10; do
  if [ -f "$GNUPGHOME/ready" ]; then exit 0; fi
  /bin/sleep .02
 done
 exit 1
fi`)
	s.Argv = []string{"/bin/sh", "-c", `test -f "$GNUPGHOME/ready"`}
	if err := Run(ctx, s); err != nil || out.Len() != 0 {
		t.Fatalf("job: %v, %s", err, out)
	}
	if err := os.WriteFile(filepath.Join(home, "returned"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	awaitScopeFile(t, filepath.Join(home, "alive"))
}

// awaitScopeFile bounds the wait for a fixture process to announce readiness.
func awaitScopeFile(t *testing.T, path string) {
	t.Helper()
	for range 200 {
		if info, err := os.Stat(path); err == nil && info.Size() > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("fixture did not publish %q", path)
}

// TestScopePublishedCommand holds a real command at stdin, then counts its lease
// after exit while the wrapper deliberately continues to hold the flock.
func TestScopePublishedCommand(t *testing.T) {
	ctx, step, _, home := scopedFixture(t, "", "")
	ctx = WithLocalLeaseTempRoot(ctx, t.TempDir())
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, drop, err := pollingWaiter(time.Millisecond).WaitLocalStep(ctx, &step, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := drop(); err != nil {
			t.Error(err)
		}
	})
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reader.Close(); err != nil {
			t.Error(err)
		}
	}()
	step.Stdin = reader
	step.StopLeftovers = true
	step.Argv = []string{"/bin/sh", "-ec", `test "$1" = 'a $b' && test -f /proc/$$/fd/9 || exit 3
 echo "$$" > "$GNUPGHOME/ready"
 read -r line || exit 0`, "job", "a $b"}
	done := make(chan error, 1)
	go func() { done <- Run(ctx, step) }()
	t.Cleanup(func() {
		if err := writer.Close(); err != nil {
			t.Error(err)
		}
	})
	awaitScopeFile(t, filepath.Join(home, "ready"))
	root := openTestRoot(t, filepath.Dir(step.mainPath))
	checkPublishedCount(t, ctx, root, 1)
	if _, err := writer.WriteString("done\n"); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	checkPublishedCount(t, ctx, root, 0)
	if err := drop(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(step.mainPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("sidecar after release: %v", err)
	}
}

// checkPublishedCount checks the same locked peer scan used by direct reservations.
func checkPublishedCount(t *testing.T, ctx context.Context, root *os.Root, want int) {
	t.Helper()
	n, err := countExecutorLeases(ctx, localExecutor, "", root)
	if err != nil || n != want {
		t.Errorf("live count = %d, %v, want %d", n, err, want)
	}
}

// TestScopeLeftovers plants both reported incidents, duplicate membership, and
// daemon names that opt-in cleanup must leave alone.
func TestScopeLeftovers(t *testing.T) {
	proc, _ := useProcFixture(t)
	old := scopeCgroupRoot
	scopeCgroupRoot = t.TempDir()
	t.Cleanup(func() { scopeCgroupRoot = old })
	const unit = "admit-push.scope"
	dir := filepath.Join(scopeCgroupRoot, unit)
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- owner search bit required in the fixture
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	out := new(bytes.Buffer)
	s := Step{Stderr: out, mainPath: filepath.Join(dir, "job.main")}
	writeScopeFile(t, s.mainPath, "17 94\n0::/"+unit+"\n")
	writeScopeFile(t, filepath.Join(dir, "cgroup.procs"), "101\n102\n102\n103\n104\n")
	for i, name := range [...]string{"keyboxd", "praetorctl", "gpg-agent", "dirmngr"} {
		pid := 101 + i
		writeProcStat(t, proc, pid, statWithParent(pid, 1))
		writeScopeFile(t, filepath.Join(proc, strconv.Itoa(pid), "comm"), name+"\n")
	}
	s.reportScope(t.Context(), unit, time.Now())
	if strings.Count(out.String(), unit+" age=") != 4 || !strings.Contains(out.String(), `name="praetorctl"`) || !strings.Contains(out.String(), `name="keyboxd"`) {
		t.Fatalf("missing or duplicate status: %q", out)
	}
	out.Reset()
	s.StopLeftovers = true
	s.reportScope(t.Context(), unit, time.Now())
	if strings.Count(out.String(), "daemon preserved") != 3 || strings.Contains(out.String(), "sent SIGTERM") {
		t.Fatalf("cleanup: %q", out)
	}
	out.Reset()
	s.reportScope(t.Context(), "admit-other.scope", time.Now())
	if !strings.Contains(out.String(), "cannot verify") || strings.Contains(out.String(), "pid=") {
		t.Fatalf("foreign scope: %q", out)
	}
}

// writeScopeFile writes a private simulated procfs or cgroup entry.
func writeScopeFile(t *testing.T, path, value string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestScopeStopOwnedChild binds SIGTERM to one disposable fixture child. A wrong
// marker, tick or cgroup must leave that same child alive for the positive case.
func TestScopeStopOwnedChild(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dir := t.TempDir()
	ready, marker := filepath.Join(dir, "ready"), filepath.Join(dir, "marker")
	writeScopeFile(t, marker, "")
	done := make(chan error, 1)
	go func() {
		done <- util.RunCommandPassthrough(ctx, "", "/bin/sh", nil, nil, nil, "-ec",
			`exec 9< "$1"; echo "$$" > "$2"; exec /bin/sleep 15`, "fixture", marker, ready)
	}()
	awaitScopeFile(t, ready)
	pid, identity, group := scopeChildIdentity(t, ctx, ready)
	wrong, err := os.Stat(ready)
	if err != nil {
		t.Fatal(err)
	}
	s := Step{marker: wrong}
	err = s.stopMember(ctx, pid, identity, group)
	if errors.Is(err, os.ErrNoHandle) {
		t.Skip("Linux pidfd unavailable")
	}
	if err == nil {
		t.Fatal("different lease marker was accepted")
	}
	s.marker, err = os.Stat(marker)
	if err != nil {
		t.Fatal(err)
	}
	if s.stopMember(ctx, pid, identity+"0", group) == nil || s.stopMember(ctx, pid, identity, group+"-foreign") == nil {
		t.Fatal("wrong process or cgroup accepted")
	}
	if err := s.stopMember(ctx, pid, identity, group); err != nil {
		t.Fatal(err)
	}
	assertScopeTermination(t, ctx, <-done)
}

// assertScopeTermination distinguishes the requested signal from timeout or a normal exit.
func assertScopeTermination(t *testing.T, ctx context.Context, err error) {
	t.Helper()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || ctx.Err() != nil {
		t.Fatalf("fixture child status: %v, context %v", err, ctx.Err())
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || status.Signal() != syscall.SIGTERM {
		t.Fatalf("expected SIGTERM, got %v", exit)
	}
}

// scopeChildIdentity reads only the PID, start tick and cgroup of our fixture child.
func scopeChildIdentity(t *testing.T, ctx context.Context, ready string) (int, string, string) {
	t.Helper()
	raw, err := os.ReadFile(ready)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.TrimSpace(string(raw))
	pid, ok := localLeaseOwnerPID(text)
	if !ok {
		t.Fatalf("bad fixture PID %q", text)
	}
	identity, err := localProcessIdentity(ctx, pid)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(localProcRoot, text, "cgroup"))
	if err != nil {
		t.Fatal(err)
	}
	return pid, identity, strings.TrimSuffix(string(data), "\n")
}

// TestWaitLocalStepRefusal leaves no association on invalid or cancelled reservations.
func TestWaitLocalStepRefusal(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, step := range []*Step{nil, {Label: "cancelled", mainPath: "stale"}} {
		_, release, err := pollingWaiter(time.Millisecond).WaitLocalStep(ctx, step, 1)
		if err == nil || release != nil || (step != nil && step.mainPath != "") {
			t.Fatalf("invalid reservation: step=%+v err=%v", step, err)
		}
	}
}
