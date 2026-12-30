// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
	"os"
	"path/filepath"
	"testing"
)

// TestSessionReservationCollision plants a duplicate tick reservation and requires the second live launch to be refused.
func TestSessionReservationCollision(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry")
	ok, err := reserveSessionTick(t.Context(), path, 42, os.Getpid())
	if err != nil || !ok {
		t.Fatalf("first reservation: %v %v", ok, err)
	}
	ok, err = reserveSessionTick(t.Context(), path, 42, os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("second live launch acquired the same start tick")
	}
}

// TestSessionReservationStaleAndReadError plants a dead owner and malformed registry and requires stale reclamation and invalid data rejection.
func TestSessionReservationStaleAndReadError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry")
	if err := os.WriteFile(path, []byte(`{"42":{"owner":2147483647,"released":false}}`), 0600); err != nil {
		t.Fatal(err)
	}
	ok, err := reserveSessionTick(t.Context(), path, 42, os.Getpid())
	if err != nil || !ok {
		t.Fatalf("stale owner: %v %v", ok, err)
	}
	if err := os.WriteFile(path, []byte(`invalid`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := reserveSessionTick(t.Context(), path, 43, os.Getpid()); err == nil {
		t.Fatal("invalid registry accepted")
	}
}

// TestSessionRegistryHelperErrors exercises load, clock, validation and owner-identity failures.
func TestSessionRegistryHelperErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry")
	clockErr := errors.New("clock failed")
	if _, err := loadSessionRegistry(path, func() (uint64, error) { return 0, clockErr }); !errors.Is(err, clockErr) {
		t.Fatalf("clock error: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"bad":{"owner":1,"released":false}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSessionRegistry(path, func() (uint64, error) { return 1, nil }); err == nil {
		t.Fatal("invalid registry key accepted")
	}
	if _, err := mutateSessionRegistry(map[string]sessionReservation{}, 1, -1, false); err == nil {
		t.Fatal("missing owner accepted")
	}
}

// TestSessionReservationLockDeadline holds the registry lock and requires a competing reservation to honor its deadline.
func TestSessionReservationLockDeadline(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	release, busy, err := util.LockPrivateFile(root, "registry.lock", os.O_RDWR|os.O_CREATE, "test")
	if err != nil || busy {
		t.Fatalf("lock: %v %v", busy, err)
	}
	defer func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if _, err := reserveSessionTick(ctx, filepath.Join(dir, "registry"), 1, os.Getpid()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lock error: %v", err)
	}
}

// writeProc writes a fake /proc tree: path below root to content.
func writeProc(root string, files map[string]string) error {
	for name, data := range files {
		path := filepath.Join(root, name)
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fake /proc directory needs the owner search bit to hold entries
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			return err
		}
	}
	return nil
}

// plantProc is writeProc for the setup of a test.
func plantProc(t *testing.T, root string, files map[string]string) {
	t.Helper()
	if err := writeProc(root, files); err != nil {
		t.Fatal(err)
	}
}

// sessionTree is the tree of a started session: pasta 10, bwrap 11 and the init 12, which is process 2 of the namespace.
func sessionTree() map[string]string {
	return map[string]string{
		"10/task/10/children": "11", "11/status": "Name: bwrap\nNSpid:\t11\t1\n",
		"11/task/11/children": "12", "12/status": "Name: init\nNSpid:\t12\t2\t1\n", "12/task/12/children": "",
	}
}

// TestSessionChildrenWalk plants a process tree with namespace IDs and requires the matching init or an error for a missing match.
func TestSessionChildrenWalk(t *testing.T) {
	root := t.TempDir()
	plantProc(t, root, sessionTree())
	pid, err := findSessionInit(root, 10, 2)
	if err != nil || pid != 12 {
		t.Fatalf("walk: %d %v", pid, err)
	}
	if _, err := findSessionInit(root, 10, 3); err == nil || !strings.Contains(err.Error(), "no NSpid match") {
		t.Fatalf("missing match: %v", err)
	}
}

// TestSessionChildrenWalk_ProcessGone: a process that ended between the listing and its read is skipped on every level, the
// one the walk starts from is needed, and any other failure of a read still ends the walk.
func TestSessionChildrenWalk_ProcessGone(t *testing.T) {
	for _, tc := range []struct {
		name, refusal string
		tree          map[string]string // laid over sessionTree
	}{
		{"first level, no status", "", map[string]string{"10/task/10/children": "13 11"}},
		{"second level, no status", "", map[string]string{"11/task/11/children": "14 12"}},
		{"status read, tasks gone", "", map[string]string{"10/task/10/children": "15 11", "15/status": "Name: sh\nNSpid:\t15\n"}},
		{"thread gone", "", map[string]string{"11/task/16/comm": "bwrap"}},
		{"nothing but ended processes", "no NSpid match", map[string]string{"10/task/10/children": "13 14"}},
		{"status is no file", "session children walk", map[string]string{"10/task/10/children": "17 11", "17/status/x": ""}},
		{"listed tasks are a file", "session children walk", map[string]string{"10/task/10/children": "18 11", "18/status": "Name: sh\nNSpid:\t18\n", "18/task": ""}},
		{"listed children are a folder", "session children walk", map[string]string{"11/task/19/children/x": ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			tree := sessionTree()
			maps.Copy(tree, tc.tree)
			plantProc(t, root, tree)
			pid, err := findSessionInit(root, 10, 2)
			if tc.refusal == "" && (err != nil || pid != 12) {
				t.Errorf("walk: %d %v", pid, err)
			}
			if tc.refusal != "" && (err == nil || !strings.Contains(err.Error(), tc.refusal)) {
				t.Errorf("walk: %d %v, want %q", pid, err, tc.refusal)
			}
		})
	}
	if _, err := findSessionInit(t.TempDir(), 10, 2); !util.ProcessGone(err) {
		t.Errorf("the process the walk starts from is gone: %v", err)
	}
}

// TestThreadChildren_EndAfterListing holds the two ends apart that a read after the listing cannot tell: of a thread, which is skipped,
// and of the process, which is reported as gone.
func TestThreadChildren_EndAfterListing(t *testing.T) {
	for _, tc := range []struct {
		name, removed string
		tree          map[string]string
		want          []int
		gone          bool
	}{
		{"process", "10", map[string]string{"10/task/10/children": "11", "10/task/16/children": ""}, nil, true},
		{"every thread", "10/task/16", map[string]string{"10/task/16/children": "", "10/comm": "pasta"}, nil, false},
		{"one thread of two", "10/task/16", map[string]string{"10/task/10/children": "11 12", "10/task/16/children": ""}, []int{11, 12}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			plantProc(t, root, tc.tree)
			task := filepath.Join(root, "10", "task")
			listed, err := os.ReadDir(task)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(filepath.Join(root, tc.removed)); err != nil {
				t.Fatal(err)
			}
			got, err := threadChildren(task, listed)
			if util.ProcessGone(err) != tc.gone || (err != nil && !tc.gone) || !slices.Equal(got, tc.want) {
				t.Errorf("children %v, error %v; want %v, gone %v", got, err, tc.want, tc.gone)
			}
		})
	}
}

// TestOwnerIsStale: an owner that is absent, ended during the read or has another start tick is stale; an unread one is an error.
func TestOwnerIsStale(t *testing.T) {
	entry := sessionReservation{Owner: 7, OwnerStartTick: 100}
	for _, tc := range []struct {
		name  string
		entry sessionReservation
		start uint64
		err   error
		want  bool
		fails bool
	}{
		{"absent", entry, 0, &os.PathError{Op: "open", Path: "/proc/7/stat", Err: syscall.ENOENT}, true, false},
		{"ended during the read", entry, 0, &os.PathError{Op: "read", Path: "/proc/7/stat", Err: syscall.ESRCH}, true, false},
		{"unread", entry, 0, &os.PathError{Op: "open", Path: "/proc/7/stat", Err: syscall.EACCES}, false, true},
		{"alive", entry, 100, nil, false, false},
		{"number used again", entry, 101, nil, true, false},
		{"no recorded start", sessionReservation{Owner: 7}, 101, nil, false, false},
	} {
		got, err := ownerIsStale(tc.entry, tc.start, tc.err)
		if got != tc.want || (err != nil) != tc.fails {
			t.Errorf("%s: %v %v", tc.name, got, err)
		}
	}
}

// TestSessionChildrenWalk_ProcessEndsDuringWalk ends fifty listed processes one after another while the tree is walked, the
// last listed one first, so the walk meets some that are there and some that are gone.
func TestSessionChildrenWalk_ProcessEndsDuringWalk(t *testing.T) {
	for range 40 {
		root := t.TempDir()
		tree := sessionTree()
		var listed []string
		for pid := range 50 {
			name := strconv.Itoa(20 + pid)
			listed = append(listed, name)
			tree[name+"/status"] = "Name: sh\nNSpid:\t" + name + "\n"
			tree[name+"/task/"+name+"/children"] = ""
		}
		tree["10/task/10/children"] = strings.Join(listed, " ") + " 11"
		plantProc(t, root, tree)
		started, ended := make(chan struct{}), make(chan error, 1)
		go func() {
			var errs error
			close(started)
			for _, name := range slices.Backward(listed) {
				errs = errors.Join(errs, os.RemoveAll(filepath.Join(root, name)))
			}
			ended <- errs
		}()
		<-started
		pid, err := findSessionInit(root, 10, 2)
		if removeErr := <-ended; removeErr != nil {
			t.Fatal(removeErr)
		}
		if err != nil || pid != 12 {
			t.Fatalf("walk: %d %v", pid, err)
		}
	}
}

// TestSessionInvocationArguments exercises direct and container invocations and requires both handshake layouts to be valid.
func TestSessionInvocationArguments(t *testing.T) {
	for _, container := range []bool{false, true} {
		t.Run(strconv.FormatBool(container), func(t *testing.T) { checkSessionInvocation(t, container) })
	}
}

// checkSessionInvocation builds an invocation for the selected mode and requires its FIFO arguments and container PID option.
func checkSessionInvocation(t *testing.T, container bool) {
	t.Helper()
	command := []string{"/test", "--flag"}
	inv := Invocation{Path: "/usr/bin/bwrap", Args: loopbackArguments(command)}
	if container {
		var err error
		inv, err = publishRunner("").publishCommand("/usr/bin/bwrap", command)
		if err != nil {
			t.Fatal(err)
		}
	}
	got, actual, err := sessionInvocation(inv, "/usr/bin/sh", "/info", "/block", "/pid", command)
	if err != nil || actual != container {
		t.Fatalf("mode: %v %v", actual, err)
	}
	for _, v := range []string{"/info", "/block", "--info-fd", "--block-fd"} {
		if !slices.Contains(got.Args, v) {
			t.Errorf("missing %q in %q", v, got.Args)
		}
	}
	checkSessionDescriptors(t, got.Args)
	if slices.Contains(got.Args, "--pid") != container {
		t.Errorf("pid mode: %q", got.Args)
	}
	script := fifoOpener
	if container {
		script = strings.Replace(namespaceRangeScript, `shift 2; exec "$@"`, `shift 2; `+fifoOpener, 1)
	}
	if !slices.Contains(got.Args, script) {
		t.Errorf("missing opener: %q", got.Args)
	}
}

// checkSessionDescriptors verifies the values associated with the FIFO flags.
func checkSessionDescriptors(t *testing.T, args []string) {
	t.Helper()
	for flag, value := range map[string]string{"--info-fd": "3", "--block-fd": "4"} {
		index := slices.Index(args, flag)
		if index < 0 || index+1 >= len(args) || args[index+1] != value {
			t.Errorf("%s must be paired with %s: %q", flag, value, args)
		}
	}
}

// TestSessionLogicalLaunchRetries plants tick collisions and requires a successful retry or failure after sixteen attempts.
func TestSessionLogicalLaunchRetries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry")
	ctx := t.Context()
	owner := os.Getpid()
	first, err := reserveSessionTick(ctx, path, 42, owner)
	if err != nil || !first {
		t.Fatalf("first launch: %v %v", first, err)
	}
	ticks := []uint64{42, 43}
	count := 0
	err = retrySession(ctx, func() (bool, error) {
		tick := ticks[count]
		count++
		reserved, err := reserveSessionTick(ctx, path, tick, owner)
		return !reserved, err
	}, func(context.Context, time.Duration) error { return nil })
	if err != nil || count != 2 {
		t.Fatalf("second launch: attempts=%d err=%v", count, err)
	}
	count = 0
	err = retrySession(ctx, func() (bool, error) {
		count++
		reserved, err := reserveSessionTick(ctx, path, 42, owner)
		return !reserved, err
	}, func(context.Context, time.Duration) error { return nil })
	if err == nil || count != 16 {
		t.Fatalf("collision bound: attempts=%d err=%v", count, err)
	}
}

// TestSessionHandshakeWithFakeSandbox plants a fake sandbox and requires the FIFO handshake to release it after reservation.
func TestSessionHandshakeWithFakeSandbox(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", dir)
	fake := filepath.Join(dir, "sandbox")
	script := fmt.Sprintf(`#!/bin/sh
umask 077
printf '{"child-pid":%%s}\n' "$$" >&3
tick=$(awk '{print $22}' /proc/$$/stat)
i=0
while ! grep -Fq "\"$tick\":" %q 2>/dev/null; do
  i=$((i+1)); [ "$i" -lt 400 ] || exit 2; sleep 0.01
done
dd bs=1 count=1 <&4 >/dev/null 2>/dev/null || exit 1
printf released
`, filepath.Join(dir, fmt.Sprintf("praetor-testexec-%d.registry", os.Getuid())))
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the fake sandbox script runs through PATH and needs the owner execute bit
	if err := os.WriteFile(fake, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err := runSession(ctx, Invocation{Path: fake, Args: []string{"--", "/test"}}, "/bin/sh", []string{"/test"}, nil, &out, io.Discard)
	if err != nil || out.String() != "released" {
		t.Fatalf("handshake output=%q error=%v", out.String(), err)
	}
}

// TestSessionHandshakeLimit_Boundary_LoadedHost keeps the handshake as patient as the second try of the probe before it, and the hold of an
// entry as short as it was: each start reads every entry under the lock.
func TestSessionHandshakeLimit_Boundary_LoadedHost(t *testing.T) {
	if sessionHandshakeTimeout != startLimits[1] || sessionHandshakeTimeout < 4*startLimits[0] {
		t.Errorf("handshake %s, probe %v", sessionHandshakeTimeout, startLimits)
	}
	if sessionMaxReservationAge != 1000 || sessionTickHold != 1100 {
		t.Errorf("reservation within %d ticks, held for %d", sessionMaxReservationAge, sessionTickHold)
	}
}

// TestSessionHandshake_Positive_LateStart runs a sandbox that reports its init after more than the five seconds of the first probe.
func TestSessionHandshake_Positive_LateStart(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", dir)
	fake := filepath.Join(dir, "sandbox")
	script := "#!/bin/sh\nsleep 5.5\nsh -c 'printf \"{\\\"child-pid\\\":%s}\\n\" \"$$\" >&3; dd bs=1 count=1 <&4 >/dev/null 2>/dev/null || exit 1; printf released'\n"
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the fake sandbox must be executable by its owner
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := runSession(t.Context(), Invocation{Path: fake, Args: []string{"--", "/test"}}, "/bin/sh", []string{"/test"}, nil, &out, io.Discard); err != nil || out.String() != "released" {
		t.Errorf("output %q, %v", out.String(), err)
	}
}

// TestSessionHandshake_Negative_SilentSandbox ends the wait at the limit and names it.
func TestSessionHandshake_Negative_SilentSandbox(t *testing.T) {
	late, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	planted := errors.New("planted")
	if got := handshakeError(t.Context(), late, planted); !errors.Is(got, planted) || !strings.Contains(got.Error(), "limit of 30s") {
		t.Errorf("at the limit: %v", got)
	}
	for _, got := range []error{handshakeError(late, late, planted), handshakeError(t.Context(), t.Context(), planted)} {
		if !errors.Is(got, planted) || strings.Contains(got.Error(), "limit") {
			t.Errorf("without the limit: %v", got)
		}
	}
	if err := handshakeError(t.Context(), late, nil); err != nil {
		t.Errorf("no error: %v", err)
	}
}

// TestSessionHandshake_Negative_EarlyEndOfPasta reports a sandbox that ends before the PID file of pasta is there at once.
func TestSessionHandshake_Negative_EarlyEndOfPasta(t *testing.T) {
	done := make(chan error, 1)
	done <- errors.New("planted exit 7")
	started := time.Now()
	_, err := hostSessionPID(t.Context(), filepath.Join(t.TempDir(), "absent"), 1, done)
	if err == nil || !strings.Contains(err.Error(), "planted exit 7") || time.Since(started) > sessionHandshakeTimeout/3 {
		t.Errorf("%v after %s", err, time.Since(started))
	}
}

// TestSessionRetryReplaysInput requires a collision retry to receive the complete original input.
func TestSessionRetryReplaysInput(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", dir)
	fake := filepath.Join(dir, "sandbox")
	registry := filepath.Join(dir, fmt.Sprintf("praetor-testexec-%d.registry", os.Getuid()))
	script := fmt.Sprintf(`#!/bin/sh
umask 077
if [ ! -f %q ]; then
  : > %q
  tick=$(awk '{print $22}' /proc/$$/stat)
  printf '{"%%s":{"owner":%%s,"owner_start_tick":%%s,"released":false}}' "$tick" "$$" "$tick" > %q
fi
printf '{"child-pid":%%s}\n' "$$" >&3
dd bs=1 count=1 <&4 >/dev/null 2>/dev/null || exit 1
cat
`, filepath.Join(dir, "first"), filepath.Join(dir, "first"), registry)
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the fake sandbox must be executable by its owner
	if err := os.WriteFile(fake, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err := runSession(ctx, Invocation{Path: fake, Args: []string{"--", "/test"}}, "/bin/sh", []string{"/test"}, strings.NewReader("whole input"), &out, io.Discard)
	if err != nil || out.String() != "whole input" {
		t.Fatalf("retry output=%q error=%v", out.String(), err)
	}
}

// TestSessionInputFiles preserves file descriptors.
func TestSessionInputFiles(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "input")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	})
	if sessionInput(t.Context(), file, make(chan struct{})) != file {
		t.Fatal("file input was replaced")
	}
}

// TestSessionReleaseError requires a failed release to cancel and collect the child.
func TestSessionReleaseError(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "closed")
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	childErr := errors.New("child failed")
	done := make(chan error, 1)
	done <- childErr
	cancelled := false
	err = releaseSessionChild(file, done, func() { cancelled = true }, make(chan struct{}))
	if !cancelled || !errors.Is(err, childErr) || !strings.Contains(err.Error(), "release session sandbox") {
		t.Fatalf("cancelled=%v error=%v", cancelled, err)
	}
}

// TestSessionHandshakeError verifies cancellation when the child exits before reporting its identity.
func TestSessionHandshakeError(t *testing.T) {
	files, err := newSessionFiles()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := files.close(); err != nil {
			t.Error(err)
		}
	})
	done := make(chan error, 1)
	childErr := errors.New("child failed")
	done <- childErr
	cancelled := false
	_, collision, err := sessionHandshake(t.Context(), files, false, done, func() { cancelled = true })
	if collision || !cancelled || !errors.Is(err, childErr) {
		t.Fatalf("collision=%v cancelled=%v error=%v", collision, cancelled, err)
	}
}

// TestSessionReadDeadline requires a stalled read to return when its context expires.
func TestSessionReadDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	unblock := make(chan struct{})
	go func() { time.Sleep(100 * time.Millisecond); close(unblock) }()
	_, err := sessionRead(ctx, func() (int, error) { <-unblock; return 0, nil })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("stalled read error: %v", err)
	}
}

// TestSessionStartTickReader plants a stat record with nested parentheses and requires its tick while rejecting a missing record.
func TestSessionStartTickReader(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "123")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fake /proc/<pid> directory needs the owner search bit to hold entries
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	stat := "123 (name ) nested) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 98 0"
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0600); err != nil {
		t.Fatal(err)
	}
	tick, err := procStartTick(root, 123)
	if err != nil || tick != 98 {
		t.Fatalf("tick=%d error=%v", tick, err)
	}
	if _, err := procStartTick(root, 124); err == nil {
		t.Fatal("missing stat accepted")
	}
}

// TestSessionReleasedTickHeld plants a released reservation and requires it to remain unavailable through the retention boundary.
func TestSessionReleasedTickHeld(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry")
	ctx := t.Context()
	now := uint64(42)
	clock := func() (uint64, error) { return now, nil }
	update := func(owner int, release bool) (bool, error) {
		return updateSessionRegistryWithClock(ctx, path, 42, owner, release, clock)
	}
	ok, err := update(os.Getpid(), false)
	checkSessionReservation(t, ok, err, true)
	if _, err = update(os.Getpid(), true); err != nil {
		t.Fatal(err)
	}
	ok, err = update(os.Getpid(), false)
	checkSessionReservation(t, ok, err, false)
	now += sessionTickHold
	ok, err = update(os.Getpid(), false)
	checkSessionReservation(t, ok, err, false)
	now++
	ok, err = update(os.Getpid(), false)
	checkSessionReservation(t, ok, err, true)
	entries, err := readSessionRegistry(path)
	if err != nil || entries["42"].Owner != os.Getpid() || entries["42"].Released {
		t.Fatalf("replacement: %v %v", entries, err)
	}
}

// TestSessionLateReservationRefused rejects attempts delayed beyond the safe retention window.
func TestSessionLateReservationRefused(t *testing.T) {
	if sessionTickHold <= sessionMaxReservationAge {
		t.Fatal("retention must exceed the reservation age limit")
	}
	path := filepath.Join(t.TempDir(), "registry")
	tick := uint64(42)
	now := tick + sessionMaxReservationAge
	ok, err := reserveFreshSessionTickWithClock(t.Context(), path, tick, os.Getpid(), func() (uint64, error) { return now, nil })
	if err != nil || ok {
		t.Fatalf("late reservation: %v %v", ok, err)
	}
	now--
	ok, err = reserveFreshSessionTickWithClock(t.Context(), path, tick, os.Getpid(), func() (uint64, error) { return now, nil })
	if err != nil || !ok {
		t.Fatalf("timely reservation: %v %v", ok, err)
	}
}

// checkSessionReservation checks a reservation result and requires the expected outcome without an error.
func checkSessionReservation(t *testing.T, got bool, err error, want bool) {
	t.Helper()
	if err != nil || got != want {
		t.Fatalf("reservation: got %v want %v error %v", got, want, err)
	}
}

// TestSessionRetryBeyondFourCollisions plants repeated collisions and requires jittered retries through success and the sixteen-attempt limit.
func TestSessionRetryBeyondFourCollisions(t *testing.T) {
	if err := checkSessionCollisionRetries(t, 6, 7, 6); err != nil {
		t.Fatalf("unexpected retry error: %v", err)
	}
	err := checkSessionCollisionRetries(t, 16, 16, 15)
	if err == nil || !strings.Contains(err.Error(), "collision") || !strings.Contains(err.Error(), "16 attempts") {
		t.Fatalf("expected 16-attempt collision error, got %v", err)
	}
}

// checkSessionCollisionRetries runs retrySession for the planted collision count and verifies attempt, wait, and 10-40 ms delay bounds.
func checkSessionCollisionRetries(t *testing.T, collisions, wantAttempts, wantWaits int) error {
	t.Helper()
	count, waits := 0, 0
	waiter := func(_ context.Context, delay time.Duration) error {
		waits++
		if delay < 10*time.Millisecond || delay > 40*time.Millisecond {
			t.Errorf("delay: %v", delay)
		}
		return nil
	}
	err := retrySession(t.Context(), func() (bool, error) {
		count++
		return count <= collisions, nil
	}, waiter)
	if count != wantAttempts || waits != wantWaits {
		t.Fatalf("attempts=%d want=%d waits=%d want=%d error=%v", count, wantAttempts, waits, wantWaits, err)
	}
	return err
}

// TestSessionReusedOwnerPruned rejects an old reservation whose live PID has a different start tick.
func TestSessionReusedOwnerPruned(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry")
	owner := os.Getpid()
	start, err := procStartTick("/proc", owner)
	if err != nil {
		t.Fatal(err)
	}
	data := fmt.Sprintf(`{"42":{"owner":%d,"owner_start_tick":%d,"released":false}}`, owner, start+1)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	ok, err := reserveSessionTick(t.Context(), path, 42, owner)
	if err != nil || !ok {
		t.Fatalf("reused owner was retained: %v %v", ok, err)
	}
}

// TestSessionPrivateTempDirectory rejects a pre-planted link in the temporary root.
func TestSessionPrivateTempDirectory(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("TMPDIR", root)
	private := filepath.Join(root, fmt.Sprintf("praetor-testexec-%d", os.Getuid()))
	if err := os.Symlink(t.TempDir(), private); err != nil {
		t.Fatal(err)
	}
	files, err := newSessionFiles()
	if err == nil {
		if closeErr := files.close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal("pre-planted private directory symlink accepted")
	}
	if !strings.Contains(err.Error(), "private session directory") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestSessionLiveOwnerRetained preserves an old reservation when its owner identity still matches.
func TestSessionLiveOwnerRetained(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry")
	owner := os.Getpid()
	start, err := procStartTick("/proc", owner)
	if err != nil {
		t.Fatal(err)
	}
	data := fmt.Sprintf(`{"42":{"owner":%d,"owner_start_tick":%d,"released":false}}`, owner, start)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	ok, err := reserveSessionTick(t.Context(), path, 42, owner)
	if err != nil || ok {
		t.Fatalf("live owner not retained: %v %v", ok, err)
	}
}

// TestSessionRegistryWriteLimit preserves the previous registry when the encoded limit is exceeded.
func TestSessionRegistryWriteLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry")
	entry := sessionReservation{Owner: 1}
	prefix := `{"":` + `{"owner":1,"owner_start_tick":0,"released":false}}`
	key := strings.Repeat("1", sessionRegistryLimit-len(prefix))
	exact := map[string]sessionReservation{key: entry}
	if err := writeSessionRegistry(path, exact); err != nil {
		t.Fatal(err)
	}
	if _, err := readSessionRegistry(path); err != nil {
		t.Fatal(err)
	}
	if err := writeSessionRegistry(path, map[string]sessionReservation{key + "1": entry}); err == nil {
		t.Fatal("oversized registry accepted")
	}
	got, err := readSessionRegistry(path)
	if err != nil || len(got) != 1 || got[key] != entry {
		t.Fatalf("previous registry lost: %v", err)
	}
}

// sessionStreamWriteTimeout bounds the streaming fixture write; it equals the 1 s attempt
// context, so the success path keeps the window it had before the bound.
const sessionStreamWriteTimeout = time.Second

// errSessionInputWriteStalled marks a fixture write closed by its timeout path.
var errSessionInputWriteStalled = errors.New("stalled session input write")

// TestSessionStreamingInput starts the child before supplying input and keeps the pipe open until then.
func TestSessionStreamingInput(t *testing.T) {
	script := "printf '{\"child-pid\":%s}\\n' \"$$\" >&3\ndd bs=1 count=1 <&4 >/dev/null 2>/dev/null || exit 1\ncat\n"
	out, writeErr, runErr := runStreamingSession(t, script)
	if writeErr != nil {
		t.Fatalf("stalled session input write: %v (session error: %v)", writeErr, runErr)
	}
	if runErr != nil || out != "stream" {
		t.Fatalf("output=%q error=%v", out, runErr)
	}
}

// TestSessionStreamingInputHandshakeFails requires a post-start handshake failure to bound the blocked pipe write and report the session error.
func TestSessionStreamingInputHandshakeFails(t *testing.T) {
	_, writeErr, runErr := runStreamingSession(t, "exit 1\n")
	if !errors.Is(writeErr, errSessionInputWriteStalled) {
		t.Fatalf("expected stalled write error, got %v (session error: %v)", writeErr, runErr)
	}
	if runErr == nil {
		t.Fatal("expected session handshake error")
	}
}

// runStreamingSession launches a fake sandbox that touches a start marker before executing body, then streams input and collects its exit error.
func runStreamingSession(t *testing.T, body string) (string, error, error) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", dir)
	fake := filepath.Join(dir, "sandbox")
	marker := filepath.Join(dir, "started")
	script := fmt.Sprintf("#!/bin/sh\n: > %q\n%s", marker, body)
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- fake sandbox requires owner execution
	if err := os.WriteFile(fake, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	reader, writer := io.Pipe()
	t.Cleanup(func() { closeSessionTestPipe(t, reader, writer) })
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	var out strings.Builder
	go func() {
		done <- runSession(ctx, Invocation{Path: fake, Args: []string{"--", "/test"}}, "/bin/sh", []string{"/test"}, reader, &out, io.Discard)
	}()
	waitForSessionStart(t, marker, cancel, reader, done)
	writeErr := writeSessionStream(t.Context(), writer, "stream", sessionStreamWriteTimeout)
	if writeErr != nil {
		cancel()
	}
	runErr := <-done
	return out.String(), writeErr, runErr
}

// waitForSessionStart waits for the fake sandbox start marker and cleans up the attempt if it never appears.
func waitForSessionStart(t *testing.T, marker string, cancel context.CancelFunc, reader *io.PipeReader, done <-chan error) {
	t.Helper()
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(marker); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(marker); err == nil {
		return
	}
	cancel()
	if err := reader.Close(); err != nil {
		t.Error(err)
	}
	if err := <-done; err == nil {
		t.Error("expected cancellation")
	}
	t.Fatal("child did not start before input")
}

// writeSessionStream writes streaming input and closes the pipe within the timeout so an unreleased reader cannot block forever.
func writeSessionStream(ctx context.Context, writer *io.PipeWriter, data string, timeout time.Duration) error {
	writeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	written := make(chan error, 1)
	go func() {
		_, err := io.WriteString(writer, data)
		if err == nil {
			err = writer.Close()
		}
		written <- err
	}()
	select {
	case err := <-written:
		return err
	case <-writeCtx.Done():
		closeErr := writer.CloseWithError(errSessionInputWriteStalled)
		return errors.Join(errSessionInputWriteStalled, closeErr, <-written)
	}
}

// TestSessionRegistryWriteDeadline preserves the old registry after a stalled replacement expires.
func TestSessionRegistryWriteDeadline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry")
	old := map[string]sessionReservation{"1": {Owner: 1}}
	if err := writeSessionRegistry(path, old); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	entered, unblock, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- writeSessionRegistryWithContext(ctx, path, map[string]sessionReservation{"2": {Owner: 2}}, func() { close(entered); <-unblock })
	}()
	<-entered
	cancel()
	close(unblock)
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("write error: %v", err)
	}
	got, err := readSessionRegistry(path)
	if err != nil || len(got) != 1 || got["1"] != old["1"] {
		t.Fatalf("previous registry lost: %v %v", got, err)
	}
}

// closeSessionTestPipe closes both ends of the streaming fixture.
func closeSessionTestPipe(t *testing.T, reader *io.PipeReader, writer *io.PipeWriter) {
	t.Helper()
	if err := reader.Close(); err != nil {
		t.Error(err)
	}
	if err := writer.Close(); err != nil {
		t.Error(err)
	}
}

// TestSessionInputWaitsForRelease checks that a cancelled attempt never consumes its input.
func TestSessionInputWaitsForRelease(t *testing.T) {
	input := strings.NewReader("data")
	ctx, cancel := context.WithCancel(t.Context())
	release := make(chan struct{})
	gated := sessionInput(ctx, input, release)
	done := make(chan error, 1)
	go func() { _, err := gated.Read(make([]byte, 4)); done <- err }()
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) || input.Len() != 4 {
		t.Fatalf("cancelled read: %v, remaining %d", err, input.Len())
	}
	close(release)
	buf := make([]byte, 4)
	if n, err := sessionInput(t.Context(), input, release).Read(buf); err != nil || n != 4 || string(buf) != "data" {
		t.Fatalf("released read: %d %q %v", n, buf, err)
	}
}
