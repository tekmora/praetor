//go:build unix

// Process groups and POSIX signals exist only on Unix. command_bytes_windows.go ends a job object
// instead, and command_bytes_default.go keeps exec.CommandContext's direct-child handling
// elsewhere.

package util

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// commandBytesCleanup keeps descendants in a process group the command owns and records that
// group in runningCommandGroups, so a signal that ends this process reaches the command too
// (TerminateCommandsOnSignal).
func commandBytesCleanup(cmd *exec.Cmd, contextOnly bool) (start func() error, cleanup func() error) {
	return runningCommandGroups.track(cmd, contextOnly)
}

// signalProcessGroup sends sig to the process group led by pid. A group that no longer exists
// is reported as os.ErrProcessDone.
func signalProcessGroup(pid int, sig syscall.Signal) error {
	return processGroups.signal(pid, sig)
}

// groupGonePolls and groupGoneDelay bound how long a signal the kernel refused with EPERM
// waits for its group to disappear: 100 probes 10 ms apart, one second in all (HISS-02).
const (
	groupGonePolls = 100
	groupGoneDelay = 10 * time.Millisecond
)

// groupSignaller signals process groups through kill, syscall.Kill's contract, and bounds
// the wait gone makes. Tests replace kill to replay a kernel's answers on any host.
type groupSignaller struct {
	kill  func(pid int, sig syscall.Signal) error
	polls int
	delay time.Duration
}

// processGroups is the groupSignaller signalProcessGroup uses.
var processGroups = groupSignaller{kill: syscall.Kill, polls: groupGonePolls, delay: groupGoneDelay}

// signal sends sig to the group led by pid. ESRCH, a group that no longer exists, is
// os.ErrProcessDone. EPERM is too, but only once the group is verifiably gone: Darwin's
// kill(2) answers EPERM for a group whose members have all exited and are not yet reaped,
// because killpg1 in xnu's bsd/kern/kern_sig.c skips SZOMB members and returns EPERM when
// it found none. A group is in that state right after its SIGKILL, until init reaps the
// orphans (#558). A live member this process may not signal answers EPERM as well, so the
// error stands unless the group then disappears.
func (g groupSignaller) signal(pid int, sig syscall.Signal) error {
	if pid <= 1 || pid == syscall.Getpgrp() {
		return fmt.Errorf("refusing to signal process group %d: a group id of 1 or less, or this process's own group, reaches processes the command never started", pid)
	}
	err := g.kill(-pid, sig)
	if errors.Is(err, syscall.ESRCH) || (errors.Is(err, syscall.EPERM) && g.gone(pid)) {
		return os.ErrProcessDone
	}
	return err
}

// gone reports whether the group led by pid disappears, which the kernel answers with ESRCH
// to signal 0, within g.polls probes g.delay apart. A probe that succeeds found a member it
// may signal, so the group is not gone.
func (g groupSignaller) gone(pid int) bool {
	for poll := 0; poll < g.polls; poll++ {
		err := g.kill(-pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return true
		}
		if !errors.Is(err, syscall.EPERM) {
			return false
		}
		time.Sleep(g.delay)
	}
	return false
}

// killProcessGroup kills the process group led by pid. A group that no longer exists is
// reported as os.ErrProcessDone.
func killProcessGroup(pid int) error {
	return signalProcessGroup(pid, syscall.SIGKILL)
}

// errCommandsTerminated refuses a command started after the running ones were stopped
// because this process is ending on a signal.
var errCommandsTerminated = errors.New("util: this process is ending on a signal; command not started")

// commandGroupRegistry records the process group of every running bounded command.
//
// A command's own process group keeps a terminal's Ctrl-C from reaching it, and nothing in
// the command tree observes that signal, so without this record a signalled praetor would
// die and leave its commands running.
type commandGroupRegistry struct {
	mu         sync.Mutex
	groups     map[int]commandGroup // keyed by group leader PID
	terminated bool
	// parentDeath is the signal the kernel sends each command when this process dies, where the
	// platform has one (parentDeathSignal); 0 sends none.
	parentDeath syscall.Signal
}

// commandGroup records cleanup completion and whether graceful cancellation uses the context alone.
type commandGroup struct {
	returned    <-chan struct{}
	contextOnly bool
}

// runningCommandGroups is the process-wide registry commandBytesCleanup records into.
var runningCommandGroups = newCommandGroupRegistry()

func newCommandGroupRegistry() *commandGroupRegistry {
	return &commandGroupRegistry{groups: make(map[int]commandGroup), parentDeath: parentDeathSignal}
}

// track makes cmd run in a process group of its own, recorded in r while it runs. Where the
// platform allows, the command is also killed when this process dies, even by SIGKILL, which
// nothing here can forward (commandSysProcAttr).
//
// Cancellation asks the group to stop with SIGTERM, which git and most tools answer by
// removing their lock and temporary files; exec.Cmd kills the direct child CommandWaitDelay
// later if it is still running. start starts the command and records the group. cleanup,
// called once the command returned, kills what is left of the group and forgets it, so a
// grandchild cannot outlive the call.
func (r *commandGroupRegistry) track(cmd *exec.Cmd, contextOnly bool) (start func() error, cleanup func() error) {
	cmd.SysProcAttr = commandSysProcAttr(r.parentDeath)
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		return signalProcessGroup(cmd.Process.Pid, syscall.SIGTERM)
	}
	returned := make(chan struct{})
	start = func() error { return r.start(cmd, commandGroup{returned: returned, contextOnly: contextOnly}) }
	cleanup = func() error {
		if cmd.Process == nil {
			return nil
		}
		err := killProcessGroup(cmd.Process.Pid)
		// Closed only after the kill: terminate treats a returned command's group as done.
		close(returned)
		r.release(cmd.Process.Pid)
		if errors.Is(err, os.ErrProcessDone) {
			return nil
		}
		return err
	}
	return start, cleanup
}

// start starts cmd and records its group. It holds the registry across Start, so a
// concurrent terminate either sees the group or refuses the start.
func (r *commandGroupRegistry) start(cmd *exec.Cmd, group commandGroup) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.terminated {
		return errCommandsTerminated
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	r.groups[cmd.Process.Pid] = group
	return nil
}

// release forgets the group led by pid once its command returned.
func (r *commandGroupRegistry) release(pid int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.groups, pid)
}

// terminate stops every recorded group the way sig asks and refuses every later start.
//
// It forwards sig to each group, so each command receives the signal it would have received
// in praetor's own process group and runs its own cleanup: git removes its index and ref
// locks and the clone or worktree it was creating. It then waits until each command has
// returned or graceOver is closed, and kills the groups whose command has not returned.
//
// It returns with the registry still locked; unlock releases it. The signal path never
// unlocks: a goroutine whose command just ended then waits in release instead of reporting
// the failure, so the signal re-raised next, not a failure message, decides how the process
// ends.
func (r *commandGroupRegistry) terminate(sig syscall.Signal, graceOver <-chan struct{}) (unlock func(), err error) {
	r.mu.Lock()
	r.terminated = true
	err = r.signalGroups(sig, true)
	for pid, group := range r.groups {
		if !commandReturned(group.returned, graceOver) {
			err = errors.Join(err, signalGroupReporting(pid, syscall.SIGKILL))
		}
	}
	return r.mu.Unlock, err
}

// forward signals groups that accept immediate forwarding and allows later cleanup commands.
func (r *commandGroupRegistry) forward(sig syscall.Signal) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.signalGroups(sig, false)
}

// signalGroups sends sig to each selected group. The caller holds r.mu.
func (r *commandGroupRegistry) signalGroups(sig syscall.Signal, includeContextOnly bool) error {
	var err error
	for pid, group := range r.groups {
		if includeContextOnly || !group.contextOnly {
			err = errors.Join(err, signalGroupReporting(pid, sig))
		}
	}
	return err
}

// signalGroupReporting sends sig to the group led by pid and describes a failure to send it.
// A group that is already gone is not a failure.
func signalGroupReporting(pid int, sig syscall.Signal) error {
	if err := signalProcessGroup(pid, sig); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("send %v to command process group %d: %w", sig, pid, err)
	}
	return nil
}

// commandReturned waits until returned or graceOver is closed and reports whether the
// command returned. A command that has already returned counts as returned even when the
// grace is over too, so a grace that has exactly elapsed never kills a finished command.
func commandReturned(returned, graceOver <-chan struct{}) bool {
	select {
	case <-returned:
		return true
	default:
	}
	select {
	case <-returned:
		return true
	case <-graceOver:
		return false
	}
}
