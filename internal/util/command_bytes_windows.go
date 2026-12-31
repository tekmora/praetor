package util

import (
	"errors"
	"fmt"
	"os/exec"
	"syscall"
)

// Windows has no process groups to end. A job object holds a process and everything it starts
// from then on, and ends them together.
var (
	procCreateJobObject          = kernel32.NewProc("CreateJobObjectW")
	procAssignProcessToJobObject = kernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject       = kernel32.NewProc("TerminateJobObject")
)

const (
	// processSetQuota is PROCESS_SET_QUOTA, which AssignProcessToJobObject requires beside
	// PROCESS_TERMINATE.
	processSetQuota = 0x0100
	// refusedJobWait is how long a process that Windows refuses to assign may take to end, in
	// milliseconds. A short command is often on its way out when its turn comes.
	refusedJobWait = 5000
	// cancelledExitCode is the exit code of an ended command, the one os.Process.Kill gives.
	cancelledExitCode = 1
)

// commandBytesCleanup puts cmd into a job object of its own and ends that job when its context
// is cancelled, so no descendant outlives a cancelled command. Windows has no SIGTERM to ask a
// console program to stop, so the end comes at once, without the grace Unix gives.
//
// A command that returns by itself keeps what it left running, such as the file system monitor
// Git starts: on Windows such a helper stays in the job, where Unix lets it leave the group.
func commandBytesCleanup(cmd *exec.Cmd, _ bool) (start func() error, cleanup func() error) {
	var job syscall.Handle
	cmd.Cancel = func() error {
		// The command first: a cancellation during the start can come before it is in the job.
		killErr := cmd.Process.Kill()
		if err := terminateJob(job); err != nil {
			return errors.Join(killErr, err)
		}
		return killErr
	}
	start = func() error {
		created, err := createJob()
		if err != nil {
			return err
		}
		job = created
		if err := cmd.Start(); err != nil {
			return err
		}
		if err := assignToJob(job, cmd.Process.Pid); err != nil {
			return errors.Join(err, cmd.Process.Kill(), cmd.Wait())
		}
		return nil
	}
	cleanup = func() error {
		if job == 0 {
			return nil
		}
		return syscall.CloseHandle(job)
	}
	return start, cleanup
}

// createJob returns a new, unnamed job object that no child inherits.
func createJob() (syscall.Handle, error) {
	handle, _, err := procCreateJobObject.Call(0, 0)
	if handle == 0 {
		return 0, fmt.Errorf("util: create job object: %w", err)
	}
	return syscall.Handle(handle), nil
}

// assignToJob puts the started process pid into job. A process that has ended needs no job, and
// Windows refuses to assign it. It refuses one that is ending too, before that process counts as
// ended, so a refused one gets refusedJobWait to end; only one that stays is an error. A caller
// whose deadline is shorter sees that deadline instead.
func assignToJob(job syscall.Handle, pid int) error {
	return assignToJobWithin(job, pid, refusedJobWait)
}

// assignToJobWithin is assignToJob with wait milliseconds for a refused process to end.
func assignToJobWithin(job syscall.Handle, pid int, wait uint32) (resultErr error) {
	process, err := syscall.OpenProcess(processSetQuota|syscall.PROCESS_TERMINATE|syscall.SYNCHRONIZE, false, uint32(pid)) // #nosec G115 -- a process id Windows returned as a 32-bit value.
	if err != nil {
		return fmt.Errorf("util: open process %d for its job object: %w", pid, err)
	}
	defer func() { resultErr = errors.Join(resultErr, syscall.CloseHandle(process)) }()
	assigned, _, err := procAssignProcessToJobObject.Call(uintptr(job), uintptr(process))
	if assigned != 0 {
		return nil
	}
	if state, waitErr := syscall.WaitForSingleObject(process, wait); waitErr == nil && state == syscall.WAIT_OBJECT_0 {
		return nil
	}
	return fmt.Errorf("util: assign process %d to its job object: %w", pid, err)
}

// terminateJob ends every process in job. An empty job is no error.
func terminateJob(job syscall.Handle) error {
	ended, _, err := procTerminateJobObject.Call(uintptr(job), cancelledExitCode)
	if ended == 0 {
		return fmt.Errorf("util: terminate job object: %w", err)
	}
	return nil
}
