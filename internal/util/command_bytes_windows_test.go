package util

import (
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
)

// descendantEnv selects a role of TestCommandDescendantHelper; descendantPolls and
// descendantPoll bound every wait for one, 20 s in all.
const (
	descendantEnv   = "PRAETOR_COMMAND_DESCENDANT_TEST"
	descendantPIDs  = "descendant.pid"
	descendantPolls = 400
	descendantPoll  = 50 * time.Millisecond
)

// TestCommandDescendantHelper is the command the tests below run. As "wait" or "return" it starts
// itself again as "sleep", records that process and then waits for it or returns at once.
func TestCommandDescendantHelper(t *testing.T) {
	role := os.Getenv(descendantEnv)
	if role == "" {
		return
	}
	if role == "sleep" {
		time.Sleep(descendantPolls * descendantPoll)
		os.Exit(0)
	}
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCommandDescendantHelper$")
	child.Env = append(os.Environ(), descendantEnv+"=sleep")
	if err := child.Start(); err != nil {
		os.Exit(7)
	}
	if err := os.WriteFile(descendantPIDs+".new", []byte(strconv.Itoa(child.Process.Pid)), 0o600); err != nil {
		os.Exit(7)
	}
	if err := os.Rename(descendantPIDs+".new", descendantPIDs); err != nil {
		os.Exit(7)
	}
	if role == "wait" && child.Wait() != nil {
		os.Exit(7)
	}
	os.Exit(0)
}

// runDescendantHelper runs the helper as role in dir until it returns or ctx ends.
func runDescendantHelper(ctx context.Context, t *testing.T, dir, role string) error {
	t.Helper()
	ctx, err := WithCommandEnvironment(ctx, []string{descendantEnv + "=" + role, "GOCOVERDIR=" + t.TempDir()})
	if err != nil {
		return err
	}
	_, err = RunCommandBytes(ctx, dir, os.Args[0], 1<<16, "-test.run=^TestCommandDescendantHelper$")
	return err
}

// openDescendant waits for the process the helper recorded in dir and opens it.
func openDescendant(t *testing.T, dir string) syscall.Handle {
	t.Helper()
	for range descendantPolls {
		data, err := os.ReadFile(filepath.Join(dir, descendantPIDs))
		if err != nil {
			time.Sleep(descendantPoll)
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err != nil {
			t.Fatal(err)
		}
		process, err := syscall.OpenProcess(syscall.SYNCHRONIZE|syscall.PROCESS_TERMINATE, false, uint32(pid))
		if err != nil {
			t.Fatalf("open descendant %d: %v", pid, err)
		}
		t.Cleanup(func() {
			// Already ended in the cancelled case, where Windows refuses this.
			if err := syscall.TerminateProcess(process, 1); err != nil {
				t.Logf("descendant %d: %v", pid, err)
			}
			if err := syscall.CloseHandle(process); err != nil {
				t.Error(err)
			}
		})
		return process
	}
	t.Fatal("the helper recorded no descendant")
	return 0
}

// endedWithin reports whether process ends within wait.
func endedWithin(t *testing.T, process syscall.Handle, wait time.Duration) bool {
	t.Helper()
	state, err := syscall.WaitForSingleObject(process, uint32(wait.Milliseconds()))
	if err != nil {
		t.Fatal(err)
	}
	return state == syscall.WAIT_OBJECT_0
}

func TestRunCommandBytes_Positive_CancelEndsDescendants(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dir, done := t.TempDir(), make(chan error, 1)
	go func() { done <- runDescendantHelper(ctx, t, dir, "wait") }()
	descendant := openDescendant(t, dir)
	if endedWithin(t, descendant, 0) {
		t.Fatal("the descendant ended before the cancellation")
	}
	cancel()
	if !endedWithin(t, descendant, 5*time.Second) {
		t.Error("the descendant survived the cancellation")
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

func TestRunCommandBytes_Negative_ReturnKeepsDescendants(t *testing.T) {
	dir := t.TempDir()
	if err := runDescendantHelper(t.Context(), t, dir, "return"); err != nil {
		t.Fatal(err)
	}
	if endedWithin(t, openDescendant(t, dir), 500*time.Millisecond) {
		t.Error("a command that returned by itself took its helper with it")
	}
}

// A process that has ended needs no job. A live one that is refused is an error.
func TestAssignToJob_Boundary_EndedProcess(t *testing.T) {
	job, err := createJob()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := syscall.CloseHandle(job); err != nil {
			t.Error(err)
		}
	}()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^$")
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// The pipe closes when the process ends. Until Wait, its id stays taken.
	if _, err := output.Read(make([]byte, 64)); err != nil {
		t.Logf("read: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if err := assignToJob(job, cmd.Process.Pid); err != nil {
		t.Errorf("ended process: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Error(err)
	}
	if err := assignToJobWithin(0, os.Getpid(), 50); err == nil {
		t.Error("an invalid job accepted a live process")
	}
	if err := terminateJob(job); err != nil {
		t.Errorf("empty job: %v", err)
	}
	if err := terminateJob(0); err == nil {
		t.Error("an invalid job was ended")
	}
}

// Windows refuses a process that was told to end and has not ended yet, with "Access is denied", and such a process needs no job. A short
// command is often there when its turn comes. Assigning right after the end was asked for meets that moment in every round.
func TestAssignToJob_Boundary_EndingProcess(t *testing.T) {
	const rounds = 50
	coverage := t.TempDir()
	for round := range rounds {
		job, err := createJob()
		if err != nil {
			t.Fatal(err)
		}
		ending := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCommandDescendantHelper$")
		ending.Env = append(os.Environ(), descendantEnv+"=sleep", "GOCOVERDIR="+coverage)
		if err := ending.Start(); err != nil {
			t.Fatal(errors.Join(err, syscall.CloseHandle(job)))
		}
		if err := ending.Process.Kill(); err != nil {
			t.Error(err)
		}
		if err := assignToJob(job, ending.Process.Pid); err != nil {
			t.Errorf("round %d, ending process: %v", round, err)
		}
		if err := ending.Wait(); err == nil {
			t.Errorf("round %d: the helper ended by itself, so nothing was on its way out", round)
		}
		if err := syscall.CloseHandle(job); err != nil {
			t.Error(err)
		}
	}
}
