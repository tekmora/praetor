// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package mutantrun

import (
	"context"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// plantOpenFile opens a file that children inherit and returns a check of whether one does.
func plantOpenFile(t *testing.T) func() bool {
	t.Helper()
	file, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	})
	number := int(file.Fd())
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(number), syscall.F_SETFD, 0); errno != 0 {
		t.Fatal(errno)
	}
	open := func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		_, err := util.RunCommand(ctx, "", "/bin/sh", "-c", `[ -e "/proc/self/fd/$1" ]`, "x", strconv.Itoa(number))
		return err == nil
	}
	if !open() {
		t.Fatal("the planted file does not reach a command, so this test shows nothing")
	}
	return open
}

// TestRunClosesDescriptors: the run itself keeps a file that the caller left open away from its first box.
func TestRunClosesDescriptors(t *testing.T) {
	open, reached := plantOpenFile(t), false
	runner, _ := newRecordingRunner(t, "procs=2\nns=pid:[4026539001]\noutside=refused\n", func(string, []string) error {
		reached = reached || open()
		return nil
	})
	if _, err := runner.Run(t.Context(), createFixtureRepo(t), validSpecFixture()); err != nil || reached {
		t.Errorf("the file reached a command: %v, %v", reached, err)
	}
}

// TestCloseDescriptorsOnExec: a file that the caller left open for its children reaches no command.
func TestCloseDescriptorsOnExec(t *testing.T) {
	open := plantOpenFile(t)
	if err := closeDescriptorsOnExec(); err != nil || open() {
		t.Fatalf("the file still reaches a command: %v", err)
	}
}
