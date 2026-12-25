// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package util

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// plantStat writes root/<pid>/stat with record.
func plantStat(t *testing.T, root string, pid int, record string) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(pid))
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
}

// statFields renders n fields after the name, field 2 (parent) and field 20 (start tick) set.
func statFields(name, parent, tick string, n int) string {
	fields := make([]string, n)
	for i := range fields {
		fields[i] = "0"
	}
	if n > 1 {
		fields[1] = parent
	}
	if n > 19 {
		fields[19] = tick
	}
	return "4242 (" + name + ") " + strings.Join(fields, " ") + "\n"
}

// TestProcParentPIDAndStartTick covers valid, missing, odd-name, boundary-length, non-numeric and negative records.
func TestProcParentPIDAndStartTick(t *testing.T) {
	cases := []struct {
		name, record       string
		parent             int
		tick               uint64
		parentErr, tickErr string
	}{
		{name: "valid", record: statFields("bash", "17", "99", 44), parent: 17, tick: 99},
		{name: "name with close paren and space", record: statFields("a) b", "18", "7", 44), parent: 18, tick: 7},
		{name: "exactly 20 fields", record: statFields("x", "19", "5", 20), parent: 19, tick: 5},
		{name: "19 fields", record: statFields("x", "19", "5", 19), parentErr: "short process stat", tickErr: "short process stat"},
		{name: "no name field", record: "4242 bash S 1 2 3\n", parentErr: "invalid process stat", tickErr: "invalid process stat"},
		{name: "non-numeric", record: statFields("x", "p", "t", 44), parentErr: "invalid process parent pid", tickErr: "invalid process start tick"},
		{name: "negative parent", record: statFields("x", "-3", "5", 44), parentErr: "negative process parent pid", tick: 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			plantStat(t, root, 4242, tc.record)
			parent, err := ProcParentPID(root, 4242)
			checkProc(t, "parent", err, tc.parentErr, int64(parent), int64(tc.parent))
			tick, err := ProcStartTick(root, 4242)
			checkProc(t, "tick", err, tc.tickErr, int64(tick), int64(tc.tick))
		})
	}
}

// TestProcStat_MissingPID: an absent process is a read error that wraps os.ErrNotExist.
func TestProcStat_MissingPID(t *testing.T) {
	root := t.TempDir()
	if _, err := ProcParentPID(root, 4243); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing pid parent: %v", err)
	}
	if _, err := ProcStartTick(root, 4243); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing pid start tick: %v", err)
	}
}

// checkProc compares one parser result with its expected error substring or value.
func checkProc(t *testing.T, what string, err error, wantErr string, got, want int64) {
	t.Helper()
	if wantErr != "" {
		if err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Fatalf("%s: got err %v, want %q", what, err, wantErr)
		}
		return
	}
	if err != nil || got != want {
		t.Fatalf("%s: got (%d, %v), want %d", what, got, err, want)
	}
}

// TestProcessGone: an absent procfs entry and a process reaped between open and read (ESRCH) both mean the process
// exited; any other read failure stays an error.
func TestProcessGone(t *testing.T) {
	cases := []struct {
		label string
		err   error
		gone  bool
	}{
		{"absent entry", fmt.Errorf("read stat: %w", os.ErrNotExist), true},
		{"reaped during read", fmt.Errorf("read stat: %w", &os.PathError{Op: "read", Path: "/proc/1/stat", Err: syscall.ESRCH}), true},
		{"permission denied", fmt.Errorf("read stat: %w", syscall.EACCES), false},
		{"no error", nil, false},
	}
	for _, tc := range cases {
		if got := ProcessGone(tc.err); got != tc.gone {
			t.Errorf("%s: ProcessGone = %v, want %v", tc.label, got, tc.gone)
		}
	}
}
