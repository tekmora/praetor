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
)

// ProcessGone reports a procfs read of a process that has exited: the entry is absent, or the process was reaped
// between open and read, which Linux reports as ESRCH.
func ProcessGone(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

// procStatFields reads fields 3 onward, after the final parenthesis of the process name.
func procStatFields(root string, pid int) ([]string, error) {
	data, err := ReadFileLimited(filepath.Join(root, strconv.Itoa(pid), "stat"), 65536)
	if err != nil {
		return nil, fmt.Errorf("read process stat: %w", err)
	}
	record := string(data)
	pos := strings.LastIndex(record, ") ")
	if pos < 0 {
		return nil, errors.New("invalid process stat")
	}
	fields := strings.Fields(record[pos+2:])
	if len(fields) < 20 {
		return nil, errors.New("short process stat")
	}
	return fields, nil
}

// ProcParentPID reads field 4 of a bounded Linux proc stat record.
func ProcParentPID(root string, pid int) (int, error) {
	fields, err := procStatFields(root, pid)
	if err != nil {
		return 0, err
	}
	parent, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, fmt.Errorf("invalid process parent pid: %w", err)
	}
	if parent < 0 {
		return 0, errors.New("negative process parent pid")
	}
	return parent, nil
}

// ProcStartTick reads field 22 of a bounded Linux proc stat record.
func ProcStartTick(root string, pid int) (uint64, error) {
	fields, err := procStatFields(root, pid)
	if err != nil {
		return 0, err
	}
	tick, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid process start tick: %w", err)
	}
	return tick, nil
}
