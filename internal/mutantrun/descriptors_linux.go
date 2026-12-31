// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package mutantrun

import (
	"fmt"
	"os"
	"strconv"
	"syscall"
)

const maxOpenDescriptors = 1 << 16

// closeDescriptorsOnExec marks every open file of this process but the standard three to be closed when a command starts. Go marks its
// own; one that the caller of praetorctl left open, such as a lock or a socket, would otherwise be open in the box too.
func closeDescriptorsOnExec() error {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return fmt.Errorf("list open files: %w", err)
	}
	if len(entries) > maxOpenDescriptors {
		return fmt.Errorf("more than %d open files", maxOpenDescriptors)
	}
	for i := 0; i < len(entries) && i < maxOpenDescriptors; i++ {
		number, err := strconv.Atoi(entries[i].Name())
		if err != nil {
			return fmt.Errorf("read open file %q: %w", entries[i].Name(), err)
		}
		if number > 2 {
			syscall.CloseOnExec(number)
		}
	}
	return nil
}
