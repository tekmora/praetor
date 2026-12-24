// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux && (amd64 || arm64)

package decisions

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

// renameExchange is RENAME_EXCHANGE of renameat2(2): both names must exist, and they swap in one step.
const renameExchange = 1 << 1

// exchangeNames swaps the entries a and b of root in one step. It makes the system call itself: the maintained wrapper is
// golang.org/x/sys/unix.Renameat2, and this module takes no dependency for one call.
func exchangeNames(root *os.Root, a, b string) (err error) {
	from, err := syscall.BytePtrFromString(a)
	if err != nil {
		return err
	}
	to, err := syscall.BytePtrFromString(b)
	if err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	conn, err := dir.SyscallConn()
	if err != nil {
		return err
	}
	var errno syscall.Errno
	control := conn.Control(func(fd uintptr) {
		// SAFETY: from and to are NUL-terminated buffers that this frame keeps alive for the call, and Control holds fd open. The kernel
		// reads the two names and keeps neither pointer.
		// #nosec G103 -- renameat2 takes two C strings and the frozen syscall package has no wrapper for it; see SAFETY above.
		_, _, errno = syscall.Syscall6(sysRenameat2, fd, uintptr(unsafe.Pointer(from)), fd, uintptr(unsafe.Pointer(to)), renameExchange, 0)
	})
	if errno != 0 {
		return &os.LinkError{Op: "renameat2", Old: a, New: b, Err: errno}
	}
	return control
}
