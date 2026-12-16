//go:build unix

// SPDX-License-Identifier: EUPL-1.2

package util

import "golang.org/x/sys/unix"

// DirectoryOpenFlags prevent a substituted FIFO from waiting for a writer.
const DirectoryOpenFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NONBLOCK | unix.O_CLOEXEC

func directoryFlags(noFollow bool) int {
	if noFollow {
		return DirectoryOpenFlags | unix.O_NOFOLLOW
	}
	return DirectoryOpenFlags
}
