//go:build unix

// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package contextopt

import (
	"os"
	"syscall"
)

// Nonblocking open prevents a concurrent regular-file-to-FIFO replacement from
// hanging before the identity/type check in stableRead. Regular files ignore it.
func openSource(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// openRewrite opens an existing file for a rewrite in place, without blocking on a FIFO.
func openRewrite(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDWR|syscall.O_NONBLOCK, 0)
}
