//go:build !unix

// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package contextopt

import (
	"fmt"
	"os"
	"runtime"
)

func openSource(root *os.Root, name string) (*os.File, error) {
	// Windows roots reject reserved devices and cannot address Unix FIFOs. Other
	// platforms lack the required rooted/nonblocking filesystem guarantees.
	if runtime.GOOS != "windows" {
		return nil, fmt.Errorf("context snapshots require Unix or Windows")
	}
	return root.Open(name)
}

// openRewrite opens an existing file for a rewrite in place.
func openRewrite(root *os.Root, name string) (*os.File, error) {
	if runtime.GOOS != "windows" {
		return nil, fmt.Errorf("context snapshots require Unix or Windows")
	}
	return root.OpenFile(name, os.O_RDWR, 0)
}
