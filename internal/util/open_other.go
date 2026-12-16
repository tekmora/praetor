//go:build !unix

// SPDX-License-Identifier: EUPL-1.2

package util

import "os"

// Windows has no filesystem FIFOs. Keep the platform's ordinary directory open.
func directoryFlags(_ bool) int { return os.O_RDONLY }

func directoryRootName(path string) string { return path }
