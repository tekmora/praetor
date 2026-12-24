// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build !windows

package decisions

import (
	"context"
	"os"

	"github.com/cordanaLLM/praetor/internal/contextopt"
)

// lockCorpus takes the export lock of the output directory, open as base. On Unix it is a flock lock, which the kernel drops when its
// process ends in any way.
func lockCorpus(ctx context.Context, _ string, base *os.Root) (func() error, error) {
	return contextopt.LockDirectory(ctx, base)
}
