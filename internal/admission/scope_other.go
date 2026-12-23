// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//go:build !linux

package admission

import (
	"context"
	"time"
)

// scopedCommand is unreachable off Linux, where ScopesAvailable reports the skip reason.
func (s Step) scopedCommand() []string { return s.Argv }

// reportScope has no Linux cgroup to inspect on this platform.
func (Step) reportScope(context.Context, string, time.Time) {}
