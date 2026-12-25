// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import (
	"context"
	"testing"
	"time"
)

// TestCommandKillDelayOnlyShortens: a delay above zero and at most CommandWaitDelay reaches the
// command, every other one is refused, and a context without one keeps CommandWaitDelay.
func TestCommandKillDelayOnlyShortens(t *testing.T) {
	for delay, accepted := range map[time.Duration]bool{
		time.Nanosecond: true, time.Second: true, CommandWaitDelay: true,
		0: false, -time.Second: false, CommandWaitDelay + 1: false,
	} {
		ctx, err := WithCommandKillDelay(t.Context(), delay)
		if (err == nil) != accepted {
			t.Fatalf("%s: %v", delay, err)
		}
		if !accepted {
			continue
		}
		cmd, err := boundedCommand(ctx, "", "true", nil, nil)
		if err != nil || cmd.WaitDelay != delay {
			t.Fatalf("%s: command waits %s, %v", delay, cmd.WaitDelay, err)
		}
	}
	cmd, err := boundedCommand(t.Context(), "", "true", nil, nil)
	if err != nil || cmd.WaitDelay != CommandWaitDelay {
		t.Fatalf("no delay set: command waits %s, %v", cmd.WaitDelay, err)
	}
	var none context.Context
	if _, err := WithCommandKillDelay(none, time.Second); err == nil {
		t.Fatal("a nil context was accepted")
	}
}
