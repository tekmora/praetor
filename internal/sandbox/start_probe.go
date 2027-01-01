// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// secondStartLimit bounds a start on a host under load: the second try of a probe, and the handshake of a session.
const secondStartLimit = 30 * time.Second

// startLimits bound the two tries of a probe that starts a trivial command. The first ends a start that hangs soon. At load 65 a start had
// no answer in it.
var startLimits = [2]time.Duration{5 * time.Second, secondStartLimit}

// probeStart runs probe under the first of limits, and once more under the second where the limit alone ended the first try. Every other
// error is final at once. A probe without an answer is an error that names what ended it: both limits, or the time of the caller.
func probeStart(ctx context.Context, limits [2]time.Duration, probe func(context.Context) error) error {
	started := time.Now()
	err, late := probeOnce(ctx, limits[0], probe)
	if !late {
		return callerEnded(ctx, started, err)
	}
	if err, late = probeOnce(ctx, limits[1], probe); late {
		return fmt.Errorf("no answer within the limit of %s, nor within %s in a second try, %s in all: %w",
			limits[0], limits[1], time.Since(started).Round(time.Millisecond), err)
	}
	return callerEnded(ctx, started, err)
}

// probeOnce runs probe under limit and reports whether that limit, not the caller's own deadline, ended it.
func probeOnce(ctx context.Context, limit time.Duration, probe func(context.Context) error) (err error, late bool) { //nolint:revive // error-return: the caller reads late only beside an error
	try, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	err = probe(try)
	return err, err != nil && ctx.Err() == nil && errors.Is(try.Err(), context.DeadlineExceeded)
}

// callerEnded says of an error behind the end of the caller's context, by its deadline or a cancel, that this ended the probe.
func callerEnded(ctx context.Context, started time.Time, err error) error {
	if err == nil || ctx.Err() == nil {
		return err
	}
	return fmt.Errorf("ended by the caller after %s: %w", time.Since(started).Round(time.Millisecond), err)
}

// probeLimits are startLimits, or the shorter ones of a test.
func (r Runner) probeLimits() [2]time.Duration {
	if r.startLimits != [2]time.Duration{} {
		return r.startLimits
	}
	return startLimits
}
