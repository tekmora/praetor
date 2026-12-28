// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

// A line goes out once in a normal run. A hook killed after delivery, a clock stepped back or
// an outcome the record does not take repeats it, three tries at most. A try is written into
// the record, through the compare-and-swap writer and its folder lock, before its command
// starts: an event that finds a try running starts none, and a record that takes no write
// starts none. That record is the only claim there is.

const (
	// escalateTimeout is how long the operator's command has before its process group is
	// asked to stop, and escalateKillDelay how long after that it is killed.
	escalateTimeout   = 2 * time.Second
	escalateKillDelay = time.Second
	// commandWindow is the longest one try takes.
	commandWindow = escalateTimeout + escalateKillDelay
	// outcomeReserve is what an event keeps after a try to store how it ended. A try starts
	// only where the event's budget holds both.
	outcomeReserve = 500 * time.Millisecond
	// maxSendTries bounds the tries of one line across events.
	maxSendTries = 3
	// sendWindow is how long a started try counts as running: the command and a second to
	// start it. A hook that was killed leaves its try marked for that long.
	sendWindow        = commandWindow + time.Second
	unsetCommandCause = "hooks.compaction.escalate_command is unset"
	// unwritableCause says why a line got no command at all.
	unwritableCause = "the compaction record takes no write, so no command was started"
)

// running reports a try that started and has neither ended nor outlived its window.
func (p pendingLine) running(now time.Time) bool {
	return !p.Started.IsZero() && now.Sub(p.Started).Abs() < sendWindow
}

// givenUp reports a line whose last try has ended without success.
func (p pendingLine) givenUp() bool { return p.Tries >= maxSendTries && p.Started.IsZero() }

// needsSlot protects unseen lines and outstanding attempts. A displayed line with
// no configured command can yield its slot under pressure. Until then, setting a
// command still lets the next event send it.
func (p pendingLine) needsSlot() bool { return !p.Shown || !p.finished() }

func (p pendingLine) finished() bool {
	unconfigured := p.Tries == 0 && p.Started.IsZero() && p.Cause == unsetCommandCause
	return p.givenUp() || unconfigured
}

// giveUp closes a line after its last try: what an event returns gets it again, with why.
func (p *pendingLine) giveUp(why string) {
	p.Started, p.Shown = time.Time{}, false
	p.Cause = fmt.Sprintf("gave up after %d tries, no further try: %s", maxSendTries, why)
}

// claim marks a try of the oldest line that has one left. While a try runs none starts, and a
// last try that never ended is given up. It answers the line to send and whether the record
// changed.
func (r *compactionRecord) claim(now time.Time) (string, bool) {
	if slices.ContainsFunc(r.Loop.Pending, func(p pendingLine) bool { return p.running(now) }) {
		return "", false
	}
	changed := false
	for i := range r.Loop.Pending {
		entry := &r.Loop.Pending[i]
		if entry.Tries < maxSendTries {
			entry.Tries, entry.Started = entry.Tries+1, now
			return entry.Line, true
		}
		if !entry.Started.IsZero() {
			entry.giveUp("the last try never ended")
			changed = true
		}
	}
	return "", changed
}

// flush hands one pending line to the operator's command. The line is removed only when the
// command ends with exit status 0, so a command or a hook that is killed leaves it for the
// next try.
func (c compactionCall) flush(ctx context.Context, result *compactionResult) {
	if len(c.settings.EscalateCommand) == 0 {
		c.stateUnsent(ctx, result)
		return
	}
	claimCtx, cancel, ok := claimWindowContext(ctx)
	if !ok {
		return // the pending line stays stored for the next event
	}
	defer cancel()
	line, claimedAt, err := c.claimTry(ctx, claimCtx)
	switch {
	case err != nil && claimCtx.Err() != nil && ctx.Err() == nil:
		return // lock wait reached the command reserve; keep the try for the next event
	case err != nil:
		result.note("try not recorded: %v", err)
		result.unsent(line, "the claim was not recorded, so no command was started")
	case line == "":
	case !hasCommandRoom(ctx):
		c.releaseClaim(ctx, line, claimedAt, result)
	default:
		c.send(ctx, line, claimedAt, result)
	}
}

// hasCommandRoom reports whether ctx still leaves commandWindow and outcomeReserve.
func hasCommandRoom(ctx context.Context) bool {
	deadline, bounded := ctx.Deadline()
	return !bounded || time.Until(deadline) >= commandWindow+outcomeReserve
}

// claimWindowContext bounds the claim write so commandWindow and outcomeReserve remain after it.
func claimWindowContext(ctx context.Context) (context.Context, context.CancelFunc, bool) {
	deadline, bounded := ctx.Deadline()
	if !bounded {
		claimCtx, cancel := context.WithCancel(ctx)
		return claimCtx, cancel, true
	}
	until := deadline.Add(-(commandWindow + outcomeReserve))
	if !time.Now().Before(until) {
		return nil, nil, false
	}
	claimCtx, cancel := context.WithDeadline(ctx, until)
	return claimCtx, cancel, true
}

// peekClaim checks without locking whether claim would change the current record.
func (c compactionCall) peekClaim(claimCtx context.Context) (string, bool, error) {
	data, exists, err := contextopt.ObserveSnapshot(claimCtx, c.store.path)
	if err != nil {
		return "", false, fmt.Errorf("read the compaction record: %w", err)
	}
	preview, err := decodeCompactionRecord(data, exists)
	if err != nil {
		return "", false, fmt.Errorf("read the compaction record: %w", err)
	}
	if c.superseded(preview.Checkpoint) {
		return "", false, nil
	}
	line, changed := preview.claim(time.Now())
	return line, changed, nil
}

// claimTry claims one pending line after waiting for the folder lock, so Started reflects when
// the lock was acquired rather than when the wait began.
func (c compactionCall) claimTry(ctx, claimCtx context.Context) (string, time.Time, error) {
	line, changed, err := c.peekClaim(claimCtx)
	if err != nil || !changed {
		return "", time.Time{}, err
	}
	var failure, sweepErr error
	staged := false
	for attempt := 0; attempt < compactionAttempts && claimCtx.Err() == nil; attempt++ {
		if err := c.store.locked(claimCtx, func() error { return nil }); err != nil {
			return line, time.Time{}, err
		}
		claimed, claimedAt, active, stageTried, saveErr := c.publishClaim(ctx, claimCtx, line, c.store.publish)
		if stageTried {
			staged = true
		}
		if !active || saveErr == nil {
			return claimed, claimedAt, nil
		}
		line, failure = claimed, saveErr
		if !publicationConflict(saveErr) {
			break
		}
	}
	if staged {
		sweepErr = c.store.locked(claimCtx, c.store.sweepStaged)
	}
	return line, time.Time{}, errors.Join(failure, sweepErr, claimCtx.Err())
}

// publishClaim re-reads the record right after the folder lock was observed free, timestamps the
// claim and publishes it without waiting on the lock again.
func (c compactionCall) publishClaim(ctx, claimCtx context.Context, fallback string,
	publish func(context.Context, []byte, []byte, bool) error) (string, time.Time, bool, bool, error) {
	data, exists, err := contextopt.ObserveSnapshot(claimCtx, c.store.path)
	if err != nil {
		return fallback, time.Time{}, true, false, fmt.Errorf("read the compaction record: %w", err)
	}
	record, unusable := decodeCompactionRecord(data, exists)
	if c.superseded(record.Checkpoint) {
		return "", time.Time{}, false, false, nil
	}
	claimedAt := time.Now()
	line, changed := record.claim(claimedAt)
	if !changed {
		return "", time.Time{}, false, false, nil
	}
	replaced := record.noticeReplaced(unusable)
	encoded, err := encodeCompactionRecord(&record)
	if err != nil {
		return line, time.Time{}, true, false, err
	}
	noWaitCtx, err := contextopt.WithDirectoryLockBudget(ctx, 0)
	if err != nil {
		return line, time.Time{}, true, false, err
	}
	err = publish(noWaitCtx, encoded, data, exists)
	if err != nil {
		// A directory sync can fail after publication. No command has run,
		// so return only this exact claim to the queue before reporting failure.
		if line != "" && !publicationConflict(err) {
			err = errors.Join(err, c.undoClaim(ctx, line, claimedAt))
		}
		return line, time.Time{}, true, true, err
	}
	c.store.tell(replaced)
	return line, claimedAt, true, false, nil
}

// releaseClaim returns an unused try to the pending line when publication finished without
// leaving enough budget to start the command.
func (c compactionCall) releaseClaim(ctx context.Context, line string, claimedAt time.Time, result *compactionResult) {
	err := c.undoClaim(ctx, line, claimedAt)
	if err != nil {
		result.note("unused try not released: %v", err)
	}
}

// undoClaim releases only the attempt this call started.
func (c compactionCall) undoClaim(ctx context.Context, line string, claimedAt time.Time) error {
	return c.store.keep(ctx, func(record *compactionRecord) bool {
		entry := record.pendingOf(line)
		if entry == nil || !entry.Started.Equal(claimedAt) {
			return false
		}
		entry.Tries, entry.Started = max(0, entry.Tries-1), time.Time{}
		return true
	})
}

// settle flushes and, where the client shows what this compaction event answers, puts a
// line that has been given up into the answer. Elsewhere it stays unshown, and a restore or
// an observed row lists it.
func (c compactionCall) settle(ctx context.Context, result *compactionResult) {
	c.flush(ctx, result)
	if traits := compactionClients[c.client]; traits.tellsUser {
		wanted := pendingLine.givenUp
		// An automatic Gemini check has no matching restore event on which
		// to display an alert when no delivery command is configured.
		if traits.manualOnly && c.input.Trigger != manualTrigger {
			wanted = pendingLine.finished
		}
		result.lines = append(result.lines, c.takeLines(ctx, result, wanted)...)
	}
}

// takeLines answers the unshown pending lines that wanted picks and marks them shown. They
// stay pending.
func (c compactionCall) takeLines(ctx context.Context, result *compactionResult, wanted func(pendingLine) bool) []pendingLine {
	var lines []pendingLine
	err := c.store.keep(ctx, func(record *compactionRecord) bool {
		lines = lines[:0]
		if c.superseded(record.Checkpoint) {
			return false
		}
		for i := range record.Loop.Pending {
			if entry := &record.Loop.Pending[i]; !entry.Shown && wanted(*entry) {
				lines = append(lines, *entry)
				entry.Shown = true
			}
		}
		return len(lines) > 0
	})
	if err != nil {
		result.note("unsent line not marked as shown: %v", err)
	}
	return lines
}

// send runs the command for a claimed line and stores the outcome.
func (c compactionCall) send(ctx context.Context, line string, claimedAt time.Time, result *compactionResult) {
	sendErr := escalate(ctx, c.settings.EscalateCommand, line)
	err := c.store.keep(ctx, func(record *compactionRecord) bool {
		return record.outcome(line, claimedAt, sendErr)
	})
	if err != nil {
		result.note("outcome of the line not recorded: %v", err)
	}
	if sendErr != nil {
		result.note("line not sent (%v): %s", sendErr, line)
		return
	}
	result.note("line sent: %s", line)
}

// outcome stores how the try of line ended: a line the command took is removed.
func (r *compactionRecord) outcome(line string, claimedAt time.Time, sendErr error) bool {
	entry := r.pendingOf(line)
	switch {
	case entry == nil || !entry.Started.Equal(claimedAt):
		return false
	case sendErr == nil:
		r.Loop.Pending = slices.DeleteFunc(r.Loop.Pending, func(p pendingLine) bool { return p.Line == line })
	case entry.Tries >= maxSendTries:
		entry.giveUp(sendErr.Error())
	default:
		entry.Started, entry.Cause = time.Time{}, sendErr.Error()
	}
	return true
}

// stateUnsent states each new pending line while no command is set; it stays pending.
func (c compactionCall) stateUnsent(ctx context.Context, result *compactionResult) {
	var stated []string
	// Use the same write floor as checkLedger so a spent event cannot leave
	// the queued line without its delivery status.
	err := c.store.keep(ctx, func(record *compactionRecord) bool {
		stated = stated[:0]
		if c.superseded(record.Checkpoint) {
			return false
		}
		for i := range record.Loop.Pending {
			if record.Loop.Pending[i].Cause == "" {
				record.Loop.Pending[i].Cause = unsetCommandCause
				stated = append(stated, record.Loop.Pending[i].Line)
			}
		}
		return len(stated) > 0
	})
	if err != nil {
		result.note("unsent line not recorded: %v", err)
	}
	for _, line := range stated {
		result.note("line not sent (%s): %s", unsetCommandCause, line)
	}
}

// escalate runs argv with no shell, each EscalateLinePlaceholder replaced by line. It runs in
// the home folder, so a relative argument never names a file of the repository the hook fired
// in. Its output goes to the null device: only how it ended is reported. The process group
// is stopped at the deadline and killed escalateKillDelay later (util.RunCommandPassthrough).
func escalate(ctx context.Context, argv []string, line string) (err error) {
	program, err := exec.LookPath(argv[0])
	if err != nil || util.IsBatchFile(program) {
		return errors.New("escalate_command requires a directly executable program")
	}
	dir, err := os.UserHomeDir()
	if err != nil {
		return errors.New("escalate_command has no folder to run in")
	}
	sink, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return errors.New("escalate_command has no null device")
	}
	defer func() { err = errors.Join(err, sink.Close()) }()
	args := make([]string, len(argv))
	for i, arg := range argv {
		args[i] = strings.ReplaceAll(arg, config.EscalateLinePlaceholder, line)
	}
	ctx, err = util.WithCommandKillDelay(ctx, escalateKillDelay)
	if err != nil {
		return errors.New("escalate_command has no kill delay")
	}
	ctx, cancel := context.WithTimeout(ctx, escalateTimeout)
	defer cancel()
	return escalateOutcome(ctx, util.RunCommandPassthrough(ctx, dir, program, nil, sink, sink, args[1:]...))
}

// escalateOutcome is how a command ended: fixed text and the exit status, never what it
// printed or what it was called with.
func escalateOutcome(ctx context.Context, err error) error {
	var exit *exec.ExitError
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		return fmt.Errorf("escalate_command did not finish within %s", escalateTimeout)
	case errors.As(err, &exit):
		return fmt.Errorf("escalate_command ended with exit status %d", exit.ExitCode())
	default:
		return errors.New("escalate_command could not start")
	}
}
