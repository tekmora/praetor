// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/state"
)

// The reasons a session's line is raised for, each once per session record.
const (
	reasonSummary   = "summary"
	reasonStartFill = "start-fill"
	reasonLedger    = "ledger-limit"
)

// recordFloor is the time a record write has once its event has used up its budget
// (compactionStore.keep).
//
// It is a variable for the tests of the floor itself, which must not depend on how fast the host writes a file.
var recordFloor = 500 * time.Millisecond

// summarySize answers the recorded form of a summary's size and the size in Unicode code
// points; a payload without a summary is "unavailable" and zero.
func summarySize(client, summary string) (string, int) {
	if summary == "" {
		return "unavailable (" + client + " sends no summary text)", 0
	}
	chars := utf8.RuneCountInString(summary)
	return strconv.Itoa(chars), chars
}

// finishSample closes the previous interval only as the next compaction begins.
func (r *compactionRecord) finishSample(sample startSample, settings config.CompactionSettings) (string, bool) {
	if sample.state == sampleAwaiting && sample.boundary != "" && sample.boundary != r.Loop.Boundary {
		sample = unavailableSample("no completed request before the next compaction")
	}
	return r.applySample(sample, settings)
}

// applySample applies the fill one compaction started with to the run of high starts. It
// answers the reason once the run reaches the configured length, and whether it changed the
// record. A start at or below the percentage ends the run, and so does one that cannot be
// read.
func (r *compactionRecord) applySample(sample startSample, settings config.CompactionSettings) (string, bool) {
	switch {
	case !r.takes(sample):
		return "", false
	case sample.state == sampleUnavailable:
		// Three starts in a row are three that were read, so an unread one ends the run.
		r.Loop.Measure, r.Loop.StartFill, r.Loop.Run = false, "unavailable ("+sample.reason+")", 0
		return "", true
	}
	return r.countStart(sample, settings), true
}

// takes reports whether sample is news for a compaction still to be read: the first reading
// of its compaction marker, or that it cannot be read.
func (r *compactionRecord) takes(sample startSample) bool {
	if !r.Loop.Measure {
		return false
	}
	switch sample.state {
	case sampleMeasured:
		return sample.boundary != r.Loop.Boundary
	case sampleUnavailable:
		return true
	default:
		return false
	}
}

// windowFor is the compaction window a start is measured against. The count before a manual
// compaction is what the session held then, not its window, so the last automatic one's is
// taken, and none when there was none.
func (r *compactionRecord) windowFor(sample startSample, settings config.CompactionSettings) (int64, string) {
	switch {
	case settings.WindowTokens > 0:
		return int64(settings.WindowTokens), "window_tokens"
	case sample.manual:
		return r.Loop.AutoWindow, "tokens before the last automatic compaction"
	}
	r.Loop.AutoWindow = sample.preTokens
	return sample.preTokens, "tokens before that compaction"
}

// countStart counts one measured start and answers the reason of a complete run.
func (r *compactionRecord) countStart(sample startSample, settings config.CompactionSettings) string {
	window, source := r.windowFor(sample, settings)
	r.Loop.Boundary, r.Loop.Measure = sample.boundary, false
	if window <= 0 {
		r.Loop.StartFill, r.Loop.Run = "unavailable (no window size)", 0
		return ""
	}
	r.Loop.StartFill = fmt.Sprintf("%d of %d tokens (window: %s)", sample.start, window, source)
	if sample.start*100 > window*int64(settings.StartFillPercent) {
		r.Loop.Run++
	} else {
		r.Loop.Run = 0
	}
	if r.Loop.Run < settings.Consecutive {
		return ""
	}
	return fmt.Sprintf("%d starts in a row above %d%% of the window, last %s",
		r.Loop.Run, settings.StartFillPercent, r.Loop.StartFill)
}

// observedSample leaves a later checkpoint or marker for a current observer.
// The store can retry an update against a replacement checkpoint.
func (c compactionCall) observedSample(ctx context.Context, point *compactionCheckpoint, final bool) (startSample, bool) {
	if c.predates(point) {
		return startSample{}, false
	}
	sample := readStartSample(ctx, c.input.Transcript, c.input.Session)
	current := sample.during(point, c.now)
	if sample.marked.After(c.now) || (!final && sample.partial && current.state == sampleUnavailable) {
		return startSample{}, false
	}
	return current, true
}

// measureStart reads the fill the last compaction in the transcript started with and raises
// the line when the run of high starts is complete.
func (c compactionCall) measureStart(ctx context.Context, result *compactionResult, final bool) {
	line := ""
	err := c.store.update(ctx, func(record *compactionRecord) bool {
		line = ""
		if record.Loop.Compactions == 0 || !record.Loop.Measure {
			return false // no compaction is waiting to have its start fill read
		}
		sample, ok := c.observedSample(ctx, record.Checkpoint, final)
		if !ok {
			return false
		}
		take := record.applySample
		if final {
			take = record.finishSample
		}
		reason, changed := take(sample, c.settings)
		if reason != "" {
			line = record.queue(reasonStartFill, func() string { return c.line(*record, reason) })
		}
		return changed
	})
	if err != nil {
		result.note("start fill write not confirmed: %v", err)
		c.checkPublication(ctx, result, reasonStartFill, line)
	}
}

// line is the named line for the operator's controller.
func (c compactionCall) line(record compactionRecord, reason string) string {
	repository := nameSlug(filepath.Base(c.store.repo))
	line := fmt.Sprintf("FACT %s-compact-loop-%s: session %s-%s needs fresh session | reason: %s | compactions: %d",
		repository, sessionHash(c.input.Session)[:8], c.client, repository, reason, record.Loop.Compactions)
	if record.Loop.StartFill != "" && !strings.Contains(reason, record.Loop.StartFill) {
		line += " | last start: " + record.Loop.StartFill
	}
	return oneLine(line + " | checkpoint: " + c.store.path)
}

// checkLedger raises the line of a task ledger past its read limit, once per session record:
// tasks still return, but every other reader of the ledger refuses it.
func (c compactionCall) checkLedger(ctx context.Context, point compactionCheckpoint, result *compactionResult) {
	if point.LedgerBytes <= state.OpenReadLimit {
		return
	}
	repository := nameSlug(filepath.Base(c.store.repo))
	line := oneLine(fmt.Sprintf("FACT %s-ledger-limit-%s: OPEN.md is %d bytes, over its %d byte read limit; "+
		"run praetorctl state task archive | session: %s-%s | ledger: %s", repository, sessionHash(c.input.Session)[:8],
		point.LedgerBytes, state.OpenReadLimit, c.client, repository, c.store.ledger))
	queued := ""
	// keep, not update: where waits for the folder lock used the budget up, the line is still
	// queued and, unstored, returned.
	err := c.store.keep(ctx, func(record *compactionRecord) bool {
		if c.superseded(record.Checkpoint) {
			queued = ""
			return false
		}
		queued = record.queue(reasonLedger, func() string { return line })
		return queued != ""
	})
	if err != nil {
		if queued == "" {
			queued = cutText(line, maxStoredPathBytes)
		}
		result.note("ledger line write not confirmed: %v", err)
		c.checkPublication(ctx, result, reasonLedger, queued)
	}
}

// nameSlug reduces a folder name to the lower-case letters, digits and '-' an id may hold.
func nameSlug(name string) string {
	return strings.Trim(strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return '-'
	}, strings.ToLower(name)), "-")
}

// checkPublication distinguishes a rejected update from a sync error after rename.
// A published line belongs to the normal delivery path, even if another hook already sent it.
func (c compactionCall) checkPublication(ctx context.Context, result *compactionResult, reason, line string) {
	if line == "" {
		return
	}
	ctx, cancel := writeContext(ctx)
	defer cancel()
	record, err := c.store.read(ctx)
	if err == nil && slices.Contains(record.Loop.Raised, reason) {
		result.note("line published but durability not confirmed: %s", line)
		return
	}
	result.unsent(line, unwritableCause)
}
