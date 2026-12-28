// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"time"

	"github.com/cordanaLLM/praetor/internal/strictjson"
	"github.com/cordanaLLM/praetor/internal/util"
)

// The start fill of a Claude Code compaction: the input of the first request the transcript
// records after the last compact_boundary row. Claude Code declares the transcript format
// internal, so only the members below are read, and any other shape is "unavailable".
const (
	maxTranscriptTailBytes = 4 << 20
	compactBoundary        = "compact_boundary"
)

type sampleState int

const (
	// sampleUnavailable: no marker in the tail, or a marker or usage row of another shape.
	sampleUnavailable sampleState = iota
	// sampleAwaiting: the marker is there and no request after it has been recorded.
	sampleAwaiting
	sampleMeasured
)

// startSample is the fill one compaction started with.
type startSample struct {
	state            sampleState
	reason           string
	boundary         string
	partial          bool
	marked           time.Time
	preTokens, start int64
	// manual: the operator's own command compacted, so preTokens is no window.
	manual bool
}

// The allow-list of transcript members this reader takes: the envelope of every row and the
// compaction marker. A request's usage is read by the one Claude row decoder
// (decodeClaudeRow).
type transcriptEnvelope struct {
	Session   string `json:"sessionId"`
	Type      string `json:"type"`
	Subtype   string `json:"subtype"`
	Sidechain bool   `json:"isSidechain"`
}

type boundaryMembers struct {
	Marked  time.Time `json:"timestamp"`
	UUID    string    `json:"uuid"`
	Compact *struct {
		Trigger   string `json:"trigger"`
		PreTokens int64  `json:"preTokens"`
	} `json:"compactMetadata"`
}

func unavailableSample(reason string) startSample {
	return startSample{state: sampleUnavailable, reason: reason}
}

// during rejects a stale or undated marker, even with an unseen ID.
func (s startSample) during(point *compactionCheckpoint, now time.Time) startSample {
	if s.state == sampleUnavailable {
		return s
	}
	if point == nil {
		return unavailableSample("no checkpoint for this marker")
	}
	before, err := time.Parse(time.RFC3339, point.Time)
	if err != nil || s.marked.Before(before) || s.marked.After(now) {
		return unavailableSample("the marker falls outside this compaction")
	}
	return s
}

// readStartSample reads the last maxTranscriptTailBytes of the transcript at path. One
// preceding byte tells a complete row starting at the tail boundary from a partial row.
func readStartSample(ctx context.Context, path, session string) startSample {
	if session == "" || !filepath.IsAbs(path) || filepath.Base(path) != session+".jsonl" {
		return unavailableSample("the payload names no transcript file")
	}
	data, _, err := util.ReadFileTail(path, maxTranscriptTailBytes+1)
	if err != nil {
		return unavailableSample("the transcript cannot be read")
	}
	if len(data) > maxTranscriptTailBytes {
		preceding := data[0]
		data = data[1:]
		if preceding != '\n' {
			_, data, _ = bytes.Cut(data, []byte{'\n'}) // the tail starts inside a row
		}
	}
	// A line the client is still appending has no line break yet.
	end := bytes.LastIndexByte(data, '\n') + 1
	sample := scanStartSample(ctx, data[:end], session)
	sample.partial = end < len(data)
	return sample
}

// scanStartSample walks the rows once. Each boundary restarts the search for the first
// main-thread request after it.
func scanStartSample(ctx context.Context, data []byte, session string) startSample {
	sample := unavailableSample("no compaction marker in the last 4 MiB of the transcript")
	for line := range bytes.SplitSeq(data, []byte{'\n'}) {
		if ctx.Err() != nil {
			return unavailableSample("the transcript was not read in time")
		}
		sample = sample.next(line, session)
	}
	return sample
}

// next is the sample after one more row.
func (s startSample) next(line []byte, session string) startSample {
	// Validate every complete envelope, even after measurement. An escaped
	// JSON key or a changed field type must not hide a different session.
	if len(bytes.TrimSpace(line)) == 0 {
		return s
	}
	// Match the usage decoder's name folding so duplicate or escaped keys
	// cannot overwrite session identity before we compare it.
	if err := strictjson.Validate(line, strictjson.Options{MaxBytes: maxTranscriptTailBytes, MaxDepth: 64}); err != nil {
		return unavailableSample("invalid transcript JSON")
	}
	var envelope transcriptEnvelope
	if json.Unmarshal(line, &envelope) != nil || envelope.Type == "" {
		return unavailableSample("unreadable transcript envelope")
	}
	if envelope.foreignTo(session) {
		return unavailableSample("the transcript row belongs to another session")
	}
	return s.measureRow(line, envelope)
}

// measureRow requires positive session attribution for each row used as evidence.
func (s startSample) measureRow(line []byte, envelope transcriptEnvelope) startSample {
	switch {
	case envelope.Type == "system" && envelope.Subtype == compactBoundary:
		if envelope.Session == "" {
			return unavailableSample("unattributed compaction marker")
		}
		return boundarySample(line)
	case s.state == sampleAwaiting && envelope.Type == "assistant" && !envelope.Sidechain:
		if envelope.Session == "" {
			return unavailableSample("unattributed usage row")
		}
		return firstRequest(s, line)
	}
	return s
}

func (e transcriptEnvelope) foreignTo(session string) bool {
	return e.Session != "" && e.Session != session
}

// boundarySample records the marker identity and time for a pending start.
func boundarySample(line []byte) startSample {
	var row boundaryMembers
	if json.Unmarshal(line, &row) != nil || row.UUID == "" {
		return unavailableSample("the compaction marker has another form")
	}
	sample := startSample{state: sampleAwaiting, boundary: row.UUID, marked: row.Marked}
	if row.Compact != nil {
		sample.preTokens, sample.manual = row.Compact.PreTokens, row.Compact.Trigger == manualTrigger
	}
	return sample
}

// firstRequest reads the input of an assistant row. A row whose counts are all zero is the
// client's own note, not a request, so the search goes on. A missing or unreadable count is
// another form, never zero.
func firstRequest(sample startSample, line []byte) startSample {
	_, usage, err := decodeClaudeRow(line)
	if err != nil || !countsPresent(usage, claudeInputKeys[:]) {
		return unavailableSample("the usage row has another form")
	}
	var total int64
	if err := addClaudeTokens(&total, usage, claudeInputKeys[:]...); err != nil {
		return unavailableSample("the usage row has another form")
	}
	if total == 0 {
		return sample
	}
	sample.state, sample.start = sampleMeasured, total
	return sample
}

// countsPresent reports that usage carries each of keys with a value.
func countsPresent(usage map[string]json.RawMessage, keys []string) bool {
	for _, key := range keys {
		if raw, found := usage[key]; !found || string(raw) == "null" {
			return false
		}
	}
	return true
}

// observeCompaction reads a pending start fill on a Claude row that follows a compaction
// (post-tool, stop, prompt), sends a pending line, and puts one no command took into the
// context of a row whose answer delivers one. It never changes the row's outcome; the returned
// lines go to stderr.
func observeCompaction(ctx context.Context, row Registration, canonical Canonical, verdict Verdict, in Invocation) (Verdict, []string) {
	call, record, ok := pendingObservation(ctx, row.Client, canonical.Observed, in)
	if !ok {
		return verdict, nil
	}
	var result compactionResult
	if record.Loop.Measure {
		call.measureStart(ctx, &result, false)
	}
	call.flush(ctx, &result)
	// A denied answer carries no context (encodeVerdict), so it takes no line: the line stays
	// unshown for a row whose answer does carry it.
	if row.Event != EventStop && verdict.Outcome != Deny {
		now := time.Now()
		unshown := call.takeLines(ctx, &result, func(p pendingLine) bool { return !p.running(now) })
		result.lines = append(result.lines, unshown...)
		verdict.AddedContext += result.returnedLines(verdict.AddedContext)
	}
	return verdict, result.notes
}

// pendingObservation answers the session's record when it has a start fill to read or a line
// to send or show.
func pendingObservation(ctx context.Context, client string, observed compactionInput, in Invocation) (compactionCall, compactionRecord, bool) {
	none, empty := compactionCall{}, compactionRecord{}
	if observed.Session == "" || observed.Subagent || in.SettingsError != nil {
		return none, empty, false
	}
	root, reason := compactionRoot(ctx, observed.Workspace, in.WorkDir)
	if reason != "" {
		return none, empty, false
	}
	store, err := openCompactionStore(ctx, root, observed.Session, false)
	if err != nil || !util.FileExists(store.path) {
		return none, empty, false
	}
	record, err := store.read(ctx)
	if err != nil || (!record.Loop.Measure && !record.waiting()) {
		return none, empty, false
	}
	call := compactionCall{client: client, root: root, input: observed, settings: in.Settings.Compaction.Effective(),
		store: store, now: hookTime(in.Now)}
	return call, record, true
}

// waiting reports a pending line still to be sent or shown.
func (r compactionRecord) waiting() bool {
	return slices.ContainsFunc(r.Loop.Pending, func(p pendingLine) bool {
		return p.Tries < maxSendTries || !p.Shown || !p.Started.IsZero()
	})
}
