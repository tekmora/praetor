// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
)

// The compaction events (order engine-pre-compact-hook-20261225): a checkpoint and the summary
// instructions before, the summary budget after, the open tasks back into the context, and a
// line to the operator's own command when a session no longer fits its window. None of them
// blocks a compaction or fails its client: every answer is exit 0, and every failure is a
// stated line on stderr.

// compactionTraits is what one client's compaction events can carry.
type compactionTraits struct {
	// instructions: the client reads the pre-compact output as summary instructions. The
	// others read it as a message to the user.
	instructions bool
	// restoreOnStart: the restore row is a session start whose source names the compaction.
	restoreOnStart bool
	// restorePerTurn: the restore row fires on every turn and acts only while a restore is
	// pending. A client with neither flag calls it only after a compaction.
	restorePerTurn bool
	// manualOnly: the before event also fires when no compaction follows (Gemini CLI runs
	// PreCompress before every turn's compression check), so only a manual one counts.
	manualOnly bool
	// measuresFill: the client's transcript records the fill a compaction starts with.
	measuresFill bool
	// tellsUser: the client shows the user the message a pre-compact or post-compact row
	// answers. Claude Code drops it from both (hooks reference, read 2026-12-25) and the
	// opencode plugin reads the context only.
	tellsUser bool
}

var compactionClients = map[string]compactionTraits{
	"claude":   {instructions: true, restoreOnStart: true, measuresFill: true},
	"codex":    {restoreOnStart: true, tellsUser: true},
	"gemini":   {manualOnly: true, restorePerTurn: true, tellsUser: true},
	"opencode": {instructions: true},
}

// manualTrigger is the trigger value of an operator's own compaction command.
const manualTrigger = "manual"

// compactionSource is the SessionStart source of a session that restarts after a compaction.
const compactionSource = "compact"

// compactionInput is the client-neutral part of a compaction payload.
type compactionInput struct {
	Session      string
	CompactionID string
	Workspace    string
	Transcript   string
	Trigger      string
	Source       string
	Summary      string
	Subagent     bool
}

// compactionCall is everything one compaction hook call works with.
type compactionCall struct {
	client   string
	root     string
	input    compactionInput
	settings config.CompactionSettings
	store    compactionStore
	// folder: the checkpoints folder could be made, so it can be cleared.
	observed restoreEpoch
	folder   bool
	now      time.Time
}

// compactionResult is what one call hands the dialect: the text for the client's context, a
// message for the user of a client whose pre-compact output is one, and the lines stated on
// stderr.
type compactionResult struct {
	restoreSkipped bool
	afterWrite     func() error
	text           string
	warning        string
	notes          []string
	// lines are operator lines the event returns itself.
	lines []pendingLine
	// rules is the leading part of text that gives way when the answer is over the cap.
	rules string
}

func (r *compactionResult) note(format string, args ...any) {
	r.notes = append(r.notes, fmt.Sprintf(format, args...))
}

// unsent adds a line no command carried to what the event returns.
func (r *compactionResult) unsent(line, cause string) {
	if line != "" {
		r.note("line not sent (%s): %s", cause, line)
		r.lines = append(r.lines, pendingLine{Line: line, Cause: cause})
	}
}

// returnedLines is the text of each line the event returns that text does not hold yet.
func (r compactionResult) returnedLines(text string) string {
	added := ""
	for _, entry := range r.lines {
		if !strings.Contains(text+added, oneLine(entry.Line)) {
			added += "\nNot sent to the operator: " + pendingText(entry)
		}
	}
	return added
}

// fitRules keeps an answer and its line break within maxAnswerChars: the summary rules give
// way first, then any notices that still exceed the limit.
func (r *compactionResult) fitRules() {
	over := utf8.RuneCountInString(r.text) + 1 - maxAnswerChars
	if over <= 0 || r.rules == "" {
		return
	}
	kept := max(utf8.RuneCountInString(r.rules)-over, 1)
	r.text = clipRunes(r.rules, kept) + strings.TrimPrefix(r.text, r.rules)
	r.text = clipRunes(r.text, maxAnswerChars-1)
	r.note("the summary rules and notices were cut by %d characters to fit %d", over, maxAnswerChars)
}

// placeLines puts the returned lines behind the instructions or context, or else into the
// message to the user.
func (r *compactionResult) placeLines() {
	added := r.returnedLines(r.text + r.warning)
	if r.text != "" {
		r.text += added
		return
	}
	r.warning = strings.TrimPrefix(r.warning+added, "\n")
}

// CompactionEvent reports whether event is one of the compaction events, which never block:
// a caller must not turn its own setup failure into a failing exit code for them.
func CompactionEvent(event string) bool {
	switch Event(event) {
	case EventPreCompact, EventPostCompact, EventCompactRestore:
		return true
	}
	return false
}

// runCompaction serves one compaction row. A panic is answered too: the Go runtime would
// exit 2, which a client reads as a block of the compaction.
func runCompaction(ctx context.Context, dialect Dialect, row Registration, in Invocation) (response Response) {
	var result compactionResult
	defer func() {
		if caught := recover(); caught != nil {
			result.text = ""
			result.note("compaction hook failed: %v, skipped", caught)
			response = dialect.encodeCompaction(row.Event, result)
		}
	}()
	in.freezeClock()
	// A lock held across cleanup and publication must leave time for the
	// read-only recovery path to explain whether the tasks can return.
	// Post-compact has no such read. Let it wait for the full event
	// budget to preserve a pending delivery behind a transient lock.
	if row.Event != EventPostCompact {
		bounded, err := contextopt.WithDirectoryLockBudget(ctx, recordFloor)
		if err != nil {
			result.note("compaction lock budget: %v, skipped", err)
			return dialect.encodeCompaction(row.Event, result)
		}
		ctx = bounded
	}
	if call, ok := prepareCompaction(ctx, dialect, row, in, &result); ok {
		switch row.Event {
		case EventPreCompact:
			call.preCompact(ctx, &result)
		case EventPostCompact:
			call.postCompact(ctx, &result)
		default:
			call.restore(ctx, &result)
		}
	}
	return dialect.encodeCompaction(row.Event, result)
}

// prepareCompaction reads, decodes and locates one call. It reports false, with the reason
// noted, when there is nothing to do.
func prepareCompaction(ctx context.Context, dialect Dialect, row Registration, in Invocation, result *compactionResult) (compactionCall, bool) {
	input, ok := readCompactionInput(ctx, dialect, row, in, result)
	if !ok {
		return compactionCall{}, false
	}
	root, reason := compactionRoot(ctx, input.Workspace, in.WorkDir)
	if reason != "" {
		result.note("%s, skipped", reason)
		return compactionCall{}, false
	}
	store, folder, ok := prepareStore(ctx, root, input.Session, result)
	if !ok {
		return compactionCall{}, false
	}
	settings := in.Settings.Compaction
	if in.SettingsError != nil {
		result.note("operator settings unavailable: %v; built-in compaction settings used", in.SettingsError)
		settings = config.CompactionSettings{}
	}
	return compactionCall{client: row.Client, root: root, input: input, settings: settings.Effective(),
		store: store, folder: folder, now: hookTime(in.Now)}, true
}

// prepareStore locates the session's record and makes its folder, and reports whether it could.
// Where no folder can be made the call goes on without one: the ledger can still be read, and
// every write then fails and is named.
func prepareStore(ctx context.Context, root, session string, result *compactionResult) (compactionStore, bool, bool) {
	say := func(text string) { result.note("%s", text) }
	store, err := openCompactionStore(ctx, root, session, true)
	if err == nil {
		store.say = say
		return store, true, true
	}
	result.note("compaction state unavailable: %v", err)
	if store, err = openCompactionStore(ctx, root, session, false); err != nil {
		result.restoreSkipped = errors.Is(err, errCheckpointEntry)
		result.note("compaction hook skipped: %v", err)
		return compactionStore{}, false, false
	}
	store.say = say
	return store, false, true
}

// clearFolder clears the folder before an event's first write. It takes the folder lock, so it
// runs after what the event only has to read: a lock another process holds costs no task. Where
// the reads used the budget up it still runs, so a damaged record is named before a write
// replaces it.
func (c compactionCall) clearFolder(ctx context.Context, result *compactionResult) {
	if !c.folder {
		return
	}
	ctx, cancel := writeContext(ctx)
	defer cancel()
	maintain(ctx, c.store, result, compactionClients[c.client].restorePerTurn)
}

// maintain states the result of cleanup only after publication.
func maintain(ctx context.Context, store compactionStore, result *compactionResult, retry bool) {
	why, err := store.maintain(ctx, retry)
	switch {
	case err != nil && why != "":
		result.note("the compaction record is unreadable (%s) and could not be replaced or confirmed: %v", why, err)
	case err != nil:
		result.note("compaction folder not cleaned: %v", err)
	case why != "":
		result.note("%s", replacedNotice(why))
	}
}

// readCompactionInput reads and decodes the payload. Record mode writes it and stops there.
func readCompactionInput(ctx context.Context, dialect Dialect, row Registration, in Invocation, result *compactionResult) (compactionInput, bool) {
	payload, err := readBounded(ctx, in.Stdin)
	if err != nil {
		result.note("compaction hook input: %v, skipped", err)
		return compactionInput{}, false
	}
	if dir := recordDirOf(in.Getenv); dir != "" && in.SettingsError == nil {
		if err := writeRecording(dir, row.Client, row.Event, payload); err != nil {
			result.note("record mode: %v", err)
		}
		return compactionInput{}, false
	}
	input, err := decodeCompaction(dialect, row.Event, payload)
	switch {
	case err != nil:
		result.note("compaction hook input: %v, skipped", err)
	case input.Subagent:
		result.note("subagent compaction: not counted, skipped")
	default:
		return input, true
	}
	return compactionInput{}, false
}

// decodeCompaction reads the members every compaction payload of the served clients uses.
// agent_id marks a subagent, whose compaction is not the session's.
func decodeCompaction(dialect Dialect, event Event, payload []byte) (compactionInput, error) {
	object, err := decodeObject(payload)
	if err != nil {
		return compactionInput{}, err
	}
	if err := dialect.checkEventName(event, object); err != nil {
		return compactionInput{}, err
	}
	var input compactionInput
	if input.Session, err = requiredString(object, "session_id"); err != nil {
		return compactionInput{}, err
	}
	var agentID string
	for key, target := range map[string]*string{
		"compaction_id": &input.CompactionID,
		"cwd":           &input.Workspace, "transcript_path": &input.Transcript, "trigger": &input.Trigger,
		"source": &input.Source, "compact_summary": &input.Summary, "agent_id": &agentID,
	} {
		if *target, err = optionalString(object, key); err != nil {
			return compactionInput{}, err
		}
	}
	input.Subagent = agentID != ""
	return input, nil
}

// observedInput reads the session of a Claude payload that is not a compaction event. It is
// lenient: a member of the wrong type is an absent one, since it decides no verdict.
func observedInput(object map[string]json.RawMessage) compactionInput {
	read := func(key string) string {
		value, err := optionalString(object, key)
		if err != nil {
			return ""
		}
		return value
	}
	return compactionInput{Session: strings.TrimSpace(read("session_id")), Transcript: read("transcript_path"),
		Workspace: read("cwd"), Subagent: read("agent_id") != ""}
}

// compactionRoot answers the governed root of the payload's workspace, or why there is none.
func compactionRoot(ctx context.Context, workspace, workDir string) (string, string) {
	var workspaces []string
	if workspace != "" {
		workspaces = []string{workspace}
	}
	root, err := resolveWorkspaceRoot(ctx, workspaces, workDir)
	switch {
	case err != nil:
		return "", "workspace unresolved: " + err.Error()
	case root == "":
		return "", "no repository"
	case !Governed(root):
		return "", "workspace not governed"
	}
	return root, ""
}

// preCompact reads the fill the previous compaction started with, writes the checkpoint and
// prints the instructions of a client that takes them. A checkpoint that cannot be written is
// named in what it returns.
func (c compactionCall) preCompact(ctx context.Context, result *compactionResult) {
	traits := compactionClients[c.client]
	counts := !traits.manualOnly || c.input.Trigger == manualTrigger
	// A ledger alert or pending message can write after the checkpoint fails.
	// Keep unreadable bytes visible through every write of an automatic check.
	c.store.keepDamage = !counts && traits.restorePerTurn
	// Both folder operations can use the entire recovery budget. Preserve
	// the observed restore state for diagnostics without adding another wait.
	unmarked := counts && traits.restorePerTurn && c.silentTurn(ctx)
	checkpoint := c.checkpoint(ctx)
	c.clearFolder(ctx, result)
	if traits.measuresFill {
		c.measureStart(ctx, result, true)
	}
	var instructions, instructionsNote string
	if traits.instructions {
		instructions, instructionsNote = c.instructions()
	}
	if instructionsNote != "" {
		checkpoint.note("%s", instructionsNote)
	}
	err := c.saveCheckpoint(ctx, checkpoint, counts)
	result.notes = append(result.notes, checkpoint.Notes...)
	result.text, result.rules = instructions, instructions
	if err != nil {
		result.note("checkpoint not written: %v", err)
		c.stateUnwritten(counts && traits.restorePerTurn && c.restoreMissing(ctx, unmarked), result)
	}
	c.checkLedger(ctx, checkpoint, result)
	c.settle(ctx, result)
}

// predates reports whether a newer checkpoint appeared while this event was in flight.
// Check inside each update callback so a retry sees the replacement generation.
func (c compactionCall) predates(saved *compactionCheckpoint) bool {
	if saved == nil {
		return false
	}
	taken, err := time.Parse(time.RFC3339, saved.Time)
	return err == nil && taken.After(c.now)
}

// superseded protects both delivery and pending alerts. A restarted OpenCode
// plugin with no token can read the fallback, but still cannot acknowledge it.
func (c compactionCall) superseded(saved *compactionCheckpoint) bool {
	return c.predates(saved) || (c.input.CompactionID != "" && !c.canAcknowledge(saved))
}

// saveCheckpoint keeps a pending manual checkpoint across automatic compression checks.
func (c compactionCall) saveCheckpoint(ctx context.Context, checkpoint compactionCheckpoint, counts bool) error {
	traits := compactionClients[c.client]
	return c.store.keep(ctx, func(record *compactionRecord) bool {
		if c.predates(record.Checkpoint) {
			return false
		}
		if !counts && record.Loop.Restore {
			return false // an automatic check cannot replace a pending manual checkpoint
		}
		if c.client == "opencode" && c.input.CompactionID != "" {
			checkpoint.CompactionID = sessionHash(c.input.CompactionID)
		}
		record.Client, record.Checkpoint = c.client, &checkpoint
		if counts {
			record.Loop.Compactions++
			record.Loop.Restore = traits.restorePerTurn
		}
		return true
	})
}

// stateUnwritten names a failed checkpoint write, distinguishing an absent restore mark.
func (c compactionCall) stateUnwritten(unmarked bool, result *compactionResult) {
	text := "The checkpoint could not be written before this compaction. The open tasks are in " +
		oneLine(c.store.ledger) + "."
	switch {
	case compactionClients[c.client].instructions:
		result.text += "\n" + text + " Say so in the summary."
	case unmarked:
		result.warning = "praetor: " + c.unmarkedLine()
	default:
		result.warning = "praetor: " + text
	}
}

// silentTurn reports that the per-turn restore row returns nothing for this record: the
// client has such a row, the record reads and no restore is marked. A write that waited for the
// folder lock may have used the budget up, so the read has the write's floor.
func (c *compactionCall) silentTurn(ctx context.Context) bool {
	return compactionClients[c.client].restorePerTurn && c.restoreMissing(ctx, false)
}

// restoreMissing distinguishes published bytes from a proposed write, even
// after sync fails. Only an exhausted read budget needs the prior observation.
func (c *compactionCall) restoreMissing(ctx context.Context, observed bool) bool {
	ctx, cancel := writeContext(ctx)
	defer cancel()
	record, err := c.store.read(ctx)
	c.observed = record.epoch()
	if err != nil {
		return observed && ctx.Err() != nil
	}
	return !record.Loop.Restore
}

// unmarkedLine names a compression whose restore mark could not be stored: the per-turn row
// has nothing to act on and there is no second store, so the tasks do not come back.
func (c compactionCall) unmarkedLine() string {
	repository := nameSlug(filepath.Base(c.store.repo))
	return oneLine(fmt.Sprintf("FACT %s-restore-unmarked-%s: the state folder takes no write, so the open tasks "+
		"do not come back after this compression; read them now | session: %s-%s | ledger: %s",
		repository, sessionHash(c.input.Session)[:8], c.client, repository, c.store.ledger))
}

// postCompact records the size of the summary and raises the line when it is over budget.
func (c compactionCall) postCompact(ctx context.Context, result *compactionResult) {
	size, chars := summarySize(c.client, c.input.Summary)
	if chars == 0 {
		result.note("summary size %s", size)
	}
	c.clearFolder(ctx, result)
	summaryReason := fmt.Sprintf("summary %d > %d", chars, c.settings.SummaryMaxChars)
	line, checked := "", false
	err := c.store.keep(ctx, func(record *compactionRecord) bool {
		checked, line = true, ""
		if c.predates(record.Checkpoint) || !c.canAcknowledge(record.Checkpoint) {
			return false
		}
		record.Loop.Summary, record.Loop.Measure = size, compactionClients[c.client].measuresFill
		if chars > c.settings.SummaryMaxChars {
			line = record.queue(reasonSummary, func() string { return c.line(*record, summaryReason) })
		}
		return true
	})
	if err != nil {
		if !checked && chars > c.settings.SummaryMaxChars {
			line = cutText(c.line(compactionRecord{}, summaryReason), maxStoredPathBytes)
		}
		result.note("summary write not confirmed: %v", err)
		c.checkPublication(ctx, result, reasonSummary, line)
	}
	c.settle(ctx, result)
}

// restore returns the open tasks to the context, read from the ledger now. The saved
// checkpoint is an extra. OpenCode also carries its generation across plugin events.
func (c compactionCall) restore(ctx context.Context, result *compactionResult) {
	traits := compactionClients[c.client]
	if traits.restoreOnStart && c.input.Source != compactionSource {
		result.note("session start source %q is not a compaction, skipped", c.input.Source)
		return
	}
	if c.silentTurn(ctx) {
		c.clearFolder(ctx, result)
		c.flush(ctx, result)
		return
	}
	live := c.checkpoint(ctx)
	c.clearFolder(ctx, result)
	c.checkLedger(ctx, live, result)
	c.flush(ctx, result)
	c.returnState(ctx, live, result)
}

// returnState renders the open state into the context and marks what that text holds. The
// lines of this event go into it, so it stays inside its bound.
func (c compactionCall) returnState(ctx context.Context, live compactionCheckpoint, result *compactionResult) {
	traits := compactionClients[c.client]
	view := restoreView{path: c.store.path, shared: c.store.shared, live: live, carried: result.lines}
	var generation restoreEpoch
	var marked bool
	result.lines = nil
	err := c.store.keep(ctx, func(record *compactionRecord) bool {
		if c.superseded(record.Checkpoint) {
			// A retry may have populated the view from an earlier generation.
			// Keep only this call's live ledger and independently carried lines.
			view.take(&compactionRecord{}, time.Now())
			marked = false
			return false
		}
		view.take(record, time.Now())
		view.current = view.current && c.fresh(traits, view.saved)
		generation = record.epoch()
		if traits.restoreOnStart {
			// Protect an interrupted delivery from retention and report write
			// failures in the response. Only the writer consumes its contents.
			record.Loop.Restore = view.needsAcknowledgment(false)
			record.Loop.Measure = traits.measuresFill
		}
		marked = record.Loop.Restore
		return traits.restoreOnStart
	})
	if err != nil {
		result.note("compaction record not updated: %v", err)
		view.unwritable(err)
	} else if view.needsAcknowledgment(marked) && c.ownsRestore(view.saved, generation) {
		result.afterWrite = func() error {
			return c.store.keep(ctx, func(record *compactionRecord) bool {
				if record.Loop.Restore != marked || record.epoch() != generation {
					return false
				}
				view.acknowledge(record)
				record.Loop.Restore = false
				return true
			})
		}
	}
	result.text = restoreText(view, c.settings.RestoreMaxRows)
}

// fresh checks the age of a session snapshot for clients that restore immediately.
func (c compactionCall) fresh(traits compactionTraits, saved *compactionCheckpoint) bool {
	if saved == nil || !traits.restoreOnStart {
		return saved != nil
	}
	taken, err := time.Parse(time.RFC3339, saved.Time)
	return err == nil && !taken.After(c.now) && c.now.Sub(taken) <= maxCheckpointAge
}

// stated appends each note to a response's stderr.
func stated(response Response, notes []string) Response {
	for _, note := range notes {
		response.Stderr = append(response.Stderr, []byte("praetor hook: "+boundReason(note)+"\n")...)
	}
	return response
}

// userMessage is the systemMessage output Codex and Gemini CLI show to the user.
func userMessage(text string) Response {
	data, err := json.Marshal(map[string]string{"systemMessage": text})
	if err != nil {
		return Response{Stderr: []byte("praetor hook: encode response: " + err.Error() + "\n")}
	}
	return Response{Stdout: append(data, '\n')}
}

// encodeCompaction renders one compaction answer. The exit code is always zero: a compaction
// hook that fails would block or disturb the client it serves.
func (d Dialect) encodeCompaction(event Event, result compactionResult) Response {
	var response Response
	result.placeLines()
	result.fitRules()
	switch {
	case result.warning != "":
		response = userMessage(result.warning)
	case event == EventCompactRestore && d.Client == "opencode" && result.restoreSkipped:
		response.Stdout = []byte("{\"restoreSkipped\":true}\n")
	case result.text == "":
	case event == EventPreCompact && d.Client != "opencode":
		response.Stdout = []byte(result.text + "\n")
	default:
		response = d.encodeDelivery(Canonical{Event: event}, Verdict{AddedContext: result.text})
		response.AfterWrite = result.afterWrite
	}
	response.ExitCode = 0
	return stated(response, result.notes)
}
