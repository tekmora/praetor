package agenthook

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/state"
)

// Evaluation budgets (3.3 of the rollout spec), each inside its registration's own timeout
// (registrations.go). Stop runs review, state and checkpoint under one outer deadline,
// stopTotalBudget, each step also capped by its own budget; the question check performs no I/O.
const (
	preToolBudget     = 10 * time.Second
	preEditBudget     = 10 * time.Second
	postToolBudget    = 30 * time.Second
	stateVerifyBudget = 20 * time.Second
	// stopCheckpointBudget caps the checkpoint step; the stop deadline (stopTotalBudget) still bounds it, so it keeps
	// 30 s when the review read finishes early and at least 18 s when review (16 s) and state (20 s) use their caps (#1894).
	stopCheckpointBudget = 30 * time.Second
	// stopTotalBudget is the one stop deadline, below the launcher's 60 s STOP_RUN_TIMEOUT (#1894).
	stopTotalBudget      = 54 * time.Second
	environmentBudget    = 5 * time.Second
	dispatchBudget       = 10 * time.Second
	claudeDispatchBudget = 25 * time.Second
	returnBudget         = 30 * time.Second
	// The compaction rows (order engine-pre-compact-hook-20261225). Each registration adds
	// the launcher's two probes and five seconds of start-up and cleanup room, so a slow
	// disk never holds a compaction up for long.
	preCompactBudget = 10 * time.Second
	// postCompactBudget and the record writes' floor after it (recordFloor) stay inside 5 s.
	postCompactBudget    = 4500 * time.Millisecond
	compactRestoreBudget = 5 * time.Second
)

func budgetForRow(row Registration) time.Duration {
	if row.Client == "claude" && row.Event == EventPreDispatch {
		return claudeDispatchBudget
	}
	return budgetFor(row.Event)
}

// budgetFor bounds Run before any reads; stop remains 54 s under the launcher's 60 s limit (#1894).
func budgetFor(event Event) time.Duration {
	switch event {
	case EventPreDispatch, EventDispatchReceipt, EventDispatchAbort, EventPreHandback, EventSubagentStart:
		return dispatchBudget
	case EventPostReturn:
		return returnBudget
	case EventPreEdit:
		return preEditBudget
	case EventPostTool:
		return postToolBudget
	case EventStop:
		return stopTotalBudget
	case EventEnvironment:
		return environmentBudget
	case EventPreCompact:
		return preCompactBudget
	case EventPostCompact:
		return postCompactBudget
	case EventCompactRestore:
		return compactRestoreBudget
	default:
		return preToolBudget
	}
}

// evaluate is the one dispatcher behind Run: decode, resolve the workspace, judge. It never
// returns an error; every failure becomes a Verdict a dialect can encode. It returns the
// canonical payload alongside the verdict, matching H3's Dialect.Encode(Canonical, Verdict)
// (dialect.go, out of scope here): an encoder needs fields off canonical, such as agy's
// StopActive, that the verdict alone cannot carry, and every return below reports whatever
// of canonical it managed to build before the failure that produced its verdict.
func evaluate(ctx context.Context, dialect Dialect, row Registration, in Invocation) (Canonical, Verdict) {
	canonical, err := decodeCanonical(ctx, dialect, row.Event, in)
	if in.SettingsError != nil {
		canonical.Event = row.Event
		return canonical, returnBoundary(row, canonical, settingsUnavailable(canonical, in.SettingsError, err))
	}
	if err != nil {
		// Only the event and a return's stop_hook_active survive a decode failure (Decode).
		canonical = Canonical{Event: row.Event, StopActive: canonical.StopActive}
		return canonical, returnBoundary(row, canonical, Verdict{Outcome: Deny, Reason: InvalidInputRefusal + err.Error()})
	}
	if row.Event == EventPrompt {
		return canonical, Verdict{Outcome: Allow, AddedContext: clockContext(in.Now)}
	}
	verdict := returnBoundary(row, canonical, judge(ctx, row, canonical, in))
	if row.Event == EventPostTool {
		verdict.AddedContext = clockContext(in.Now)
	}
	return canonical, verdict
}

// judge refuses a worker session's question-tool call and closing prose question even where no
// governed repository applies, since the refusal concerns the session role, not the repository;
// then it checks operator title limits everywhere, resolves the governed root, checks the
// environment and dispatches the event.
func judge(ctx context.Context, row Registration, canonical Canonical, in Invocation) Verdict {
	if questionToolCall(row, canonical) {
		// The question-tool rows exist only to refuse worker sessions; every other role keeps the
		// tool as it was before the rows existed, so no environment or repository check runs for
		// it (a controller session with LEFTHOOK=0 lost its question tool to Environment).
		return evaluateWorkerQuestion(row, canonical, readSessionRole(in.Getenv))
	}
	if row.Event != EventPreTool {
		return judgeWorkspace(ctx, row, canonical, in)
	}
	title := evaluatePRTitleLimits(ctx, canonical, in)
	if title.Outcome != Allow {
		return title
	}
	verdict := judgeWorkspace(ctx, row, canonical, in)
	switch verdict.Outcome {
	case Skip:
		verdict.Reason = appendLaneNotice(title.Notice, verdict.Reason)
	case Allow:
		verdict.Notice = appendLaneNotice(title.Notice, verdict.Notice)
	}
	return verdict
}

// judgeWorkspace applies checkout governance, environment checks and event policy.
func judgeWorkspace(ctx context.Context, row Registration, canonical Canonical, in Invocation) Verdict {
	root, verdict, ok := resolveGovernedRoot(ctx, row, canonical, in)
	if !ok {
		if verdict.Outcome == Deny {
			return verdict
		}
		if worker := evaluateWorkerOutsideRoot(row, canonical, in); worker.Outcome == Deny {
			return worker
		}
		return verdict
	}
	if verdict := Environment(in.Getenv); verdict.Outcome != Allow {
		return verdict
	}
	return dispatch(ctx, row, canonical, root, in)
}

// returnBoundary bounds a deny at SubagentStop. There a deny blocks nothing: Claude Code and
// Codex keep the subagent running and hand it the reason as its next instruction. Codex
// enforces no register at this boundary, so its failures are stated skips. Once a stop hook
// has continued a subagent (stop_hook_active), a second deny could repeat without end, so it
// becomes a stated skip and the subagent stops; evaluateAgentReturn has already released
// that agent's binding.
func returnBoundary(row Registration, canonical Canonical, verdict Verdict) Verdict {
	if row.Event != EventPostReturn || verdict.Outcome != Deny {
		return verdict
	}
	reason := strings.TrimPrefix(verdict.Reason, "[BLOCKED BY HISS] ")
	switch {
	case row.Client == "codex":
		return Verdict{Outcome: Skip, Reason: "codex return not judged, its register is unenforceable: " + reason}
	case canonical.StopActive:
		return Verdict{Outcome: Skip, Reason: "not blocked again after a stop-hook continuation (stop_hook_active): " + reason}
	}
	return verdict
}

func decodeCanonical(ctx context.Context, dialect Dialect, event Event, in Invocation) (Canonical, error) {
	if event == EventEnvironment {
		return Canonical{Event: event}, nil
	}
	payload, err := readBounded(ctx, in.Stdin)
	if err != nil {
		return Canonical{}, err
	}
	return dialect.Decode(event, payload)
}

// resolveGovernedRoot answers the workspace root and whether evaluation continues. The second
// return is the verdict to use when it does not: no repository or an ungoverned workspace
// under the governed-only scope are a neutral skip unless a command target is governed. A root
// that cannot be resolved blocks the call, except at post-tool when the deadline ended during
// the lookup: post-tool only reports whether a checkpoint is due, and a timed-out evaluator
// already degrades it to a stated skip, so a lookup that runs out of the same budget does too
// (#1386). Every other event stays fail-closed.
func resolveGovernedRoot(ctx context.Context, row Registration, canonical Canonical, in Invocation) (string, Verdict, bool) {
	root, err := resolveWorkspaceRoot(ctx, canonical.Workspaces, in.WorkDir)
	if err == nil {
		root, err = resolveCommandRoot(ctx, root, canonical, in)
	}
	switch {
	case err != nil && row.Event == EventPostTool && ctx.Err() != nil:
		return "", Verdict{Outcome: Skip, Reason: "checkpoint due-status unavailable: the workspace root was not resolved before the deadline: " + err.Error()}, false
	case err != nil:
		return "", Verdict{Outcome: Deny, Reason: "[BLOCKED BY HISS] " + err.Error()}, false
	case root == "" && !judgedEverywhere(canonical, in):
		return "", Verdict{Outcome: Skip, Reason: "no repository"}, false
	case !Governed(root) && !judgedEverywhere(canonical, in):
		return "", Verdict{Outcome: Skip, Reason: "workspace not governed"}, false
	}
	return root, Verdict{}, true
}

// judgedEverywhere reports a pre-tool command under hooks.scope: all whose workspace is
// ungoverned or no repository. Scope all extends only the pre-tool command policy, to a
// workspace that is ungoverned or no repository; every other event keeps its skip there.
func judgedEverywhere(canonical Canonical, in Invocation) bool {
	return AppliesEverywhere(in.Settings) && canonical.Event == EventPreTool && canonical.Command != ""
}

// checkpointWired names the clients whose pre-edit, post-tool and stop rows this change
// routes to the checkpoint evaluators: claude, codex and gemini (registrations.go). agy
// already carries its own Stop row (H3), decoded and encoded entirely by its own dialect
// functions (dialect_agy.go, out of scope here); its recorded and docs-derived goldens
// expect the plain command-policy flow below, not a Go-native state verify or a
// checkpoint.py hand-off, so it keeps that flow until a follow-up wires agy specifically.
func checkpointWired(client string) bool {
	return client == "claude" || client == "codex" || client == "gemini"
}

// dispatch routes an evaluated hook invocation to the agent-traffic, stop, pre-edit,
// post-tool or pre-tool evaluator for row.Client and row.Event.
func dispatch(ctx context.Context, row Registration, canonical Canonical, root string, in Invocation) Verdict {
	if agentTrafficEvent(row.Event) {
		return evaluateAgentTraffic(ctx, row, canonical, root, in)
	}
	role := readSessionRole(in.Getenv)
	if !checkpointWired(row.Client) {
		if row.Event == EventStop {
			return mergeStopChecks(evaluateStopQuestionForRole(row, canonical, role), evaluateStopReviewThreads(ctx, root))
		}
		return evaluatePreTool(ctx, row, canonical, root, in, role)
	}
	switch row.Event {
	case EventPreEdit:
		return evaluatePreEdit(ctx, row, canonical, root, in)
	case EventPostTool:
		return evaluatePostTool(ctx, canonical, root, in)
	case EventStop:
		return evaluateStopWithRole(ctx, row, root, canonical, in, role)
	default:
		return evaluatePreTool(ctx, row, canonical, root, in, role)
	}
}

// evaluatePreTool checks worker question-tool restrictions on pre-tool calls before running command policy.
func evaluatePreTool(ctx context.Context, row Registration, canonical Canonical, root string, in Invocation, role sessionRole) Verdict {
	if row.Event == EventPreTool {
		if verdict := evaluateWorkerQuestion(row, canonical, role); verdict.Outcome != Allow {
			return verdict
		}
	}
	return evaluateCommand(ctx, canonical, root, in)
}

// evaluateCommand runs the existing command policy and forge-text guard before checking SHAs.
// Every existing refusal retains its original reason and notices.
func evaluateCommand(ctx context.Context, canonical Canonical, root string, in Invocation) Verdict {
	if canonical.Command == "" {
		return Verdict{Outcome: Allow}
	}
	base := commandBase(canonical, in.WorkDir)
	verdict := in.Policy.commandRulesIn(ctx, canonical.Command, base)
	if verdict.Outcome != Allow {
		return verdict
	}
	forgeVerdict := evaluateForgeTextRefs(ctx, canonical, root, in)
	forgeVerdict.Notice = appendLaneNotice(verdict.Notice, forgeVerdict.Notice)
	return judgeLiteralCommitSHAsAfter(ctx, canonical.Command, base, forgeVerdict)
}

// noInterpreterVerdict differs per event (3.3): pre-edit and stop fail closed (deny; stop's
// deny is its block-once), post-tool is a stated skip since it can only annotate, never block.
func noInterpreterVerdict(event Event) Verdict {
	const reason = "checkpoint evaluator unavailable: no Python interpreter"
	if event == EventPostTool {
		return Verdict{Outcome: Skip, Reason: reason}
	}
	return Verdict{Outcome: Deny, Reason: "[BLOCKED BY HISS] " + reason}
}

// evaluatePreEdit runs checkpoint_scope.py with the normalised payload it expects: the
// canonical fields already decoded, rather than the client's raw event, so the same call
// shape works whichever native client's payload produced them.
func evaluatePreEdit(ctx context.Context, row Registration, canonical Canonical, root string, in Invocation) Verdict {
	argv, err := ResolveInterpreter(in.Getenv, InterpreterCandidates(in.Settings))
	if err != nil {
		return noInterpreterVerdict(EventPreEdit)
	}
	payload, err := json.Marshal(map[string]any{
		"hook_event_name": row.NativeEvent,
		"tool_name":       canonical.Tool,
		"tool_input":      map[string]string{"file_path": canonical.FilePath},
		"cwd":             root,
	})
	if err != nil {
		return Verdict{Outcome: Deny, Reason: "[BLOCKED BY HISS] normalise pre-edit payload: " + err.Error()}
	}
	result, runErr := runInterpreter(ctx, argv, root, checkpointScript(root, "checkpoint_scope.py"), nil, payload)
	_, markerErr := extractMarker(result.Stdout, checkpointScopeMarker)
	if runErr != nil || markerErr != nil {
		return Verdict{Outcome: Deny, Reason: "[BLOCKED BY HISS] checkpoint scope evaluator failed: " + checkpointFailureReason(runErr, markerErr, result)}
	}
	return Verdict{Outcome: Allow}
}

// evaluatePostTool never blocks: it annotates. An evaluator that cannot answer, or answers
// with nothing due, both allow; only a due checkpoint carries the note.
func evaluatePostTool(ctx context.Context, canonical Canonical, root string, in Invocation) Verdict {
	argv, err := ResolveInterpreter(in.Getenv, InterpreterCandidates(in.Settings))
	if err != nil {
		return noInterpreterVerdict(EventPostTool)
	}
	ctx, err = checkpointSessionContext(ctx, argv, root, "tool", canonical)
	if err != nil {
		return Verdict{Outcome: Skip, Reason: "checkpoint due-status unavailable: " + err.Error()}
	}
	result, runErr := runInterpreter(ctx, argv, root, checkpointScript(root, "checkpoint.py"), []string{"--event", "tool", "--json", "--marker"}, nil)
	line, markerErr := extractMarker(result.Stdout, checkpointResultMarker)
	if runErr != nil || markerErr != nil {
		return Verdict{Outcome: Skip, Reason: "checkpoint due-status unavailable: " + checkpointFailureReason(runErr, markerErr, result)}
	}
	report, decodeErr := decodeCheckpointReport(line)
	if decodeErr != nil {
		return Verdict{Outcome: Skip, Reason: "checkpoint due-status unavailable: " + decodeErr.Error()}
	}
	if !report.Enabled || !report.Due {
		return Verdict{Outcome: Allow}
	}
	return Verdict{Outcome: Skip, Reason: "Praetor checkpoint due: " + strings.Join(report.Actions, "; ")}
}

// evaluateStop runs every stop check on each pass, reading the session role from in.Getenv.
func evaluateStop(ctx context.Context, row Registration, root string, canonical Canonical, in Invocation) Verdict {
	return evaluateStopWithRole(ctx, row, root, canonical, in, readSessionRole(in.Getenv))
}

// evaluateStopWithRole runs every stop check on each pass: the prose-question check
// (stop_question.go, no I/O), own PR reviews, the state ledger verify and the checkpoint (3.3: a stale or
// unverifiable ledger blocks on its own, independent of whether a checkpoint is due). On the
// first pass one deny lists each failing check, so the single continuation a block-once stop
// grants is not spent on the question alone. On the repeated pass (StopActive) the question
// is a stated skip and a still-failing ledger or checkpoint halts, naming what remains.
// The question's stated skip survives an otherwise clean stop.
func evaluateStopWithRole(ctx context.Context, row Registration, root string, canonical Canonical, in Invocation, role sessionRole) Verdict {
	reviews := evaluateStopReviewThreads(ctx, root)
	question := evaluateStopQuestionForRole(row, canonical, role)
	ledger := evaluateStopLedger(ctx, root, canonical)
	checkpoint := evaluateStopCheckpoint(ctx, root, canonical, in)
	return mergeStopChecks(question, ledger, checkpoint, reviews)
}

// mergeStopChecks combines multiple stop check verdicts, prioritizing denials while preserving any stated skips.
func mergeStopChecks(checks ...Verdict) Verdict {
	var denies []Verdict
	for _, v := range checks {
		if v.Outcome == Deny {
			denies = append(denies, v)
		}
	}
	if len(denies) > 0 {
		return withStopSkips(joinStopDenies(denies), checks)
	}
	return withStopSkips(Verdict{Outcome: Allow}, checks)
}

// withStopSkips preserves every stated skip and notice, including cached-review ages, through stop evaluation (#1894).
func withStopSkips(verdict Verdict, checks []Verdict) Verdict {
	for _, check := range checks {
		verdict.Notice = appendLaneNotice(verdict.Notice, check.Notice)
		if check.Outcome == Skip {
			if verdict.Outcome == Allow {
				verdict.Outcome = Skip
			}
			verdict.Reason = strings.TrimSpace(verdict.Reason + " " + check.Reason)
		}
	}
	return verdict
}

// joinStopDenies merges every failing stop check into one deny: the first reason leads and
// each further one follows "Also failing:", so no check hides behind another.
func joinStopDenies(denies []Verdict) Verdict {
	reason := denies[0].Reason
	for _, v := range denies[1:] {
		reason += " Also failing: " + strings.TrimPrefix(v.Reason, "[BLOCKED BY HISS] ")
	}
	return Verdict{Outcome: Deny, Reason: reason}
}

// evaluateStopLedger denies a stop while the ledger fails sync verification or audit, then applies the OPEN.md size check.
func evaluateStopLedger(ctx context.Context, root string, canonical Canonical) Verdict {
	verifyCtx, cancel := context.WithTimeout(ctx, stateVerifyBudget)
	defer cancel()
	if err := state.VerifyStateSync(verifyCtx, root); err != nil {
		reason := "Praetor state could not be verified: " + err.Error() +
			". Inspect and repair the existing ledger, run praetorctl state sync ., then retry; " +
			"do not report completion while state is unverified."
		return Verdict{Outcome: Deny, Reason: stopReason(reason, canonical.StopActive)}
	}
	report, err := state.AuditWorkingDirContext(verifyCtx, root)
	if err != nil || !report.Valid {
		detail := "ledger audit failed"
		if err != nil {
			detail = err.Error()
		} else if len(report.Violations) > 0 {
			detail = strings.Join(report.Violations, "; ")
		}
		reason := "Praetor state audit failed: " + detail +
			". Resolve the listed ledger rows, run praetorctl state audit ., then retry."
		return Verdict{Outcome: Deny, Reason: stopReason(reason, canonical.StopActive)}
	}
	return stopLedgerSizeVerdict(verifyCtx, root, canonical)
}

// stopLedgerSizeVerdict annotates a verified ledger without blocking on size
// below the read limit. A stated skip survives other stop checks' skips too.
func stopLedgerSizeVerdict(ctx context.Context, root string, canonical Canonical) Verdict {
	warning, err := state.OpenLedgerSizeWarning(ctx, root)
	if err != nil {
		return Verdict{Outcome: Deny, Reason: stopReason("Praetor state size check failed: "+err.Error(), canonical.StopActive)}
	}
	if warning != "" {
		return Verdict{Outcome: Skip, Reason: warning}
	}
	return Verdict{Outcome: Allow}
}

func evaluateStopCheckpoint(ctx context.Context, root string, canonical Canonical, in Invocation) Verdict {
	argv, err := ResolveInterpreter(in.Getenv, InterpreterCandidates(in.Settings))
	if err != nil {
		verdict := noInterpreterVerdict(EventStop)
		verdict.Reason = stopReason(verdict.Reason, canonical.StopActive)
		return verdict
	}
	checkCtx, cancel := context.WithTimeout(ctx, stopCheckpointBudget)
	defer cancel()
	checkCtx, err = checkpointSessionContext(checkCtx, argv, root, "stop", canonical)
	if err != nil {
		return Verdict{Outcome: Deny, Reason: stopReason("Praetor checkpoint could not be verified: "+err.Error(), canonical.StopActive)}
	}
	result, runErr := runInterpreter(checkCtx, argv, root, checkpointScript(root, "checkpoint.py"), []string{"--event", "stop", "--json", "--marker"}, nil)
	line, markerErr := extractMarker(result.Stdout, checkpointResultMarker)
	if runErr != nil || markerErr != nil {
		reason := "Praetor checkpoint could not be verified: " + checkpointFailureReason(runErr, markerErr, result)
		return Verdict{Outcome: Deny, Reason: stopReason(reason, canonical.StopActive)}
	}
	report, decodeErr := decodeCheckpointReport(line)
	if decodeErr != nil {
		reason := "Praetor checkpoint could not be verified: " + decodeErr.Error()
		return Verdict{Outcome: Deny, Reason: stopReason(reason, canonical.StopActive)}
	}
	if !report.Enabled || !report.Due {
		return Verdict{Outcome: Allow}
	}
	reason := "Praetor checkpoint due: " + strings.Join(report.Actions, "; ") +
		". Review and stage only task-owned public changes; run required verification and normal " +
		"signed-off commits/pushes. Reuse an existing PR or create a draft for the exact pushed " +
		"branch. Preserve unrelated and private files. Report a concrete blocker if this cannot complete."
	return Verdict{Outcome: Deny, Reason: stopReason(reason, canonical.StopActive)}
}

// stopReason mirrors the wording split the adapter's blocked() made between a first Stop pass
// and a second, StopActive one (`.config/agent/hooks/checkpoint.py`, deleted in H4): the
// first pass states the block reason as-is, a repeated pass makes explicit that the checkpoint
// is still incomplete. Verdict carries one Reason string, so this collapses the adapter's two
// JSON fields (stopReason, systemMessage) into the one a future per-dialect stop encoding
// (H3/H4, once Dialect.Encode takes the full Canonical) can still split back apart if it needs
// both texts; until then, this is what reaches the client on either pass.
func stopReason(reason string, active bool) string {
	if active {
		return "Checkpoint remains incomplete: " + reason
	}
	return reason
}
