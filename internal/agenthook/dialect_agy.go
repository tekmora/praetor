package agenthook

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Antigravity ("agy") hook payload and response shapes checked against the installed
// Antigravity 1.4.0 binary and current hooks docs 2026-10-16:
// https://antigravity.google/docs/hooks/ (PreInvocation injectSteps/ephemeralMessage;
// PostToolUse output is {}).
//
// What is docs-confirmed and lands here directly (decision row 7,
// .workingdir/planning/wrap-fork-rollout-spec-20260917.md:854):
//   - the common fields on every payload: conversationId, workspacePaths, stepIdx
//     (PreToolUse) / executionNum (Stop);
//   - PreToolUse's toolCall.name and toolCall.args.CommandLine for the run_command tool;
//   - PreInvocation's stdout injectSteps with an ephemeralMessage for prompt clock context;
//   - PreToolUse's stdout: {"decision":"allow"|"deny","reason":...}, and on an allow the
//     optional "overwrite" object, a shallow top-level merge into the tool call's arguments
//     whose rewrite the agent is told about (re-read from the installed 1.3.3 binary
//     2026-10-10: the output fields are decision, reason, permissionOverrides, overwrite; there
//     is no additionalContext);
//   - Stop's stdin terminationReason/fullyIdle and its stdout {"decision":"continue",...}
//     versus any other value, which lets the agent stop.
//
// What the docs do not state and stays unverified until a recorded fixture supplies it
// (same decision row): the exact process shell and cwd Antigravity hands the command,
// its exit-code handling, the argument key of any tool besides run_command, and which
// tool names besides run_command belong on the command-tool list (an "edit tool" list
// specifically). Until then agyIsCommandTool only ever matches run_command, and every
// other tool name is allowed rather than misclassified.

// agyCommandArgKey is the docs-confirmed argument key of the run_command tool call, for
// example: "toolCall":{"name":"run_command","args":{"CommandLine":"npm test"}}.
const agyCommandArgKey = "CommandLine"

// agyToolCall is the docs-confirmed shape of a PreToolUse payload's "toolCall" member.
type agyToolCall struct {
	Name string          `json:"name"`
	Args json.RawMessage `json:"args"`
}

// agyCommon is the "common fields" every agy hook payload carries (transcriptPath,
// artifactDirectoryPath and modelName are read by nothing here, so they are left for the
// json package to ignore rather than declared and unused).
type agyCommon struct {
	ConversationID *string  `json:"conversationId"`
	WorkspacePaths []string `json:"workspacePaths"`
}

// agyPreToolPayload is PreToolUse's documented stdin shape.
type agyPreToolPayload struct {
	agyCommon
	ToolCall *agyToolCall `json:"toolCall"`
	StepIdx  *int         `json:"stepIdx"`
}

// agySubagent is one Subagents[] entry of an invoke_subagent call. TypeName and Role are the
// agent type names the installed AGY 1.3.3 binary's own instructions pass
// (`invoke_subagent` with **`TypeName`**, **`Role`**, **`Workspace`**), read here only to tell a
// read-only agent type apart.
type agySubagent struct {
	Prompt   string `json:"Prompt"`
	TypeName string `json:"TypeName"`
	Role     string `json:"Role"`
}

type agyDispatchArgs struct {
	Subagents []agySubagent `json:"Subagents"`
}

// agyStopPayload is Stop's documented stdin shape.
type agyStopPayload struct {
	agyCommon
	ExecutionNum      *int    `json:"executionNum"`
	TerminationReason *string `json:"terminationReason"`
	FullyIdle         *bool   `json:"fullyIdle"`
}

// agyDecode implements Dialect.decode for agy. Unlike the native-client shape, an agy
// payload carries no event-name field to contradict against the argv event (section 3.5
// of the rollout spec): the argv event alone selects which shape below applies.
func agyDecode(d Dialect, event Event, payload []byte) (Canonical, error) {
	switch event {
	case EventPrompt:
		if _, err := decodeObject(payload); err != nil {
			return Canonical{}, err
		}
		return Canonical{Event: event}, nil
	case EventPreTool:
		return agyDecodePreTool(d, payload)
	case EventPreDispatch:
		return agyDecodePreDispatch(payload)
	case EventStop:
		return agyDecodeStop(payload)
	default:
		return Canonical{}, fmt.Errorf("%w: agy has no payload shape for %s", ErrUnsupported, event)
	}
}

func agyDecodePreDispatch(payload []byte) (Canonical, error) {
	doc, canonical, err := agyDecodeToolPayload(EventPreDispatch, payload)
	if err != nil {
		return Canonical{}, err
	}
	if doc.ToolCall == nil || doc.ToolCall.Name != "invoke_subagent" {
		return Canonical{}, errors.New("toolCall.name must be invoke_subagent")
	}
	briefs, roles, err := agyDispatchBriefs(doc.ToolCall.Args)
	if err != nil {
		return Canonical{}, err
	}
	canonical.Tool, canonical.Briefs, canonical.Roles = doc.ToolCall.Name, briefs, roles
	canonical.DispatchInput = doc.ToolCall.Args
	return canonical, nil
}

// agyDispatchBriefs reads the documented 1..MaxDispatchBriefs Subagents[].Prompt values of
// an invoke_subagent call, each nonempty text, and the agent type names of each subagent.
func agyDispatchBriefs(raw json.RawMessage) ([]string, [][]string, error) {
	var args agyDispatchArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, nil, errors.New("toolCall.args.Subagents must be an array")
	}
	if len(args.Subagents) == 0 || len(args.Subagents) > MaxDispatchBriefs {
		return nil, nil, fmt.Errorf("toolCall.args.Subagents must contain 1..%d entries", MaxDispatchBriefs)
	}
	briefs := make([]string, 0, len(args.Subagents))
	roles := make([][]string, 0, len(args.Subagents))
	for index := 0; index < len(args.Subagents) && index < MaxDispatchBriefs; index++ {
		subagent := args.Subagents[index]
		if strings.TrimFunc(subagent.Prompt, isPythonSpace) == "" {
			return nil, nil, fmt.Errorf("toolCall.args.Subagents[%d].Prompt must be nonempty text", index)
		}
		briefs = append(briefs, subagent.Prompt)
		roles = append(roles, []string{subagent.TypeName, subagent.Role})
	}
	return briefs, roles, nil
}

// agyDecodeToolPayload is the prologue agy's PreToolUse-shaped events share: one JSON
// object, the documented payload shape, and the common fields.
func agyDecodeToolPayload(event Event, payload []byte) (agyPreToolPayload, Canonical, error) {
	if _, err := decodeObject(payload); err != nil {
		return agyPreToolPayload{}, Canonical{}, err
	}
	var doc agyPreToolPayload
	if err := json.Unmarshal(payload, &doc); err != nil {
		return agyPreToolPayload{}, Canonical{}, fmt.Errorf("agy %s payload: %w", event, err)
	}
	canonical := Canonical{Event: event}
	agyFillCommon(&canonical, doc.agyCommon)
	return doc, canonical, nil
}

// agyDecodePreTool extracts command text or preserves structured operands for forge tools.
func agyDecodePreTool(d Dialect, payload []byte) (Canonical, error) {
	doc, canonical, err := agyDecodeToolPayload(EventPreTool, payload)
	if err != nil {
		return Canonical{}, err
	}
	if doc.StepIdx != nil {
		canonical.Step = *doc.StepIdx
	}
	if doc.ToolCall == nil {
		return canonical, nil // no tool call at all: nothing to classify, allow
	}
	canonical.Tool = doc.ToolCall.Name
	if canonical.Tool == "call_mcp_tool" {
		return agyMCPCall(canonical, doc.ToolCall.Args)
	}
	if !agyIsCommandTool(d, canonical.Tool) {
		canonical.ToolInput = doc.ToolCall.Args
		return canonical, nil
	}
	command, err := agyCommandOf(doc.ToolCall.Args)
	if err != nil {
		return Canonical{}, err
	}
	canonical.Command = command
	return canonical, nil
}

// agyMCPCall unwraps one lazy tool invocation. Never interpret its tool as a shell command.
func agyMCPCall(c Canonical, raw json.RawMessage) (Canonical, error) {
	var call struct {
		ToolName  string
		Arguments json.RawMessage
	}
	if err := json.Unmarshal(raw, &call); err != nil || call.ToolName == "" {
		return Canonical{}, errors.New("call_mcp_tool requires ToolName")
	}
	c.Tool, c.ToolInput = call.ToolName, call.Arguments
	if len(c.ToolInput) > 0 && c.ToolInput[0] == '"' {
		var text string
		if err := json.Unmarshal(c.ToolInput, &text); err != nil || !json.Valid([]byte(text)) {
			return Canonical{}, errors.New("call_mcp_tool Arguments must contain JSON")
		}
		c.ToolInput = json.RawMessage(text)
	}
	return c, nil
}

func agyDecodeStop(payload []byte) (Canonical, error) {
	if _, err := decodeObject(payload); err != nil {
		return Canonical{}, err
	}
	var doc agyStopPayload
	if err := json.Unmarshal(payload, &doc); err != nil {
		return Canonical{}, fmt.Errorf("agy stop payload: %w", err)
	}
	canonical := Canonical{Event: EventStop}
	agyFillCommon(&canonical, doc.agyCommon)
	if doc.ExecutionNum != nil {
		canonical.Step = *doc.ExecutionNum
	}
	// executionNum's zero-point is not documented; the docs' own example
	// ("executionNum": 1) is not labelled as the first attempt either way. Treating 1 as
	// the first execution matches how the docs show stepIdx and invocationNum (both
	// already above zero in their one shown example, never stated as zero-based).
	// Confirm against a recorded fixture before this backs a real block decision (H2).
	canonical.StopActive = canonical.Step > 1
	return canonical, nil
}

func agyFillCommon(canonical *Canonical, common agyCommon) {
	if common.ConversationID != nil {
		canonical.ConversationID = *common.ConversationID
	}
	// Every entry is kept for repository-root discovery: AGY lists each --add-dir folder
	// before the folder it runs in, so the governed repository can be a later entry
	// (ResolveRoot reads them all). AGY provides no command cwd in the payload, so
	// canonical.CommandDir stays empty and commandBase uses Invocation.WorkDir.
	if len(common.WorkspacePaths) > 0 {
		canonical.Workspaces = append([]string(nil), common.WorkspacePaths...)
	}
}

// agyIsCommandTool reuses the row's commandTools data (run_command only, today) but not
// the generic Dialect.isCommandTool method: that method treats an empty tool name as a
// command by default, which is correct for the other four dialects (their registration
// matches Bash alone) but wrong for agy, whose registration matches every tool ("*") so
// an empty or missing name must not be assumed to be run_command.
func agyIsCommandTool(d Dialect, tool string) bool {
	for _, candidate := range d.commandTools {
		if candidate == tool {
			return true
		}
	}
	return false
}

// agyCommandOf extracts the docs-confirmed CommandLine argument of a run_command call.
func agyCommandOf(args json.RawMessage) (string, error) {
	if len(args) == 0 || string(args) == "null" {
		return "", fmt.Errorf("toolCall.args.%s must be nonempty text", agyCommandArgKey)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(args, &fields); err != nil {
		return "", fmt.Errorf("toolCall.args must be an object: %w", err)
	}
	raw, present := fields[agyCommandArgKey]
	if !present || string(raw) == "null" {
		return "", fmt.Errorf("toolCall.args.%s must be nonempty text", agyCommandArgKey)
	}
	var command string
	if err := json.Unmarshal(raw, &command); err != nil {
		return "", fmt.Errorf("toolCall.args.%s must be text: %w", agyCommandArgKey, err)
	}
	if strings.TrimFunc(command, isPythonSpace) == "" {
		return "", fmt.Errorf("toolCall.args.%s must be nonempty text", agyCommandArgKey)
	}
	return command, nil
}

// agyEncode implements Dialect.encode for agy: always exit 0, always a JSON decision
// object on stdout (the docs' contract has no exit-code channel at all).
func agyEncode(d Dialect, canonical Canonical, verdict Verdict) Response {
	switch canonical.Event {
	case EventPrompt:
		if verdict.Outcome == Skip {
			return agyRespond(map[string]any{}, []byte("praetor hook: "+boundReason(verdict.Reason)+", skipped\n"))
		}
		if verdict.AddedContext == "" {
			if verdict.Outcome == Deny {
				return agyRespond(map[string]any{"injectSteps": []any{map[string]string{"ephemeralMessage": boundReason(verdict.Reason)}}}, nil)
			}
			return agyRespond(map[string]any{}, nil)
		}
		return agyRespond(map[string]any{"injectSteps": []any{map[string]string{"ephemeralMessage": verdict.AddedContext}}}, nil)
	case EventPreTool, EventPreDispatch:
		return agyEncodePreTool(verdict)
	case EventStop:
		return agyEncodeStop(canonical, verdict)
	default:
		// PostToolUse, PreInvocation and PostInvocation are H2/H4 territory (no
		// evaluator or registration row exists for them yet); fail closed rather than
		// answer a shape nothing has verified.
		return Response{Stderr: []byte("praetor hook: agy has no encoder for " + boundReason(string(canonical.Event)) + "\n"), ExitCode: usageExit}
	}
}

func agyEncodePreTool(verdict Verdict) Response {
	body := map[string]any{"decision": "allow"}
	var stderr []byte
	switch verdict.Outcome {
	case Allow:
		// The contract's PreToolUse output has decision, reason, permissionOverrides and
		// overwrite only: the read-only rewrite travels as overwrite, named in reason.
		if verdict.UpdatedInput != nil {
			body["overwrite"] = verdict.UpdatedInput
		}
		if verdict.Notice != "" {
			body["reason"] = boundReason(verdict.Notice)
		}
	case Skip:
		stderr = []byte("praetor hook: " + boundReason(verdict.Reason) + ", skipped\n")
	default: // Deny and any outcome this dialect does not recognise fail closed.
		body["decision"] = "deny"
		body["reason"] = boundReason(verdict.Reason)
	}
	return agyRespond(body, stderr)
}

// agyEncodeStop implements the rollout spec's 3.4 "stop: block once" rule: a Stop verdict
// only ever denies when the payload itself was unreadable or the workspace could not be
// resolved (evaluate has no real Stop evaluator to consult yet, H2), and the spec allows
// answering "continue" for that once per conversation, not indefinitely. A Skip (neutral,
// ungoverned workspace) is not blocking per 3.4's own table and always lets the agent
// stop.
func agyEncodeStop(canonical Canonical, verdict Verdict) Response {
	if verdict.Outcome == Skip {
		return agyRespond(map[string]any{}, []byte("praetor hook: "+boundReason(verdict.Reason)+", skipped\n"))
	}
	if verdict.Outcome != Deny || canonical.StopActive {
		return agyRespond(map[string]any{}, nil)
	}
	return agyRespond(map[string]any{"decision": "continue", "reason": boundReason(verdict.Reason)}, nil)
}

func agyRespond(body map[string]any, stderr []byte) Response {
	encoded, err := json.Marshal(body)
	if err != nil {
		return Response{Stderr: []byte("praetor hook: encode agy response: " + err.Error() + "\n"), ExitCode: usageExit}
	}
	return Response{Stdout: append(encoded, '\n'), Stderr: stderr}
}
