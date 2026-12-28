// Package agenthook is the one agent-hook entrypoint behind `praetorctl hook <client> <event>`.
//
// A client registration contains one executable call and nothing else: no shell
// substitution, no interpreter name. The client dialect decodes bounded stdin into one
// canonical payload, the evaluator judges it in process, and the dialect encodes the
// verdict the way that client expects. The workspace comes from the payload, never from
// the registration string.
package agenthook

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
)

// Event is a canonical hook event, independent of any client's native event name.
type Event string

// Canonical events served by the entrypoint. EventPreEdit and EventPostTool reach the
// checkpoint evaluators (H2); EventStop reaches them too, alongside the agy dialect that
// already decoded and encoded it (H3).
const (
	EventPreTool     Event = "pre-tool"
	EventPreEdit     Event = "pre-edit"
	EventPrompt      Event = "prompt"
	EventPostTool    Event = "post-tool"
	EventStop        Event = "stop"
	EventEnvironment Event = "environment"
	// EventPreDispatch validates a subagent brief before the native client launches it.
	EventPreDispatch Event = "pre-dispatch"
	// EventDispatchReceipt binds a validated brief to the native agent identifier emitted
	// after an asynchronous launch. It carries no agent-authored text of its own.
	EventDispatchReceipt Event = "dispatch-receipt"
	// EventDispatchAbort releases a brief reservation after native launch failure or denial.
	EventDispatchAbort Event = "dispatch-abort"
	// EventPreHandback validates the report a native subagent is about to deliver.
	EventPreHandback Event = "pre-handback"
	// EventHandbackReceipt records that a validated native handback tool succeeded.
	EventHandbackReceipt Event = "handback-receipt"
	// EventHandbackAbort releases a validated handback after native failure or denial.
	EventHandbackAbort Event = "handback-abort"
	// EventPostReturn validates a subagent return before the parent receives it.
	EventPostReturn Event = "post-return"
	// EventSubagentStart adds the read-only context to a subagent of a read-only role as it
	// starts. It cannot block the start.
	EventSubagentStart Event = "subagent-start"
	// EventPreCompact writes the session checkpoint before a compaction and, where the client
	// takes them, prints the summary instructions. None of the compaction events blocks.
	EventPreCompact Event = "pre-compact"
	// EventPostCompact checks the summary of a finished compaction against its budget.
	EventPostCompact Event = "post-compact"
	// EventCompactRestore returns the checkpoint's open tasks to the context after it.
	EventCompactRestore Event = "compact-restore"
)

// Input and output bounds (HISS-02). MaxInputBytes is the bound of the Python adapters.
const (
	MaxInputBytes  = 1 << 20
	MaxReasonBytes = 4096
	// MaxDispatchBriefs bounds native clients that can launch a batch in one tool call.
	MaxDispatchBriefs = 64
)

// Scan bounds of the Python adapters, in characters (Python str length). Python's re
// backtracks, so the built-in rules cost more than linear time there: find..hooks..action
// and sed..-i..hooks are cubic in the length of one line and the git option prefix is
// quadratic. A 16 KiB line took the find rule 16 s, long enough to outlive a client's hook
// timeout, and a client that lets a timed-out hook through turns the stall into an evasion.
// The adapters refuse a command over either bound instead of scanning it, and never
// truncate one: a truncated scan allows what lies past the cut. Within both bounds the
// slowest rule stays under a second. RE2 does not backtrack, so the Go policy has no such bound;
// TestShellReaderWorkBound bounds the work of its own shell reader for the command shapes it builds.
const (
	MaxScanChars     = 64 << 10
	MaxScanLineChars = 2 << 10
)

// argumentShape is the whole grammar of both command-line arguments.
var argumentShape = regexp.MustCompile(`^[a-z-]+$`)

// ErrUnsupported reports a client and event pair without a registration row.
var ErrUnsupported = errors.New("unsupported hook client or event")

// Canonical is the client-neutral payload every dialect decodes into. FilePath,
// ConversationID, Step and StopActive are additive (H2): every dialect's Decode today
// leaves them at their zero value; a dialect gains them only when it starts reading the
// matching payload key, which keeps this an additive change for the existing dialects.
type Canonical struct {
	Event    Event
	Tool     string
	Command  string
	FilePath string
	// FilePath is additive (H2): dialect.Decode does not populate it from a real payload
	// yet (only pre-edit's normalised hand-off to checkpoint_scope.py sets it directly).
	Workspaces []string
	// CommandDir is the command working directory the dialect payload provides (native
	// payloads' cwd); empty when the dialect carries workspace roots without a command cwd
	// (agy's workspacePaths), so commandBase falls back to Invocation.WorkDir.
	CommandDir string
	// ConversationID identifies the agent conversation a payload belongs to. Populated
	// by native session_id payloads and agy's conversationId; empty when absent.
	ConversationID string
	// CheckpointInput carries native tool operands to the shared Python ownership recorder.
	CheckpointInput json.RawMessage
	// Step is the payload's own step counter, reused across event kinds because the
	// rollout spec declares one generic field (3.2): agy's stepIdx for a tool event,
	// agy's executionNum for a Stop event. Zero means the payload carried none.
	Step int
	// StopActive reports whether a Stop payload is a repeat for its ConversationID, so
	// an encoder can bound how many times it answers "continue" for one conversation
	// (3.4's "block once"). claude and codex read this from the client's own
	// stop_hook_active field once a follow-up wires their Stop dialect; agy derives it
	// from Step.
	StopActive bool
	// Briefs contains one or more dispatch bodies. Native clients other than agy carry one;
	// agy's invoke_subagent tool can launch a bounded batch.
	Briefs []string
	// Return is the agent-authored body exposed at the native handoff boundary.
	Return string
	// ToolUseID identifies one dispatch call across its pre- and post-tool events.
	ToolUseID string
	// AgentID identifies the launched subagent across a dispatch receipt and its return.
	AgentID string
	// Roles holds, per brief, the agent type names its native dispatch carries: Claude's
	// tool_input.subagent_type, agy's Subagents[].TypeName and Subagents[].Role.
	Roles [][]string
	// DispatchInput is the native dispatch input the briefs were read from (Claude's
	// tool_input, agy's toolCall.args), which a read-only rewrite returns changed.
	DispatchInput json.RawMessage
	// AgentType is the agent type a SubagentStart payload names.
	AgentType string
	// TranscriptPath is the subagent transcript path supplied on SubagentStop.
	TranscriptPath string
	// ResolvedModel is the model a Claude launch receipt reports the subagent runs on.
	ResolvedModel string
	// Observed names the session a Claude post-tool, stop or prompt payload belongs to, so the
	// start fill of its last compaction can be read once (observeCompaction).
	Observed compactionInput
}

// Outcome is the decision class of a verdict.
type Outcome int

// Outcomes. Skip is a neutral allow that always carries a stated reason (HISS-21).
const (
	Allow Outcome = iota
	Deny
	Skip
)

// Verdict is one decision with the reason a dialect reports for Deny and Skip. An Allow can
// carry the read-only context of a dispatch: UpdatedInput is the rewritten dispatch input (the
// whole Claude tool_input, agy's overwrite object), AddedContext the text a subagent receives
// at its start, and Notice the line that names the rewrite or the substitution on the hook's
// own output.
type Verdict struct {
	Outcome      Outcome
	Reason       string
	UpdatedInput json.RawMessage
	AddedContext string
	Notice       string
}

// Response is what the process writes and the code it exits with.
type Response struct {
	// AfterWrite acknowledges a restore only after stdout accepted its full body.
	AfterWrite func() error `json:"-"`
	Stdout     []byte
	Stderr     []byte
	ExitCode   int
}

// String renders a response for diagnostics with its streams as text.
func (r Response) String() string {
	return fmt.Sprintf("exit %d stdout %q stderr %q", r.ExitCode, r.Stdout, r.Stderr)
}
