package clientsetup

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"

	"github.com/cordanaLLM/praetor/internal/clientid"
	"github.com/cordanaLLM/praetor/internal/clientjson"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

// ControllerEnvName is the variable the controller-checkout projection writes
// (config.ControllerCheckoutEnv, read by the pre-tool hook).
const ControllerEnvName = config.ControllerCheckoutEnv

// controllerEnvMember is the member of a supported client's user-level settings that holds
// environment values.
const controllerEnvMember = "env"

// maxControllerCheckoutBytes bounds the declared checkout path.
const maxControllerCheckoutBytes = 4096

// ErrEnvUnsupported reports a client whose documentation names no user-level environment
// setting that reaches its hook processes. The projection never substitutes another channel:
// the caller reports the client and the reason instead (EnvSupport.Detail).
var ErrEnvUnsupported = errors.New("no user-level environment setting reaches the client's hook processes")

// EnvSupport is the finding for one client: whether its user-level settings document an
// environment block that the hook process inherits, where that block lives, and the source the
// finding was verified against.
type EnvSupport struct {
	Client    Client `json:"client"`
	Supported bool   `json:"supported"`
	// File is the user-level settings file below the client's global root; Member is the JSON
	// object in it that holds environment values. Both are empty where Supported is false.
	File   string `json:"file,omitempty"`
	Member string `json:"member,omitempty"`
	Detail string `json:"detail"`
	Source string `json:"source"`
}

// controllerEnvSupport is table data with one row per clientid.Known() client, verified on
// 2026-12-18. A client is Supported only when its own documentation or source shows a
// user-level environment setting that its hook commands inherit.
var controllerEnvSupport = map[Client]EnvSupport{
	Claude: {Client: Claude, Supported: true, File: "settings.json", Member: controllerEnvMember,
		Detail: "settings.json env object: the settings reference (section env) says it sets environment variables for every session and for the subprocesses Claude Code starts from it; that a hook command inherits them is inferred (env-vars.md lists hooks among the subprocesses Claude Code starts) and not exercised under the client; the user file is <global root>/settings.json (CLAUDE_CONFIG_DIR moves the root)",
		Source: "https://code.claude.com/docs/en/settings-reference.md (env) and https://code.claude.com/docs/en/env-vars.md (Set variables in settings files, CLAUDE_CODE_SUBPROCESS_ENV_SCRUB), read 2026-12-18; Claude Code 2.1.352"},
	ClaudeLocal: {Client: ClaudeLocal,
		Detail: "shares the user-level settings file of claude, so the claude row covers it",
		Source: "https://code.claude.com/docs/en/settings.md (User scope), read 2026-12-18"},
	Codex: {Client: Codex,
		Detail: "config.toml has no key that sets the Codex process environment: shell_environment_policy.set reaches the subprocesses of model shell tools only, mcp_servers.<id>.env reaches one MCP server, and a command hook has no env field of its own and runs with the environment snapshot of the Codex process (std::env::vars_os at registry construction)",
		Source: "https://learn.chatgpt.com/docs/config-file/config-reference (shell_environment_policy.set, mcp_servers.<id>.env) and openai/codex main codex-rs/protocol/src/hooks.rs (HookHandlerConfig), codex-rs/hooks/src/registry.rs, codex-rs/hooks/src/engine/command_runner.rs, read 2026-12-18; codex-cli 0.169.1 not exercised"},
	Gemini: {Client: Gemini,
		Detail: "settings.json has no user-level environment member: env exists only on mcpServers entries and on a hook definition in a repository registration; ~/.gemini/.env is read only when no nearer .env or .gemini/.env exists and the workspace is trusted, and it is a dotenv file, not a settings member",
		Source: "google-gemini/gemini-cli main packages/cli/src/config/settingsSchema.ts, packages/cli/src/config/settings.ts (findEnvFile) and packages/core/src/hooks/hookRunner.ts, read 2026-12-18; Gemini CLI not installed on this host"},
	AGY: {Client: AGY,
		Detail: "settings.json documents no environment key (permissions, statusLine, sandboxProxy, customModelsConfig, orchestrator, voice and display options only), and hooks are never loaded from it",
		Source: "https://antigravity.google/docs/settings, read 2026-12-18; agy 1.6.0 --help lists --settings but no environment option"},
	OpenCodeV1: {Client: OpenCodeV1,
		Detail: "the config schema has no top-level environment key: env exists only on provider, mcp, lsp and formatter entries, none of which reaches a plugin or hook process",
		Source: "https://opencode.ai/config.json, read 2026-12-18; opencode not installed on this host"},
	Cline: {Client: Cline,
		Detail: "not assessed: this engine registers no question-tool hook for the client",
		Source: "internal/agenthook registrationTable"},
	Continue: {Client: Continue,
		Detail: "not assessed: this engine registers no question-tool hook for the client",
		Source: "internal/agenthook registrationTable"},
	Kilo: {Client: Kilo,
		Detail: "not assessed: this engine registers no question-tool hook for the client",
		Source: "internal/agenthook registrationTable"},
}

// ControllerEnvSupports returns the finding of every known client, in clientid.Known() order.
func ControllerEnvSupports() []EnvSupport {
	known := clientid.Known()
	rows := make([]EnvSupport, 0, len(known))
	for _, id := range known {
		rows = append(rows, controllerEnvSupport[id])
	}
	return rows
}

// ControllerEnvSupportFor returns the finding of one client, false for an unknown client.
func ControllerEnvSupportFor(client Client) (EnvSupport, bool) {
	row, ok := controllerEnvSupport[client]
	return row, ok
}

// PlanControllerEnv merges ControllerEnvName=checkout into the environment member of the
// client's user-level settings, held in memory only: existing is the file as read ("" or nil
// for none) and the plan carries the candidate. Every other member and every other variable
// keeps its bytes, an equal value returns the original bytes with Changed false, and a
// different value of this variable is replaced. The candidate obeys the input limit
// (MaxConfigBytes), so planning over it again always succeeds and returns the same bytes: an
// existing file whose candidate would grow past the limit is refused. A client without a
// documented user-level environment setting returns an error wrapping ErrEnvUnsupported that
// names the finding.
func PlanControllerEnv(ctx context.Context, client Client, existing []byte, checkout string) (*Plan, error) {
	support, ok := controllerEnvSupport[client]
	switch {
	case !ok:
		return nil, errors.New("unsupported client adapter")
	case !support.Supported:
		return nil, fmt.Errorf("%w: %s: %s", ErrEnvUnsupported, client, support.Detail)
	case !util.CleanAbsoluteLiteral(checkout, maxControllerCheckoutBytes):
		return nil, errors.New("controller checkout must be a clean absolute literal path")
	case len(existing) > MaxConfigBytes:
		return nil, errors.New("existing client config exceeds 1 MiB")
	}
	content, changed, err := mergeControllerEnv(ctx, existing, ControllerEnvName, checkout)
	if err != nil {
		return nil, fmt.Errorf("merge %s environment: %w", client, err)
	}
	if len(content) > MaxConfigBytes {
		return nil, errors.New("client candidate exceeds 1 MiB: the next run reads it back under the input limit")
	}
	plan := &Plan{Client: client, Mode: "environment", RelativePath: support.File, ExportName: string(client) + "-settings.json",
		SourceSHA256: digest(existing), Content: content, Documentation: support.Source, Changed: changed}
	if changed {
		plan.Added = []string{ControllerEnvName}
	}
	if err := checkContext(ctx); err != nil {
		return nil, err
	}
	return plan, nil
}

// mergeControllerEnv sets name=value in the environment member of one strict JSON settings
// document and reports whether the bytes changed.
func mergeControllerEnv(ctx context.Context, existing []byte, name, value string) ([]byte, bool, error) {
	if len(bytes.TrimSpace(existing)) == 0 {
		content, err := marshalJSON(map[string]map[string]string{controllerEnvMember: {name: value}})
		return content, true, err
	}
	if err := clientjson.Validate(ctx, existing); err != nil {
		return nil, false, err
	}
	encoded, err := marshalJSON(value)
	if err != nil {
		return nil, false, err
	}
	encoded = bytes.TrimSpace(encoded)
	block, hasBlock, err := objectMember(existing, controllerEnvMember)
	if err != nil {
		return nil, false, err
	}
	if !hasBlock {
		return appendControllerEnvBlock(existing, name, encoded)
	}
	return setControllerEnvValue(existing, block, name, value, encoded)
}

// appendControllerEnvBlock adds a new environment member holding only name.
func appendControllerEnvBlock(existing []byte, name string, encoded jsontext.Value) ([]byte, bool, error) {
	block, err := marshalJSON(map[string]jsontext.Value{name: encoded})
	if err != nil {
		return nil, false, err
	}
	updated, err := updateJSONMember(existing, controllerEnvMember, bytes.TrimSpace(block), false)
	return updated, true, err
}

// setControllerEnvValue sets name in the existing environment object block of the document: the
// variable and the block are each appended or replaced by updateJSONMember (json.go), the one
// append-or-replace the client projections share.
func setControllerEnvValue(existing, block []byte, name, value string, encoded jsontext.Value) ([]byte, bool, error) {
	current, hasVariable, err := objectMember(block, name)
	if err != nil {
		return nil, false, err
	}
	if hasVariable && clientjson.StringValue(current) == value {
		return slices.Clone(existing), false, nil
	}
	changedBlock, err := updateJSONMember(block, name, encoded, hasVariable)
	if err != nil {
		return nil, false, err
	}
	updated, err := updateJSONMember(existing, controllerEnvMember, changedBlock, true)
	return updated, true, err
}
