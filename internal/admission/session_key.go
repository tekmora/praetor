// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package admission

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
)

const (
	// praetorSessionEnv overrides client-exported session identifiers when set.
	praetorSessionEnv = "PRAETOR_SESSION_ID"

	// sessionKeyHexLen is the bounded lowercase hex length (128 bits of SHA-256) stored on disk.
	sessionKeyHexLen = 32

	// maxLocalLeaseBytes bounds a local lease file ("<pid> <tick>" is far below it).
	maxLocalLeaseBytes = 128

	// sessionSidecarSuffix names the file beside a local lease that carries its hashed session key.
	sessionSidecarSuffix = ".session"

	// maxClientSessionEnvs bounds the client session variable lookup loop (HISS-02).
	maxClientSessionEnvs = 16
)

// clientSessionEnvs lists the session variables coding clients export to the commands they start, in the order they
// are tried. A client that names both a root session and a thread of it comes with the root first, so the threads of
// one session share its key.
//
// What the environment cannot tell, and PRAETOR_SESSION_ID settles where it matters:
//   - When one client starts another, a step carries the variables of both, and the first of this list counts, whichever
//     client started the other: Claude Code in a step of Codex counts as a session of its own, Codex in a step of
//     Claude Code counts to that session.
//   - opencode and Cursor give a subagent a session of its own and export no root session, so it counts on its own.
//   - Gemini CLI exports its session to hooks only. The steps its shell tool starts carry no session.
//   - Antigravity names the root session in its shell commands, not in its hooks. A step of a hook of a subagent counts on
//     its own.
//
// Sources, read 2026-12-23; no client schema under internal/clientschema/upstream/ declares more than the first two:
//   - CLAUDE_CODE_SESSION_ID, CLAUDE_CODE_REMOTE_SESSION_ID: Claude Code (claude/claude-code-settings.json).
//   - CODEX_SESSION_ID, CODEX_THREAD_ID: Codex, root session and thread (openai/codex rust-v0.169.1 codex-rs/core/src/exec_env.rs).
//   - OPENCODE_SESSION_ID: the shell tool of opencode 2 (anomalyco/opencode v2.6.7 packages/core/src/tool/plugin/shell.ts);
//     1.x sets none (v1.19.6).
//   - CURSOR_CONVERSATION_ID: Cursor CLI 2026.11.22 (the installed program).
//   - COPILOT_AGENT_SESSION_ID: GitHub Copilot CLI, for shell commands and MCP servers since 1.0.29 (its changelog.json).
//   - ANTIGRAVITY_ROOT_CONVERSATION_ID, ANTIGRAVITY_CONVERSATION_ID: Antigravity CLI 1.6.3 (the installed program).
//   - GEMINI_SESSION_ID: Gemini CLI, for hooks only (google-gemini/gemini-cli main, docs/hooks/index.md); its shell tool adds no
//     session (packages/core/src/services/shellExecutionService.ts).
var clientSessionEnvs = []string{
	"CLAUDE_CODE_SESSION_ID",
	"CLAUDE_CODE_REMOTE_SESSION_ID",
	"CODEX_SESSION_ID",
	"CODEX_THREAD_ID",
	"OPENCODE_SESSION_ID",
	"CURSOR_CONVERSATION_ID",
	"COPILOT_AGENT_SESSION_ID",
	"ANTIGRAVITY_ROOT_CONVERSATION_ID",
	"ANTIGRAVITY_CONVERSATION_ID",
	"GEMINI_SESSION_ID",
}

// resolveSessionKey returns the bounded SHA-256 hex key for the active session, or empty when none is set.
func resolveSessionKey(getenv func(string) string) string {
	if getenv == nil {
		return ""
	}
	if value := strings.TrimSpace(getenv(praetorSessionEnv)); value != "" {
		return hashSessionKey(value)
	}
	for i := 0; i < len(clientSessionEnvs) && i < maxClientSessionEnvs; i++ {
		if value := strings.TrimSpace(getenv(clientSessionEnvs[i])); value != "" {
			return hashSessionKey(value)
		}
	}
	return ""
}

// currentSessionKey resolves the session key from the current process environment.
func currentSessionKey() string {
	return resolveSessionKey(os.Getenv)
}

// hashSessionKey hashes a raw session identifier into a fixed-width lowercase hexadecimal key.
func hashSessionKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:sessionKeyHexLen/2])
}

// validSessionKey reports whether key is empty or matches the bounded lowercase hexadecimal hash format.
func validSessionKey(key string) bool {
	if key == "" {
		return true
	}
	if len(key) != sessionKeyHexLen || key != strings.ToLower(key) {
		return false
	}
	_, err := hex.DecodeString(key)
	return err == nil
}

// sessionSidecar names the file that carries the hashed session key of a lease ("<pid>-<token>.lock"). The lease
// payload keeps the format every released version reads: a key inside it made older binaries miss an inherited lease
// and take a second one (Sourcery on PR 2105). Older binaries list only .lock names, so they skip the sidecar.
// A waiting ticket carries its key in its own name (ticketSession).
func sessionSidecar(name string) string {
	return strings.TrimSuffix(name, ".lock") + sessionSidecarSuffix
}

// parseSessionSidecar returns the hashed session key a sidecar holds, or empty when it holds no well-formed key.
func parseSessionSidecar(data []byte) string {
	key := strings.TrimSpace(string(data))
	if key == "" || !validSessionKey(key) {
		return ""
	}
	return key
}
