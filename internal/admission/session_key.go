// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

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

	// sessionSidecarSuffix names the file beside a lease or a waiter record that carries its hashed session key.
	sessionSidecarSuffix = ".session"

	// queuePrefix and queueSuffix name a waiter record (pending-<id>.json). The Linux queue writes the records;
	// orphanSidecar maps a sidecar back to its record on every Unix target, so both live in this untagged file
	// (CodeRabbit on PR 2105: the darwin build lost them when they sat in the linux-only queue file).
	queuePrefix = "pending-"
	queueSuffix = ".json"

	// maxClientSessionEnvs bounds the client session variable lookup loop (HISS-02).
	maxClientSessionEnvs = 16
)

// clientSessionEnvs lists client-exported subprocess session variables in deterministic priority order.
// Each entry comes from a pinned client schema in internal/clientschema/upstream/:
//   - CLAUDE_CODE_SESSION_ID: Claude Code tool, hook and MCP subprocess session ID (claude/claude-code-settings.json:1180).
//   - CLAUDE_CODE_REMOTE_SESSION_ID: Claude Code remote cloud session ID (claude/claude-code-settings.json:1141).
//
// Other client schemas and adapter tables under internal/ declare no subprocess session environment variable.
var clientSessionEnvs = []string{
	"CLAUDE_CODE_SESSION_ID",
	"CLAUDE_CODE_REMOTE_SESSION_ID",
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

// sessionSidecar names the file that carries the hashed session key of a lease ("<pid>-<token>.lock") or a waiter
// record ("pending-<id>.json"). The lease payload and the record keep the format every released version reads: a
// key inside them made older binaries miss an inherited lease and take a second one, and reject the record as
// invalid (Sourcery on PR 2105). Older binaries list only .lock and pending-*.json names, so they skip the sidecar.
func sessionSidecar(name string) string {
	return strings.TrimSuffix(strings.TrimSuffix(name, ".lock"), ".json") + sessionSidecarSuffix
}

// parseSessionSidecar returns the hashed session key a sidecar holds, or empty when it holds no well-formed key.
func parseSessionSidecar(data []byte) string {
	key := strings.TrimSpace(string(data))
	if key == "" || !validSessionKey(key) {
		return ""
	}
	return key
}
