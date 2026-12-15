// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package admission

import (
	"strings"
	"testing"
)

// Positive and boundary: PRAETOR_SESSION_ID wins over the client variables, which are tried in order; the key is the
// first 128 bits of SHA-256 (vectors computed outside the code under test), and huge inputs stay distinct.
func TestSessionKeyPrecedence(t *testing.T) {
	env := map[string]string{
		praetorSessionEnv:               "praetor-override",
		"CLAUDE_CODE_SESSION_ID":        "claude-local",
		"CLAUDE_CODE_REMOTE_SESSION_ID": "claude-remote",
	}
	getenv := func(k string) string { return env[k] }
	for _, step := range []struct{ drop, want string }{
		{"", "b1318035ad5a429455e2e40fa183cc83"},                       // SHA-256 of praetor-override
		{praetorSessionEnv, "09df48642fb2e9f90d7b50140e2d445b"},        // SHA-256 of claude-local
		{"CLAUDE_CODE_SESSION_ID", "290b5563018d5dc2b528f874af6222b6"}, // SHA-256 of claude-remote
		{"CLAUDE_CODE_REMOTE_SESSION_ID", ""},
	} {
		if step.drop != "" {
			env[step.drop] = "   "
		}
		if got := resolveSessionKey(getenv); got != step.want {
			t.Fatalf("after clearing %q: key %q, want %q", step.drop, got, step.want)
		}
	}
	huge := strings.Repeat("s", 64<<10)
	if key := hashSessionKey(huge); key != "e4916bd20ed29191e46063f402ec709e" || !validSessionKey(key) {
		t.Fatalf("oversized session key = %q", key)
	}
	if hashSessionKey(huge+"a") == hashSessionKey(huge+"b") {
		t.Fatal("distinct oversized sessions collapsed")
	}
}
