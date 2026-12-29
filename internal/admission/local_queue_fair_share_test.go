// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package admission

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// sessionWaiter joins the local queue at request time at as session raw ("" joins without a session key); every
// session variable is cleared first, so the test process's own client session cannot leak into the ticket.
func sessionWaiter(t *testing.T, ctx context.Context, raw string, at int64) *localTicket {
	t.Helper()
	for _, name := range clientSessionEnvs {
		t.Setenv(name, "")
	}
	t.Setenv(praetorSessionEnv, raw)
	return queueWaiters(t, ctx, at)[0]
}

// grantFirst polls ticket until it holds a builder (one poll; the caller's queue makes it first) and leaves the line.
func grantFirst(t *testing.T, ctx context.Context, limit int, ticket *localTicket, who string) {
	t.Helper()
	if granted, _ := pollInTurn(t, ctx, limit, ticket); !granted {
		t.Fatalf("%s got no free builder", who)
	}
	if err := ticket.leave(); err != nil {
		t.Fatal(err)
	}
}

// heldSessions reads the session keys the live local leases carry.
func heldSessions(t *testing.T, ctx context.Context) map[string]bool {
	t.Helper()
	var snapshot leaseSnapshot
	err := withLockedLeaseRoots(ctx, localExecutor, func(roots []*os.Root) error {
		var err error
		snapshot, err = scanLocalLeaseRoots(ctx, roots)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return snapshot.sessions
}

// Positive and negative (PR 2105 fair share): session A holds a builder and waits for a second one with an older
// ticket than session B's; the one free builder goes to B and A's older ticket waits behind it.
func TestLocalQueue_HeldSessionYieldsToAnotherSession(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, true)
	grantFirst(t, ctx, 2, sessionWaiter(t, ctx, "session-a", 1), "session A's first step")
	if held := heldSessions(t, ctx); !held[hashSessionKey("session-a")] || len(held) != 1 {
		t.Fatalf("held sessions after A's grant = %v, want only session A's key", held)
	}
	second := sessionWaiter(t, ctx, "session-a", 2)
	other := sessionWaiter(t, ctx, "session-b", 3)
	if granted, ahead := pollInTurn(t, ctx, 2, second); granted || ahead != 1 {
		t.Fatalf("session A's older second step: granted %v, ahead %d; want held behind session B", granted, ahead)
	}
	if granted, ahead := pollInTurn(t, ctx, 2, other); !granted || ahead != 0 {
		t.Fatalf("session B's step: granted %v, ahead %d; want the free builder", granted, ahead)
	}
}

// Boundary: a step without a session key ranks in the first tier, ahead of an older ticket of a session that holds a
// builder, since no lease can name its session.
func TestLocalQueue_UnkeyedStepRanksInTheFirstTier(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, true)
	grantFirst(t, ctx, 2, sessionWaiter(t, ctx, "session-a", 1), "session A's first step")
	second := sessionWaiter(t, ctx, "session-a", 2)
	unkeyed := sessionWaiter(t, ctx, "", 3)
	if granted, _ := pollInTurn(t, ctx, 2, second); granted {
		t.Fatal("session A's second step took the builder owed to the unkeyed step")
	}
	if granted, _ := pollInTurn(t, ctx, 2, unkeyed); !granted {
		t.Fatal("the unkeyed step did not get the free builder")
	}
}

// Boundary: a session alone in the queue takes a second builder; the tiers order waiters and reserve nothing.
func TestLocalQueue_SessionAloneTakesASecondBuilder(t *testing.T) {
	ctx, _, _ := localRootsFixture(t, true)
	grantFirst(t, ctx, 2, sessionWaiter(t, ctx, "session-a", 1), "session A's first step")
	if granted, _ := pollInTurn(t, ctx, 2, sessionWaiter(t, ctx, "session-a", 2)); !granted {
		t.Fatal("session A alone did not get the second free builder")
	}
}

// Positive, negative and boundary: a ticket name carries a well-formed key behind the session prefix; an unkeyed
// ticket, a ticket of a release before fair share (its last segment is the random token) and a malformed key carry none.
func TestTicketSession_3D(t *testing.T) {
	key := hashSessionKey("session-a")
	const head = "00000000000000000001-42-0a1b2c3d"
	for name, want := range map[string]string{
		head + "-s" + key + waitTicketSuffix:                  key,
		head + "-s" + key + heldTicketSuffix:                  key,
		head + "-u" + waitTicketSuffix:                        "",
		head + waitTicketSuffix:                               "",
		head + "-s" + waitTicketSuffix:                        "",
		head + "-s" + key[:31] + waitTicketSuffix:             "",
		head + "-s" + strings.ToUpper(key) + waitTicketSuffix: "",
	} {
		if got := ticketSession(name); got != want {
			t.Errorf("ticketSession(%q) = %q, want %q", name, got, want)
		}
	}
	other := hashSessionKey("session-b")
	held := map[string]bool{key: true}
	waiting := []string{head + "-s" + key + waitTicketSuffix, "00000000000000000002-1-00-s" + other + waitTicketSuffix,
		"00000000000000000003-1-00-u" + waitTicketSuffix, "00000000000000000004-1-00-s" + key + waitTicketSuffix}
	want := []string{waiting[1], waiting[2], waiting[0], waiting[3]}
	if got := rankWaitTickets(slices.Clone(waiting), held, time.Unix(0, 0)); !slices.Equal(got, want) {
		t.Fatalf("rankWaitTickets = %v, want the unheld tier first, each tier in request order: %v", got, want)
	}
}

// Positive and negative: a step that carries a client's session variable counts to that session. A session that
// holds a lease ranks behind another session's first step, and a thread of a session counts to the session.
func TestLocalQueue_EveryClientSharesFairly(t *testing.T) {
	// Any other name needs a source of its own: XDG_SESSION_ID, for one, is the same for every client of a login.
	names := []string{"CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_REMOTE_SESSION_ID", "CODEX_SESSION_ID", "CODEX_THREAD_ID", "OPENCODE_SESSION_ID",
		"CURSOR_CONVERSATION_ID", "COPILOT_AGENT_SESSION_ID", "ANTIGRAVITY_ROOT_CONVERSATION_ID", "ANTIGRAVITY_CONVERSATION_ID", "GEMINI_SESSION_ID"}
	if !slices.Equal(clientSessionEnvs, names) {
		t.Fatalf("the client variables are %v, want %v", clientSessionEnvs, names)
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			for _, other := range append([]string{praetorSessionEnv}, clientSessionEnvs...) {
				t.Setenv(other, "")
			}
			if key := currentSessionKey(); key != "" {
				t.Fatalf("a step without a session has the key %q", key)
			}
			t.Setenv(name, "one-session")
			own := currentSessionKey()
			if own != hashSessionKey("one-session") {
				t.Fatalf("the client's session gives the key %q, so its steps are not counted together", own)
			}
			second := "00000000000000000001-1-00-s" + own + waitTicketSuffix
			other := "00000000000000000002-1-00-s" + hashSessionKey("another-session") + waitTicketSuffix
			if got := rankWaitTickets([]string{second, other}, map[string]bool{own: true}, time.Unix(0, 0)); got[0] != other {
				t.Fatalf("a session that builds already goes first again: %v", got)
			}
		})
	}
	root := map[string]string{"CODEX_SESSION_ID": "root", "CODEX_THREAD_ID": "thread-a"}
	thread := map[string]string{"CODEX_SESSION_ID": "root", "CODEX_THREAD_ID": "thread-b"}
	if a, b := resolveSessionKey(func(k string) string { return root[k] }), resolveSessionKey(func(k string) string { return thread[k] }); a != b {
		t.Fatal("two threads of one session count as two sessions")
	}
}

// Positive and boundary: PRAETOR_SESSION_ID wins over the client variables, which are tried in order; the key is the
// first 128 bits of SHA-256 (vectors computed outside the code under test), and huge inputs stay distinct.
func TestSessionKeyPrecedence(t *testing.T) {
	env := map[string]string{
		praetorSessionEnv:                  "praetor-override",
		"CLAUDE_CODE_SESSION_ID":           "claude-local",
		"CLAUDE_CODE_REMOTE_SESSION_ID":    "claude-remote",
		"CODEX_SESSION_ID":                 "codex-root",
		"CODEX_THREAD_ID":                  "codex-thread",
		"OPENCODE_SESSION_ID":              "opencode",
		"CURSOR_CONVERSATION_ID":           "cursor",
		"COPILOT_AGENT_SESSION_ID":         "copilot",
		"ANTIGRAVITY_ROOT_CONVERSATION_ID": "antigravity-root",
		"ANTIGRAVITY_CONVERSATION_ID":      "antigravity",
		"GEMINI_SESSION_ID":                "gemini",
	}
	getenv := func(k string) string { return env[k] }
	for _, step := range []struct{ drop, want string }{
		{"", "b1318035ad5a429455e2e40fa183cc83"},                                 // SHA-256 of praetor-override
		{praetorSessionEnv, "09df48642fb2e9f90d7b50140e2d445b"},                  // SHA-256 of claude-local
		{"CLAUDE_CODE_SESSION_ID", "290b5563018d5dc2b528f874af6222b6"},           // SHA-256 of claude-remote
		{"CLAUDE_CODE_REMOTE_SESSION_ID", "a40d85411865314c78b7bd962af97545"},    // SHA-256 of codex-root
		{"CODEX_SESSION_ID", "0ce4f56ca649396e8ae2ff7f3288fb88"},                 // SHA-256 of codex-thread
		{"CODEX_THREAD_ID", "62f8e1ec095e1857446d403d1431007d"},                  // SHA-256 of opencode
		{"OPENCODE_SESSION_ID", "46a4eebd20d881ecfc0ecb54f6d83465"},              // SHA-256 of cursor
		{"CURSOR_CONVERSATION_ID", "3ea125d0bff386e6754b3782b300016f"},           // SHA-256 of copilot
		{"COPILOT_AGENT_SESSION_ID", "f1c603a7f46c817f6b45e45c64d2577a"},         // SHA-256 of antigravity-root
		{"ANTIGRAVITY_ROOT_CONVERSATION_ID", "ac0a3dfd6dddb20962cecff6ee5fe65e"}, // SHA-256 of antigravity
		{"ANTIGRAVITY_CONVERSATION_ID", "5d72436256ada53828b51895a94bb848"},      // SHA-256 of gemini
		{"GEMINI_SESSION_ID", ""},
	} {
		if step.drop != "" {
			env[step.drop] = "   "
		}
		if got := resolveSessionKey(getenv); got != step.want {
			t.Fatalf("after clearing %q: key %q, want %q", step.drop, got, step.want)
		}
	}
	only := func(value string) string {
		return resolveSessionKey(func(name string) string { return map[string]string{"CODEX_SESSION_ID": value}[name] })
	}
	if only("codex-root\n") != only("codex-root") || only(" \t\n") != "" {
		t.Fatal("blanks around the value count, or stand for a session")
	}
	huge := strings.Repeat("s", 64<<10)
	if key := only(huge); key != "e4916bd20ed29191e46063f402ec709e" || !validSessionKey(key) {
		t.Fatalf("oversized session key = %q", key)
	}
	if only(huge+"a") == only(huge+"b") {
		t.Fatal("distinct oversized sessions collapsed")
	}
}
