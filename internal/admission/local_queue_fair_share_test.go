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
	if got := rankWaitTickets(slices.Clone(waiting), held); !slices.Equal(got, want) {
		t.Fatalf("rankWaitTickets = %v, want the unheld tier first, each tier in request order: %v", got, want)
	}
}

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
