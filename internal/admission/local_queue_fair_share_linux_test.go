// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package admission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// clearSessionEnv blanks ambient session identifiers so a test starts with no session key.
func clearSessionEnv(t *testing.T) {
	t.Helper()
	t.Setenv(praetorSessionEnv, "")
	for i := 0; i < len(clientSessionEnvs) && i < maxClientSessionEnvs; i++ {
		t.Setenv(clientSessionEnvs[i], "")
	}
}

// fixtureSessionTicket registers a queue ticket under the given raw session identifier and class.
func fixtureSessionTicket(t *testing.T, ctx context.Context, dir string, w Waiter, session, class string, limit int) *localQueueTicket {
	t.Helper()
	clearSessionEnv(t)
	if session != "" {
		t.Setenv(praetorSessionEnv, session)
	}
	ticket := fixtureQueueTicket(t, ctx, w, limit)
	if class != "" && ticket.record.Class != class {
		ticket.record.Class = class
		writeQueueRecord(t, dir, ticket.name, ticket.record)
	}
	return ticket
}

// assertHeldForSessionLease checks that a poll defers the waiter and names session lease ownership.
func assertHeldForSessionLease(t *testing.T, ctx context.Context, ticket *localQueueTicket, wantPos string) {
	t.Helper()
	v, drop, err := ticket.poll(ctx, host(20, 50, 0))
	assertQueueRelease(t, drop)
	if err != nil || v.Admit || drop != nil ||
		!strings.Contains(v.Reason, wantPos) || !strings.Contains(v.Reason, "; session already holds a lease") {
		t.Fatalf("want deferred session waiter (%s): verdict %+v, lease %t, err %v", wantPos, v, drop != nil, err)
	}
}

// TestLocalQueueSessionFairShare holds a session's second request behind a waiting session or unkeyed waiter.
func TestLocalQueueSessionFairShare(t *testing.T) {
	for _, peerSession := range []string{"session-b", ""} {
		t.Run("peer="+peerSession, func(t *testing.T) {
			ctx, dir := queueFixture(t)
			w := queueFixtureWaiter()
			clearSessionEnv(t)
			t.Setenv(praetorSessionEnv, "session-a")
			v1, dropA1, err := w.WaitLocal(ctx, "a-first", 3)
			t.Cleanup(func() { assertQueueRelease(t, dropA1) })
			if err != nil || !v1.Admit || dropA1 == nil {
				t.Fatalf("first lease for session A: verdict %+v, err %v", v1, err)
			}
			aSecond := fixtureSessionTicket(t, ctx, dir, w, "session-a", queueCompletion, 3)
			peer := fixtureSessionTicket(t, ctx, dir, w, peerSession, queuePlain, 3)
			assertHeldForSessionLease(t, ctx, aSecond, "queue position 2/2")
			assertWaitLocalLogsSessionLease(t, ctx, "session-a")
			assertQueuePoll(t, ctx, peer, host(20, 50, 0), true)
			assertQueuePoll(t, ctx, aSecond, host(20, 50, 0), true)
		})
	}
}

// assertWaitLocalLogsSessionLease checks the formatted wait line printed by WaitLocal when deferred by fair share.
func assertWaitLocalLogsSessionLease(t *testing.T, ctx context.Context, session string) {
	t.Helper()
	clearSessionEnv(t)
	t.Setenv(praetorSessionEnv, session)
	var log bytes.Buffer
	held := errors.New("stop after first held wait line")
	w := queueFixtureWaiter()
	w.Log = &log
	w.Sleep = func(context.Context, time.Duration) error { return held }
	v, drop, err := w.WaitLocal(ctx, "a-wait-line", 3)
	assertQueueRelease(t, drop)
	if v.Admit || drop != nil || !errors.Is(err, held) ||
		!strings.Contains(log.String(), "admission wait a-wait-line:") ||
		!strings.Contains(log.String(), "; session already holds a lease\n") {
		t.Fatalf("wait log = %q, verdict %+v, err %v", log.String(), v, err)
	}
}

// TestLocalQueueSessionFairShareCompletionOrder preserves completions-first and FIFO order among unheld sessions.
func TestLocalQueueSessionFairShareCompletionOrder(t *testing.T) {
	ctx, dir := queueFixture(t)
	w := queueFixtureWaiter()
	stats := host(20, 50, 0)
	aFirst := fixtureSessionTicket(t, ctx, dir, w, "session-a", queuePlain, 4)
	assertQueuePoll(t, ctx, aFirst, stats, true)
	aComp := fixtureSessionTicket(t, ctx, dir, w, "session-a", queueCompletion, 4)
	bPlain := fixtureSessionTicket(t, ctx, dir, w, "session-b", queuePlain, 4)
	cComp := fixtureSessionTicket(t, ctx, dir, w, "session-c", queueCompletion, 4)
	dComp := fixtureSessionTicket(t, ctx, dir, w, "session-d", queueCompletion, 4)

	assertHeldForSessionLease(t, ctx, aComp, "queue position 4/4")
	assertQueuePoll(t, ctx, bPlain, stats, false)
	assertQueuePoll(t, ctx, dComp, stats, false)
	assertQueuePoll(t, ctx, cComp, stats, true)
	assertQueuePoll(t, ctx, dComp, stats, true)
	assertQueuePoll(t, ctx, bPlain, stats, true)
}

// TestLocalQueueSessionAloneTakesSecondLease admits a second lease when no eligible peer from another session waits.
func TestLocalQueueSessionAloneTakesSecondLease(t *testing.T) {
	ctx, dir := queueFixture(t)
	w := queueFixtureWaiter()
	stats := host(20, 50, 0)
	aFirst := fixtureSessionTicket(t, ctx, dir, w, "session-a", queuePlain, 3)
	assertQueuePoll(t, ctx, aFirst, stats, true)

	legacy := fixtureSessionTicket(t, ctx, dir, w, "", queueCompletion, 3)
	if err := legacy.retire(ctx); err != nil {
		t.Fatal(err)
	}
	legacy.record.Schedule = nil
	writeQueueRecord(t, dir, legacy.name, legacy.record)

	aSecond := fixtureSessionTicket(t, ctx, dir, w, "session-a", queuePlain, 3)
	assertQueuePoll(t, ctx, aSecond, stats, true)
	assertQueueFiles(t, dir, legacy.name)
}

// TestLocalQueueNoSessionKeyCountOnly keeps count-only FIFO admission and unkeyed files when no session env is set.
func TestLocalQueueNoSessionKeyCountOnly(t *testing.T) {
	ctx, dir := queueFixture(t)
	clearSessionEnv(t)
	w := queueFixtureWaiter()
	stats := host(20, 50, 0)
	u1 := fixtureQueueTicket(t, ctx, w, 2)
	u2 := fixtureQueueTicket(t, ctx, w, 2)
	u3 := fixtureQueueTicket(t, ctx, w, 2)
	rawWaiter, err := openQueueFixtureRoot(t, dir).ReadFile(u1.name)
	if err != nil || strings.Contains(string(rawWaiter), "session_hash") {
		t.Fatalf("unkeyed waiter record = %q, err %v", rawWaiter, err)
	}
	assertQueuePoll(t, ctx, u1, stats, true)
	assertUnkeyedLeaseOnDisk(t, ctx)
	assertQueuePoll(t, ctx, u2, stats, true)
	v, drop, err := u3.poll(ctx, stats)
	assertQueueRelease(t, drop)
	if err != nil || v.Admit || !strings.Contains(v.Reason, "admit: local builders 2 of 2 busy") {
		t.Fatalf("third unkeyed waiter at cap: verdict %+v, err %v", v, err)
	}
}

// assertUnkeyedLeaseOnDisk checks that an unkeyed local lease stores only the PID and start tick.
func assertUnkeyedLeaseOnDisk(t *testing.T, ctx context.Context) {
	t.Helper()
	dirs, err := localLeaseDirs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	locks, err := filepath.Glob(filepath.Join(dirs[0], "*.lock"))
	if err != nil || len(locks) != 1 {
		t.Fatalf("lease files = %v, err %v", locks, err)
	}
	content, err := openQueueFixtureRoot(t, dirs[0]).ReadFile(filepath.Base(locks[0]))
	if err != nil || strings.Contains(string(content), "\n") {
		t.Fatalf("unkeyed lease content = %q, err %v", content, err)
	}
}

// TestLocalQueueThreeSessionsFullNoDeadlock advances the oldest waiter when every waiting session holds a lease.
func TestLocalQueueThreeSessionsFullNoDeadlock(t *testing.T) {
	ctx, dir := queueFixture(t)
	w := queueFixtureWaiter()
	stats := host(20, 50, 0)
	assertQueuePoll(t, ctx, fixtureSessionTicket(t, ctx, dir, w, "session-a", queuePlain, 3), stats, true)
	assertQueuePoll(t, ctx, fixtureSessionTicket(t, ctx, dir, w, "session-b", queuePlain, 3), stats, true)
	dropC1 := assertQueuePoll(t, ctx, fixtureSessionTicket(t, ctx, dir, w, "session-c", queuePlain, 3), stats, true)

	aSecond := fixtureSessionTicket(t, ctx, dir, w, "session-a", queuePlain, 3)
	bSecond := fixtureSessionTicket(t, ctx, dir, w, "session-b", queuePlain, 3)
	assertQueuePoll(t, ctx, aSecond, stats, false)
	assertQueuePoll(t, ctx, bSecond, stats, false)

	assertQueueRelease(t, dropC1)
	vB, dropB2, err := bSecond.poll(ctx, stats)
	assertQueueRelease(t, dropB2)
	if err != nil || vB.Admit || !strings.Contains(vB.Reason, "waiting for the head") {
		t.Fatalf("younger held-session waiter: verdict %+v, err %v", vB, err)
	}
	assertQueuePoll(t, ctx, aSecond, stats, true)
}

// TestLocalQueueSessionFairShareReapsDeadPeers reaps dead lease holders and dead waiters before ranking.
func TestLocalQueueSessionFairShareReapsDeadPeers(t *testing.T) {
	ctx, dir := queueFixture(t)
	leaseDirs, err := localLeaseDirs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	staleLease := filepath.Join(leaseDirs[0], "999999-dead.lock")
	if err := os.WriteFile(staleLease, []byte("999999 1\n"+hashSessionKey("session-a")), 0o600); err != nil {
		t.Fatal(err)
	}
	w := queueFixtureWaiter()
	stats := host(20, 50, 0)
	aFirst := fixtureSessionTicket(t, ctx, dir, w, "session-a", queuePlain, 3)
	bFirst := fixtureSessionTicket(t, ctx, dir, w, "session-b", queuePlain, 3)
	assertQueuePoll(t, ctx, aFirst, stats, true)

	bootID := fixtureQueueBootID(t, ctx)
	const deadPID = 2147483647
	writeQueueRecord(t, dir, fmt.Sprintf("pending-%d-dead.json", deadPID), pendingLocalWaiter{
		PID: deadPID, Identity: fmt.Sprintf("%d 1", deadPID), Created: time.Now().Add(-time.Minute),
		Class: queuePlain, Label: "dead-c", Directory: dir, SessionHash: hashSessionKey("session-c"),
		Schedule: &localWaitSchedule{BootID: bootID, Order: 1, Until: math.MaxInt64, Limit: 3},
	})
	assertQueuePoll(t, ctx, bFirst, stats, true)
	aSecond := fixtureSessionTicket(t, ctx, dir, w, "session-a", queuePlain, 3)
	assertQueuePoll(t, ctx, aSecond, stats, true)
}

// TestLocalQueueSessionKeyHashedAndPrecedence verifies env priority, hashing without raw values, and nested ownership.
func TestLocalQueueSessionKeyHashedAndPrecedence(t *testing.T) {
	assertSessionKeyPrecedence(t)
	ctx, dir := queueFixture(t)
	clearSessionEnv(t)
	const rawSession = "claude-client-session-alpha-7742"
	t.Setenv("CLAUDE_CODE_SESSION_ID", rawSession)
	w := queueFixtureWaiter()
	ticket := fixtureQueueTicket(t, ctx, w, 3)
	wantHash := hashSessionKey(rawSession)
	rawWaiter, err := openQueueFixtureRoot(t, dir).ReadFile(ticket.name)
	if err != nil || bytes.Contains(rawWaiter, []byte(rawSession)) || !bytes.Contains(rawWaiter, []byte(wantHash)) {
		t.Fatalf("waiter disk bytes leaked or missed hash: %q, err %v", rawWaiter, err)
	}
	assertQueuePoll(t, ctx, ticket, host(20, 50, 0), true)
	assertKeyedLeaseAndInheritance(t, ctx, rawSession, wantHash)
}

// assertSessionKeyPrecedence checks PRAETOR_SESSION_ID priority, client fallback order, and oversized inputs.
func assertSessionKeyPrecedence(t *testing.T) {
	t.Helper()
	env := map[string]string{
		praetorSessionEnv:               "praetor-override",
		"CLAUDE_CODE_SESSION_ID":        "claude-local",
		"CLAUDE_CODE_REMOTE_SESSION_ID": "claude-remote",
	}
	getenv := func(k string) string { return env[k] }
	if got := resolveSessionKey(getenv); got != hashSessionKey("praetor-override") {
		t.Fatalf("PRAETOR_SESSION_ID precedence: got %q", got)
	}
	env[praetorSessionEnv] = "   "
	if got := resolveSessionKey(getenv); got != hashSessionKey("claude-local") {
		t.Fatalf("CLAUDE_CODE_SESSION_ID fallback: got %q", got)
	}
	delete(env, "CLAUDE_CODE_SESSION_ID")
	if got := resolveSessionKey(getenv); got != hashSessionKey("claude-remote") {
		t.Fatalf("CLAUDE_CODE_REMOTE_SESSION_ID fallback: got %q", got)
	}
	huge := strings.Repeat("s", 64<<10)
	if key := hashSessionKey(huge); len(key) != sessionKeyHexLen || !validSessionKey(key) {
		t.Fatalf("oversized session input produced invalid key %q", key)
	}
}

// assertKeyedLeaseAndInheritance checks that the local lease file stores only the hash and still matches its holder.
func assertKeyedLeaseAndInheritance(t *testing.T, ctx context.Context, rawSession, wantHash string) {
	t.Helper()
	leaseDirs, err := localLeaseDirs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	locks, err := filepath.Glob(filepath.Join(leaseDirs[0], "*.lock"))
	if err != nil || len(locks) != 1 {
		t.Fatalf("lease files = %v, err %v", locks, err)
	}
	rawLease, err := openQueueFixtureRoot(t, leaseDirs[0]).ReadFile(filepath.Base(locks[0]))
	if err != nil || bytes.Contains(rawLease, []byte(rawSession)) || !bytes.Contains(rawLease, []byte("\n"+wantHash)) {
		t.Fatalf("lease disk bytes leaked or missed hash: %q, err %v", rawLease, err)
	}
	identity, err := localProcessIdentity(ctx, os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := localOwnerHasLease(ctx, os.Getpid(), identity); err != nil || !ok {
		t.Fatalf("keyed local lease not recognized for owner: ok %t, err %v", ok, err)
	}
}
