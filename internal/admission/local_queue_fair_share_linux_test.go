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

	"github.com/cordanaLLM/praetor/internal/strictjson"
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
	if err := os.WriteFile(staleLease, []byte("999999 1"), 0o600); err != nil {
		t.Fatal(err)
	}
	staleSidecar := filepath.Join(leaseDirs[0], sessionSidecar("999999-dead.lock"))
	if err := os.WriteFile(staleSidecar, []byte(hashSessionKey("session-a")), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := os.Stat(staleSidecar); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stale lease sidecar survived the reap: err %v", err)
		}
	})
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
	// Known SHA-256 vector, first 128 bits, computed outside the code under test (Python hashlib and sha256sum agree),
	// so a regression of hashSessionKey to any fixed well-formed value fails (Sourcery on PR 2105).
	const wantHash = "7cacf7f18ff01b455a799ee3fb539f10"
	if got := hashSessionKey(rawSession); got != wantHash {
		t.Fatalf("hashSessionKey(%q) = %q, want the SHA-256 vector %q", rawSession, got, wantHash)
	}
	rawWaiter, err := openQueueFixtureRoot(t, dir).ReadFile(ticket.name)
	if err != nil || bytes.Contains(rawWaiter, []byte(rawSession)) || bytes.Contains(rawWaiter, []byte(wantHash)) {
		t.Fatalf("waiter record leaked the session or kept the hash in the format released binaries read: %q, err %v", rawWaiter, err)
	}
	assertReleasedBinaryDecodesWaiter(t, rawWaiter)
	sidecar, err := openQueueFixtureRoot(t, dir).ReadFile(sessionSidecar(ticket.name))
	if err != nil || string(sidecar) != wantHash {
		t.Fatalf("waiter session sidecar = %q, err %v, want %q", sidecar, err, wantHash)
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
	if got := resolveSessionKey(getenv); got != "b1318035ad5a429455e2e40fa183cc83" { // SHA-256 of praetor-override
		t.Fatalf("PRAETOR_SESSION_ID precedence: got %q", got)
	}
	env[praetorSessionEnv] = "   "
	if got := resolveSessionKey(getenv); got != "09df48642fb2e9f90d7b50140e2d445b" { // SHA-256 of claude-local
		t.Fatalf("CLAUDE_CODE_SESSION_ID fallback: got %q", got)
	}
	delete(env, "CLAUDE_CODE_SESSION_ID")
	if got := resolveSessionKey(getenv); got != "290b5563018d5dc2b528f874af6222b6" { // SHA-256 of claude-remote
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
	identity := assertLeasePayloadIsIdentity(t, ctx, leaseDirs[0], filepath.Base(locks[0]))
	sidecar, err := openQueueFixtureRoot(t, leaseDirs[0]).ReadFile(sessionSidecar(filepath.Base(locks[0])))
	if err != nil || string(sidecar) != wantHash || bytes.Contains(sidecar, []byte(rawSession)) {
		t.Fatalf("lease session sidecar = %q, err %v, want %q", sidecar, err, wantHash)
	}
	if ok, err := localOwnerHasLease(ctx, os.Getpid(), identity); err != nil || !ok {
		t.Fatalf("keyed local lease not recognized for owner: ok %t, err %v", ok, err)
	}
}

// assertLeasePayloadIsIdentity checks that the lease file holds exactly this process's identity: released binaries
// compare the whole lease file with the holder identity (inheritedLocalLease), so the payload must stay the identity
// alone (Sourcery on PR 2105). It returns the identity.
func assertLeasePayloadIsIdentity(t *testing.T, ctx context.Context, dir, lockName string) string {
	t.Helper()
	rawLease, err := openQueueFixtureRoot(t, dir).ReadFile(lockName)
	identity, idErr := localProcessIdentity(ctx, os.Getpid())
	if err != nil || idErr != nil || string(rawLease) != identity {
		t.Fatalf("lease payload = %q, want exactly the holder identity %q (err %v, %v)", rawLease, identity, err, idErr)
	}
	return identity
}

// TestLocalQueueUnheldHeadHoldsItsSlot pins the anti-starvation rule across fair-share tiers (reply to Sourcery
// on PR 2105): an unheld session's earlier head that fails its own memory threshold keeps its place ahead of a
// held session's waiter that passes, so a stream of second-lease requests cannot starve it; once its threshold
// passes it is admitted first.
func TestLocalQueueUnheldHeadHoldsItsSlot(t *testing.T) {
	ctx, dir := queueFixture(t)
	w := queueFixtureWaiter()
	stats := host(20, 50, 0)
	aFirst := fixtureSessionTicket(t, ctx, dir, w, "session-a", queuePlain, 4)
	assertQueuePoll(t, ctx, aFirst, stats, true)
	strict := w
	strict.Policy.MinAvailableBytes = 30 * gib
	bStrict := fixtureSessionTicket(t, ctx, dir, strict, "session-b", queuePlain, 4)
	aSecond := fixtureSessionTicket(t, ctx, dir, w, "session-a", queuePlain, 4)
	v, drop, err := aSecond.poll(ctx, stats)
	assertQueueRelease(t, drop)
	if err != nil || v.Admit {
		t.Fatalf("held session's waiter behind an unheld head that fails its threshold: verdict %+v, err %v, want queued", v, err)
	}
	roomy := host(40, 50, 0)
	assertQueuePoll(t, ctx, bStrict, roomy, true)
	assertQueuePoll(t, ctx, aSecond, roomy, true)
}

// releasedPendingWaiter mirrors the waiter record of the released binaries (before session keys), so a test can
// decode a new record the way an older binary does during a rollout.
type releasedPendingWaiter struct {
	PID       int                `json:"pid"`
	Identity  string             `json:"identity"`
	Created   time.Time          `json:"created"`
	Class     string             `json:"class"`
	Label     string             `json:"label"`
	Directory string             `json:"directory"`
	Schedule  *localWaitSchedule `json:"schedule,omitempty"`
}

// assertReleasedBinaryDecodesWaiter decodes raw with the released record schema and strict options: a new keyed
// record must stay valid to an older binary sharing the queue (Sourcery on PR 2105).
func assertReleasedBinaryDecodesWaiter(t *testing.T, raw []byte) {
	t.Helper()
	var old releasedPendingWaiter
	opts := strictjson.Options{MaxBytes: maxQueueRecord, MaxDepth: 2, MaxTokens: maxQueueTokens, RejectNull: true}
	if err := strictjson.Decode(raw, &old, opts); err != nil || old.Schedule == nil {
		t.Fatalf("released binary rejects the new waiter record: %v (record %q)", err, raw)
	}
}

// TestLocalQueueOrphanSessionSidecarReaped verifies that a waiter sidecar whose record a released binary reaped is
// removed on the next scan, while a sidecar with its record stays.
func TestLocalQueueOrphanSessionSidecarReaped(t *testing.T) {
	ctx, dir := queueFixture(t)
	w := queueFixtureWaiter()
	keyed := fixtureSessionTicket(t, ctx, dir, w, "session-a", queuePlain, 3)
	orphan := filepath.Join(dir, "pending-123-gone"+sessionSidecarSuffix)
	if err := os.WriteFile(orphan, []byte(hashSessionKey("session-z")), 0o600); err != nil {
		t.Fatal(err)
	}
	assertQueuePoll(t, ctx, keyed, host(20, 50, 0), true)
	if _, err := os.Stat(orphan); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphan sidecar survived the scan: err %v", err)
	}
}
