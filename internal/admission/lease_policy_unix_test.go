// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package admission

import (
	"context"
	"io"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/sentinel"
)

// records lists the limit records under the fixture's temporary lease root.
func records(t *testing.T, tmpBase string) []string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(localLeaseDirUnder(tmpBase), "*"+leasePolicySuffix))
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// Positive and boundary: a local lease carries the limits its waiter was admitted under until it is released.
func TestWaitLocal_RecordsLimitsUntilRelease(t *testing.T) {
	ctx, tmpBase, _ := localRootsFixture(t, false)
	want := Policy{MaxLoad1: 7, Landing: true}
	waiter := Waiter{Policy: want, MaxWait: 5 * time.Second, Poll: time.Millisecond, Sleep: SleepContext, Log: io.Discard,
		Read: func(context.Context) (sentinel.HostStats, error) { return sentinel.HostStats{}, nil }}
	_, release, err := waiter.WaitLocal(ctx, "record", 1)
	if err != nil {
		t.Fatal(err)
	}
	found := records(t, tmpBase)
	if len(found) != 1 {
		t.Fatalf("want one record, got %v", found)
	}
	root := openTestRoot(t, filepath.Dir(found[0]))
	got, err := readLeasePolicy(root, filepath.Base(found[0][:len(found[0])-len(leasePolicySuffix)])+".lock")
	if err != nil || got != want {
		t.Fatalf("read back %+v, %v; want %+v", got, err, want)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	if left := records(t, tmpBase); len(left) != 0 {
		t.Fatalf("release left %v", left)
	}
}

// Negative: a lease whose limits cannot be recorded goes back at once, and the waiter ends with the cause.
func TestWaitLocal_UnwrittenLimitsGiveTheLeaseBack(t *testing.T) {
	ctx, tmpBase, _ := localRootsFixture(t, false)
	waiter := Waiter{Policy: Policy{MaxLoad1: math.Inf(1)}, MaxWait: 5 * time.Second, Poll: time.Millisecond, Sleep: SleepContext, Log: io.Discard,
		Read: func(context.Context) (sentinel.HostStats, error) { return sentinel.HostStats{}, nil }}
	if _, _, err := waiter.WaitLocal(ctx, "record", 1); err == nil || !strings.Contains(err.Error(), "encode the lease limits") {
		t.Fatalf("limits without a JSON form: %v", err)
	}
	if left := records(t, tmpBase); len(left) != 0 {
		t.Fatalf("records left: %v", left)
	}
	_, release, err := AdmitExecutorLease(ctx, localExecutor, 1)
	if err != nil || release == nil {
		t.Fatalf("the one slot is still held: %v", err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
}

// A record whose lease died or is gone is removed by the next scan, so it cannot fill the lease directory.
func TestScanRemovesRecordsOfDeadLeases(t *testing.T) {
	ctx, tmpBase, _ := localRootsFixture(t, false)
	holdLease(t, ctx, 1) // creates the lease directory
	dir := localLeaseDirUnder(tmpBase)
	plantPeerLease(t, filepath.Join(dir, "4242-stale.lock"), 8, false)
	plantEntries(t, dir, []string{"4242-stale.policy", "4243-gone.policy"})
	if _, release, err := AdmitExecutorLease(ctx, localExecutor, 3); err != nil {
		t.Fatal(err)
	} else if err := release(); err != nil {
		t.Fatal(err)
	}
	if left := records(t, tmpBase); len(left) != 0 {
		t.Fatalf("records of dead leases stayed: %v", left)
	}
}

// Remote accounting writes no record: a step on an executor is judged by the executor's own host.
func TestRemoteLeaseRecordsNoLimits(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	_, release, err := AdmitExecutorLease(t.Context(), "executor-a", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := release(); err != nil {
			t.Error(err)
		}
	}()
	dir, err := executorLeaseDir(t.Context(), "executor-a")
	if err != nil {
		t.Fatal(err)
	}
	locks, lockErr := filepath.Glob(filepath.Join(dir, "*.lock"))
	found, err := filepath.Glob(filepath.Join(dir, "*"+leasePolicySuffix))
	if lockErr != nil || err != nil || len(locks) != 1 || len(found) != 0 {
		t.Fatalf("remote lease: locks %v, records %v (%v, %v)", locks, found, lockErr, err)
	}
}
