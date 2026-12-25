// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// printLeaseLimits prints the limits recorded beside the one local lease of the fixture.
const printLeaseLimits = `cat "$XDG_RUNTIME_DIR"/praetor-admit-leases/local/*.policy`

// leaseLimitArgs admits argv with no memory or swap bound and the given flags.
func leaseLimitArgs(flags []string, argv ...string) []string {
	args := append([]string{"--local", "--min-available-gib=0", "--min-swap-free-gib=0", "--poll=15ms", "--wait=5s", "--timeout=30s"}, flags...)
	return append(append(args, "--"), argv...)
}

// assertNoLeaseLimits checks that a released lease left no record behind.
func assertNoLeaseLimits(t *testing.T) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(os.Getenv("XDG_RUNTIME_DIR"), "praetor-admit-leases", "local", "*.policy"))
	if err != nil || len(left) != 0 {
		t.Fatalf("records left after release: %v %v", left, err)
	}
}

// TestRunAdmit_LocalLeaseRecordsItsOwnLimits: the admission records beside its lease what it admitted the step under, for
// what the step admits itself, and removes it with the lease (order engine-inner-race-lease-limit-20261225).
func TestRunAdmit_LocalLeaseRecordsItsOwnLimits(t *testing.T) {
	localBuilderFixture(t, "1")
	for want, flags := range map[string][]string{
		`"max_load1":99999,"landing":false`: {"--max-load=99999"},
		`"max_load1":0,"landing":true`:      {"--max-load=0", "--landing"},
	} {
		out, log, code := runAdmitCaptured(t, leaseLimitArgs(flags, "sh", "-ec", printLeaseLimits)...)
		if code != 0 || !strings.Contains(out, want) || !strings.Contains(out, `"min_available_bytes":0,"min_swap_free_bytes":0`) {
			t.Errorf("%v: exit %d, want %s in %q, stderr %q", flags, code, want, out, log)
		}
		assertNoLeaseLimits(t)
	}
}

// TestRunAdmit_NestedAdmissionKeepsTheOuterLimits: a nested admit takes no lease, so the record stays the outer one's.
func TestRunAdmit_NestedAdmissionKeepsTheOuterLimits(t *testing.T) {
	localBuilderFixture(t, "1")
	inner := localBuilderCLI(t, leaseLimitArgs([]string{"--max-load=0"}, "/bin/sh", "-ec", printLeaseLimits))
	outer := leaseLimitArgs([]string{"--max-load=99999"}, inner...)
	out, log, code := runAdmitCaptured(t, outer...)
	if code != 0 || strings.Count(out, `"max_load1":`) != 1 || !strings.Contains(out, `"max_load1":99999,`) {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, log)
	}
	assertNoLeaseLimits(t)
}
