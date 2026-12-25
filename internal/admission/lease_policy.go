// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/cordanaLLM/praetor/internal/strictjson"
)

// LocalLeaseEnv is the variable an admitted local step hands to what it starts: the process that holds the step's lease.
// It only says which lease to look up. It counts for what InheritedLocalLease and InheritedLocalPolicy verify.
const LocalLeaseEnv = "PRAETOR_ADMIT_LOCAL_LEASE_PID"

const (
	// leasePolicySuffix names the file beside a local lease that carries the limits its step was admitted under. It is a
	// file of its own for the reason of the session sidecar: released binaries compare the lease's payload as a whole.
	leasePolicySuffix = ".policy"
	// maxLeasePolicyBytes bounds that file.
	maxLeasePolicyBytes = 256
)

// errLeaseWithoutPolicy is a verified lease with no limits beside it.
var errLeaseWithoutPolicy = errors.New("the admission lease records no limits (an earlier release wrote it)")

// leasePolicy is the form of that file. Every member is required, so a record cut short never reads as "no limit".
type leasePolicy struct {
	MinAvailableBytes *uint64  `json:"min_available_bytes"`
	MinSwapFreeBytes  *uint64  `json:"min_swap_free_bytes"`
	MaxLoad1          *float64 `json:"max_load1"`
	Landing           *bool    `json:"landing"`
}

// leasePolicySidecar names the file that carries the limits of a lease ("<pid>-<token>.lock").
func leasePolicySidecar(name string) string {
	return strings.TrimSuffix(name, ".lock") + leasePolicySuffix
}

// encodeLeasePolicy renders p for the file beside its lease.
func encodeLeasePolicy(p Policy) ([]byte, error) {
	data, err := json.Marshal(leasePolicy{MinAvailableBytes: &p.MinAvailableBytes, MinSwapFreeBytes: &p.MinSwapFreeBytes,
		MaxLoad1: &p.MaxLoad1, Landing: &p.Landing})
	if err != nil {
		return nil, fmt.Errorf("admission: encode the lease limits: %w", err)
	}
	return data, nil
}

// decodeLeasePolicy reads that file, refusing unknown, repeated, missing and null members and a negative load limit.
func decodeLeasePolicy(data []byte) (Policy, error) {
	var record leasePolicy
	opts := strictjson.Options{MaxBytes: maxLeasePolicyBytes, MaxDepth: 1, RejectNull: true}
	if err := strictjson.Decode(data, &record, opts); err != nil {
		return Policy{}, fmt.Errorf("the limits beside the admission lease are unreadable: %w", err)
	}
	if record.MinAvailableBytes == nil || record.MinSwapFreeBytes == nil || record.MaxLoad1 == nil || record.Landing == nil {
		return Policy{}, errors.New("the limits beside the admission lease are unreadable: a member is missing")
	}
	if *record.MaxLoad1 < 0 {
		return Policy{}, errors.New("the limits beside the admission lease are unreadable: the load limit is negative")
	}
	return Policy{MinAvailableBytes: *record.MinAvailableBytes, MinSwapFreeBytes: *record.MinSwapFreeBytes,
		MaxLoad1: *record.MaxLoad1, Landing: *record.Landing}, nil
}

// InheritedLocalPolicy returns the limits of the admission this process runs inside: those recorded beside the live local
// lease of the process marker names, where that process is an ancestor, as InheritedLocalLease verifies it. Every other
// case is an error that says why there is nothing to take.
func InheritedLocalPolicy(ctx context.Context, marker string) (Policy, error) {
	if runtime.GOOS != "linux" {
		return Policy{}, fmt.Errorf("admission leases are verified on Linux, not on %s", runtime.GOOS)
	}
	if marker == "" {
		return Policy{}, fmt.Errorf("no admission lease is named (%s is unset)", LocalLeaseEnv)
	}
	owner, ok := localLeaseOwnerPID(marker)
	if !ok {
		return Policy{}, fmt.Errorf("%s names no process", LocalLeaseEnv)
	}
	return inheritedLocalPolicy(ctx, owner)
}

// Within is the policy for a wait inside the admission that admitted under outer, where p is the default of this host
// (HostCappedPolicy). The load limit is outer's, higher or lower, and a landing step stays one. Of each bound for memory
// and swap the lower one counts, so the cap of a small host stays in force.
func (p Policy) Within(outer Policy) Policy {
	p.MinAvailableBytes = min(p.MinAvailableBytes, outer.MinAvailableBytes)
	p.MinSwapFreeBytes = min(p.MinSwapFreeBytes, outer.MinSwapFreeBytes)
	p.MaxLoad1 = outer.MaxLoad1
	p.Landing = p.Landing || outer.Landing
	return p
}

// LimitsText names the bounds of p for a log line.
func (p Policy) LimitsText() string {
	load := "no load limit"
	if p.MaxLoad1 > 0 {
		load = fmt.Sprintf("load %.1f", p.MaxLoad1)
	}
	landing := ""
	if p.Landing {
		landing = ", landing"
	}
	return fmt.Sprintf("%s, available %.1f GiB, swap free %.1f GiB%s",
		load, gibs(p.MinAvailableBytes), gibs(p.MinSwapFreeBytes), landing)
}
