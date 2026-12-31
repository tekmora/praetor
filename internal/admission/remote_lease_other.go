// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build !unix

package admission

import (
	"context"
	"fmt"
	"time"
)

// AdmitExecutorLease refuses on non-Unix platforms because executor leases require Unix advisory file locks.
func AdmitExecutorLease(_ context.Context, name string, _ int) (int, func() error, error) {
	if name == localExecutor {
		return 0, nil, CheckLocalPlatform()
	}
	return 0, nil, fmt.Errorf("executor %s: executor leases require Unix advisory file locks", name)
}

// runningExecutorSteps counts no step: none can hold a lease where AdmitExecutorLease refuses.
func runningExecutorSteps(context.Context, string) (int, error) { return 0, nil }

// localTicket has no queue on platforms without local admission.
type localTicket struct{ policy *Policy }

// setParked refuses platforms without local admission.
func (*localTicket) setParked(bool) error { return CheckLocalPlatform() }

// leave has nothing to release on platforms without local admission.
func (*localTicket) leave() error { return nil }

// joinLocalQueue refuses platforms without local admission.
func joinLocalQueue(context.Context, time.Time, int, bool) (*localTicket, error) {
	return nil, CheckLocalPlatform()
}

// admitLocalInTurn refuses platforms without local admission.
func admitLocalInTurn(context.Context, int, *localTicket) (int, int, func() error, error) {
	return 0, 0, nil, CheckLocalPlatform()
}

// inheritedLocalLease refuses platforms without local admission.
func inheritedLocalLease(context.Context, int) (bool, error) {
	return false, CheckLocalPlatform()
}

// inheritedLocalPolicy refuses platforms without local admission.
func inheritedLocalPolicy(context.Context, int) (Policy, error) {
	return Policy{}, CheckLocalPlatform()
}

// executorLeaseDir refuses on non-Unix platforms: the private runtime directory that holds leases and pinned host keys
// is a Unix construct, and remote executors already refuse here (AdmitExecutorLease).
func executorLeaseDir(_ context.Context, name string) (string, error) {
	return "", fmt.Errorf("executor %s: remote executors require a Unix runtime directory", name)
}
