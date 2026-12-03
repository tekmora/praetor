// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build !unix

package admission

import (
	"context"
	"fmt"
)

// AdmitExecutorLease refuses on non-Unix platforms because executor leases require Unix advisory file locks.
func AdmitExecutorLease(_ context.Context, name string, _ int) (int, func() error, error) {
	if name == localExecutor {
		return 0, nil, CheckLocalPlatform()
	}
	return 0, nil, fmt.Errorf("executor %s: executor leases require Unix advisory file locks", name)
}

// inheritedLocalLease refuses platforms without local admission.
func inheritedLocalLease(context.Context, int) (bool, error) {
	return false, CheckLocalPlatform()
}

// waitLocal refuses platforms without local admission.
func (Waiter) waitLocal(context.Context, string, int) (Verdict, func() error, error) {
	return Verdict{}, nil, CheckLocalPlatform()
}

// executorLeaseDir refuses on non-Unix platforms: the private runtime directory that holds leases and pinned host keys
// is a Unix construct, and remote executors already refuse here (AdmitExecutorLease).
func executorLeaseDir(_ context.Context, name string) (string, error) {
	return "", fmt.Errorf("executor %s: remote executors require a Unix runtime directory", name)
}
