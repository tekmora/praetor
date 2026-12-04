// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build !linux

package admission

import "context"

// waitLocal refuses platforms without local admission.
func (Waiter) waitLocal(context.Context, string, int) (Verdict, func() error, error) {
	return Verdict{}, nil, CheckLocalPlatform()
}
