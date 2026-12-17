// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestAuditDeadlineError names the audit's deadline only when it passed; a gate's own failure and a cancelled audit stay
// as they are.
func TestAuditDeadlineError(t *testing.T) {
	gate := errors.New("git check-attr: context deadline exceeded")
	expired, cancel := context.WithDeadline(t.Context(), time.Unix(0, 0))
	defer cancel()
	if got := auditDeadlineError(expired, gate); !errors.Is(got, gate) || !strings.Contains(got.Error(), "the audit passed its deadline of 5m0s") {
		t.Errorf("expired audit reports %v", got)
	}
	if got := auditDeadlineError(t.Context(), gate); got.Error() != gate.Error() {
		t.Errorf("running audit reports %v", got)
	}
	cancelled, stop := context.WithCancel(t.Context())
	stop()
	if got := auditDeadlineError(cancelled, gate); got.Error() != gate.Error() {
		t.Errorf("cancelled audit reports %v", got)
	}
}
