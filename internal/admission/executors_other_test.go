// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build !unix

package admission

import (
	"context"
	"strings"
	"testing"
)

// TestSSHArgs_PinRefusedWithoutUnix proves a pinned executor is refused by name where remote executors are unsupported,
// instead of running ssh with the user's known_hosts files.
func TestSSHArgs_PinRefusedWithoutUnix(t *testing.T) {
	e := Executor{Name: "build-executor-0", SSHHost: "192.0.2.20", SSHPort: 22, SSHUser: "runner",
		KnownHosts: "192.0.2.20 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixture"}
	if _, err := e.sshArgs(context.Background(), "true"); err == nil || !strings.Contains(err.Error(), "require a Unix runtime directory") {
		t.Fatalf("pinned executor without Unix runtime directory: want refusal, got %v", err)
	}
}
