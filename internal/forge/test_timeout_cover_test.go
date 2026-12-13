// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"strings"
	"testing"
)

// TestAuditTestTimeouts_CoverFlags plants tekmora/praetor#2134: go test -cover (a switch) and -coverpkg (a value) are
// cmd/go build flags (cmd/go/internal/work/build.go), read like covermode and coverprofile, so a CI line using them
// is verifiable and judged by its timeout; an unknown flag beside them still refuses.
func TestAuditTestTimeouts_CoverFlags(t *testing.T) {
	step := func(run string) string {
		return "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: " + run + "\n"
	}
	for _, run := range []string{
		"go test -race -cover -count=1 ./...",
		"go test -cover -coverpkg=./... ./...",
		"go test -coverpkg ./internal/... -covermode=atomic ./...",
		"go test -cover=true -timeout 30m ./...",
	} {
		out, err := auditTimeouts(t, triggerRepository(t, map[string]string{"ci.yml": step(run)}))
		if err != nil || !strings.Contains(out, "[PASS]") {
			t.Errorf("%q: AuditTestTimeouts = %q, %v; want a pass", run, out, err)
		}
	}
	if _, err := auditTimeouts(t, triggerRepository(t, map[string]string{"ci.yml": step("go test -cover -timeout 64m ./...")})); err == nil || !strings.Contains(err.Error(), "64m") {
		t.Errorf("a long timeout beside -cover: err = %v; want 64m flagged", err)
	}
	if _, err := auditTimeouts(t, triggerRepository(t, map[string]string{"ci.yml": step("go test -cover -nosuchflag ./...")})); err == nil || !strings.Contains(err.Error(), unknownTestWord) {
		t.Errorf("an unknown flag beside -cover: err = %v; want %q", err, unknownTestWord)
	}
}
