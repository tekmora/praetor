// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package testsupport

import "testing"

// TestRunGoReleaseStepDisablesGoTelemetry verifies that the release producer
// sees GOTELEMETRY=off, confirming the helper suppresses telemetry writes.
func TestRunGoReleaseStepDisablesGoTelemetry(t *testing.T) {
	output, log, code := RunGoReleaseStep(t, `go env GOTELEMETRY >> "$GITHUB_OUTPUT"`, "go 1.22")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0: %s", code, log)
	}
	if output != "off\n" {
		t.Fatalf("GITHUB_OUTPUT = %q, want %q", output, "off\n")
	}
}
