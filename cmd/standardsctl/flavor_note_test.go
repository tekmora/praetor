// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"strings"
	"testing"
)

// Positive: flavor apply prints what it says about a body it wrote.
func TestRunFlavorApply_Positive_PrintsNotes(t *testing.T) {
	root := t.TempDir()
	runGitForAuditTest(t, root, "init", "-q")
	writeFixtureFile(t, root, "pyproject.toml",
		"[project]\nname = \"p\"\nversion = \"0\"\ndependencies = [\"torch\"]\n")
	output, err := captureStdout(t, func() error { return runFlavor([]string{"apply", root, "--flavor=python-ml"}) })
	if err != nil || !strings.Contains(output, "Note") || !strings.Contains(output, "declares no requires-python") {
		t.Fatalf("apply: %v\n%s", err, output)
	}
}
