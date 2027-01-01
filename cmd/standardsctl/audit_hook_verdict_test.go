// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// In CI no hook is installed, so the hook gate prints the configuration's verdict: verified
// configurations are reported verified (Positive), one the audit cannot verify prints its
// warning and passes, never "verified" (Boundary), and one without the commands fails
// (Negative).
func TestAuditGitHooks_CIPrintsTheLefthookVerdict(t *testing.T) {
	t.Setenv("CI", "true")
	jobs := "pre-commit:\n  commands:\n    context-check:\n      run: praetorctl compile-context --verify\n" +
		"    hiss-audit:\n      run: praetorctl audit"
	for name, tc := range map[string]struct{ body, want string }{
		"verified":   {jobs + "\n", "[PASS] CI environment detected: lefthook configuration lefthook.yml verified"},
		"unverified": {jobs + " --help\n", "[WARN] Git hook configuration lefthook.yml unverified:"},
		"missing":    {"# nothing\n", ""},
	} {
		root := t.TempDir()
		writeFixtureFile(t, root, filepath.Join(".git", "HEAD"), "ref: refs/heads/main\n")
		writeFixtureFile(t, root, "lefthook.yml", tc.body)
		out, err := captureStdout(t, func() error { return auditGitHooks(context.Background(), nil, root) })
		if (err != nil) != (tc.want == "") || !strings.HasPrefix(out, tc.want) {
			t.Errorf("%s: output %q, err %v; want prefix %q", name, out, err, tc.want)
		}
	}
}
