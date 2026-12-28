// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// TestGateRun_AuditInTheStageOfARemoteStep sends gate run to an executor that a stand-in for ssh plays. The gate runs make
// verify-all in the worktree of its stage, on a branch it made, and that runs the audit. There the audit finds the forge kind of
// the checkout, and without one it asks for repository.forge.
func TestGateRun_AuditInTheStageOfARemoteStep(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skipf("make is not on PATH, so the declared verify-all cannot run here: %v", err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	manifest := strings.Replace(fixtureManifest("acme", "widgets", false), "  forge: \"github\"\n", "", 1)
	recipe := "@PRAETOR_SIGNAL_PROCESS_TEST='audit --offline' '" + binary + "' '" + strings.ReplaceAll(signalProcessRun, "$", "$$") + "'"
	for _, tc := range []struct {
		name, origin, want string
		code               int
	}{
		{"origin on GitHub", "https://github.com/acme/widgets.git", "make verify-all exited 0", 0},
		{"no origin", "", "repository.forge required", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := declinedFixture(t, manifest, "git-hooks") // the workspace has no hooks
			writeFixtureFile(t, f.dir, "Makefile", ".PHONY: verify-all\nverify-all:\n\t"+recipe+"\n")
			gitCommitAll(t, f.dir, f.gitEnv, "declare verify-all")
			if tc.origin != "" {
				testsupport.RunFixtureGit(t, f.dir, []string{"remote", "add", "origin", tc.origin})
			}
			executor := newAdmitFixture(t)
			executor.inventory(t, "best")
			t.Chdir(f.dir)
			out, log, code := runAdmitCaptured(t, "--remote", "--", "env", "PRAETOR_SIGNAL_PROCESS_TEST=gate run --admit-unsupported", binary, signalProcessRun)
			if code != tc.code || !strings.Contains(out+log, tc.want) {
				t.Fatalf("exit %d, want %d and %q\nstdout:\n%s\nstderr:\n%s", code, tc.code, tc.want, out, log)
			}
			executor.assertClean(t)
		})
	}
}
