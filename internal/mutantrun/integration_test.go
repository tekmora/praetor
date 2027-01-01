// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mutantrun

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/cordanaLLM/praetor/internal/sandbox"
	"github.com/cordanaLLM/praetor/internal/util"
)

// TestRunnerRealBwrapIntegration proves on a real box that a mutated file turns the case command red and that the repository stays
// unchanged.
func TestRunnerRealBwrapIntegration(t *testing.T) {
	skipIfRealMutantBoxUnavailable(t)
	repo, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	source := "value=alpha\n"
	testScript := "#!/bin/sh\ngrep -q '^value=alpha$' target.txt\n"
	if err := util.WriteFileSecure(filepath.Join(repo, "target.txt"), []byte(source), 0); err != nil {
		t.Fatal(err)
	}
	if err := util.WriteFileSecure(filepath.Join(repo, "check.sh"), []byte(testScript), util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	spec := Spec{
		Copy:           []string{"target.txt", "check.sh"},
		TimeoutSeconds: 15,
		Cases: []Case{
			{Name: "kill-alpha", File: "target.txt", Old: "alpha", New: "beta", Command: []string{"/bin/sh", "./check.sh"}},
		},
	}
	rep, err := (Runner{}).Run(t.Context(), repo, spec)
	if err != nil {
		t.Fatalf("real bwrap Runner.Run failed: %v", err)
	}
	if rep.ExitCode != ExitOK || rep.Summary.Killed != 1 {
		t.Fatalf("real bwrap report = %+v, want 1 killed", rep)
	}
	gotSource, err := os.ReadFile(filepath.Join(repo, "target.txt"))
	if err != nil || string(gotSource) != source {
		t.Fatalf("repository mutated during real run: %q", gotSource)
	}
}

// skipIfRealMutantBoxUnavailable skips the test off Linux or without a usable sandbox, and fails it on any other error of the sandbox
// check.
func skipIfRealMutantBoxUnavailable(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("real bwrap mutant runner integration requires Linux")
	}
	checkSpec, err := sandbox.LaneProfile("mutant", nil)
	if err != nil {
		t.Fatal(err)
	}
	probeDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	checkSpec.Workspace = probeDir
	checkSpec.Command = []string{"/bin/sh", "-c", "true"}
	if _, err := (sandbox.Runner{}).Command(t.Context(), checkSpec); err != nil {
		if errors.Is(err, sandbox.ErrUnavailable) {
			t.Skipf("real bwrap or systemd user manager unavailable: %v", err)
		}
		t.Fatalf("unexpected sandbox precheck error: %v", err)
	}
}
