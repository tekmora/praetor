// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mutantrun

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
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

// A command leads a process group and a session of its own in the box. Planted: it had those of the init, so a test that signals its own
// group, or refuses group 1, failed its control run.
func TestRunnerRealBox_CommandLeadsItsSession(t *testing.T) {
	skipIfRealMutantBoxUnavailable(t)
	script := "read -r pid name state parent group session rest < \"/proc/$$/stat\"\n" +
		"[ \"$pid\" = \"$group\" ] && [ \"$pid\" = \"$session\" ] && [ \"$pid\" != 1 ] && trap '' TERM && kill -TERM 0 && exit 0\nexit 1\n"
	rep := runRealBox(t, script, nil)
	if rep.ExitCode != ExitOK || rep.Summary.Killed != 1 || len(rep.Devices) != 0 {
		t.Fatalf("report = %+v, want the control green and the case killed", rep)
	}
}

// A named device opens in the box, and no other node of the host is there.
func TestRunnerRealBox_NamedDeviceAlone(t *testing.T) {
	skipIfRealMutantBoxUnavailable(t)
	var usable []string
	for _, device := range []string{"/dev/fuse", "/dev/net/tun", "/dev/kvm"} {
		if file, err := os.OpenFile(device, os.O_RDWR, 0); err == nil {
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			usable = append(usable, device)
		}
	}
	if len(usable) < 2 {
		t.Skipf("the test needs two device nodes this user may open, and has %v", usable)
	}
	// -c: the /dev of the box takes new files, so opening a name that is not there would make one.
	rep := runRealBox(t, "[ -c "+usable[0]+" ] && : <> "+usable[0]+" && [ ! -e "+usable[1]+" ]\n", usable[:1])
	if rep.ExitCode != ExitOK || rep.Summary.Killed != 1 || !slices.Equal(rep.Devices, usable[:1]) {
		t.Fatalf("report = %+v, want %s usable and %s absent", rep, usable[0], usable[1])
	}
}

// runRealBox runs script as control and behind one mutation that makes it exit 3.
func runRealBox(t *testing.T, script string, devices []string) Report {
	t.Helper()
	repo, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := util.WriteFileSecure(filepath.Join(repo, "check.sh"), []byte("code=0; [ $code = 0 ] || exit 3\n"+script), 0); err != nil {
		t.Fatal(err)
	}
	rep, err := (Runner{}).Run(t.Context(), repo, Spec{Copy: []string{"check.sh"}, Devices: devices, TimeoutSeconds: 15,
		Cases: []Case{{Name: "red", File: "check.sh", Old: "code=0;", New: "code=1;", Command: []string{"/bin/sh", "check.sh"}}}})
	if err != nil {
		t.Fatalf("control run or box: %v", err)
	}
	return rep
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
