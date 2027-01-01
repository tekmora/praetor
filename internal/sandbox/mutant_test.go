// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package sandbox

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// TestMutantLaneProfileAndHostReadOnlyBuild proves the argument list of the mutant lane, the refusal of reserved workspaces and overlapping
// binds, and the read-only and partial environment edges.
func TestMutantLaneProfileAndHostReadOnlyBuild(t *testing.T) {
	t.Run("positive mutant lane mounts and explicit environment", func(t *testing.T) {
		assertMutantLanePositive(t)
	})
	t.Run("negative reserved workspace and overlapping binds", func(t *testing.T) {
		assertMutantLaneNegative(t)
	})
	t.Run("boundary read-only workspace and partial environment", func(t *testing.T) {
		assertMutantLaneBoundary(t)
	})
}

// assertMutantLanePositive checks the order of the mutant lane mounts and environment, and that no token, session value or host cache path
// gets in.
func assertMutantLanePositive(t *testing.T) {
	t.Helper()
	spec, err := LaneProfile("mutant", nil)
	if err != nil {
		t.Fatal(err)
	}
	spec.Workspace = "/tmp/mutant-case-01"
	spec.Command = []string{"/usr/bin/go", "test", "./..."}
	environ := []string{
		"PATH=/usr/local/go/bin:/usr/bin:/bin",
		"HOME=/home/tester",
		"LANG=C.UTF-8",
		"GOCACHE=/home/tester/.cache/go-build",
		"GITHUB_TOKEN=ghp_secret",
		"CLAUDE_SESSION_ID=sess-123",
		"SSH_AUTH_SOCK=/run/user/1000/keyring/ssh",
		"XDG_RUNTIME_DIR=/run/user/1000",
	}
	inv, err := Build(spec, testBinaries(), environ)
	if err != nil {
		t.Fatal(err)
	}
	wantFilesystem := []string{
		"/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--clearenv",
		"--ro-bind", "/", "/",
		"--proc", "/proc", "--dev", "/dev",
		"--size", "1073741824", "--tmpfs", "/tmp",
		"--size", "1073741824", "--tmpfs", "/var/tmp",
		"--size", "1073741824", "--tmpfs", "/run",
		"--bind", "/tmp/mutant-case-01", "/tmp/mutant-case-01",
		"--chdir", "/tmp/mutant-case-01",
		"--setenv", "GOCACHE", "/tmp/go-cache",
		"--setenv", "GOTMPDIR", "/tmp",
		"--setenv", "PATH", "/usr/local/go/bin:/usr/bin:/bin",
		"--setenv", "HOME", "/home/tester",
		"--setenv", "LANG", "C.UTF-8",
		"--", "/usr/bin/go", "test", "./...",
	}
	assertArgSequence(t, inv.Args, wantFilesystem)
	for _, forbidden := range []string{"/workspace", "GITHUB_TOKEN", "ghp_secret", "CLAUDE_SESSION_ID", "SSH_AUTH_SOCK", "XDG_RUNTIME_DIR", "/home/tester/.cache/go-build"} {
		if slices.Contains(inv.Args, forbidden) {
			t.Fatalf("mutant lane leaked %q into %v", forbidden, inv.Args)
		}
	}
}

// assertMutantLaneNegative checks that Build refuses a workspace on a reserved mount and a bind target on /var/tmp, or on or below /run or
// the workspace.
func assertMutantLaneNegative(t *testing.T) {
	t.Helper()
	reservedWorkspaces := []string{
		"/", "/etc", "/usr", "/bin", "/lib", "/lib64", "/proc", "/dev", "/sys",
		"/tmp", "/var", "/var/tmp", "/run", "/home",
		"/proc/self", "/dev/shm", "/sys/fs", "/run/user/1000",
	}
	for i := 0; i < len(reservedWorkspaces); i++ {
		spec, err := LaneProfile("mutant", nil)
		if err != nil {
			t.Fatal(err)
		}
		spec.Workspace = reservedWorkspaces[i]
		spec.Command = []string{"/usr/bin/true"}
		if _, err := Build(spec, testBinaries(), nil); err == nil {
			t.Fatalf("accepted reserved host-read-only workspace %q", reservedWorkspaces[i])
		}
	}
	for _, target := range []string{"/var/tmp", "/run", "/run/user/1000", "/tmp/case", "/tmp/case/sub"} {
		spec := Spec{
			Workspace:     "/tmp/case",
			HostReadOnly:  true,
			ReadOnlyBinds: []Bind{{Source: "/cache", Target: target}},
			Command:       []string{"/usr/bin/true"},
		}
		if _, err := Build(spec, testBinaries(), nil); err == nil {
			t.Fatalf("accepted overlapping bind target %q", target)
		}
	}
}

// assertMutantLaneBoundary checks that a read-only workspace is mounted with --ro-bind and that unset pass variables are left out.
func assertMutantLaneBoundary(t *testing.T) {
	t.Helper()
	spec, err := LaneProfile("mutant", nil)
	if err != nil {
		t.Fatal(err)
	}
	spec.Workspace = "/var/tmp/case-ro"
	spec.ReadOnly = true
	spec.Command = []string{"/usr/bin/true"}
	inv, err := Build(spec, testBinaries(), []string{"PATH=/usr/bin"})
	if err != nil {
		t.Fatal(err)
	}
	assertArgSequence(t, inv.Args, []string{"--ro-bind", "/var/tmp/case-ro", "/var/tmp/case-ro", "--chdir", "/var/tmp/case-ro"})
	assertArgSequence(t, inv.Args, []string{"--setenv", "GOCACHE", "/tmp/go-cache", "--setenv", "GOTMPDIR", "/tmp", "--setenv", "PATH", "/usr/bin", "--"})
	if slices.Contains(inv.Args, "HOME") || slices.Contains(inv.Args, "LANG") {
		t.Fatalf("unset pass variables materialized: %v", inv.Args)
	}
}

// TestExistingLanesKeepTheirMounts proves that the repair, agy, codex and local lanes still mount the workspace at /workspace and gain
// no /run or /var/tmp argument.
func TestExistingLanesKeepTheirMounts(t *testing.T) {
	binaries := testBinaries()
	binaries.Pasta = "/usr/bin/pasta"
	for _, lane := range []string{"repair", "agy", "codex", "local"} {
		spec := networkSpec(t, lane, nil)
		if spec.HostReadOnly {
			t.Fatalf("lane %s enabled HostReadOnly", lane)
		}
		inv, err := Build(spec, binaries, nil)
		if err != nil {
			t.Fatal(err)
		}
		assertArgSequence(t, inv.Args, []string{"--bind", "/source", "/workspace"})
		assertArgSequence(t, inv.Args, []string{"--chdir", "/workspace"})
		if slices.Contains(inv.Args, "/run") || slices.Contains(inv.Args, "/var/tmp") {
			t.Fatalf("existing lane %s gained mutant tmpfs mounts: %v", lane, inv.Args)
		}
	}
}

// TestMutantSocketMasksRenderAndOtherLanesStayUnchanged proves that a socket mask in the mutant lane becomes a /dev/null bind, and that two
// builds of another lane without masks give equal arguments.
func TestMutantSocketMasksRenderAndOtherLanesStayUnchanged(t *testing.T) {
	binaries := testBinaries()
	binaries.Pasta = "/usr/bin/pasta"
	mutant, err := LaneProfile("mutant", nil)
	if err != nil {
		t.Fatal(err)
	}
	mutant.Workspace = "/home/tester/case"
	mutant.SocketMasks = []SocketMask{"/var/lib/incus/unix.socket"}
	mutant.Command = []string{"/usr/bin/true"}
	inv, err := Build(mutant, binaries, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertArgSequence(t, inv.Args, []string{"--ro-bind", "/dev/null", "/var/lib/incus/unix.socket"})

	for _, lane := range []string{"repair", "agy", "codex", "local"} {
		spec := networkSpec(t, lane, nil)
		spec.Workspace, spec.Command = "/home/tester/case", []string{"/usr/bin/true"}
		base, buildErr := Build(spec, binaries, nil)
		if buildErr != nil {
			t.Fatal(buildErr)
		}
		spec.SocketMasks = nil
		without, buildErr := Build(spec, binaries, nil)
		if buildErr != nil {
			t.Fatal(buildErr)
		}
		if !slices.Equal(base.Args, without.Args) {
			t.Fatalf("lane %s changed after empty socket-mask field", lane)
		}
	}
}

// A socket that is gone, or below a folder the user cannot enter, needs no mask.
func TestResolveSocket(t *testing.T) {
	home := filepath.Join(t.TempDir(), "h")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a folder needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(home, "s")
	assertUnreachableSocket(t, socket)
	if err := os.WriteFile(socket, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := resolveSocket(socket); filepath.Base(got) != "s" || !ok || err != nil {
		t.Errorf("a path the user reaches: %q, %v, %v", got, ok, err)
	}
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("no folder is closed to this user")
	}
	if err := os.Chmod(home, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission, go_file-permissions_rule-fileperm -- a folder needs the owner search bit; 0o700 is least privilege
		if err := os.Chmod(home, 0o700); err != nil { // #nosec G302 -- a folder needs the search bit
			t.Errorf("give the folder back: %v", err)
		}
	})
	assertUnreachableSocket(t, socket)
}

// assertUnreachableSocket checks that resolveSocket reports the socket as out of reach, without an error.
func assertUnreachableSocket(t *testing.T, socket string) {
	t.Helper()
	if got, ok, err := resolveSocket(socket); got != "" || ok || err != nil {
		t.Errorf("a socket out of reach: %q, %v, %v", got, ok, err)
	}
}

// TestUnixSocketName reads the name of each kind of line, and tells which may lead to a mask.
func TestUnixSocketName(t *testing.T) {
	const fields = "0000000000000000: 00000002 00000000 00010000 0001 01 41234"
	for line, want := range map[string]string{
		fields + " /run/user/1000/bus":      "/run/user/1000/bus",
		fields + " /srv/my dir/two  gaps.s": "/srv/my dir/two  gaps.s",
		fields + " @/tmp/.X11-unix/X0":      "@/tmp/.X11-unix/X0",
		fields + " ./a b.sock":              "./a b.sock",
		fields:                              "",
		"Num       RefCount Protocol Flags": "",
		"":                                  "",
	} {
		got := unixSocketName(line)
		if got != want {
			t.Errorf("%q: %q, want %q", line, got, want)
		}
		if strings.HasPrefix(got, "/") {
			continue
		}
		if mask, ok, err := socketMaskCandidate(got, t.TempDir(), nil); mask != "" || ok || err != nil {
			t.Errorf("%q: mask %q, %v, %v", got, mask, ok, err)
		}
	}
}

// TestSocketMaskCandidate proves that an empty name, a name below /proc, a path below a file and a regular file get no mask and no error.
func TestSocketMaskCandidate(t *testing.T) {
	workspace, home := t.TempDir(), t.TempDir()
	file := filepath.Join(home, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []string{"", "/proc/self/fd/6/qemu.monitor", filepath.Join(file, "below.s"), file} {
		if got, ok, err := socketMaskCandidate(candidate, workspace, nil); got != "" && ok || err != nil {
			t.Errorf("%q: %q, %v, %v, want no mask", candidate, got, ok, err)
		}
	}
}

// Planted: the runner replaced a list of socket masks that its caller gave, a wrong one included, without a word. Negative: the lanes with
// their own root take no start words beside their 256.
func TestRunner_RefusesWhatItWouldReplace(t *testing.T) {
	spec, err := LaneProfile("mutant", nil)
	if err != nil {
		t.Fatal(err)
	}
	spec.Workspace, spec.Command, spec.SocketMasks = t.TempDir(), []string{"true"}, []SocketMask{"not/absolute"}
	runner := Runner{GOOS: "linux", Lookup: func(name string) (string, error) { return "/usr/bin/" + name, nil }}
	if _, err := runner.Command(t.Context(), spec); err == nil || !strings.Contains(err.Error(), "socket masks are found by the runner") {
		t.Errorf("masks of the caller: %v", err)
	}
	repair, err := LaneProfile("repair", nil)
	if err != nil {
		t.Fatal(err)
	}
	repair.Workspace = "/tmp/repair"
	for words, fits := range map[int]bool{MaxCommandWords: true, MaxCommandWords + 1: false} {
		repair.Command = slices.Repeat([]string{"w"}, words)
		if _, err := Build(repair, testBinaries(), nil); (err == nil) != fits {
			t.Errorf("repair lane with %d words: %v", words, err)
		}
	}
}

// Devices: a named node is bound behind the private /dev of the box (positive), a name that is no clean path below it, repeats or covers a
// node of the box is refused (negative), and so is one more than the bound or a device of another lane (boundary).
func TestMutantLaneDevices(t *testing.T) {
	spec := Spec{HostReadOnly: true, Workspace: "/work/case", Command: []string{"true"}, Devices: []string{"/dev/kvm", "/dev/dri/renderD128"}}
	invocation, err := Build(spec, testBinaries(), nil)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Join(invocation.Args, " ")
	if !strings.Contains(line, "--dev /dev ") || strings.Index(line, "--dev-bind /dev/kvm /dev/kvm --dev-bind /dev/dri/renderD128 /dev/dri/renderD128") < strings.Index(line, "--dev /dev ") {
		t.Errorf("arguments: %s", line)
	}
	full := make([]string, MaxDevices+1)
	for i := range full {
		full[i] = fmt.Sprintf("/dev/node%d", i)
	}
	if err := ValidateDevices(full[:MaxDevices]); err != nil {
		t.Errorf("%d devices: %v", MaxDevices, err)
	}
	for _, devices := range [][]string{{"/dev"}, {"/dev/"}, {"/dev/../etc/shadow"}, {"/dev/dri/"}, {"dev/kvm"}, {"/etc/passwd"}, {""}, {"/dev/null"}, {"/dev/pts/3"},
		{"/dev/shm/x"}, {"/dev/kvm\x00"}, {"/dev/kvm", "/dev/kvm"}, full} {
		if err := ValidateDevices(devices); err == nil {
			t.Errorf("%q passes", devices)
		}
	}
	spec.HostReadOnly = false
	if _, err := Build(spec, testBinaries(), nil); err == nil || !strings.Contains(err.Error(), "host-read-only") {
		t.Errorf("device of another lane: %v", err)
	}
}
