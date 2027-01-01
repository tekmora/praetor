// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

const publishedFixture = "testdata/published-executors.json"

// writeVariant writes the published fixture with one replacement applied into a temporary file and returns its path.
func writeVariant(t *testing.T, old, replacement string) string {
	t.Helper()
	raw, err := os.ReadFile(publishedFixture)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	text := string(raw)
	if old != "" {
		if !strings.Contains(text, old) {
			t.Fatalf("fixture lacks %q", old)
		}
		text = strings.Replace(text, old, replacement, 1)
	}
	path := filepath.Join(t.TempDir(), "executors.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatalf("write variant: %v", err)
	}
	return path
}

// TestReadExecutors_PublishedList proves the published schemaVersion 1 inventory loads with its own field names, that
// a renamed field, another schema version, a known_hosts line for another host or an out-of-range port is refused,
// that the highest port loads, and that the bare legacy array still loads (order
// engine-admit-read-k8s-executor-list-20261130).
func TestReadExecutors_PublishedList(t *testing.T) {
	executors, err := ReadExecutors(writeVariant(t, "", ""))
	if err != nil {
		t.Fatalf("published list: %v", err)
	}
	want := Executor{Name: "build-executor-0", SSHHost: "192.0.2.20", SSHPort: 22, SSHUser: "runner",
		WorkspaceRoot: "/workspace", MemoryGiB: 24, Class: "cpu-offload", KnownHosts: executors[0].KnownHosts}
	got := executors[0]
	got.Cores = nil
	if len(executors) != 2 || got != want || !strings.HasPrefix(got.KnownHosts, "192.0.2.20 ssh-ed25519 ") {
		t.Fatalf("published list mapped wrongly: %+v", executors)
	}
}

// TestReadExecutors_PublishedRefusals proves the refused variants of the published document and its boundaries.
func TestReadExecutors_PublishedRefusals(t *testing.T) {
	for _, tc := range []struct{ name, old, replacement, want string }{
		{"renamed field (contract)", `"workspaceRoot"`, `"workspace"`, "workspace"},
		{"schema version 2", `"schemaVersion": 1`, `"schemaVersion": 2`, "schemaVersion 2 unsupported"},
		{"known_hosts names another host", `"knownHosts": "192.0.2.20 `, `"knownHosts": "198.51.100.9 `, "known_hosts line"},
		{"known_hosts host list extends trust", `"knownHosts": "192.0.2.20 `, `"knownHosts": "192.0.2.20,198.51.100.9 `, "known_hosts line"},
		{"port above range", `"port": 22,`, `"port": 70000,`, "published port"},
		{"published port 0", `"port": 22,`, `"port": 0,`, "published port"},
	} {
		if _, err := ReadExecutors(writeVariant(t, tc.old, tc.replacement)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error containing %q, got %v", tc.name, tc.want, err)
		}
	}
	if got, err := ReadExecutors(writeVariant(t, `"port": 22,`, `"port": 65535,`)); err != nil || got[0].SSHPort != 65535 {
		t.Errorf("port 65535 (boundary): %v %+v", err, got)
	}
}

// TestReadExecutors_LegacyArrayStillLoads proves the bare array form keeps loading, without a port or pinned line.
func TestReadExecutors_LegacyArrayStillLoads(t *testing.T) {
	legacy := filepath.Join(t.TempDir(), "legacy.json")
	body := `[{"name":"old-0","ssh_host":"192.0.2.30","ssh_user":"runner","workspace_root":"/workspace","memory_gib":8,"class":"cpu-offload"}]`
	if err := os.WriteFile(legacy, []byte(body), 0o600); err != nil {
		t.Fatalf("write legacy: %v", err)
	}
	if got, err := ReadExecutors(legacy); err != nil || got[0].SSHHost != "192.0.2.30" || got[0].SSHPort != 0 {
		t.Errorf("legacy array: %v %+v", err, got)
	}
}

// TestReadExecutors_PublishedContract loads the live published inventory when PRAETOR_EXECUTORS_CONTRACT_FILE names it
// (lusoris/k8s apps/dev/build-executor/executors.json); the file holds cluster addresses and host keys, so the
// repository carries a synthetic copy of its shape instead and the live check skips by name elsewhere.
func TestReadExecutors_PublishedContract(t *testing.T) {
	path := os.Getenv("PRAETOR_EXECUTORS_CONTRACT_FILE")
	if path == "" {
		t.Skip("PRAETOR_EXECUTORS_CONTRACT_FILE names no published executor inventory; the synthetic fixture covers the shape")
	}
	executors, err := ReadExecutors(path)
	if err != nil {
		t.Fatalf("published inventory %s: %v", path, err)
	}
	for _, e := range executors {
		if e.KnownHosts == "" || e.SSHPort == 0 || e.Class != "cpu-offload" {
			t.Errorf("published executor %s lacks a pinned host key, a port or the class: %+v", e.Name, e)
		}
	}
}

// TestReadExecutors_WorkspaceLimit proves the optional limit of the work folder loads from both forms, that a list
// without it declares none, and that a limit past the bound or a null is refused.
func TestReadExecutors_WorkspaceLimit(t *testing.T) {
	declared, err := ReadExecutors(writeVariant(t, `"port": 22,`, `"port": 22, "workspaceGiB": 20,`))
	if err != nil || declared[0].WorkspaceGiB != 20 || declared[1].WorkspaceGiB != 0 {
		t.Errorf("published limit: %v %+v", err, declared)
	}
	for _, tc := range []struct{ replacement, want string }{
		{`"port": 22, "workspaceGiB": 1048577,`, "workspace_gib must be at most"},
		{`"port": 22, "workspaceGiB": null,`, "null"},
		{`"port": 22, "workspaceGiB": -1,`, "workspaceGiB"},
	} {
		if _, err := ReadExecutors(writeVariant(t, `"port": 22,`, tc.replacement)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want error containing %q, got %v", tc.replacement, tc.want, err)
		}
	}
}

// TestReadExecutors_UnknownFieldRefused proves the reader is strict in the published form: it refuses a list with a
// field it does not know. An engine from before workspaceGiB therefore refuses a list that carries it.
func TestReadExecutors_UnknownFieldRefused(t *testing.T) {
	_, err := ReadExecutors(writeVariant(t, `"port": 22,`, `"port": 22, "workspaceInodes": 20,`))
	if err == nil || !strings.Contains(err.Error(), `unknown field "workspaceInodes"`) {
		t.Fatalf("a field the reader does not know: %v", err)
	}
}

// TestReadExecutors_FullLegacyArray loads the largest bare array, 32 entries with every field, within the token bound.
func TestReadExecutors_FullLegacyArray(t *testing.T) {
	entries := make([]string, maxExecutors)
	for i := range entries {
		entries[i] = fmt.Sprintf(`{"name":"e%d","ssh_host":"192.0.2.30","ssh_port":%d,"ssh_user":"runner","workspace_root":"/workspace",`+
			`"cores":4,"memory_gib":8,"class":"cpu-offload","known_hosts":"192.0.2.30 ssh-ed25519 AAAA","workspace_gib":20,"step_workspace_gib":1}`, i, 22+i)
	}
	file := filepath.Join(t.TempDir(), "full.json")
	if err := os.WriteFile(file, []byte("["+strings.Join(entries, ",")+"]"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadExecutors(file)
	if err != nil || len(got) != maxExecutors || got[maxExecutors-1].WorkspaceGiB != 20 {
		t.Fatalf("full bare array: %d entries, %v", len(got), err)
	}
}

// TestReadExecutors_OneMachineTwice refuses a list with two names for one host and port, however the host is spelled.
func TestReadExecutors_OneMachineTwice(t *testing.T) {
	const rest = `"ssh_user":"runner","workspace_root":"/workspace","memory_gib":8,"class":"cpu-offload"}`
	for _, tc := range []struct {
		first, second string
		refused       bool
	}{
		{"build.example.invalid", `"ssh_host":"build.example.invalid","ssh_port":22`, true},
		{"build.example.invalid", `"ssh_host":"Build.Example.invalid."`, true},
		{"build.example.invalid", `"ssh_host":"build.example.invalid","ssh_port":2222`, false},
		{"build.example.invalid", `"ssh_host":"other.example.invalid"`, false},
		{"2001:db8::1", `"ssh_host":"2001:0DB8:0:0:0:0:0:1"`, true},
		{"192.0.2.1", `"ssh_host":"::ffff:192.0.2.1"`, true},
		{"2001:db8::1", `"ssh_host":"2001:db8::2"`, false},
	} {
		list := `[{"name":"a","ssh_host":"` + tc.first + `",` + rest + `,{"name":"b",` + tc.second + `,` + rest + `]`
		file := filepath.Join(t.TempDir(), "executors.json")
		if err := os.WriteFile(file, []byte(list), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := ReadExecutors(file)
		if refused := err != nil && strings.Contains(err.Error(), `executors "a" and "b" name the same host and port`); refused != tc.refused ||
			!tc.refused && err != nil {
			t.Errorf("%s: %v, want refused %v", tc.second, err, tc.refused)
		}
	}
}

// TestSSHArgs_PinsKnownHosts proves the declared known_hosts line is written to a private file that ssh is told to
// use instead of the user's known_hosts files, with the declared port; without a line nothing is pinned.
func TestSSHArgs_PinsKnownHosts(t *testing.T) {
	skipWithoutUnixRuntime(t)
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	line := "192.0.2.20 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixture build-executor-host"
	e := Executor{Name: "build-executor-0", SSHHost: "192.0.2.20", SSHPort: 2222, SSHUser: "runner", KnownHosts: line}
	args, err := e.sshArgs(context.Background(), "true")
	if err != nil {
		t.Fatalf("sshArgs: %v", err)
	}
	pinned := pinnedFileArg(args)
	raw, err := os.ReadFile(pinned)
	want := "[192.0.2.20]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixture build-executor-host"
	if err != nil || strings.TrimSpace(string(raw)) != want {
		t.Fatalf("pinned file %q holds %q, want the [host]:port name ssh looks up on port 2222 (%v)", pinned, raw, err)
	}
	info, err := os.Stat(pinned)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("pinned file mode: %v %v", info, err)
	}
	if !slices.Contains(args, "-oGlobalKnownHostsFile=/dev/null") || !slices.Contains(args, "2222") ||
		!slices.Contains(args, "-oStrictHostKeyChecking=yes") || !slices.Contains(args, "-oKnownHostsCommand=none") ||
		!slices.Contains(args, "-oVerifyHostKeyDNS=no") {
		t.Fatalf("ssh arguments: %v", args)
	}
}

// TestKnownHosts_PortForms proves the bracketed pin uses the declared port (22 only when none is declared) and a
// port-22 pin is written as the bare host ssh looks up.
func TestKnownHosts_PortForms(t *testing.T) {
	key := " ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixture"
	if !validKnownHosts("[192.0.2.20]:21"+key, "192.0.2.20", 21) || validKnownHosts("[192.0.2.20]:22"+key, "192.0.2.20", 21) {
		t.Errorf("port 21 (boundary below 22): the pin names [host]:21 only")
	}
	if !validKnownHosts("[192.0.2.20]:22"+key, "192.0.2.20", 0) {
		t.Errorf("no declared port: the bracketed pin names port 22")
	}
	e := Executor{Name: "build-executor-0", SSHHost: "192.0.2.20", SSHPort: 22, SSHUser: "runner", KnownHosts: "[192.0.2.20]:22" + key}
	if got := strings.TrimSpace(e.pinnedLines()); got != "192.0.2.20"+key {
		t.Errorf("port 22 pin written as %q, want the bare host", got)
	}
}

// TestSSHArgs_PinnedPathReadVerbatim proves the pinned path reaches ssh as one value ssh reads verbatim: a space is
// quoted, a % is doubled, and a backslash and a double quote are escaped.
func TestSSHArgs_PinnedPathReadVerbatim(t *testing.T) {
	skipWithoutUnixRuntime(t)
	e := Executor{Name: "build-executor-0", SSHHost: "192.0.2.20", SSHPort: 22, SSHUser: "runner",
		KnownHosts: "192.0.2.20 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixture"}
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(t.TempDir(), "with space"))
	args, err := e.sshArgs(context.Background(), "true")
	if err != nil || !slices.ContainsFunc(args, func(a string) bool {
		return strings.HasPrefix(a, `-oUserKnownHostsFile="`) && strings.HasSuffix(a, `"`)
	}) {
		t.Fatalf("spaced runtime path: %v %v", args, err)
	}
	percent := filepath.Join(t.TempDir(), "praetor-%h")
	t.Setenv("XDG_RUNTIME_DIR", percent)
	args, err = e.sshArgs(context.Background(), "true")
	if err != nil || !slices.Contains(args, "-oUserKnownHostsFile="+sshConfigValue(pinnedFileArg(args))) ||
		!strings.Contains(pinnedFileArg(args), "praetor-%h") {
		t.Fatalf("a %% in the runtime path must reach ssh doubled, so ssh reads it verbatim: %v %v", args, err)
	}
	t.Setenv("XDG_RUNTIME_DIR", filepath.Join(t.TempDir(), `two\\back"slash`))
	args, err = e.sshArgs(context.Background(), "true")
	if err != nil {
		t.Fatalf("a backslash and a double quote in the runtime path are escaped, not refused: %v", err)
	}
	if _, err := os.Stat(pinnedFileArg(args)); err != nil {
		t.Fatalf("the escaped value names the pinned file that was written: %v %v", args, err)
	}
}

// TestSSHConfigValue_Escapes pins the quoted -o value to what OpenSSH 10.6p2 reads back (ssh -G): a backslash, a double
// quote and a % are escaped, two backslashes stay two, and the combined path reads back unchanged.
func TestSSHConfigValue_Escapes(t *testing.T) {
	for _, tc := range []struct{ path, want string }{
		{`/run/user/1000/known_hosts`, `"/run/user/1000/known_hosts"`},
		{`/tmp/with space/k`, `"/tmp/with space/k"`},
		{`/tmp/a\b/k`, `"/tmp/a\\b/k"`},
		{`/tmp/a\\b/k`, `"/tmp/a\\\\b/k"`},
		{`/tmp/a"b/k`, `"/tmp/a\"b/k"`},
		{`/tmp/praetor-%h/k`, `"/tmp/praetor-%%h/k"`},
		{`/tmp/a\b"c%h\\d/k`, `"/tmp/a\\b\"c%%h\\\\d/k"`},
	} {
		if got := sshConfigValue(tc.path); got != tc.want {
			t.Errorf("sshConfigValue(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

// TestSSHArgs_PinnedPathRefusals proves a runtime path ssh would not read verbatim is refused before anything is
// written: ssh expands ${ without an escape, and a leading ~ on a relative path.
func TestSSHArgs_PinnedPathRefusals(t *testing.T) {
	skipWithoutUnixRuntime(t)
	e := Executor{Name: "build-executor-0", SSHHost: "192.0.2.20", SSHPort: 22, SSHUser: "runner",
		KnownHosts: "192.0.2.20 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixture"}
	for _, tc := range []struct{ dir, want string }{{"${HOME}", "environment variable"}} {
		t.Setenv("XDG_RUNTIME_DIR", filepath.Join(t.TempDir(), tc.dir))
		if _, err := e.sshArgs(context.Background(), "true"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("runtime path holding %q must be refused with %q, got %v", tc.dir, tc.want, err)
		}
	}
	if sshPathProblem("relative/known_hosts") == "" {
		t.Errorf("a relative path must be refused (ssh expands a leading ~)")
	}
}

// skipWithoutUnixRuntime skips the pinned-file half of a test where remote executors refuse (remote_lease_other.go):
// the private runtime directory that holds the pinned file is Unix only; TestSSHArgs_PinRefusedWithoutUnix covers that.
func skipWithoutUnixRuntime(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" || runtime.GOOS == "plan9" || runtime.GOOS == "js" || runtime.GOOS == "wasip1" {
		t.Skip("remote executors and their pinned host keys require a Unix runtime directory")
	}
}

// pinnedFileArg returns the file named by -oUserKnownHostsFile= in args, "" when none.
func pinnedFileArg(args []string) string {
	for _, arg := range args {
		if value, ok := strings.CutPrefix(arg, "-oUserKnownHostsFile="); ok {
			return strings.NewReplacer(`\\`, `\`, `\"`, `"`, "%%", "%").Replace(strings.TrimSuffix(strings.TrimPrefix(value, `"`), `"`))
		}
	}
	return ""
}

// TestSSHArgs_LegacyExecutorPinsNothing proves an executor without a known_hosts line keeps the user's known_hosts
// files and the default port.
func TestSSHArgs_LegacyExecutorPinsNothing(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	plain, err := Executor{Name: "old-0", SSHHost: "192.0.2.30", SSHUser: "runner"}.sshArgs(context.Background(), "true")
	if err != nil || slices.ContainsFunc(plain, func(a string) bool {
		return strings.Contains(a, "KnownHostsFile") || strings.Contains(a, "VerifyHostKeyDNS") || a == "-p"
	}) {
		t.Fatalf("legacy executor arguments: %v %v", plain, err)
	}
}

// TestSSHArgs_PinOverridesDNSKeys proves with ssh -G, against an ssh_config that sets VerifyHostKeyDNS yes, that a
// pinned executor reaches ssh with VerifyHostKeyDNS off, so a DNSSEC-validated SSHFP record cannot stand in for the
// pin, while an unpinned executor keeps the user's setting.
func TestSSHArgs_PinOverridesDNSKeys(t *testing.T) {
	skipWithoutUnixRuntime(t)
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skipf("the ssh -G read-back needs an OpenSSH client on PATH: %v", err)
	}
	config := filepath.Join(t.TempDir(), "ssh_config")
	if err := os.WriteFile(config, []byte("Host *\n  VerifyHostKeyDNS yes\n"), 0o600); err != nil {
		t.Fatalf("write ssh_config: %v", err)
	}
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	pinned := Executor{Name: "build-executor-0", SSHHost: "192.0.2.20", SSHPort: 22, SSHUser: "runner",
		KnownHosts: "192.0.2.20 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixture"}
	unpinned := Executor{Name: "old-0", SSHHost: "192.0.2.30", SSHUser: "runner"}
	for _, tc := range []struct {
		name string
		e    Executor
		want string
	}{{"pinned", pinned, "verifyhostkeydns false"}, {"unpinned", unpinned, "verifyhostkeydns true"}} {
		args, err := tc.e.sshArgs(context.Background(), "true")
		if err != nil {
			t.Fatalf("%s sshArgs: %v", tc.name, err)
		}
		if got := sshResolvedOption(t, sshPath, config, args, "verifyhostkeydns"); got != tc.want {
			t.Errorf("%s executor: ssh -G read %q, want %q", tc.name, got, tc.want)
		}
	}
}

// sshResolvedOption runs ssh -G with one ssh_config and the given arguments and returns the line of one option, "" when
// ssh printed none.
func sshResolvedOption(t *testing.T, sshPath, config string, args []string, option string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := util.RunCommand(ctx, "", sshPath, append([]string{"-G", "-F", config}, args...)...)
	if err != nil {
		t.Fatalf("ssh -G: %v", err)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, option+" ") {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

// TestPinnedKnownHosts_CancelledContext proves a cancelled caller context stops the pin before any file is written.
func TestPinnedKnownHosts_CancelledContext(t *testing.T) {
	skipWithoutUnixRuntime(t)
	runtimeDir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	line := "192.0.2.20 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixture build-executor-host"
	e := Executor{Name: "build-executor-0", SSHHost: "192.0.2.20", SSHUser: "runner", KnownHosts: line}
	if file, err := e.pinnedKnownHosts(ctx); !errors.Is(err, context.Canceled) || file != "" {
		t.Fatalf("cancelled pin: got (%q, %v), want context.Canceled", file, err)
	}
	if entries, err := os.ReadDir(runtimeDir); err != nil || len(entries) != 0 {
		t.Fatalf("cancelled pin wrote %v (%v)", entries, err)
	}
}

// TestPinnedKnownHosts_InvalidNameRefused proves a name outside validExecutorName cannot steer the pinned file out of
// the runtime directory, even through the package-internal caller.
func TestPinnedKnownHosts_InvalidNameRefused(t *testing.T) {
	skipWithoutUnixRuntime(t)
	runtimeDir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	line := "192.0.2.20 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixture build-executor-host"
	for _, name := range []string{"../escape", "local", ""} {
		e := Executor{Name: name, SSHHost: "192.0.2.20", SSHUser: "runner", KnownHosts: line}
		if file, err := e.pinnedKnownHosts(context.Background()); err == nil || file != "" {
			t.Fatalf("name %q: got (%q, %v), want a refusal", name, file, err)
		}
	}
	if entries, err := os.ReadDir(runtimeDir); err != nil || len(entries) != 0 {
		t.Fatalf("refused names wrote %v (%v)", entries, err)
	}
}

// errAfter reports nil from Err for its first calls, then context.Canceled: a caller cancelled while the pin's
// directory lookup ran.
type errAfter struct {
	context.Context
	calls, nilCalls int
}

// Err reports cancellation once nilCalls calls have passed.
func (c *errAfter) Err() error {
	c.calls++
	if c.calls > c.nilCalls {
		return context.Canceled
	}
	return nil
}

// TestPinnedKnownHosts_CancelledDuringLookup proves cancellation that arrives while the runtime directory is looked
// up still stops the write: the pin file stays absent.
func TestPinnedKnownHosts_CancelledDuringLookup(t *testing.T) {
	skipWithoutUnixRuntime(t)
	runtimeDir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", runtimeDir)
	line := "192.0.2.20 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixture build-executor-host"
	e := Executor{Name: "build-executor-0", SSHHost: "192.0.2.20", SSHUser: "runner", KnownHosts: line}
	ctx := &errAfter{Context: context.Background(), nilCalls: 1}
	if file, err := e.pinnedKnownHosts(ctx); !errors.Is(err, context.Canceled) || file != "" {
		t.Fatalf("cancelled during lookup: got (%q, %v), want context.Canceled", file, err)
	}
	if _, err := os.Stat(filepath.Join(runtimeDir, executorLeasesDir, "build-executor-0", "known_hosts")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pin file written after cancellation: %v", err)
	}
}

// TestReadExecutorsStepWorkspace accepts a bounded size from either inventory and rejects explicit zero by name.
func TestReadExecutorsStepWorkspace(t *testing.T) {
	for _, value := range []string{"1", "1048576", "-1", "0", "1048577"} {
		published := writeVariant(t, `"port": 22,`, `"port": 22, "stepWorkspaceGiB": `+value+",")
		bare := filepath.Join(t.TempDir(), "bare.json")
		raw := "[" + strings.TrimSuffix(testExecutor, "}") + `,"step_workspace_gib":` + value + "}]"
		if err := os.WriteFile(bare, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{published, bare} {
			_, err := ReadExecutors(path)
			if value == "1" || value == "1048576" {
				if err != nil {
					t.Errorf("size %s: %v", value, err)
				}
			} else if err == nil || !strings.Contains(strings.ToLower(err.Error()), "step") {
				t.Errorf("invalid size %s: %v", value, err)
			}
		}
	}
}
