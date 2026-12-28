package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/agenthook"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/sentinel"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

const hookProcessRun = "-test.run=^TestHookProcessHelper$"

// TestHookProcessHelper is the child of the process tests: it dispatches `hook` exactly
// as main does, with real stdin, streams and exit code.
func TestHookProcessHelper(t *testing.T) {
	arguments := os.Getenv("PRAETOR_HOOK_PROCESS_TEST")
	if arguments == "" {
		return
	}
	if fleet := os.Getenv("PRAETOR_HOOK_PROCESS_FLEET"); fleet != "" {
		t.Setenv("PRAETOR_FLEET_CONFIG", fleet)
	}
	if manifest := os.Getenv("PRAETOR_HOOK_PROCESS_MANIFEST"); manifest != "" {
		installManifestPath = func() (string, error) { return manifest, nil }
	}
	command, words := "hook", strings.Fields(arguments)
	if other := os.Getenv("PRAETOR_HOOK_PROCESS_COMMAND"); other != "" {
		command, words = other, nil
	}
	if err := dispatchCommand(command, words); err != nil {
		os.Exit(commandExitCode(os.Stderr, err))
	}
	os.Exit(0)
}

// hookProcess runs `hook <arguments>` as a child process in dir and returns its streams
// and exit code.
func hookProcess(t *testing.T, dir, arguments string, stdin []byte, extraEnvironment ...string) (util.CommandBytes, int) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	environment := append([]string{
		"PATH=" + os.Getenv("PATH"), "SystemRoot=" + os.Getenv("SystemRoot"),
		"PRAETOR_HOOK_PROCESS_TEST=" + arguments, "GOCOVERDIR=" + t.TempDir(),
	}, extraEnvironment...)
	ctx, err := util.WithCommandEnvironment(context.Background(), environment)
	if err != nil {
		t.Fatal(err)
	}
	if ctx, err = util.WithCommandStdin(ctx, stdin); err != nil {
		t.Fatal(err)
	}
	result, err := util.RunCommandBytes(ctx, dir, binary, 1<<16, hookProcessRun)
	var exit *exec.ExitError
	switch {
	case err == nil:
		return result, 0
	case errors.As(err, &exit):
		return result, exit.ExitCode()
	}
	t.Fatalf("hook process did not run: %v", err)
	return result, -1
}

// hookRepository initializes a temporary git repository fixture for hook testing.
func hookRepository(t *testing.T, governed bool) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not on PATH; workspace resolution cannot run on this leg")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// engine-agenthook-windows-flake-20261028: fixtures init git under fixture bound, not probe bound.
	testsupport.RunFixtureGit(t, dir, []string{"init", "-q"})
	if governed {
		if err := os.WriteFile(filepath.Join(dir, ".standards.yaml"), []byte("version: 1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestHookProcessAllowsAndDeniesInTheClientDialect(t *testing.T) {
	root := hookRepository(t, true)
	nested := filepath.Join(root, "nested directory")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	allowed := []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}`)
	denied := []byte(`{"tool_input":{"command":"git commit --no-verify"}}`)
	for _, tc := range []struct {
		arguments string
		stdin     []byte
		exit      int
		stdout    string
	}{
		{"claude pre-tool", allowed, 0, ""}, {"claude pre-tool", denied, 2, ""},
		{"codex pre-tool", allowed, 0, ""}, {"codex pre-tool", denied, 2, ""},
		{"gemini pre-tool", denied, 2, ""},
		{"lefthook pre-tool", allowed, 0, "PRAETOR_COMMAND_POLICY_OK\n"}, {"lefthook pre-tool", denied, 1, ""},
		{"lefthook environment", nil, 0, ""},
	} {
		result, exit := hookProcess(t, nested, tc.arguments, tc.stdin)
		if exit != tc.exit || string(result.Stdout) != tc.stdout || (exit != 0) != bytes.Contains(result.Stderr, []byte("[BLOCKED BY HISS]")) {
			t.Errorf("%s: exit %d stdout %q stderr %q", tc.arguments, exit, result.Stdout, result.Stderr)
		}
		if bytes.Contains(result.Stderr, []byte("Error:")) {
			t.Errorf("%s: a verdict was reported as a command failure: %q", tc.arguments, result.Stderr)
		}
	}
}

func TestHookProcessFailsClosed(t *testing.T) {
	root := hookRepository(t, true)
	allowed := []byte(`{"tool_input":{"command":"git status"}}`)
	for _, tc := range []struct {
		name, arguments string
		stdin           []byte
		environment     string
		exit            int
	}{
		{"no arguments", " ", allowed, "", 2}, {"one argument", "claude", allowed, "", 2},
		{"three arguments", "claude pre-tool extra", allowed, "", 2}, {"unknown client", "cursor pre-tool", allowed, "", 2},
		{"agy without this event's row", "agy post-tool", allowed, "", 2}, {"empty stdin", "claude pre-tool", nil, "", 2},
		{"malformed stdin", "codex pre-tool", []byte("{"), "", 2},
		{"disabled lefthook in the environment", "lefthook environment", nil, "LEFTHOOK=0", 1},
		{"disabled lefthook reaches pre-tool", "claude pre-tool", allowed, "LEFTHOOK=0", 2},
	} {
		var extra []string
		if tc.environment != "" {
			extra = []string{tc.environment}
		}
		if result, exit := hookProcess(t, root, tc.arguments, tc.stdin, extra...); exit != tc.exit || len(result.Stdout) != 0 {
			t.Errorf("%s: exit %d stdout %q stderr %q", tc.name, exit, result.Stdout, result.Stderr)
		}
	}
}

func TestHookProcessAgentTextGate(t *testing.T) {
	root := hookRepository(t, true)
	brief := "goal: patch hook\ninputs: internal/agenthook\nreturn: diff plus tests\nevidence: focused tests\ntask: feature_implementation\n"
	valid := []byte(`{"session_id":"session","hook_event_name":"BeforeTool","tool_name":"invoke_agent","tool_input":{"prompt":` + quoteJSON(t, brief) + `}}`)
	invalid := []byte(`{"session_id":"session","hook_event_name":"BeforeTool","tool_name":"invoke_agent","tool_input":{}}`)
	for _, tc := range []struct {
		name    string
		payload []byte
		exit    int
	}{
		{"valid", valid, 0}, {"missing body", invalid, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, exit := hookProcess(t, root, "gemini pre-dispatch", tc.payload)
			if exit != tc.exit || (exit != 0) != bytes.Contains(result.Stderr, []byte("[BLOCKED BY HISS]")) {
				t.Fatalf("exit %d stdout %q stderr %q", exit, result.Stdout, result.Stderr)
			}
		})
	}
}

func TestHookProcessClaudeHandbackGateAcrossProcesses(t *testing.T) {
	root := hookRepository(t, true)
	brief := "goal: patch hook\ninputs: internal/agenthook\nreturn: diff plus tests\nevidence: focused tests\ntask: feature_implementation\n"
	validReturn := "verdict: pass\nchanged: internal/agenthook\nran: go test ./internal/agenthook\nevidence: exit 0\nopen: none\n"
	proseReturn := "verdict: I think this is complete\nchanged: the hook\nran: tests\nevidence: output\nopen: none\n"
	pre := []byte(`{"session_id":"session","cwd":` + quoteJSON(t, root) + `,"hook_event_name":"PreToolUse","tool_name":"Agent","tool_use_id":"tool","tool_input":{"prompt":` + quoteJSON(t, brief) + `,"run_in_background":true}}`)
	dispatchReceipt := []byte(`{"session_id":"session","cwd":` + quoteJSON(t, root) + `,"hook_event_name":"PostToolUse","tool_name":"Agent","tool_use_id":"tool","tool_input":{"prompt":` + quoteJSON(t, brief) + `},"tool_response":{"status":"async_launched","agentId":"agent"}}`)
	handback := func(body string) []byte {
		return []byte(`{"session_id":"session","cwd":` + quoteJSON(t, root) + `,"hook_event_name":"PreToolUse","agent_id":"agent","agent_type":"general-purpose","tool_name":"SubagentHandback","tool_use_id":"handback","tool_input":{"message":` + quoteJSON(t, body) + `}}`)
	}
	handbackReceipt := func(body string) []byte {
		return []byte(`{"session_id":"session","cwd":` + quoteJSON(t, root) + `,"hook_event_name":"PostToolUse","agent_id":"agent","agent_type":"general-purpose","tool_name":"SubagentHandback","tool_use_id":"handback","tool_input":{"message":` + quoteJSON(t, body) + `},"tool_response":{}}`)
	}
	closing := []byte(`{"session_id":"session","cwd":` + quoteJSON(t, root) + `,"hook_event_name":"SubagentStop","agent_id":"agent","agent_type":"general-purpose"}`)
	for _, step := range []struct {
		arguments string
		payload   []byte
		exit      int
	}{
		{"claude pre-dispatch", pre, 0},
		{"claude dispatch-receipt", dispatchReceipt, 0},
		{"claude pre-handback", handback(proseReturn), 2},
		{"claude pre-handback", handback(validReturn), 0},
		{"claude handback-receipt", handbackReceipt(validReturn), 0},
		{"claude post-return", closing, 0},
		{"claude post-return", closing, 0}, // resumed after completion: unowned, skipped, never held
	} {
		if result, exit := hookProcess(t, root, step.arguments, step.payload); exit != step.exit {
			t.Fatalf("%s: exit %d, want %d; stdout %q stderr %q", step.arguments, exit, step.exit, result.Stdout, result.Stderr)
		}
	}
}

// TestHookProcessSkipsAnEventNewerThanTheEngine: a tracked row naming an event this binary
// does not know is engine skew; the process answers a stated skip, not a blocking usage exit.
func TestHookProcessSkipsAnEventNewerThanTheEngine(t *testing.T) {
	root := hookRepository(t, true)
	result, exit := hookProcess(t, root, "claude future-event", []byte(`{}`))
	if exit != 0 || !bytes.Contains(result.Stderr, []byte("serves no claude future-event row")) {
		t.Fatalf("skew: exit %d stdout %q stderr %q", exit, result.Stdout, result.Stderr)
	}
	// An existing event gaining a row for a client that lacks one is skew too.
	if result, exit := hookProcess(t, root, "codex pre-edit", []byte(`{}`)); exit != 0 ||
		!bytes.Contains(result.Stderr, []byte("serves no codex pre-edit row")) || len(result.Stdout) != 0 {
		t.Fatalf("row skew: exit %d stdout %q stderr %q", exit, result.Stdout, result.Stderr)
	}
	if result, exit := hookProcess(t, root, "agy future-event", []byte(`{}`)); exit != 2 ||
		!bytes.Contains(result.Stderr, []byte("usage: praetorctl hook")) {
		t.Fatalf("agy skew: exit %d stdout %q stderr %q", exit, result.Stdout, result.Stderr)
	}
}

func TestHookProcessSkipsAnUngovernedWorkspace(t *testing.T) {
	plain := hookRepository(t, false)
	governed := hookRepository(t, true)
	denied := []byte(`{"tool_input":{"command":"rm -rf .git/hooks"}}`)
	result, exit := hookProcess(t, plain, "claude pre-tool", denied)
	if exit != 0 || len(result.Stdout) != 0 || string(result.Stderr) != "praetor hook: workspace not governed, skipped\n" {
		t.Errorf("ungoverned: exit %d stdout %q stderr %q", exit, result.Stdout, result.Stderr)
	}
	// The payload names the governed workspace while the process runs in the plain one.
	payload := []byte(`{"cwd":` + quoteJSON(t, governed) + `,"tool_input":{"command":"rm -rf .git/hooks"}}`)
	if _, exit := hookProcess(t, plain, "claude pre-tool", payload); exit != 2 {
		t.Errorf("payload workspace ignored: exit %d", exit)
	}
}

func TestHookProcessAdmissionCheck(t *testing.T) {
	root := hookRepository(t, true)
	fleet := filepath.Join(t.TempDir(), "fleet.yaml")
	if err := os.WriteFile(fleet, []byte("hooks:\n  admission:\n    enforce: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env, command := "PRAETOR_HOOK_PROCESS_FLEET="+fleet, "PRAETOR_HOOK_PROCESS_COMMAND=admission-check"
	result, exit := hookProcess(t, root, "-", []byte("make verify-all"), env, command)
	if exit != 2 || !bytes.Contains(result.Stderr, []byte("heavy step needs host admission: make")) {
		t.Fatalf("unwrapped make: exit %d stdout %q stderr %q", exit, result.Stdout, result.Stderr)
	}
	if result, exit := hookProcess(t, root, "-", []byte("praetorctl admit -- make"), env, command); exit != 0 || len(result.Stderr) != 0 {
		t.Fatalf("admitted make: exit %d stdout %q stderr %q", exit, result.Stdout, result.Stderr)
	}
	if result, exit := hookProcess(t, root, "-", []byte("make verify-all"), command); exit != 0 || len(result.Stderr) != 0 {
		t.Fatalf("enforcement off: exit %d stdout %q stderr %q", exit, result.Stdout, result.Stderr)
	}
}

// TestHookClaudeIsolatedPushAdmission verifies that unadmitted push commands are refused
// when isolated push admission is enforced.
func TestHookClaudeIsolatedPushAdmission(t *testing.T) {
	settings := config.HookSettings{Admission: config.AdmissionSettings{Enforce: true}}
	policy, err := agenthook.BuildPolicy(settings)
	if err != nil {
		t.Fatal(err)
	}
	policy.WithAdmissionHost(func(context.Context) (sentinel.HostStats, error) {
		return sentinel.HostStats{
			RAMTotalBytes: 64 << 30, RAMFreeBytes: 30 << 30,
			SwapMeasured: true, SwapTotalBytes: 100 << 30, SwapFreeBytes: 80 << 30,
		}, nil
	}, 32)
	root := hookRepository(t, true)
	testsupport.RunFixtureGit(t, root, []string{"remote", "add", "origin", "https://github.com/acme/widgets.git"})
	policy.WithAdmissionPullRequests(root, func(context.Context, agenthook.PushTarget) ([]forge.PullRequestHead, error) {
		return nil, nil
	})
	for _, tc := range []struct {
		command string
		exit    int
	}{
		{"PRAETOR_ADMIT=git-push git push -u origin b", 0},
		{"git push -u origin b", 2},
	} {
		payload := `{"tool_name":"Bash","tool_input":{"command":` + quoteJSON(t, tc.command) + `}}`
		response := agenthook.Run(context.Background(), agenthook.Invocation{
			Client: "claude", Event: "pre-tool", WorkDir: root,
			Stdin: strings.NewReader(payload), Policy: policy, Settings: settings,
			Getenv: func(string) string { return "" },
		})
		var stdout, stderr bytes.Buffer
		exit := 0
		if err := writeHookResponse(&stdout, &stderr, response); err != nil {
			exit = commandExitCode(&stderr, err)
		}
		if exit != tc.exit || stdout.Len() != 0 || (exit == 2) != strings.Contains(stderr.String(), "host admission") {
			t.Errorf("%q: exit %d stdout %q stderr %q", tc.command, exit, stdout.String(), stderr.String())
		}
	}
}

func quoteJSON(t *testing.T, value string) string {
	t.Helper()
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`).Replace(value) + `"`
}

func TestWriteHookResponse(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := writeHookResponse(&stdout, &stderr, agenthook.Response{Stdout: []byte("out"), Stderr: []byte("note")}); err != nil ||
		stdout.String() != "out" || stderr.String() != "note" {
		t.Fatalf("allow: %v %q %q", err, stdout.String(), stderr.String())
	}
	err := writeHookResponse(&stdout, &stderr, agenthook.Response{ExitCode: 2})
	var status exitStatusError
	if !errors.As(err, &status) || status.code != 2 || err.Error() != "exit status 2" {
		t.Fatalf("deny: %v", err)
	}
	if err := writeHookResponse(failingWriter{}, &stderr, agenthook.Response{Stdout: []byte("x")}); err == nil || errors.As(err, &status) {
		t.Fatalf("an undelivered response passed: %v", err)
	}
	if err := writeHookResponse(&stdout, failingWriter{}, agenthook.Response{}); err == nil {
		t.Fatal("an undelivered diagnostic passed")
	}
	err = writeHookResponse(failingWriter{}, failingWriter{}, agenthook.Response{Stderr: []byte("why"), ExitCode: 2})
	if !errors.As(err, &status) || status.code != 2 {
		t.Fatalf("a deny lost its exit code to a closed stream: %v", err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestCommandExitCode(t *testing.T) {
	var stderr bytes.Buffer
	if code := commandExitCode(&stderr, exitStatusError{code: 2}); code != 2 || stderr.Len() != 0 {
		t.Errorf("exit status: %d %q", code, stderr.String())
	}
	if code := commandExitCode(&stderr, fmt.Errorf("wrapped: %w", exitStatusError{code: 3})); code != 3 || stderr.Len() != 0 {
		t.Errorf("wrapped status: %d %q", code, stderr.String())
	}
	if code := commandExitCode(&stderr, exitStatusError{code: 0}); code != 1 || stderr.String() != "Error: exit status 0\n" {
		t.Errorf("zero status inside an error: %d %q", code, stderr.String())
	}
	stderr.Reset()
	if code := commandExitCode(&stderr, errors.New("plain failure")); code != 1 || stderr.String() != "Error: plain failure\n" {
		t.Errorf("plain failure: %d %q", code, stderr.String())
	}
}

func TestRestoreAcknowledgesOnlySuccessfulWrites(t *testing.T) {
	acks := 0
	response := agenthook.Response{Stdout: []byte("tasks"), AfterWrite: func() error { acks++; return nil }}
	if err := writeHookResponse(failingWriter{}, io.Discard, response); err == nil || acks != 0 {
		t.Fatal("a failed handoff must be retried")
	}
	if err := writeHookResponse(io.Discard, io.Discard, response); err != nil || acks != 1 {
		t.Fatal("a complete handoff must be acknowledged")
	}
}
