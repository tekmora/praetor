package agenthook

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/caveman"
)

var questionToolClients = []string{"claude", "codex", "gemini"}

// roleEnv returns an Invocation.Getenv closure backed by vars.
func roleEnv(vars map[string]string) func(string) string {
	return func(key string) string {
		return vars[key]
	}
}

// runPreToolTool invokes pre-tool for client with a non-command tool_name payload.
func runPreToolTool(t *testing.T, client, root, tool string, getenv func(string) string) Response {
	t.Helper()
	payload := commandPayload(t, map[string]any{"tool_name": tool, "tool_input": map[string]any{}})
	return Run(context.Background(), Invocation{
		Client: client, Event: "pre-tool", Stdin: bytes.NewReader(payload),
		Getenv: getenv, WorkDir: root, Policy: policy(t),
	})
}

// assertCavemanRuntime verifies that a single-line hook refusal passes caveman runtime checks.
func assertCavemanRuntime(t *testing.T, label, stderr string) {
	t.Helper()
	text := strings.TrimSuffix(stderr, "\n")
	if report := caveman.CheckRuntime(text, caveman.Options{Kind: caveman.KindMessage}); !report.Passed() {
		t.Errorf("%s failed caveman runtime check: %v (text=%q)", label, report.Findings, text)
	}
}

// assertWorkerPreToolGolden checks the exact pre-tool response streams and exit code for a worker question call.
func assertWorkerPreToolGolden(t *testing.T, client, root, hint, wantChannel string) {
	t.Helper()
	tool := questionTools[client]
	env := roleEnv(map[string]string{SessionRoleEnv: "worker", SessionAskHintEnv: hint})
	got := runPreToolTool(t, client, root, tool, env)
	wantStderr := "[BLOCKED BY HISS] worker session (PRAETOR_SESSION_ROLE=worker): structured question tool " +
		tool + " refused; send questions " + wantChannel + "\n"
	if got.ExitCode != denyExit(client) || len(got.Stdout) != 0 || string(got.Stderr) != wantStderr {
		t.Errorf("%s hint=%q: got %s, want exit %d stderr %q", client, hint, got, denyExit(client), wantStderr)
	}
	assertCavemanRuntime(t, client, string(got.Stderr))
}

// TestRunWorkerQuestionGoldensPerClient pins pre-tool refusal goldens per questionTools client with and without a hint.
func TestRunWorkerQuestionGoldensPerClient(t *testing.T) {
	root := repository(t, true)
	for _, client := range questionToolClients {
		assertWorkerPreToolGolden(t, client, root, "", "through controller's ask channel")
		assertWorkerPreToolGolden(t, client, root, "ask-channel --queue fleet", "through ask-channel --queue fleet")
	}
}

// TestWorkerQuestion_Positive_AllowedRolesAndOtherTools verifies non-worker roles and non-matching tools stay allowed.
func TestWorkerQuestion_Positive_AllowedRolesAndOtherTools(t *testing.T) {
	root := repository(t, true)
	for _, client := range questionToolClients {
		tool := questionTools[client]
		for _, role := range []string{"", "controller", "reviewer", "WORKER"} {
			got := runPreToolTool(t, client, root, tool, roleEnv(map[string]string{SessionRoleEnv: role}))
			if got.ExitCode != 0 || len(got.Stdout) != 0 || len(got.Stderr) != 0 {
				t.Errorf("%s role=%q: got %s, want allow", client, role, got)
			}
		}
		workerEnv := roleEnv(map[string]string{SessionRoleEnv: "worker"})
		for _, otherTool := range []string{"Read", "read_file", tool + "_extra", strings.ToUpper(tool)} {
			if got := runPreToolTool(t, client, root, otherTool, workerEnv); got.ExitCode != 0 {
				t.Errorf("%s worker tool=%q: got %s, want allow", client, otherTool, got)
			}
		}
	}
}

// TestWorkerQuestion_Negative_CommandPolicyStillRunsForWorker verifies worker sessions keep pre-tool command policy enforcement.
func TestWorkerQuestion_Negative_CommandPolicyStillRunsForWorker(t *testing.T) {
	root := repository(t, true)
	workerEnv := roleEnv(map[string]string{SessionRoleEnv: "worker"})
	allowPayload := []byte(`{"tool_input":{"command":"git status"}}`)
	denyPayload := []byte(`{"tool_input":{"command":"git commit --no-verify"}}`)
	for _, client := range questionToolClients {
		allow := Run(context.Background(), Invocation{
			Client: client, Event: "pre-tool", Stdin: bytes.NewReader(allowPayload),
			Getenv: workerEnv, WorkDir: root, Policy: policy(t),
		})
		deny := Run(context.Background(), Invocation{
			Client: client, Event: "pre-tool", Stdin: bytes.NewReader(denyPayload),
			Getenv: workerEnv, WorkDir: root, Policy: policy(t),
		})
		if allow.ExitCode != 0 || deny.ExitCode != denyExit(client) {
			t.Errorf("%s worker command policy: allow=%s deny=%s", client, allow, deny)
		}
	}
}

// TestWorkerQuestion_Boundary_HintBoundsAndCleaning checks 200-character truncation, control-character stripping and blank fallbacks per client.
func TestWorkerQuestion_Boundary_HintBoundsAndCleaning(t *testing.T) {
	root := repository(t, true)
	exact200 := strings.Repeat("a", 200)
	over200 := strings.Repeat("b", 200) + strings.Repeat("z", 50)
	utf8Over200 := strings.Repeat("é", 205)
	wantUTF8 := strings.Repeat("é", 200)
	for _, client := range questionToolClients {
		assertWorkerPreToolGolden(t, client, root, exact200, "through "+exact200)
		assertWorkerPreToolGolden(t, client, root, over200, "through "+strings.Repeat("b", 200))
		assertWorkerPreToolGolden(t, client, root, utf8Over200, "through "+wantUTF8)
		assertWorkerPreToolGolden(t, client, root, "ask\x00-\x1bchannel\n\r\t\x7f1", "through ask-channel1")
		assertWorkerPreToolGolden(t, client, root, "\x00\n\r\t", "through controller's ask channel")
		assertWorkerPreToolGolden(t, client, root, "   ", "through controller's ask channel")
	}
}

// withRoleEnv overlays SessionRoleEnv and SessionAskHintEnv onto base.
func withRoleEnv(base func(string) string, role, hint string) func(string) string {
	return func(key string) string {
		switch key {
		case SessionRoleEnv:
			return role
		case SessionAskHintEnv:
			return hint
		default:
			return base(key)
		}
	}
}

// TestWorkerQuestion_Boundary_EnvironmentReadOncePerInvocation pins single-read access to SessionRoleEnv and SessionAskHintEnv.
func TestWorkerQuestion_Boundary_EnvironmentReadOncePerInvocation(t *testing.T) {
	root := syncedRepository(t)
	_, baseGetenv := buildStub(t, "python3")
	stubStdout(t, cleanReport)
	base := withRoleEnv(baseGetenv, "worker", "ask-bus")
	for _, client := range questionToolClients {
		counts := map[string]int{}
		getenv := func(key string) string {
			counts[key]++
			return base(key)
		}
		_ = runPreToolTool(t, client, root, questionTools[client], getenv)
		if counts[SessionRoleEnv] != 1 || counts[SessionAskHintEnv] != 1 {
			t.Errorf("%s pre-tool env reads: %v", client, counts)
		}
		clear(counts)
		in := stopInvocation(client, root, getenv, finalMessagePayload(t, client, "Proceed?", false))
		in.Policy = policy(t)
		_ = Run(context.Background(), in)
		if counts[SessionRoleEnv] != 1 || counts[SessionAskHintEnv] != 1 {
			t.Errorf("%s stop env reads: %v", client, counts)
		}
	}
}

// assertWorkerStopQuestion checks one worker stop-question invocation against its expected channel text.
func assertWorkerStopQuestion(t *testing.T, client, root string, baseGetenv func(string) string, hint, wantChannel string) {
	t.Helper()
	tool := questionTools[client]
	in := stopInvocation(client, root, withRoleEnv(baseGetenv, "worker", hint), finalMessagePayload(t, client, "Done.\n\nShould I push?", false))
	in.Policy = policy(t)
	got := Run(context.Background(), in)
	stderr := string(got.Stderr)
	if got.ExitCode != 2 || !strings.HasPrefix(stderr, "[BLOCKED BY HISS] ") ||
		!strings.Contains(stderr, wantChannel) || strings.Contains(stderr, tool) {
		t.Errorf("%s worker stop hint=%q: %s", client, hint, got)
	}
	assertCavemanRuntime(t, client, stderr)
}

// TestRunStopWorkerQuestionSteersToAskChannelPerClient verifies stop denies worker prose questions with the ask channel instead of the question tool.
func TestRunStopWorkerQuestionSteersToAskChannelPerClient(t *testing.T) {
	root := syncedRepository(t)
	_, baseGetenv := buildStub(t, "python3")
	stubStdout(t, cleanReport)
	controllerEnv := withRoleEnv(baseGetenv, "controller", "")
	workerEnv := withRoleEnv(baseGetenv, "worker", "")
	for _, client := range questionToolClients {
		assertWorkerStopQuestion(t, client, root, baseGetenv, "", "through controller's ask channel")
		assertWorkerStopQuestion(t, client, root, baseGetenv, "ask-bus\n--queue main", "through ask-bus--queue main")
		ctrl := stopInvocation(client, root, controllerEnv, finalMessagePayload(t, client, "Done.\n\nShould I push?", false))
		ctrl.Policy = policy(t)
		if got := Run(context.Background(), ctrl); got.ExitCode != 2 || !strings.Contains(string(got.Stderr), questionTools[client]) {
			t.Errorf("%s controller stop must still name %s: %s", client, questionTools[client], got)
		}
		clean := stopInvocation(client, root, workerEnv, finalMessagePayload(t, client, "Done.", false))
		clean.Policy = policy(t)
		if got := Run(context.Background(), clean); got.ExitCode != 0 {
			t.Errorf("%s worker clean stop: %s", client, got)
		}
		repeated := stopInvocation(client, root, workerEnv, finalMessagePayload(t, client, "Done.\n\nShould I push?", true))
		repeated.Policy = policy(t)
		if got := Run(context.Background(), repeated); got.ExitCode != 0 || !strings.Contains(string(got.Stderr), "stop_hook_active") {
			t.Errorf("%s worker repeated stop: %s", client, got)
		}
	}
}
