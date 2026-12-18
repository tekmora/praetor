package agenthook

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const proseQuestion = "Done.\n\nShould I push?"

// overlayEnv returns a Getenv that answers vars first and base for every other key.
func overlayEnv(base func(string) string, vars map[string]string) func(string) string {
	return func(key string) string {
		if value, ok := vars[key]; ok {
			return value
		}
		return base(key)
	}
}

// runStopQuestion runs the stop event for client at root with a final message and returns the
// response; the interpreter stub and a clean checkpoint keep the question check the only verdict.
func runStopQuestion(t *testing.T, client, root string, getenv func(string) string, message string, active bool) Response {
	t.Helper()
	in := stopInvocation(client, root, getenv, finalMessagePayload(t, client, message, active))
	in.Policy = policy(t)
	return Run(context.Background(), in)
}

// stopQuestionHost is a synced governed repository, the checkpoint stub environment, and a second
// directory standing for the controller checkout when the session sits elsewhere.
func stopQuestionHost(t *testing.T) (root, other string, base func(string) string) {
	t.Helper()
	root = syncedRepository(t)
	_, base = buildStub(t, "python3")
	stubStdout(t, cleanReport)
	return root, t.TempDir(), base
}

// TestControllerCheckout_Negative_StopOutsideNamesChannelNotTool verifies that a closing prose
// question in a checkout other than the controller's names the ask channel (the hint, else
// ASK or DECISION lines) and never the question tool the pre-tool row refuses.
func TestControllerCheckout_Negative_StopOutsideNamesChannelNotTool(t *testing.T) {
	root, other, base := stopQuestionHost(t)
	for _, client := range questionToolClients {
		tool := questionTools[client]
		generic := overlayEnv(base, map[string]string{ControllerCheckoutEnv: other})
		got := runStopQuestion(t, client, root, generic, proseQuestion, false)
		stderr := string(got.Stderr)
		if got.ExitCode != 2 || !strings.HasPrefix(stderr, "[BLOCKED BY HISS] checkout differs from "+ControllerCheckoutEnv) ||
			!strings.Contains(stderr, "send questions as ASK or DECISION lines to controller") || strings.Contains(stderr, tool) {
			t.Errorf("%s outside, no hint: %s", client, got)
		}
		assertCavemanRuntime(t, client, stderr)
		hinted := overlayEnv(base, map[string]string{ControllerCheckoutEnv: other, SessionAskHintEnv: "ask-bus --queue main"})
		got = runStopQuestion(t, client, root, hinted, proseQuestion, false)
		if got.ExitCode != 2 || !strings.Contains(string(got.Stderr), "send questions through ask-bus --queue main") || strings.Contains(string(got.Stderr), tool) {
			t.Errorf("%s outside, hint: %s", client, got)
		}
		relative := overlayEnv(base, map[string]string{ControllerCheckoutEnv: "praetor"})
		got = runStopQuestion(t, client, root, relative, proseQuestion, false)
		if got.ExitCode != 2 || strings.Contains(string(got.Stderr), tool) {
			t.Errorf("%s relative declaration: %s", client, got)
		}
	}
}

// TestControllerCheckout_Positive_StopAtControllerRootOrUnsetKeepsSteering verifies that the
// controller root and an unset variable keep the steering toward the structured question tool.
func TestControllerCheckout_Positive_StopAtControllerRootOrUnsetKeepsSteering(t *testing.T) {
	root, _, base := stopQuestionHost(t)
	for _, client := range questionToolClients {
		tool := questionTools[client]
		for name, getenv := range map[string]func(string) string{
			"controller root": overlayEnv(base, map[string]string{ControllerCheckoutEnv: root}),
			"unset":           base,
		} {
			got := runStopQuestion(t, client, root, getenv, proseQuestion, false)
			stderr := string(got.Stderr)
			if got.ExitCode != 2 || !strings.Contains(stderr, tool) || strings.Contains(stderr, "checkout differs") || strings.Contains(stderr, "ASK or DECISION") {
				t.Errorf("%s %s: got %s, want the unchanged question-tool steering", client, name, got)
			}
		}
	}
}

// TestControllerCheckout_Boundary_StopOutsideStaysBlockOnce verifies that outside the
// controller checkout a clean final message passes, a repeated stop is a stated skip, and a
// worker keeps its own text.
func TestControllerCheckout_Boundary_StopOutsideStaysBlockOnce(t *testing.T) {
	root, other, base := stopQuestionHost(t)
	outside := overlayEnv(base, map[string]string{ControllerCheckoutEnv: other})
	worker := overlayEnv(base, map[string]string{ControllerCheckoutEnv: other, SessionRoleEnv: "worker"})
	for _, client := range questionToolClients {
		if got := runStopQuestion(t, client, root, outside, "Done.", false); got.ExitCode != 0 {
			t.Errorf("%s clean stop outside: %s", client, got)
		}
		if got := runStopQuestion(t, client, root, outside, proseQuestion, true); got.ExitCode != 0 || !strings.Contains(string(got.Stderr), "stop_hook_active") {
			t.Errorf("%s repeated stop outside: %s", client, got)
		}
		got := runStopQuestion(t, client, root, worker, proseQuestion, false)
		if got.ExitCode != 2 || !strings.Contains(string(got.Stderr), "worker session (PRAETOR_SESSION_ROLE=worker)") {
			t.Errorf("%s worker outside: %s", client, got)
		}
	}
}

// TestControllerCheckout_Boundary_StopEnvironmentReadOncePerInvocation pins single-read access
// to the controller variable, the role and the ask hint at stop, outside the controller
// checkout for a plain session and for a worker.
func TestControllerCheckout_Boundary_StopEnvironmentReadOncePerInvocation(t *testing.T) {
	root, other, base := stopQuestionHost(t)
	for _, role := range [...]string{"", "worker"} {
		withVars := overlayEnv(base, map[string]string{ControllerCheckoutEnv: other, SessionRoleEnv: role, SessionAskHintEnv: "ask-bus"})
		for _, client := range questionToolClients {
			counts := map[string]int{}
			getenv := func(key string) string {
				counts[key]++
				return withVars(key)
			}
			_ = runStopQuestion(t, client, root, getenv, proseQuestion, false)
			if counts[ControllerCheckoutEnv] != 1 || counts[SessionRoleEnv] != 1 || counts[SessionAskHintEnv] != 1 {
				t.Errorf("%s role=%q stop env reads: %v", client, role, counts)
			}
		}
	}
}

// TestControllerCheckout_Boundary_StopInUngovernedRepositoryIsNotJudged pins what the guides
// state about the stop event: a non-worker session in a repository without .standards.yaml
// outside the controller checkout gets no stop-time channel message (the stop row skips an
// ungoverned workspace), while the question-tool refusal still applies there.
func TestControllerCheckout_Boundary_StopInUngovernedRepositoryIsNotJudged(t *testing.T) {
	root := repository(t, false)
	other := t.TempDir()
	_, base := buildStub(t, "python3")
	stubStdout(t, cleanReport)
	outside := overlayEnv(base, map[string]string{ControllerCheckoutEnv: other})
	for _, client := range questionToolClients {
		got := runStopQuestion(t, client, root, outside, proseQuestion, false)
		if stderr := string(got.Stderr); got.ExitCode != 0 || strings.Contains(stderr, "checkout differs") || strings.Contains(stderr, "ASK or DECISION") {
			t.Errorf("%s ungoverned stop: got %s, want a stop with no channel message", client, got)
		}
		refused := runPreToolTool(t, client, root, questionTools[client], controllerEnv(other, nil))
		assertQuestionRefused(t, client, "as ASK or DECISION lines to controller", refused)
	}
}

// TestControllerCheckout_Boundary_GuidesLimitStopGuaranteeToGovernedRepositories keeps both
// guides' stop-event paragraph in line with the test above: the one paragraph of each guide
// that names confineSessionRole says the stop-time channel message applies in governed
// repositories only and that an ungoverned repository gets none. The qualifier is each
// guide's own phrase, one no "ungoverned repository" sentence contains: a needle that is a
// substring of "ungoverned repository" holds with the qualifier removed.
func TestControllerCheckout_Boundary_GuidesLimitStopGuaranteeToGovernedRepositories(t *testing.T) {
	for guide, qualifier := range map[string]string{
		"controller-checkout.md": "in governed repositories only",
		"agent-hooks.md":         "in a governed repository,",
	} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "guides", guide))
		if err != nil {
			t.Fatal(err)
		}
		var named []string
		for _, paragraph := range strings.Split(string(raw), "\n\n") {
			if strings.Contains(paragraph, "`confineSessionRole`") {
				named = append(named, strings.Join(strings.Fields(paragraph), " "))
			}
		}
		if len(named) != 1 {
			t.Fatalf("%s: %d paragraphs name confineSessionRole, want the one stop-event paragraph", guide, len(named))
		}
		for _, want := range [...]string{qualifier, "ungoverned repository", "no stop-time channel message"} {
			if !strings.Contains(named[0], want) {
				t.Errorf("%s: the stop-event paragraph does not say %q: %s", guide, want, named[0])
			}
		}
	}
}
