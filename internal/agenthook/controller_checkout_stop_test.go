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
		paragraph := stopEventParagraph(t, guide)
		for _, want := range [...]string{qualifier, "ungoverned repository", "no stop-time channel message"} {
			if !strings.Contains(paragraph, want) {
				t.Errorf("%s: the stop-event paragraph does not say %q: %s", guide, want, paragraph)
			}
		}
	}
}

// stopEventParagraph returns the one paragraph of a guide that names confineSessionRole, with
// its whitespace collapsed, and fails when there is not exactly one.
func stopEventParagraph(t *testing.T, guide string) string {
	t.Helper()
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
	return named[0]
}

// stopClientsWithoutMessage names the display name both guides use for each
// client that has a stop row but no final message to judge. A new such client fails the test
// below until it is named here and in the guides.
var stopClientsWithoutMessage = map[string]string{"agy": "Antigravity"}

// TestControllerCheckout_Boundary_GuidesNameStopClientsWithoutAFinalMessage keeps both guides from
// promising the stop-time channel message to every client: each client whose stop row exists but
// whose payload carries no final message is named in the stop-event paragraph of each guide with
// the engine's own skip reason.
func TestControllerCheckout_Boundary_GuidesNameStopClientsWithoutAFinalMessage(t *testing.T) {
	for _, guide := range [...]string{"controller-checkout.md", "agent-hooks.md"} {
		paragraph := stopEventParagraph(t, guide)
		for _, row := range stopRowsWithoutMessage() {
			assertParagraphNamesStopSkip(t, guide, paragraph, row)
		}
	}
}

// stopRowsWithoutMessage returns the registered stop rows of the clients that have no
// structured question tool, so no final message to judge.
func stopRowsWithoutMessage() []Registration {
	var rows []Registration
	for _, row := range registrationTable {
		if _, judged := questionTools[row.Client]; row.Event == EventStop && !judged {
			rows = append(rows, row)
		}
	}
	return rows
}

// assertParagraphNamesStopSkip fails unless paragraph of guide names the client of row by its
// display name and quotes the skip reason the engine returns for that row.
func assertParagraphNamesStopSkip(t *testing.T, guide, paragraph string, row Registration) {
	t.Helper()
	name, ok := stopClientsWithoutMessage[row.Client]
	if !ok {
		t.Fatalf("%s has a stop row and no final message: name it in stopClientsWithoutMessage and the guides", row.Client)
	}
	reason := evaluateStopQuestionForRole(row, Canonical{Return: proseQuestion}, sessionRole{outside: true}).Reason
	if reason == "" {
		t.Fatalf("%s: the stop row of %s states no skip reason", guide, row.Client)
	}
	for _, want := range [...]string{name, "`" + reason + "`"} {
		if !strings.Contains(paragraph, want) {
			t.Errorf("%s: the stop-event paragraph does not say %q (reason %q): %s", guide, want, reason, paragraph)
		}
	}
}

// TestControllerCheckout_Boundary_AgyStopOutsideIsAStatedSkip verifies the engine side of that
// guide sentence: in a governed checkout other than the controller's, an agy stop is a stated
// skip and exits zero, even when the payload carries a field shaped like a final message.
func TestControllerCheckout_Boundary_AgyStopOutsideIsAStatedSkip(t *testing.T) {
	root, other, base := stopQuestionHost(t)
	outside := overlayEnv(base, map[string]string{ControllerCheckoutEnv: other})
	payload := commandPayload(t, map[string]any{"executionNum": 1, "terminationReason": "model_stop", "last_assistant_message": proseQuestion})
	in := stopInvocation("agy", root, outside, payload)
	in.Policy = policy(t)
	got := Run(context.Background(), in)
	stderr := string(got.Stderr)
	if got.ExitCode != 0 || !strings.Contains(stderr, "agy stop payload carries no final message") || strings.Contains(stderr, "checkout differs") {
		t.Errorf("agy stop outside the controller checkout: %s, want a stated skip", got)
	}
}
