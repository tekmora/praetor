package agenthook

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/forge"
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

// guideFiles are the two guides whose stop-event text the tests below judge.
var guideFiles = [...]string{"controller-checkout.md", "agent-hooks.md"}

// guideDir is where the committed guides live, relative to this package.
var guideDir = filepath.Join("..", "..", "docs", "guides")

// guideText returns the text of a guide as read from raw bytes with CRLF line ends folded to LF,
// so every guide reader of this file judges the same paragraphs on every host. The committed
// blobs are LF and .gitattributes pins docs/guides/*.md to eol=lf, so a checkout that honours
// the rule writes LF (the second barrier); this fold is the first, for a copy that never passed
// through the rule: a checkout that ignores .gitattributes, an archive, an editor that saves CRLF.
func guideText(raw []byte) string {
	return strings.ReplaceAll(string(raw), "\r\n", "\n")
}

// readGuideAt returns <dir>/<guide> through guideText, the one guide reader of this file: the tests
// read the committed guides with dir = guideDir, the CRLF test reads its planted copies the same way.
func readGuideAt(t *testing.T, dir, guide string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, guide))
	if err != nil {
		t.Fatal(err)
	}
	return guideText(raw)
}

// paragraphBreak ends a paragraph of folded guide text: a newline, any spaces or tabs, a newline.
// A blank line that holds spaces is still a blank line in Markdown.
var paragraphBreak = regexp.MustCompile(`\n[ \t]*\n`)

// namingParagraphs returns the blank-line separated paragraphs of folded text (paragraphBreak)
// that contain marker once their whitespace is collapsed, each with its whitespace collapsed.
func namingParagraphs(text, marker string) []string {
	var named []string
	for _, paragraph := range paragraphBreak.Split(text, -1) {
		if flat := strings.Join(strings.Fields(paragraph), " "); strings.Contains(flat, marker) {
			named = append(named, flat)
		}
	}
	return named
}

// stopEventParagraphIn returns the one paragraph of a guide's text that names confineSessionRole,
// with its whitespace collapsed, and fails when there is not exactly one.
func stopEventParagraphIn(t *testing.T, guide, text string) string {
	t.Helper()
	named := namingParagraphs(text, "`confineSessionRole`")
	if len(named) != 1 {
		t.Fatalf("%s: %d paragraphs name confineSessionRole, want the one stop-event paragraph", guide, len(named))
	}
	return named[0]
}

// stopEventParagraph returns the stop-event paragraph of a guide as committed.
func stopEventParagraph(t *testing.T, guide string) string {
	t.Helper()
	return stopEventParagraphIn(t, guide, readGuideAt(t, guideDir, guide))
}

// stopClientsWithoutMessage names the display name both guides use for each
// client that has a stop row but no final message to judge. A new such client fails the test
// below until it is named here and in the guides.
var stopClientsWithoutMessage = map[string]string{"agy": "Antigravity"}

// questionClientNames names the display name both guides use for each client of questionTools,
// the clients whose stop payload carries a final message. Adding a client to questionTools
// fails the guide test below until it is named here and in the guides; so does removing one.
var questionClientNames = map[string]string{"claude": "Claude Code", "codex": "Codex", "gemini": "Gemini CLI"}

// reviewThreadPhrase is what both guides call the review state a stop row still denies on when
// its prose-question check is a skip. stopRowFactsFor checks the engine's own deny reason holds it.
const reviewThreadPhrase = "unresolved review thread"

// adoptionLimit is the sentence both guides carry about where the stop row is registered: the
// adopt step registers pre-tool rows only, so a repository that adopted Praetor has no stop row
// (TestPreToolHooks_Boundary_AdoptionRegistersNoStopRow, internal/adopt).
const adoptionLimit = "adoption registers pre-tool rows only"

// stopRowFacts are what both guides say of a stop row whose client has no final message, each
// read from the engine: the display name, the stated skip of the prose-question check, and the
// stated skip of the whole row in an ungoverned repository.
type stopRowFacts struct{ name, questionSkip, ungovernedSkip string }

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

// stopRowFactsFor reads the facts of row from the engine and fails when the engine states none
// or its review-thread deny no longer holds the phrase the guides use.
func stopRowFactsFor(t *testing.T, row Registration) stopRowFacts {
	t.Helper()
	name, ok := stopClientsWithoutMessage[row.Client]
	if !ok {
		t.Fatalf("%s has a stop row and no final message: name it in stopClientsWithoutMessage and the guides", row.Client)
	}
	facts := stopRowFacts{name: name}
	facts.questionSkip = evaluateStopQuestionForRole(row, Canonical{Return: proseQuestion}, sessionRole{outside: true}).Reason
	_, ungoverned, ok := resolveGovernedRoot(t.Context(), row, Canonical{Event: row.Event}, Invocation{Getenv: noEnvironment, WorkDir: repository(t, false)})
	facts.ungovernedSkip = ungoverned.Reason
	if facts.questionSkip == "" || ok || ungoverned.Outcome != Skip || facts.ungovernedSkip == "" {
		t.Fatalf("%s: the stop row states no skip: question %q, ungoverned %+v (continue %v)", row.Client, facts.questionSkip, ungoverned, ok)
	}
	if reason := reviewDenyReason(); !strings.Contains(reason, reviewThreadPhrase) {
		t.Fatalf("the review-thread deny %q no longer holds %q: change the phrase in the guides and reviewThreadPhrase", reason, reviewThreadPhrase)
	}
	return facts
}

// reviewDenyReason is the engine's own deny text for one unresolved review thread.
func reviewDenyReason() string {
	snapshot := forge.ReviewSnapshot{Number: 7, State: "OPEN", Threads: []forge.ReviewThread{
		{ID: "standing", Path: "main.go", Line: 9, Author: "review-bot", CreatedAt: time.Now()},
	}}
	return stopReviewVerdict("example/widget", snapshot, time.Now()).Reason
}

// stopSkipProblems lists what the stop-event paragraph of a guide gets wrong about a client with
// no final message: the facts it must state, in the engine's own words, and the claim that the
// skip holds in every checkout, which an ungoverned checkout (the whole row skips) contradicts.
func stopSkipProblems(paragraph string, facts stopRowFacts) []string {
	var problems []string
	for _, want := range [...]string{facts.name, "`" + facts.questionSkip + "`", "`" + facts.ungovernedSkip + "`", reviewThreadPhrase, adoptionLimit} {
		if !strings.Contains(paragraph, want) {
			problems = append(problems, "does not say "+strconv.Quote(want))
		}
	}
	if strings.Contains(paragraph, "in every checkout") {
		problems = append(problems, `says the skip holds "in every checkout"; an ungoverned checkout skips the whole row`)
	}
	return problems
}

// stopQuestionClientProblems lists what the stop-event paragraph of a guide gets wrong about the
// clients the prose-question check reaches, judged against tools (questionTools) and the
// display name of each: a client of tools that has no display name or is not named, and a
// display name of a client that tools no longer holds.
func stopQuestionClientProblems(paragraph string, tools, names map[string]string) []string {
	var problems []string
	for client := range tools {
		name, ok := names[client]
		switch {
		case !ok:
			problems = append(problems, client+" has a question tool and no display name in questionClientNames")
		case !strings.Contains(paragraph, name):
			problems = append(problems, "does not name "+strconv.Quote(name)+" ("+client+")")
		}
	}
	for client := range names {
		if _, ok := tools[client]; !ok {
			problems = append(problems, client+" has a display name in questionClientNames and no question tool")
		}
	}
	sort.Strings(problems)
	return problems
}

// TestControllerCheckout_Boundary_GuidesNameTheStopQuestionClients keeps both guides from
// listing the clients the stop-time channel message reaches by hand: each client of
// questionTools is named in the stop-event paragraph of each guide, and the display names
// cover exactly the clients of questionTools.
func TestControllerCheckout_Boundary_GuidesNameTheStopQuestionClients(t *testing.T) {
	for _, guide := range guideFiles {
		for _, problem := range stopQuestionClientProblems(stopEventParagraph(t, guide), questionTools, questionClientNames) {
			t.Errorf("%s: the stop-event paragraph %s", guide, problem)
		}
	}
}

// fourthClientProblems plants a fourth client in the question-tool table, and a stale display
// name, against one stop-event paragraph that passes without them, and returns what the guide
// check says about each case: the client with no display name, the client with a display name the
// paragraph lacks, and the display name of a client with no question tool.
func fourthClientProblems(paragraph string) (noName, notNamed, stale []string) {
	planted := map[string]string{"opencode": "ask_user_question"}
	for client, tool := range questionTools {
		planted[client] = tool
	}
	withName := map[string]string{"opencode": "OpenCode"}
	for client, name := range questionClientNames {
		withName[client] = name
	}
	return stopQuestionClientProblems(paragraph, planted, questionClientNames),
		stopQuestionClientProblems(paragraph, planted, withName),
		stopQuestionClientProblems(paragraph, questionTools, withName)
}

// plantedClientProblems runs the three planted cases of fourthClientProblems against one
// stop-event paragraph and lists each case that does not give its one problem naming the plant:
// the client with no display name ("opencode"), the display name the paragraph lacks
// ("OpenCode") and the display name of a client with no question tool.
func plantedClientProblems(paragraph string) []string {
	noName, notNamed, stale := fourthClientProblems(paragraph)
	var problems []string
	if len(noName) != 1 || !strings.Contains(noName[0], "opencode") {
		problems = append(problems, fmt.Sprintf("a fourth question-tool client gave %q, want one problem naming it", noName))
	}
	if len(notNamed) != 1 || !strings.Contains(notNamed[0], `"OpenCode"`) {
		problems = append(problems, fmt.Sprintf("a fourth client with a display name the guide lacks gave %q, want one problem naming it", notNamed))
	}
	if len(stale) != 1 || !strings.Contains(stale[0], "no question tool") {
		problems = append(problems, fmt.Sprintf("a stale display name gave %q, want one problem naming it", stale))
	}
	return problems
}

// TestControllerCheckout_Negative_StopClientCheckCatchesAFourthClient plants a fourth client in
// the question-tool table, and a stale display name: the guide check names each, against the
// real stop-event paragraphs that pass without them.
func TestControllerCheckout_Negative_StopClientCheckCatchesAFourthClient(t *testing.T) {
	for _, guide := range guideFiles {
		for _, problem := range plantedClientProblems(stopEventParagraph(t, guide)) {
			t.Errorf("%s: %s", guide, problem)
		}
	}
}

// crlfCopies writes every guide of guideFiles into a new directory as a Windows checkout under
// core.autocrlf writes it, every line end CRLF, and returns the directory. The copy is built from
// the committed bytes and checked to hold no bare LF, so a reader that leaves it unfolded is
// judging CRLF text.
func crlfCopies(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, guide := range guideFiles {
		raw, err := os.ReadFile(filepath.Join(guideDir, guide))
		if err != nil {
			t.Fatal(err)
		}
		crlf := strings.ReplaceAll(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n", "\r\n")
		if !strings.Contains(crlf, "\r\n") || strings.Contains(strings.ReplaceAll(crlf, "\r\n", ""), "\n") {
			t.Fatalf("%s: the planted copy is not CRLF throughout", guide)
		}
		if err := os.WriteFile(filepath.Join(dir, guide), []byte(crlf), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// guideCopyProblems lists what the guide checks of this file find wrong with the text of guide as
// the guide reader returned it: the stop-event paragraph against the question-tool clients, the
// three planted fourth-client cases, and the check each guide carries alone (the agy stop
// paragraph of agent-hooks.md, the known-gap bullet of controller-checkout.md).
func guideCopyProblems(t *testing.T, guide, text string) []string {
	t.Helper()
	paragraph := stopEventParagraphIn(t, guide, text)
	problems := stopQuestionClientProblems(paragraph, questionTools, questionClientNames)
	problems = append(problems, plantedClientProblems(paragraph)...)
	switch guide {
	case "agent-hooks.md":
		problems = append(problems, agyStopParagraphProblems(text)...)
	case "controller-checkout.md":
		problems = append(problems, knownGapProblems(text)...)
	}
	return problems
}

// TestControllerCheckout_Negative_GuideReadersJudgeACRLFCopyLikeTheLFGuide plants each guide as a
// Windows checkout writes it (CRLF, as docs/guides/*.md was before .gitattributes pinned it to
// eol=lf), reads the copies in a temporary directory through the real guide reader (readGuideAt),
// and runs the paragraph, bullet and stop-event readers on what it returns: the text must equal
// the LF guide, and every check of the LF tests (the real guide check, the fourth-client
// cases with their opencode, "OpenCode" and "no question tool" problems, the agy paragraph, the
// known-gap bullet) must find nothing wrong. A reader that skips the fold hands CRLF text to a
// split on blank lines, which finds none: the whole document reads as one paragraph.
func TestControllerCheckout_Negative_GuideReadersJudgeACRLFCopyLikeTheLFGuide(t *testing.T) {
	dir := crlfCopies(t)
	for _, guide := range guideFiles {
		text := readGuideAt(t, dir, guide)
		if text != readGuideAt(t, guideDir, guide) {
			t.Errorf("%s: the guide reader left a CRLF copy different from the LF guide", guide)
		}
		for _, problem := range guideCopyProblems(t, guide, text) {
			t.Errorf("%s: a CRLF copy: %s", guide, problem)
		}
	}
}

// TestControllerCheckout_Negative_ParagraphSplitHonoursABlankLineHoldingSpaces plants a blank
// line that holds spaces or a tab, in LF text and in text folded from CRLF: the stop-event
// paragraph is still the one paragraph that names confineSessionRole, not the three around it.
func TestControllerCheckout_Negative_ParagraphSplitHonoursABlankLineHoldingSpaces(t *testing.T) {
	const marker = "`confineSessionRole`"
	for name, raw := range map[string]string{
		"spaces":         "p1\n  \n" + marker + " in p2\n \np3",
		"tab":            "p1\n\t\n" + marker + " in p2\n\t \np3",
		"crlf spaces":    "p1\r\n  \r\n" + marker + " in p2\r\n \r\np3",
		"crlf plain":     "p1\r\n\r\n" + marker + " in p2\r\n\r\np3",
		"crlf trailing":  "p1\r\n\r\n" + marker + " in p2\r\n \t\r\np3\r\n",
		"mixed line end": "p1\r\n\n" + marker + " in p2\n\r\np3",
	} {
		found := namingParagraphs(guideText([]byte(raw)), marker)
		if len(found) != 1 || found[0] != marker+" in p2" {
			t.Errorf("%s: the paragraphs naming %s are %q, want only %q", name, marker, found, marker+" in p2")
		}
	}
}

// TestControllerCheckout_Boundary_GuidesNameStopClientsWithoutAFinalMessage keeps both guides from
// promising the stop-time channel message to every client: each client whose stop row exists but
// whose payload carries no final message is named in the stop-event paragraph of each guide with
// the engine's own skip reasons, the review state its row still denies on, and the adoption limit.
func TestControllerCheckout_Boundary_GuidesNameStopClientsWithoutAFinalMessage(t *testing.T) {
	for _, guide := range guideFiles {
		paragraph := stopEventParagraph(t, guide)
		for _, row := range stopRowsWithoutMessage() {
			for _, problem := range stopSkipProblems(paragraph, stopRowFactsFor(t, row)) {
				t.Errorf("%s: the stop-event paragraph for %s %s: %s", guide, row.Client, problem, paragraph)
			}
		}
	}
}

// TestControllerCheckout_Negative_StopSkipCheckCatchesTheOldAgyWording plants the wording this
// check replaced, an Antigravity skip quoted "in every checkout" with no word of the ungoverned
// skip, the review deny or the adoption limit: the check names each.
func TestControllerCheckout_Negative_StopSkipCheckCatchesTheOldAgyWording(t *testing.T) {
	rows := stopRowsWithoutMessage()
	if len(rows) == 0 {
		t.Fatal("no stop row without a final message to plant the old wording against")
	}
	facts := stopRowFactsFor(t, rows[0])
	old := "the " + facts.name + " stop payload carries no message text, so its stop row is a stated skip (`" +
		facts.questionSkip + "`) in every checkout, and a client without a stop row gets no stop-time check at all."
	problems := strings.Join(stopSkipProblems(old, facts), "\n")
	for _, want := range [...]string{strconv.Quote("`" + facts.ungovernedSkip + "`"), strconv.Quote(reviewThreadPhrase), strconv.Quote(adoptionLimit), "in every checkout"} {
		if !strings.Contains(problems, want) {
			t.Errorf("the old wording passed without a problem naming %s: %q", want, problems)
		}
	}
}

// markdownBullet returns the list item of raw that starts with prefix, its continuation lines
// (indented two spaces) joined, whitespace collapsed; "" when there is none.
func markdownBullet(raw, prefix string) string {
	var item []string
	for _, line := range strings.Split(raw, "\n") {
		if len(item) == 0 && strings.HasPrefix(line, prefix) {
			item = append(item, line)
			continue
		}
		if len(item) == 0 {
			continue
		}
		if !strings.HasPrefix(line, "  ") {
			break
		}
		item = append(item, line)
	}
	return strings.Join(strings.Fields(strings.Join(item, " ")), " ")
}

// knownGapProblems lists what the known-gap bullet of the controller guide text gets wrong: it
// is missing, or does not name the stop row and the adoption limit.
func knownGapProblems(text string) []string {
	bullet := markdownBullet(text, "- Known gap:")
	if bullet == "" {
		return []string{"there is no Known gap bullet"}
	}
	var problems []string
	for _, want := range [...]string{"stop row", adoptionLimit} {
		if !strings.Contains(bullet, want) {
			problems = append(problems, "the known-gap bullet does not say "+strconv.Quote(want)+": "+strconv.Quote(bullet))
		}
	}
	return problems
}

// agyStopParagraphProblems lists what the agent-hooks guide text gets wrong about the one
// paragraph that says what agy's stop runs: not exactly one such paragraph, or one that misses a
// fact agyStopDenyProblems names.
func agyStopParagraphProblems(text string) []string {
	found := namingParagraphs(text, "agy's `stop` runs")
	if len(found) != 1 {
		return []string{strconv.Itoa(len(found)) + " paragraphs say what agy's stop runs, want one"}
	}
	var problems []string
	for _, problem := range agyStopDenyProblems(found[0]) {
		problems = append(problems, "the agy stop paragraph "+problem+": "+found[0])
	}
	return problems
}

// TestControllerCheckout_Boundary_GuideKnownGapNamesTheStopRow keeps the known-gap bullet of the
// controller guide in line with the adoption limit
// (TestPreToolHooks_Boundary_AdoptionRegistersNoStopRow): it names the stop row and that
// adoption registers pre-tool rows only, not the question-tool row alone.
func TestControllerCheckout_Boundary_GuideKnownGapNamesTheStopRow(t *testing.T) {
	for _, problem := range knownGapProblems(readGuideAt(t, guideDir, "controller-checkout.md")) {
		t.Errorf("controller-checkout.md: %s", problem)
	}
}

// TestControllerCheckout_Negative_KnownGapCheckCatchesTheQuestionToolOnlyBullet plants the bullet
// as it read before: it names the question-tool row only. The bullet reader returns it whole
// and stops at the next item.
func TestControllerCheckout_Negative_KnownGapCheckCatchesTheQuestionToolOnlyBullet(t *testing.T) {
	old := "- Known gap: the hook runs only where the question-tool row is registered, which adoption does\n" +
		"  per repository; a checkout that\n  has not adopted it keeps the tool.\n- Tests: `TestX`\n"
	text := markdownBullet(old, "- Known gap:")
	if !strings.HasSuffix(text, "keeps the tool.") || strings.Contains(text, "Tests") {
		t.Fatalf("the bullet reader returned %q", text)
	}
	if strings.Contains(text, "stop row") || strings.Contains(text, adoptionLimit) {
		t.Errorf("the old bullet already names the stop row: %q", text)
	}
}

// agyStopDenyProblems lists what the agent-hooks paragraph that says what an agy stop runs gets
// wrong: it must name the review-thread check (evaluateStopReviewThreads) and its deny, which
// the engine runs for agy (dispatch), not only the prose-question skip.
func agyStopDenyProblems(paragraph string) []string {
	var problems []string
	for _, want := range [...]string{"`evaluateStopReviewThreads`", reviewThreadPhrase} {
		if !strings.Contains(paragraph, want) {
			problems = append(problems, "does not say "+strconv.Quote(want))
		}
	}
	return problems
}

// TestControllerCheckout_Boundary_AgentHooksAgyStopParagraphNamesTheReviewDeny keeps the older
// Stop paragraph of agent-hooks.md in line with the stop-time claims above: the one paragraph
// that says what agy's stop runs names the review-thread check, so "the prose-question check
// only" is not the whole row.
func TestControllerCheckout_Boundary_AgentHooksAgyStopParagraphNamesTheReviewDeny(t *testing.T) {
	for _, problem := range agyStopParagraphProblems(readGuideAt(t, guideDir, "agent-hooks.md")) {
		t.Errorf("agent-hooks.md: %s", problem)
	}
}

// TestControllerCheckout_Negative_AgyStopParagraphCheckCatchesTheOldWording plants the paragraph
// as it read before (agy's stop "runs only the prose-question check"): both facts are missing.
func TestControllerCheckout_Negative_AgyStopParagraphCheckCatchesTheOldWording(t *testing.T) {
	old := "(agy's `stop` runs only the prose-question check, which states a skip because the payload has no message text): " +
		"`checkpointWired` names the three clients it covers, so the only way `agy stop` denies today is a payload the entrypoint could not read."
	if problems := agyStopDenyProblems(old); len(problems) != 2 {
		t.Errorf("the old wording gave %v, want both missing facts reported", problems)
	}
}

// agyStopOutside runs an Antigravity stop in root with the controller checkout declared as a
// different directory, and returns the response.
func agyStopOutside(t *testing.T, root string, base func(string) string) Response {
	t.Helper()
	outside := overlayEnv(base, map[string]string{ControllerCheckoutEnv: t.TempDir()})
	payload := commandPayload(t, map[string]any{"executionNum": 1, "terminationReason": "model_stop", "last_assistant_message": proseQuestion})
	in := stopInvocation("agy", root, outside, payload)
	in.Policy = policy(t)
	return Run(context.Background(), in)
}

// TestControllerCheckout_Boundary_AgyStopOutsideIsAStatedSkip verifies the engine side of the
// guide sentence: in a governed checkout other than the controller's, the prose-question check
// of an agy stop is a stated skip and nothing else denies, even when the payload carries a
// field shaped like a final message.
func TestControllerCheckout_Boundary_AgyStopOutsideIsAStatedSkip(t *testing.T) {
	root, _, base := stopQuestionHost(t)
	got := agyStopOutside(t, root, base)
	stderr := string(got.Stderr)
	if got.ExitCode != 0 || !strings.Contains(stderr, "agy stop payload carries no final message") || strings.Contains(stderr, "checkout differs") {
		t.Errorf("agy stop outside the controller checkout: %s, want a stated skip", got)
	}
}

// TestControllerCheckout_Boundary_AgyStopOutsideStillDeniesOnReviewThreads verifies the other
// half of the guide sentence: the same row outside the controller checkout, in a governed
// repository whose own pull request holds an unresolved review thread, is denied once for that
// thread (stop_reviews.go), never for the checkout, so "a stated skip" is not "never denies".
func TestControllerCheckout_Boundary_AgyStopOutsideStillDeniesOnReviewThreads(t *testing.T) {
	root := reviewRepositoryWith(t, true)
	installReviewFixture(t, reviewFixture())
	got := agyStopOutside(t, root, noEnvironment)
	if agyStdoutAllows(t, "stop", got) || !strings.Contains(string(got.Stdout), reviewThreadPhrase) ||
		!strings.Contains(string(got.Stdout), "main.go:9 by review-bot") || strings.Contains(string(got.Stdout), "checkout differs") {
		t.Errorf("agy stop outside the controller checkout with a review thread: stdout %s stderr %s, want a deny for the thread", got.Stdout, got.Stderr)
	}
}

// TestControllerCheckout_Boundary_AgyStopInUngovernedRepositorySkipsTheWholeRow verifies the
// guide sentence for an ungoverned checkout: the whole stop row skips with the governed-root
// reason, so neither the prose-question skip is stated nor the review-thread check runs, even
// with a review thread waiting that would deny in a governed repository.
func TestControllerCheckout_Boundary_AgyStopInUngovernedRepositorySkipsTheWholeRow(t *testing.T) {
	root := reviewRepositoryWith(t, false)
	installReviewFixture(t, reviewFixture())
	got := agyStopOutside(t, root, noEnvironment)
	facts := stopRowFactsFor(t, stopRow(t, "agy"))
	stderr := string(got.Stderr)
	if got.ExitCode != 0 || !agyStdoutAllows(t, "stop", got) || !strings.Contains(stderr, facts.ungovernedSkip) ||
		strings.Contains(stderr, facts.questionSkip) || strings.Contains(string(got.Stdout), reviewThreadPhrase) {
		t.Errorf("agy stop in an ungoverned repository: stdout %s stderr %s, want only the %q skip", got.Stdout, got.Stderr, facts.ungovernedSkip)
	}
}
