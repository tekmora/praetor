package agenthook

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

func loadShippedCheckpointScript(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", ".config", "lefthook", "scripts", "checkpoint.py"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// seedCheckpointScript installs the evaluator in a temporary repository.
func seedCheckpointScript(t *testing.T, root, text string) {
	t.Helper()
	writeTestFixtureFile(t, checkpointScript(root, "checkpoint.py"), text)
}

// seedCheckpointModules copies every shipped common and checkpoint module beside the evaluator.
func seedCheckpointModules(t *testing.T, root string) {
	t.Helper()
	for _, pattern := range []string{"common*.py", "checkpoint_*.py"} {
		found, err := filepath.Glob(filepath.Join("..", "..", checkpointScriptDir, pattern))
		if err != nil || len(found) < 5 {
			t.Fatalf("%s matches %q: %v", pattern, found, err)
		}
		for _, file := range found {
			data, readErr := os.ReadFile(file)
			if readErr != nil {
				t.Fatal(readErr)
			}
			writeTestFixtureFile(t, checkpointScript(root, filepath.Base(file)), string(data))
		}
	}
}

func TestCheckpointSessionPreparationValidatesHashAndFailsClosed(t *testing.T) {
	root := repository(t, true)
	seedCheckpointScript(t, root, loadShippedCheckpointScript(t))
	_, getenv := buildStub(t, "python3")
	argv, err := ResolveInterpreter(getenv, [][]string{{"python3"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, output string
		valid        bool
	}{
		{"hash", "PRAETOR_CHECKPOINT_SESSION=0123456789abcdef\n", true},
		{"raw id", "PRAETOR_CHECKPOINT_SESSION=private-session\n", false},
		{"uppercase", "PRAETOR_CHECKPOINT_SESSION=0123456789ABCDEF\n", false},
		{"missing", cleanReport, false},
		{"duplicate", strings.Repeat("PRAETOR_CHECKPOINT_SESSION=0123456789abcdef\n", 2), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubStdout(t, tc.output)
			_, err := checkpointSessionContext(t.Context(), argv, root, "stop", Canonical{ConversationID: "private-session"})
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v err=%v", tc.valid, err)
			}
		})
	}
}

func TestCheckpointSessionAbsentDoesNotInvokePreparation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if _, err := checkpointSessionContext(ctx, nil, t.TempDir(), "stop", Canonical{}); err != nil {
		t.Fatal(err)
	}
}

func TestCheckpointSessionDecodeNativeOptionalID(t *testing.T) {
	for _, client := range []string{"claude", "codex", "gemini"} {
		d, _ := DialectFor(client)
		for _, event := range []Event{EventPostTool, EventStop} {
			for _, tc := range []struct{ field, want string }{
				{`,"session_id":"session"`, "session"},
				{"", ""}, {`,"session_id":null`, ""},
				{`,"session_id":42`, ""}, {`,"session_id":{}`, ""},
				{`,"session_id":""`, ""},
			} {
				payload := `{"tool_name":"Edit","tool_input":{"file_path":"/w/file"}` + tc.field + `}`
				got, err := d.Decode(event, []byte(payload))
				if err != nil || got.ConversationID != tc.want {
					t.Fatalf("%s %s %s: %+v %v", client, event, tc.field, got, err)
				}
				wantInput := event == EventPostTool && tc.want != ""
				if (len(got.CheckpointInput) > 0) != wantInput {
					t.Fatalf("%s %s %s: unexpected tool operands", client, event, tc.field)
				}
			}
		}
	}
}

func TestCheckpointSessionPreparation_PlantedOldEvaluator(t *testing.T) {
	// A Windows checkout carries the script with CRLF line ends (no eol rule for it), so the
	// planted removal works on the text with LF line ends.
	shipped := strings.ReplaceAll(loadShippedCheckpointScript(t), "\r\n", "\n")
	planted := strings.Replace(shipped, "    parser.add_argument(\"--prepare-session\", action=\"store_true\")\n", "", 1)
	if planted == shipped {
		t.Fatal("failed to remove --prepare-session definition")
	}

	root := repository(t, true)
	seedCheckpointScript(t, root, planted)

	dir := t.TempDir()
	path := testsupport.BuildExecutable(t, dir, "python3", `package main
import "os"
func main() { os.Exit(99) }
`)
	argv := []string{path}

	_, err := checkpointSessionContext(t.Context(), argv, root, "stop", Canonical{ConversationID: "session-123"})
	if err == nil {
		t.Fatal("planted evaluator without --prepare-session must fail")
	}
	errStr := err.Error()
	const wantCommand = "praetorctl adopt --lock-source-root=REVIEWED_PRAETOR_CHECKOUT"
	if !strings.Contains(errStr, wantCommand) {
		t.Fatalf("error %q must name refresh command %q", errStr, wantCommand)
	}
	if !strings.Contains(errStr, "checkpoint.py") {
		t.Fatalf("error %q must name evaluator file", errStr)
	}
	if strings.Contains(errStr, "unrecognized arguments") || strings.Contains(errStr, "exit status 99") {
		t.Fatalf("error %q must not contain unrecognized arguments or interpreter exit status; interpreter must not start", errStr)
	}
}

func TestCheckpointSessionPreparation_SecondBarrierUsageError(t *testing.T) {
	shipped := loadShippedCheckpointScript(t)
	root := repository(t, true)
	seedCheckpointScript(t, root, shipped)

	_, stubGetenv := buildStub(t, "python3")
	stubArgv, err := ResolveInterpreter(stubGetenv, [][]string{{"python3"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PRAETOR_STUB_STDERR", "checkpoint.py: error: unrecognized arguments: --prepare-session\n")
	t.Setenv("PRAETOR_STUB_EXIT", "2")

	_, err = checkpointSessionContext(t.Context(), stubArgv, root, "stop", Canonical{ConversationID: "session-123"})
	if err == nil {
		t.Fatal("usage error must fail")
	}
	errStr := err.Error()
	const wantCommand = "praetorctl adopt --lock-source-root=REVIEWED_PRAETOR_CHECKOUT"
	if !strings.Contains(errStr, wantCommand) {
		t.Fatalf("error %q must name refresh command %q", errStr, wantCommand)
	}
	if !strings.Contains(errStr, "checkpoint.py") {
		t.Fatalf("error %q must name evaluator file", errStr)
	}
	if strings.Contains(errStr, "unrecognized arguments") {
		t.Fatalf("error %q must map unrecognized arguments to refresh command", errStr)
	}
}

func TestCheckpointSessionPreparation_CurrentEvaluatorFlowsHash(t *testing.T) {
	shipped := loadShippedCheckpointScript(t)
	root := repository(t, true)
	seedCheckpointScript(t, root, shipped)

	_, stubGetenv := buildStub(t, "python3")
	stubArgv, err := ResolveInterpreter(stubGetenv, [][]string{{"python3"}})
	if err != nil {
		t.Fatal(err)
	}
	stubStdout(t, "PRAETOR_CHECKPOINT_SESSION=0123456789abcdef\n")

	ctx, err := checkpointSessionContext(t.Context(), stubArgv, root, "stop", Canonical{ConversationID: "session-123"})
	if err != nil {
		t.Fatalf("current evaluator must succeed: %v", err)
	}
	if ctx == nil {
		t.Fatal("expected non-nil context")
	}
}

// TestStopCheckpointSlowStartup requires a result marker before Go cancels the listing.
// How long the listing may take is measured by test_slow_listing_exceeds_stop_budget in
// .config/lefthook/scripts/test_checkpoint.py: a test of this package may not fail on elapsed time.
func TestStopCheckpointSlowStartup(t *testing.T) {
	root := repository(t, true)
	seedCheckpointModules(t, root)
	const slowListing = `import common_process, sys
spawn = common_process._spawn_bounded
def delayed(args, cwd, env):
    if args[:3] == ["git", "worktree", "list"]:
        args = [sys.executable, "-B", "-c", "import time; time.sleep(20)"]
    return spawn(args, cwd, env)
common_process._spawn_bounded = delayed
`
	// The script itself starts late: a launcher in front of it would end first, or leave the script behind, where only one process is stopped.
	seedCheckpointScript(t, root, "import time; time.sleep(1.5)\n"+slowListing+loadShippedCheckpointScript(t))
	argv, err := ResolveInterpreter(os.Getenv, interpreterCandidates)
	if err != nil {
		t.Fatal(err)
	}
	in := Invocation{Getenv: os.Getenv, Settings: config.HookSettings{Python: [][]string{argv}}}
	// Before the listing, the grant also has to pay for this late start, 0.5 s kept for the stability check, the time kept to
	// end children (0.6 s, 1.5 s on Windows, where taskkill.exe has to start first), the interpreter and the Git steps. Three
	// seconds left 0.4 s for the last two, and a hosted macOS runner needed more. Ten leave over six seconds on every host.
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	got := evaluateStopCheckpoint(ctx, root, Canonical{}, in)
	if got.Outcome != Deny || ctx.Err() != nil ||
		!strings.Contains(got.Reason, "checkpoint evaluator: worktree listing: checkpoint command timed out") {
		t.Fatalf("want the listing timeout report before cancellation, got %+v", got)
	}
}

// TestStopCheckpointPriorEvaluator exercises the scripts of the last release, which know a duration only, with the current engine.
func TestStopCheckpointPriorEvaluator(t *testing.T) {
	root := repository(t, true)
	for name, fixture := range map[string]string{"common": "bounded-stop.common.py.txt", "checkpoint": "ref-name-git.checkpoint.py"} {
		path := filepath.Join("..", "adopt", "testdata", "checkpoint", name, fixture)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		writeTestFixtureFile(t, checkpointScript(root, name+".py"), string(data))
	}
	got := evaluateStopCheckpoint(t.Context(), root, Canonical{ConversationID: "legacy"}, Invocation{Getenv: os.Getenv})
	if got.Outcome != Allow {
		t.Fatalf("prior evaluator failed: %+v", got)
	}
}

// TestStopCheckpointRemainingBudget observes the grant in the evaluator process after preparation.
func TestStopCheckpointRemainingBudget(t *testing.T) {
	const echo = `package main
import (
    "fmt"
    "os"
    "slices"
    "strconv"
)
func main() {
    if slices.Contains(os.Args, "--prepare-session") {
        grant, err := strconv.ParseFloat(os.Getenv("PRAETOR_CHECKPOINT_BUDGET"), 64)
        if err != nil || grant <= 0 || grant > 30 {
            fmt.Fprintln(os.Stderr, "invalid preparation budget", grant)
            os.Exit(1)
        }
        fmt.Println("PRAETOR_CHECKPOINT_SESSION=0123456789abcdef")
        return
    }
    fmt.Printf("PRAETOR_CHECKPOINT_RESULT={\"schema_version\":1,\"enabled\":true,\"due\":true,\"actions\":[\"budget=%s\"]}\n", os.Getenv("PRAETOR_CHECKPOINT_BUDGET"))
}
`
	root := repository(t, true)
	seedCheckpointScript(t, root, loadShippedCheckpointScript(t))
	stub := testsupport.BuildExecutable(t, t.TempDir(), "python3", echo)
	in := Invocation{Getenv: os.Getenv, Settings: config.HookSettings{Python: [][]string{{stub}}}}
	t.Setenv("PRAETOR_CHECKPOINT_BUDGET", "99")
	for _, limit := range []time.Duration{12 * time.Second, time.Minute} {
		ctx, cancel := context.WithTimeout(t.Context(), limit)
		verdict := evaluateStopCheckpoint(ctx, root, Canonical{ConversationID: "session"}, in)
		cancel()
		_, after, _ := strings.Cut(verdict.Reason, "budget=")
		raw, _, _ := strings.Cut(after, ". ")
		got, err := strconv.ParseFloat(raw, 64)
		ceiling := min(limit, stopCheckpointBudget)
		if err != nil || !(got > 0 && got <= ceiling.Seconds()) {
			t.Errorf("limit %v: want seconds remaining after preparation, got %+v", limit, verdict)
		}
	}
}

// TestCheckpointEnvironmentBoundaries measures the grant after a known preparation interval.
func TestCheckpointEnvironmentBoundaries(t *testing.T) {
	t.Setenv(checkpointBudgetEnv, "99")
	t.Setenv(checkpointDeadlineEnv, "99")
	synctest.Test(t, func(t *testing.T) {
		expired, cancel := context.WithTimeout(t.Context(), 0)
		defer cancel()
		long, stop := context.WithTimeout(t.Context(), time.Minute)
		defer stop()
		short, finish := context.WithTimeout(t.Context(), 12*time.Second)
		defer finish()
		time.Sleep(1500 * time.Millisecond)
		for _, tc := range []struct {
			ctx         context.Context
			event, want string
		}{
			{expired, "stop", "0"},
			{short, "stop", "10.5"},
			{long, "stop", "30"},
			{long, "tool", ""},
			{context.Background(), "stop", ""},
		} {
			checkBudgetGrant(t, tc.ctx, tc.event, tc.want)
		}
	})
}

// checkBudgetGrant requires matching overrides or complete absence of both variables.
func checkBudgetGrant(t *testing.T, ctx context.Context, event, want string) {
	t.Helper()
	var grants, deadlines []string
	for _, entry := range checkpointEnvironment(ctx, event, "") {
		if value, ok := strings.CutPrefix(entry, checkpointBudgetEnv+"="); ok {
			grants = append(grants, value)
		}
		if value, ok := strings.CutPrefix(entry, checkpointDeadlineEnv+"="); ok {
			deadlines = append(deadlines, value)
		}
	}
	if want == "" {
		if len(grants)+len(deadlines) != 0 {
			t.Errorf("%s inherited grants %q or deadlines %q", event, grants, deadlines)
		}
		return
	}
	if strings.Join(grants, ",") != want {
		t.Errorf("%s grants = %q, want %q", event, grants, want)
	}
	duration, err := time.ParseDuration(want + "s")
	if err != nil {
		t.Fatal(err)
	}
	end := strconv.FormatInt(time.Now().Add(duration).UnixMilli(), 10)
	if strings.Join(deadlines, ",") != end {
		t.Errorf("%s deadlines = %q, want %q", event, deadlines, end)
	}
}

// TestStopMarkerBeforeTrace keeps the marker diagnosis ahead of progress noise on exit zero.
func TestStopMarkerBeforeTrace(t *testing.T) {
	root := repository(t, true)
	_, getenv := buildStub(t, "python3")
	t.Setenv("PRAETOR_STUB_STDERR", "checkpoint step: checkout stability\n")
	in := Invocation{Getenv: getenv, Settings: config.HookSettings{Python: [][]string{{"python3"}}}}
	for _, n := range []int{0, 2} {
		stubStdout(t, strings.Repeat(cleanReport, n))
		got := evaluateStopCheckpoint(t.Context(), root, Canonical{}, in)
		first, _, _ := strings.Cut(got.Reason, "\n")
		if got.Outcome != Deny || !strings.Contains(first, "expected exactly one PRAETOR_CHECKPOINT_RESULT") ||
			!strings.Contains(got.Reason, "checkout stability") {
			t.Errorf("markers=%d: %q", n, got.Reason)
		}
	}
}
