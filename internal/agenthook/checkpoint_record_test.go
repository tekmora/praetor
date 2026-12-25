package agenthook

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// releasedCheckpointScript returns one script as an earlier release shipped it.
func releasedCheckpointScript(t *testing.T, name, fixture string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "adopt", "testdata", "checkpoint", name, fixture))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

const releasedCheckpointPolicy = `{"version":1,"enabled":true,"commit_after_minutes":1440,"commit_after_files":1,` +
	`"on_stop":true,"publish":false,"remote":"origin","base":"main","repository":"acme/demo",` +
	`"branch_prefixes":["checkpoint/"],"require_pr":true}`

// releasedCheckout commits the scripts of the last release with an enabled policy and adds two
// linked worktrees with uncommitted work: one that the session owns and one that it does not.
func releasedCheckout(t *testing.T) (root, owned, foreign string) {
	t.Helper()
	root = repository(t, true)
	writeTestFixtureFile(t, checkpointScript(root, "common.py"),
		releasedCheckpointScript(t, "common", "bounded-stop.common.py.txt"))
	writeTestFixtureFile(t, checkpointScript(root, "checkpoint.py"),
		releasedCheckpointScript(t, "checkpoint", "ref-name-git.checkpoint.py"))
	writeTestFixtureFile(t, filepath.Join(root, ".config", "agent", "checkpoint.json"), releasedCheckpointPolicy)
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	owned, foreign = filepath.Join(base, "owned-wt"), filepath.Join(base, "foreign-wt")
	testsupport.RunFixtureGit(t, root,
		[]string{"add", "-A"},
		[]string{"commit", "-q", "-m", "base"},
		[]string{"branch", "-M", "main"},
		[]string{"worktree", "add", "-q", "-b", "checkpoint/owned", owned},
		[]string{"worktree", "add", "-q", "-b", "checkpoint/foreign", foreign})
	writeTestFixtureFile(t, filepath.Join(owned, "dirty"), "x")
	writeTestFixtureFile(t, filepath.Join(foreign, "dirty"), "x")
	return root, owned, foreign
}

// seedSessionRecords writes the list of one session, unless list is empty, and the files of its
// marker folder.
func seedSessionRecords(t *testing.T, root, hash, list string, marks map[string]string) {
	t.Helper()
	sessions := filepath.Join(root, ".git", "praetor-checkpoint", "sessions")
	if list != "" {
		writeTestFixtureFile(t, filepath.Join(sessions, hash+".json"), list)
	}
	for name, content := range marks {
		writeTestFixtureFile(t, filepath.Join(sessions, hash+".d", name), content)
	}
}

func quoted(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestStopCheckpointListOnlyEvaluator runs the scripts of the last release, which read the list
// alone. A stop must judge the session's own work there, also when the list lacks it.
func TestStopCheckpointListOnlyEvaluator(t *testing.T) {
	t.Setenv("PRAETOR_DETACHED_JOB", "")
	sum := sha256.Sum256([]byte("linked-session"))
	hash := hex.EncodeToString(sum[:])[:16]
	for _, tc := range []struct {
		name            string
		list, marker    bool
		pending         bool
		session, others bool // which worktrees the stop names
		unknown         bool
	}{
		{name: "list lacks a marked worktree", marker: true, session: true, others: true, unknown: true},
		{name: "a recorder did not end", pending: true, session: true, others: true, unknown: true},
		{name: "list names every marked worktree", list: true, marker: true, session: true},
		{name: "a session that owns nothing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, owned, foreign := releasedCheckout(t)
			list, marks := []string{}, map[string]string{}
			if tc.list {
				list = append(list, owned)
			}
			if tc.marker {
				marks["0.json"] = quoted(t, owned)
			}
			if tc.pending {
				marks["pending-0"] = ""
			}
			seedSessionRecords(t, root, hash, quoted(t, list), marks)
			t.Setenv("PRAETOR_CHECKPOINT_SESSION", hash)
			got := evaluateStopCheckpoint(t.Context(), root, Canonical{ConversationID: "linked-session"},
				Invocation{Getenv: os.Getenv})
			assertStopNames(t, got, map[string]bool{
				filepath.Base(owned): tc.session, filepath.Base(foreign): tc.others,
				"worktree ownership unknown": tc.unknown,
			})
		})
	}
}

// assertStopNames requires each text in the reason exactly when its value is true.
func assertStopNames(t *testing.T, got Verdict, texts map[string]bool) {
	t.Helper()
	due := false
	for text, want := range texts {
		due = due || want
		if strings.Contains(got.Reason, text) != want {
			t.Errorf("reason names %q = %v, want %v: %+v", text, !want, want, got)
		}
	}
	if (got.Outcome == Deny) != due {
		t.Errorf("outcome %v, due %v: %s", got.Outcome, due, got.Reason)
	}
}

// sessionEcho is an interpreter whose evaluation answers with the session value it was given.
const sessionEcho = `package main
import (
    "fmt"
    "os"
    "slices"
)
func main() {
    if slices.Contains(os.Args, "--prepare-session") {
        if os.Getenv("PRAETOR_ECHO_FAIL") != "" {
            os.Exit(1)
        }
        fmt.Println("PRAETOR_CHECKPOINT_SESSION=0123456789abcdef")
        return
    }
    fmt.Printf("PRAETOR_CHECKPOINT_RESULT={\"schema_version\":1,\"enabled\":true,\"due\":true,\"actions\":[\"session=%s;\"]}\n", os.Getenv("PRAETOR_CHECKPOINT_SESSION"))
}
`

type sessionScopeCase struct {
	name, list string
	marks      map[string]string
	handed     bool
}

func sessionScopeCases() []sessionScopeCase {
	crowded := map[string]string{}
	for i := 0; i <= checkpointMarkLimit; i++ {
		crowded[fmt.Sprintf("%d.json", i)] = `"/w/a"`
	}
	return []sessionScopeCase{
		{name: "no record", handed: true},
		{name: "list without markers", list: `[]`, handed: true},
		{name: "unreadable list without markers", list: `{`, handed: true},
		{name: "list names every marker", list: `["/w/a","/w/b"]`, marks: map[string]string{"a.json": `"/w/a"`}, handed: true},
		{name: "a probe file is no mark", list: `[]`, marks: map[string]string{"probe-1-2": ""}, handed: true},
		{name: "marker not listed", list: `["/w/a"]`, marks: map[string]string{"b.json": `"/w/b"`}},
		{name: "no list beside a marker", marks: map[string]string{"a.json": `"/w/a"`}},
		{name: "a recorder did not end", list: `["/w/a"]`, marks: map[string]string{"pending-x": ""}},
		{name: "damaged marker", list: `["/w/a"]`, marks: map[string]string{"a.json": `{`}},
		{name: "marker without a name", list: `[""]`, marks: map[string]string{"a.json": `null`}},
		{name: "unreadable list", list: `{`, marks: map[string]string{"a.json": `"/w/a"`}},
		{name: "list of other values", list: `["/w/a",1]`, marks: map[string]string{"a.json": `"/w/a"`}},
		{name: "a file that is no marker", list: `["/w/a"]`, marks: map[string]string{"a.tmp": `"/w/a"`}},
		{name: "more markers than the limit", list: `["/w/a"]`, marks: crowded},
	}
}

// stopSessionValue runs one stop with the echo interpreter and returns the reason.
func stopSessionValue(t *testing.T, root, stub, id string) string {
	t.Helper()
	in := Invocation{Getenv: os.Getenv, Settings: config.HookSettings{Python: [][]string{{stub}}}}
	return evaluateStopCheckpoint(t.Context(), root, Canonical{ConversationID: id}, in).Reason
}

// TestStopCheckpointSessionScope holds the value an evaluator receives, whatever the client was
// started with. An evaluator of the last release reads the list alone and gets the hash only
// while that list is complete; the shipped one reads the markers itself.
func TestStopCheckpointSessionScope(t *testing.T) {
	const hash = "0123456789abcdef"
	stub := testsupport.BuildExecutable(t, t.TempDir(), "python3", sessionEcho)
	released := releasedCheckpointScript(t, "checkpoint", "ref-name-git.checkpoint.py")
	presets := []string{hash, "fedcba9876543210", "not-a-hash"}
	for i, tc := range sessionScopeCases() {
		t.Run(tc.name, func(t *testing.T) {
			root := repository(t, true)
			seedCheckpointScript(t, root, released)
			seedSessionRecords(t, root, hash, tc.list, tc.marks)
			t.Setenv("PRAETOR_CHECKPOINT_SESSION", presets[i%len(presets)])
			want := "session=;"
			if tc.handed {
				want = "session=" + hash + ";"
			}
			if got := stopSessionValue(t, root, stub, "id"); !strings.Contains(got, want) {
				t.Errorf("released evaluator: want %q in %q", want, got)
			}
			seedCheckpointScript(t, root, loadShippedCheckpointScript(t))
			if got := stopSessionValue(t, root, stub, "id"); !strings.Contains(got, "session="+hash+";") {
				t.Errorf("shipped evaluator reads the markers itself: %q", got)
			}
		})
	}
}

// TestStopCheckpointInheritedSession covers the two routes on which no hash is prepared.
func TestStopCheckpointInheritedSession(t *testing.T) {
	stub := testsupport.BuildExecutable(t, t.TempDir(), "python3", sessionEcho)
	root := repository(t, true)
	seedCheckpointScript(t, root, loadShippedCheckpointScript(t))
	for _, preset := range []string{"0123456789abcdef", "fedcba9876543210", "not-a-hash"} {
		t.Setenv("PRAETOR_CHECKPOINT_SESSION", preset)
		t.Setenv("PRAETOR_ECHO_FAIL", "")
		if got := stopSessionValue(t, root, stub, ""); !strings.Contains(got, "session=;") {
			t.Errorf("no session id, preset %q: %q", preset, got)
		}
		t.Setenv("PRAETOR_ECHO_FAIL", "1")
		got := stopSessionValue(t, root, stub, "id")
		if !strings.Contains(got, "checkpoint session preparation") || strings.Contains(got, "session="+preset) {
			t.Errorf("failed preparation must not reach the evaluator, preset %q: %q", preset, got)
		}
	}
}
