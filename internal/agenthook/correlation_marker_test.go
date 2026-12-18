package agenthook

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

const guardScript = ".config/agent/hooks/helper_guard.py"

// writeMarkers leaves count doomed markers whose rows do not exist in dir, as a flood of refused
// hook calls would have, and returns the first one.
func writeMarkers(t *testing.T, dir string, count int) string {
	t.Helper()
	first := ""
	for index := 0; index < count; index++ {
		digest := sha256.Sum256([]byte(fmt.Sprintf("no row %04d", index)))
		path := filepath.Join(dir, correlationDoomedPrefix+hex.EncodeToString(digest[:])+correlationDoomedSuffix)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if first == "" {
			first = path
		}
	}
	return first
}

// reserveInto reserves one launch in a store over dir, with the store lock the read counts.
func reserveInto(t *testing.T, dir string) error {
	t.Helper()
	store, err := newCorrelationStore(t.Context(), "", dir)
	if err != nil {
		t.Fatal(err)
	}
	resolution := config.Resolution{Register: config.TextRegisterInternal, Source: "surfaces.agent"}
	return store.reserve(t.Context(), "claude", "session", "launch", resolution, "")
}

// TestCorrelationStoreTakesALaunchPastAMarkerFlood: doomed markers whose rows are gone are
// Praetor's own and the sweep removes them, so more of them than correlationScanLimit never refuse
// a launch (positive); the markers are counted apart from rows, the lock and foreign entries, so
// the same number of foreign entries still is refused with the bound named, and so is a read past
// correlationReadLimit (negative); the read bound itself is taken in full (boundary).
func TestCorrelationStoreTakesALaunchPastAMarkerFlood(t *testing.T) {
	t.Run("markers past the scan limit are swept, the launch is taken", func(t *testing.T) {
		dir := t.TempDir()
		first := writeMarkers(t, dir, correlationScanLimit+1)
		if err := reserveInto(t, dir); err != nil {
			t.Fatalf("%d markers without rows refused the launch: %v", correlationScanLimit+1, err)
		}
		requireRow(t, first, false, "a marker whose row is gone")
		requireStoreRows(t, dir, 1)
	})
	t.Run("the read bound taken in full", func(t *testing.T) {
		dir := t.TempDir()
		writeMarkers(t, dir, correlationReadLimit-1) // and the lock: correlationReadLimit entries
		if err := reserveInto(t, dir); err != nil {
			t.Fatalf("%d entries with the lock were refused: %v", correlationReadLimit, err)
		}
		requireStoreRows(t, dir, 1)
	})
	t.Run("a read past the bound is refused with it named", func(t *testing.T) {
		dir := t.TempDir()
		writeMarkers(t, dir, correlationReadLimit)
		err := reserveInto(t, dir)
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("more than %d entries", correlationReadLimit)) {
			t.Fatalf("%d entries with the lock: %v", correlationReadLimit+1, err)
		}
		requireBothCauses(t, err)
		requireStoreRows(t, dir, 0)
	})
	t.Run("foreign entries stay counted beside the markers", func(t *testing.T) {
		dir := t.TempDir()
		fillCorrelationDir(t, dir, "foreign", correlationScanLimit, 0)
		writeMarkers(t, dir, 8)
		err := reserveInto(t, dir)
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("more than %d entries", correlationScanLimit)) {
			t.Fatalf("%d foreign entries with the lock and markers: %v", correlationScanLimit, err)
		}
		requireBothCauses(t, err)
	})
}

// requireBothCauses fails unless the bound error names both what can pass a bound of the store:
// files Praetor did not write, and doomed markers. A store of markers alone passes the read bound,
// so an error that blamed foreign files only would send the operator after files that are not there.
func requireBothCauses(t *testing.T, err error) {
	t.Helper()
	for _, cause := range []string{"what Praetor did not write", "doomed-*.mark markers"} {
		if !strings.Contains(err.Error(), cause) {
			t.Fatalf("the bound error does not name %q as a cause: %v", cause, err)
		}
	}
}

// pythonLiteral spells a Go string the way the hook scripts do, as a double-quoted literal.
func pythonLiteral(value string) string { return strconv.Quote(value) }

// pythonTuple spells the strings as a Python tuple of literals.
func pythonTuple(values []string) string {
	spelled := make([]string, 0, len(values))
	for _, value := range values {
		spelled = append(spelled, pythonLiteral(value))
	}
	return "(" + strings.Join(spelled, ", ") + ")"
}

// guardSpelling is what helper_guard.py must say, constant by constant, about the doomed marker
// and the rows it names: the engine's prefix, suffix, store folder, row kinds, row suffix and
// bounds.
func guardSpelling() map[string]string {
	return map[string]string{
		"DOOMED_PREFIX":          pythonLiteral(correlationDoomedPrefix),
		"DOOMED_SUFFIX":          pythonLiteral(correlationDoomedSuffix),
		"CORRELATION_FOLDER":     pythonTuple(strings.Split(correlationDirRel, "/")),
		"CORRELATION_ID_LIMIT":   strconv.Itoa(MaxCorrelationIDBytes),
		"ROW_KINDS":              pythonTuple(correlationRowKinds),
		"ROW_SUFFIX":             pythonLiteral(correlationRowSuffix),
		"DOOMED_LIMIT":           strconv.Itoa(MaxCorrelationEntries),
		"CORRELATION_READ_LIMIT": strconv.Itoa(correlationReadLimit),
	}
}

// spellingProblems lists each constant of want that source (Python) does not assign as wanted.
func spellingProblems(source []byte, want map[string]string) []string {
	var problems []string
	for name, spelled := range want {
		got, err := pythonAssignment(source, name)
		if err != nil || got != spelled {
			problems = append(problems, fmt.Sprintf("%s = %s (%v), want %s", name, got, err, spelled))
		}
	}
	sort.Strings(problems)
	return problems
}

// TestDoomedMarkerSpellingIsThePythonOne: helper_guard.py writes the doomed marker with the
// standard library alone, so its prefix, suffix, store folder, row kinds, row suffix and bounds
// are literals there, and the engine reads the marker by its own. They must not drift apart:
// a marker the engine does not recognise is a row nothing will evict first, written silently
// (positive: the tracked guard spells them all as the engine does). A prefix, suffix, folder,
// kind or bound that differs is a problem each, and a constant the guard lacks is one too
// (negative); the cap of markers it leaves is the engine's row cap, and within the room the
// engine reads for markers (boundary). A CRLF checkout of the guard reads the same as an LF one,
// every changed constant caught; a guard with mixed line endings is no source to read.
func TestDoomedMarkerSpellingIsThePythonOne(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(guardScript)))
	if err != nil {
		t.Fatal(err)
	}
	want := guardSpelling()
	if problems := spellingProblems(source, want); len(problems) != 0 {
		t.Fatalf("%s spells the doomed marker unlike the engine: %q", guardScript, problems)
	}
	if MaxCorrelationEntries > correlationMarkerLimit {
		t.Errorf("the row cap %d, the most markers the guard leaves, passes the marker room %d", MaxCorrelationEntries, correlationMarkerLimit)
	}
	requireEveryChangeCaught(t, source, want)
	requireCheckoutLineEndingsRead(t, source, want)
	requireDuplicateDeclarationRejected(t, source, want)
	lookalike := []byte("DOOMED_SUFFIX_OLD = \".mark\"\n")
	if problems := spellingProblems(lookalike, map[string]string{"DOOMED_SUFFIX": `".mark"`}); len(problems) != 1 {
		t.Errorf("a name that only shares a prefix passed: %q", problems)
	}
}

// requireDuplicateDeclarationRejected declares each constant of want a second time at the end of
// source (Python, which runs with the last assignment) and fails unless that is the one problem
// spellingProblems reports for it, even when the second declaration spells the value as wanted.
func requireDuplicateDeclarationRejected(t *testing.T, source []byte, want map[string]string) {
	t.Helper()
	for name, spelled := range want {
		doubled := string(source) + "\n" + name + " = " + spelled + "\n"
		problems := spellingProblems([]byte(doubled), map[string]string{name: spelled})
		if len(problems) != 1 || !strings.Contains(problems[0], "assigned 2 times") {
			t.Errorf("%s declared twice was read: %q", name, problems)
		}
	}
}

// requireCheckoutLineEndingsRead holds source (Python) to the same reading in a CRLF checkout as
// in an LF one: no problem, and every change caught (positive); a source that mixes both endings
// is an error for every constant, never a silent repair (negative).
func requireCheckoutLineEndingsRead(t *testing.T, source []byte, want map[string]string) {
	t.Helper()
	lf, _, err := util.NormalizeLineEndingsStrict(string(source))
	if err != nil {
		t.Fatalf("%s: %v", guardScript, err)
	}
	crlf := []byte(util.RestoreLineEndings(lf, true))
	if problems := spellingProblems(crlf, want); len(problems) != 0 {
		t.Errorf("a CRLF checkout of %s reads unlike the LF one: %q", guardScript, problems)
	}
	requireEveryChangeCaught(t, crlf, want)
	mixed := []byte(strings.Replace(string(crlf), "\r\n", "\n", 1))
	if problems := spellingProblems(mixed, want); len(problems) != len(want) {
		t.Errorf("a source of mixed line endings was read: %q", problems)
	}
}

// requireEveryChangeCaught changes each constant of want in source (Python, either line ending of
// a checkout) and fails unless the change is the one problem spellingProblems then reports, and
// names that constant. The source is brought to LF once, before any mutant is built from it.
func requireEveryChangeCaught(t *testing.T, source []byte, want map[string]string) {
	t.Helper()
	text, _, err := util.NormalizeLineEndingsStrict(string(source))
	if err != nil {
		t.Fatalf("%s: %v", guardScript, err)
	}
	for name, spelled := range want {
		line := "\n" + name + " = " + spelled + "\n"
		mutant := strings.Replace(text, line, "\n"+name+" = "+spelled+"[:-1]\n", 1)
		if mutant == text {
			t.Fatalf("%s: no line %q to change", guardScript, line)
		}
		if problems := spellingProblems([]byte(mutant), want); len(problems) != 1 || !strings.HasPrefix(problems[0], name+" = ") {
			t.Errorf("a changed %s is not caught: %q", name, problems)
		}
	}
}

// launcherReleases reads RELEASES of praetor_hook.py: the payload member that names the row of
// each Claude event whose refusal marks a row doomed.
func launcherReleases(t *testing.T) map[Event]string {
	t.Helper()
	source, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(launcherScript)))
	if err != nil {
		t.Fatal(err)
	}
	value, err := pythonAssignment(source, "RELEASES")
	if err != nil {
		t.Fatalf("%s: %v", launcherScript, err)
	}
	releases := map[Event]string{}
	for _, match := range regexp.MustCompile(`\("claude", "([\w-]+)"\): "(\w+)"`).FindAllStringSubmatch(value, -1) {
		releases[Event(match[1])] = match[2]
	}
	if len(releases) != strings.Count(value, "): ") {
		t.Fatalf("%s RELEASES = %s: every row is a Claude row here", launcherScript, value)
	}
	return releases
}

// decodedReleaseRow is the session and row identity the engine reads from a claude payload of
// event that carries member as its identity.
func decodedReleaseRow(t *testing.T, event Event, member string) (string, string) {
	t.Helper()
	object := map[string]json.RawMessage{}
	for key, value := range map[string]any{"session_id": "session-a", "tool_name": "Agent", "tool_input": map[string]any{}, member: "id-a"} {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		object[key] = encoded
	}
	canonical, err := decodeNativeAgentTraffic("claude", event, object)
	if err != nil {
		t.Fatalf("the engine does not decode %s of claude: %v", event, err)
	}
	if event == EventDispatchAbort {
		return canonical.ConversationID, canonical.ToolUseID
	}
	return canonical.ConversationID, canonical.AgentID
}

// TestLauncherReleasesNameTheRowsTheEngineFrees: the two rows praetor_hook.py marks doomed when it
// cannot run them are the rows that free a correlation row (the abort of a dispatch frees the
// reservation, the return of an agent its binding), and the payload member it names the row by
// is the one the engine's decoder reads that row's identity from (positive); no other row is
// listed and none of the two is missing (negative).
func TestLauncherReleasesNameTheRowsTheEngineFrees(t *testing.T) {
	releases := launcherReleases(t)
	if len(releases) != 2 || releases[EventDispatchAbort] == "" || releases[EventPostReturn] == "" {
		t.Fatalf("%s RELEASES = %v, want the abort and the return", launcherScript, releases)
	}
	for event, member := range releases {
		if session, row := decodedReleaseRow(t, event, member); session != "session-a" || row != "id-a" {
			t.Errorf("%s: %s names its row by %s, but the engine reads session %q and id %q from it", launcherScript, event, member, session, row)
		}
	}
}
