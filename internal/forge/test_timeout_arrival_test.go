// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
)

// unverifiedWorkflow writes an unread record to GITHUB_ENV, so the GOFLAGS of the test step
// behind it cannot be verified.
const unverifiedWorkflow = "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    timeout-minutes: 30\n" +
	"    steps:\n      - run: echo \"$record\" >> \"$GITHUB_ENV\"\n      - run: go test ./...\n"

const unreadWorkflow = "on: push\njobs: [\n"

// wrappedLongMakefile states a long timeout two Make variables away from the recipe that runs it.
const wrappedLongMakefile = "A := go test -timeout 2h\nB := $(A) -v\ntest:\n\t$(B) ./...\n"

// arrivalEntry is the entry adoption writes for the file name, holding text, under the arrival rule.
func arrivalEntry(name, text, entered, expires string) config.Exception {
	entry := timeoutEntry(name, expires)
	if name == "Makefile" {
		entry.Path = name
	}
	entry.Reason, entry.Category, entry.Entered, entry.Arrived = "arrived with the pin", "C", entered, "test-timeout-verifiable"
	entry.SHA256 = ghworkflow.WindowDigest(entry.Path, []byte(text))
	return entry
}

func ciArrival(text string) config.Exception {
	return arrivalEntry("ci.yml", text, "2026-10-15", "2026-10-25")
}

// ciRepository is a repository whose one workflow is text.
func ciRepository(t *testing.T, text string) string {
	t.Helper()
	return triggerRepository(t, map[string]string{"ci.yml": text})
}

func makeRepository(t *testing.T, text string) string {
	t.Helper()
	root := t.TempDir()
	writeForgeTestFile(t, root, "Makefile", text)
	return root
}

// wantLines checks that output holds every wanted text.
func wantLines(t *testing.T, label, output string, wanted ...string) {
	t.Helper()
	for _, want := range wanted {
		if !strings.Contains(output, want) {
			t.Errorf("%s: output lacks %q:\n%s", label, want, output)
		}
	}
}

// Positive: a live arrival entry turns an unverifiable invocation into a warning that names the
// days left and the day after which it fails; the gate passes.
func TestAuditTestTimeouts_Positive_ArrivalEntryWarnsWithItsDate(t *testing.T) {
	two := unverifiedWorkflow + "  again:\n    runs-on: ubuntu-latest\n    steps:\n" +
		"      - run: echo \"$record\" >> \"$GITHUB_ENV\"\n      - run: go test ./...\n"
	out, err := auditTimeouts(t, ciRepository(t, two), ciArrival(two))
	if err != nil {
		t.Fatalf("live arrival entry failed the gate: %v", err)
	}
	wantLines(t, "window", out, "[WARN] test-timeout: .github/workflows/ci.yml:8 unverifiable test invocation",
		"[WARN] test-timeout: .github/workflows/ci.yml:13 unverifiable test invocation",
		"rule test-timeout-verifiable arrived with an engine pin update (10 days left)",
		"before 2026-10-25, after which this fails", "[PASS] test-timeout")
}

// Boundary: the entry holds on its expires day and fails the day after.
func TestAuditTestTimeouts_Boundary_ArrivalEntryOnAndAfterItsDay(t *testing.T) {
	root := ciRepository(t, unverifiedWorkflow)
	entries := []config.Exception{ciArrival(unverifiedWorkflow)}
	on := time.Date(2026, 10, 25, 23, 0, 0, 0, time.UTC)
	out, err := AuditTestTimeouts(t.Context(), TestTimeoutOptions{Root: root, Exceptions: entries, Today: on})
	if err != nil || !strings.Contains(out, "(0 days left)") {
		t.Fatalf("on the expires day: %q, %v; want a warning", out, err)
	}
	_, err = AuditTestTimeouts(t.Context(), TestTimeoutOptions{Root: root, Exceptions: entries, Today: on.AddDate(0, 0, 1)})
	if err == nil {
		t.Fatal("the day after: the gate passed")
	}
	wantLines(t, "the day after", err.Error(), "expired 2026-10-25, so the rule is in force", "unverifiable test invocation")
}

// Rule 2, both ways: the window holds what the former pin accepted, for the file as it was on the
// day of the update, a switched-off deadline it never saw included, and a CRLF checkout of that
// text. Any change to the file voids it.
func TestAuditTestTimeouts_Boundary_WindowHoldsForTheFileAsItWas(t *testing.T) {
	const head = "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n"
	const record = "      - run: echo \"$record\" >> \"$GITHUB_ENV\"\n"
	accepted := map[string]string{
		"switched off behind a record": head + record + "      - run: go test -timeout=0 ./...\n",
		"off on its own line":          head + "      - run: |\n          export GOFLAGS=-timeout=0\n          go test ./...\n",
		"off in a variable":            head + "      - run: |\n          F=-timeout=0\n          go test $F ./...\n",
		"off behind pwsh":              head + "      - run: |\n          $env:GOFLAGS=\"-timeout=0\"\n          go test ./...\n        shell: pwsh\n",
		"off on a continued cmd line":  head + "      - run: |\n          go test ^\n          -timeout 0 ./...\n        shell: cmd\n",
		"within the bound behind pwsh": head + "      - run: go test -timeout=30m ./...\n        shell: pwsh\n",
	}
	for name, text := range accepted {
		entry := ciArrival(text)
		out, err := auditTimeouts(t, ciRepository(t, text), entry)
		if err != nil || !strings.Contains(out, "[WARN] test-timeout") {
			t.Errorf("%s: %q, %v; want the window", name, out, err)
		}
		if _, err := auditTimeouts(t, ciRepository(t, strings.ReplaceAll(text, "\n", "\r\n")), entry); err != nil {
			t.Errorf("%s, CRLF checkout: %v", name, err)
		}
		_, err = auditTimeouts(t, ciRepository(t, text+"# changed\n"), entry)
		if err == nil || !strings.Contains(err.Error(), "is void: the file changed since the update of 2026-10-15, so the rule is in force") ||
			!strings.Contains(err.Error(), "unverifiable test invocation") {
			t.Errorf("%s, changed file: %v; want the window void", name, err)
		}
	}
}

// A later update of the engine pin in the dated file keeps the window and its date; the same update
// with one further change does not.
func TestAuditTestTimeouts_Boundary_WindowHoldsAcrossAPinUpdate(t *testing.T) {
	at := func(commit string) string {
		return strings.Replace(unverifiedWorkflow, "jobs:\n", "env:\n  PRAETOR_REF: "+commit+"\njobs:\n", 1)
	}
	entry := ciArrival(at(strings.Repeat("1", 40)))
	moved := at(strings.Repeat("2", 40))
	out, err := auditTimeouts(t, ciRepository(t, moved), entry)
	if err != nil {
		t.Fatalf("the pin moved alone: %v; want the window", err)
	}
	wantLines(t, "the pin moved alone", out, "[WARN] test-timeout", "before 2026-10-25, after which this fails")
	_, err = auditTimeouts(t, ciRepository(t, moved+"# changed\n"), entry)
	if err == nil || !strings.Contains(err.Error(), "is void: the file changed since the update of 2026-10-15") {
		t.Errorf("the pin moved beside another change: %v; want the window void", err)
	}
}

// Rule 1: what the former scan refused is never excused by an arrival entry, however the newer
// check reports the call, and its twin that the former scan accepted is.
func TestAuditTestTimeouts_Negative_FormerScanStaysJudge(t *testing.T) {
	const head = "on: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n"
	long := head + "      - run: go test -timeout=10h ./...\n        shell: pwsh\n"
	for _, tc := range []struct{ name, text, former string }{
		{"long behind pwsh", long, ".github/workflows/ci.yml:6 sets 10h, above the 30m bound"},
		{"unread value", head + "      - run: go test -timeout=$T ./...\n        shell: pwsh\n", "ci.yml:6: $T is an unreadable timeout"},
	} {
		_, err := auditTimeouts(t, ciRepository(t, tc.text), ciArrival(tc.text))
		if err == nil || !strings.Contains(err.Error(), tc.former) {
			t.Errorf("%s: %v; want the former finding %q", tc.name, err, tc.former)
		}
	}
	for label, text := range map[string]string{"two wrappers away": wrappedLongMakefile,
		"on a continued line": "A := go test \\\n\t-timeout 2h\nB := $(A) -v\ntest:\n\t$(B) ./...\n"} {
		_, err := auditTimeouts(t, makeRepository(t, text), arrivalEntry("Makefile", text, "2026-10-15", "2026-10-25"))
		if err == nil || !strings.Contains(err.Error(), "Makefile:1 sets 2h, above the 30m bound") {
			t.Errorf("%s: %v; want the former finding", label, err)
		}
	}
	off := strings.Replace(wrappedLongMakefile, "2h", "0", 1)
	out, err := auditTimeouts(t, makeRepository(t, off), arrivalEntry("Makefile", off, "2026-10-15", "2026-10-25"))
	if err != nil || !strings.Contains(out, "[WARN] test-timeout: Makefile:4") {
		t.Errorf("switched off two wrappers away: %q, %v; want the window, as the former scan accepted it", out, err)
	}
}

// Rule 1 after the window: what the former scan refused is still named, and its ordinary entry is
// not stale.
func TestAuditTestTimeouts_Boundary_FormerFindingStaysAfterExpiry(t *testing.T) {
	ordinary := timeoutEntry("ci.yml", "2026-10-18")
	ordinary.Path = "Makefile"
	_, err := auditTimeouts(t, makeRepository(t, wrappedLongMakefile), ordinary,
		arrivalEntry("Makefile", wrappedLongMakefile, "2026-10-01", "2026-10-11"))
	if err == nil || strings.Contains(err.Error(), "excuses nothing") {
		t.Fatalf("expired window beside an ordinary entry: %v; want the expiry and no stale entry", err)
	}
	wantLines(t, "after expiry", err.Error(), "[PASS] test-timeout: Makefile excepted until 2026-10-18", "sets 2h, above the 30m bound",
		"the arrival entry for Makefile expired 2026-10-11")
}

// Negative: an entry excuses the invocations of its own file, never a file the gate cannot read
// nor another file's.
func TestAuditTestTimeouts_Negative_ArrivalEntryCoversOneReadableFile(t *testing.T) {
	root := triggerRepository(t, map[string]string{"ci.yml": unverifiedWorkflow, "other.yml": unverifiedWorkflow, "broken.yml": unreadWorkflow})
	_, err := auditTimeouts(t, root, ciArrival(unverifiedWorkflow), arrivalEntry("broken.yml", unreadWorkflow, "2026-10-15", "2026-10-25"))
	if err == nil {
		t.Fatal("the gate passed with an unexcused and an unreadable file")
	}
	wantLines(t, "one file each", err.Error(), "[FAIL] test-timeout: .github/workflows/other.yml:8", "broken.yml",
		"[WARN] test-timeout: .github/workflows/ci.yml:8")
	if strings.Contains(err.Error(), "excuses nothing") {
		t.Errorf("an entry of an unread file called stale: %v", err)
	}
	_, err = auditTimeouts(t, ciRepository(t, unverifiedWorkflow), timeoutEntry("ci.yml", "2026-10-18"))
	if err == nil || strings.Contains(err.Error(), "excuses nothing") {
		t.Errorf("an ordinary entry beside a call nothing excuses: %v; want the call alone", err)
	}
}

// Negative: no entry excuses a file the gate cannot read as a whole, although it is reported as an
// unverifiable invocation.
func TestAuditTestTimeouts_Negative_UnreadFileIsNeverExcused(t *testing.T) {
	long := unverifiedWorkflow + strings.Repeat("\n", maxTimeoutWorkflowLines)
	root := ciRepository(t, long)
	_, err := auditTimeouts(t, root, ciArrival(long))
	if err == nil || !strings.Contains(err.Error(), "scan bound") || strings.Contains(err.Error(), "[WARN]") {
		t.Fatalf("oversized workflow under an arrival entry: %v; want it refused", err)
	}
	files, err := ArrivalTestTimeoutFiles(t.Context(), root)
	if err != nil || len(files.Datable) != 0 || !files.Unread[".github/workflows/ci.yml"] {
		t.Fatalf("files = %+v, err = %v; want the file unread", files, err)
	}
}

// An ordinary entry excuses a long timeout, printed with its date, and no unverifiable invocation;
// an arrival entry the reverse. Both may name one file, and an ordinary one left with nothing to
// excuse beside an arrival entry is stale.
func TestAuditTestTimeouts_Boundary_EachEntryExcusesItsOwnKind(t *testing.T) {
	both := unverifiedWorkflow + "  long:\n    runs-on: ubuntu-latest\n    steps:\n      - run: go test -timeout 45m ./...\n"
	ordinary := timeoutEntry("ci.yml", "2026-10-18")
	for _, tc := range []struct {
		name, text string
		entries    []config.Exception
		fails      bool
		wants      []string
	}{
		{"ordinary alone", both, []config.Exception{ordinary}, true,
			[]string{"[FAIL] test-timeout: .github/workflows/ci.yml:8 unverifiable", "excepted until 2026-10-18", "sets 45m"}},
		{"arrival alone", both, []config.Exception{ciArrival(both)}, true,
			[]string{"[FAIL] test-timeout: .github/workflows/ci.yml:12 sets 45m", "before 2026-10-25"}},
		{"both", both, []config.Exception{ordinary, ciArrival(both)}, false,
			[]string{"[WARN] test-timeout: .github/workflows/ci.yml:8", "sets 45m, above the 30m bound)"}},
		{"stale ordinary", unverifiedWorkflow, []config.Exception{ordinary, ciArrival(unverifiedWorkflow)}, true,
			[]string{"the exceptions entry for .github/workflows/ci.yml excuses nothing"}},
	} {
		out, err := auditTimeouts(t, ciRepository(t, tc.text), tc.entries...)
		if (err != nil) != tc.fails {
			t.Fatalf("%s: %q, %v; want failure %v", tc.name, out, err, tc.fails)
		}
		if err != nil {
			out = err.Error()
		}
		wantLines(t, tc.name, out, tc.wants...)
	}
}

// Positive: an arrival entry for a file that passes again only warns, whatever its digest.
func TestAuditTestTimeouts_Positive_UnusedArrivalEntryWarns(t *testing.T) {
	out, err := auditTimeouts(t, ciRepository(t, boundWorkflow), ciArrival(unverifiedWorkflow))
	if err != nil || !strings.Contains(out, "[WARN] test-timeout: the arrival entry for .github/workflows/ci.yml excuses nothing any more") {
		t.Fatalf("unused arrival entry: %q, %v; want a warning", out, err)
	}
}

// hintedAudit runs the gate with a hint that counts how often it is asked.
func hintedAudit(t *testing.T) (asked *int, run func(dir string, entries ...config.Exception) error) {
	t.Helper()
	asked = new(int)
	hint := func(context.Context) string { *asked++; return "[INFO] test-timeout: run the command" }
	return asked, func(dir string, entries ...config.Exception) error {
		_, err := AuditTestTimeouts(t.Context(), TestTimeoutOptions{Root: dir, Exceptions: entries, Today: timeoutsToday, PinUpdateHint: hint})
		return err
	}
}

// The pin hint ends a failure once when a file an arrival could date has no entry. It is not asked
// when every failing file has one, an expired one included, or the former scan refused the file.
func TestAuditTestTimeouts_Boundary_PinUpdateHintOnlyWithoutAnEntry(t *testing.T) {
	root := triggerRepository(t, map[string]string{"a.yml": unverifiedWorkflow, "b.yml": unverifiedWorkflow})
	asked, run := hintedAudit(t)
	if err := run(root); err == nil || strings.Count(err.Error(), "[INFO] test-timeout: run the command") != 1 || *asked != 1 {
		t.Fatalf("two files without entry: asked %d, err %v; want the hint once", *asked, err)
	}
	var expired []config.Exception
	for _, name := range []string{"a.yml", "b.yml"} {
		expired = append(expired, arrivalEntry(name, unverifiedWorkflow, "2026-10-01", "2026-10-11"))
	}
	if err := run(root, expired...); err == nil || strings.Contains(err.Error(), "[INFO]") || *asked != 1 {
		t.Fatalf("both files expired: asked %d, err %v; want no hint", *asked, err)
	}
	if err := run(makeRepository(t, wrappedLongMakefile)); err == nil || strings.Contains(err.Error(), "[INFO]") || *asked != 1 {
		t.Fatalf("refused by the former scan: asked %d, err %v; want no hint", *asked, err)
	}
}

// Adoption dates a file the former scan refused only under a live ordinary entry, so only then does
// the failure name the command; one file it can date is enough.
func TestAuditTestTimeouts_Boundary_PinUpdateHintWhereAdoptionCanDate(t *testing.T) {
	asked, run := hintedAudit(t)
	excepted := unverifiedWorkflow + "  long:\n    runs-on: ubuntu-latest\n    steps:\n      - run: go test -timeout 45m ./...\n"
	if err := run(ciRepository(t, excepted), timeoutEntry("ci.yml", "2026-10-18")); err == nil || *asked != 1 {
		t.Fatalf("excepted long call beside an unverifiable one: asked %d, err %v; want the hint", *asked, err)
	}
	if err := run(ciRepository(t, excepted), timeoutEntry("ci.yml", "2026-10-11")); err == nil || *asked != 1 {
		t.Fatalf("its entry expired: asked %d, err %v; want no hint", *asked, err)
	}
	mixed := ciRepository(t, unverifiedWorkflow)
	writeForgeTestFile(t, mixed, "Makefile", wrappedLongMakefile)
	if err := run(mixed); err == nil || *asked != 2 {
		t.Fatalf("a datable file before a refused one: asked %d, err %v; want the hint", *asked, err)
	}
}

// The files adoption dates are those with an invocation only the newer check refuses, with the
// digest of each and whether the former scan refused it too.
func TestArrivalTestTimeoutFiles(t *testing.T) {
	root := triggerRepository(t, map[string]string{"a.yml": unverifiedWorkflow, "long.yml": longWorkflow,
		"ok.yml": boundWorkflow, "broken.yml": unreadWorkflow})
	writeForgeTestFile(t, root, "Makefile", wrappedLongMakefile)
	files, err := ArrivalTestTimeoutFiles(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := util.CheckoutTextDigest([]byte(unverifiedWorkflow))
	if len(files.Datable) != 2 || files.Datable[".github/workflows/a.yml"] != digest || files.Datable["Makefile"] == "" {
		t.Errorf("datable = %v", files.Datable)
	}
	if !files.Former["Makefile"] || files.Former[".github/workflows/a.yml"] {
		t.Errorf("former = %v; want the Makefile alone", files.Former)
	}
	if !files.Unread[".github/workflows/broken.yml"] || len(files.Unread) != 1 {
		t.Errorf("unread = %v; want the broken workflow alone", files.Unread)
	}
}

// The former scan refuses what the engines before the rule refused and nothing else.
func TestFormerTimeoutFindings(t *testing.T) {
	const workflow = "on:\n  workflow_call:\n    inputs:\n      t:\n        type: string\n        default: 45m\n" +
		"jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n"
	for _, tc := range []struct{ name, file, text, want string }{
		{"long", "ci.yml", "go test -timeout=31m ./...", "ci.yml:1 sets 31m, above the 30m bound"},
		{"at the bound", "ci.yml", "go test -timeout=30m ./...", ""},
		{"switched off", "ci.yml", "go test -timeout=0 ./...", ""},
		{"negative", "ci.yml", "go test -timeout -1s ./...", ""},
		{"unreadable", "ci.yml", "go test -timeout=soon ./...", "ci.yml:1: soon is an unreadable timeout"},
		{"input default", "ci.yml", workflow + "      - run: go test -timeout=${{ inputs.t }} ./...\n",
			"ci.yml:11 sets ${{ inputs.t }} (default 45m), above the 30m bound"},
		{"no go test", "ci.yml", "golangci-lint run --timeout=45m", ""},
		{"Make wrapper name", "Makefile", "\t$(GO_TEST) -timeout 45m ./...", "Makefile:1 sets 45m"},
		{"joined lines", "Makefile", "X := 1\ntest:\n\tgo test \\\n\t-timeout 45m ./...\n", "Makefile:3 sets 45m"},
		{"workflow lines stay apart", "ci.yml", "go test \\\n -timeout 45m ./...\n", ""},
		{"second flag", "ci.yml", "go test -timeout=10m ./a && go test -timeout=2h ./b", "ci.yml:1 sets 2h"},
		{"Windows binary", "ci.yml", "go.exe test -timeout=31m ./...", "ci.yml:1 sets 31m"},
	} {
		got := strings.Join(formerTimeoutFindings(workflowFile{Name: tc.file, Data: []byte(tc.text)}), "\n")
		if tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
			t.Errorf("%s: findings %q; want %q", tc.name, got, tc.want)
		}
	}
}

// Joined errors keep their order, and only the invocations an arrival may date are parted off.
func TestSplitUnverifiable(t *testing.T) {
	first := unverifiableTestInvocation("a", 1, "one")
	second := unverifiableTestInvocation("a", 2, "two")
	other := errors.New("read failed")
	unread := unreadTestInvocation("a", 3, "three")
	datable, failed := splitUnverifiable(errors.Join(errors.Join(first, other), unread, second))
	if !slices.Equal(datable, []string{first.Error(), second.Error()}) || !slices.Equal(failed, []string{"read failed", unread.Error()}) {
		t.Fatalf("datable = %q, failed = %q", datable, failed)
	}
	many := make([]error, maxTimeoutErrorParts)
	for i := range many {
		many[i] = first
	}
	if datable, failed := splitUnverifiable(errors.Join(many...)); datable != nil || len(failed) != 1 {
		t.Fatalf("past the walk's bound: %d datable, %d failed; want nothing datable", len(datable), len(failed))
	}
	if datable, failed := splitUnverifiable(nil); datable != nil || failed != nil {
		t.Fatalf("nil error: %q, %q", datable, failed)
	}
}

// Adoption dates a file an entry can name that the former scan accepted, or that a live ordinary
// entry of that very file excepts, on its last day still.
func TestAdoptionDates(t *testing.T) {
	entry := func(path, expires string) []config.Exception {
		return []config.Exception{{Rule: config.ExceptionRuleTestTimeout, Path: path, Expires: expires}}
	}
	for _, tc := range []struct {
		name, path string
		refused    bool
		entries    []config.Exception
		want       bool
	}{
		{"accepted by the former scan", "Makefile", false, nil, true},
		{"refused", "Makefile", true, nil, false},
		{"refused and excepted", "Makefile", true, entry("Makefile", "2026-10-18"), true},
		{"refused, last day of its entry", "Makefile", true, entry("Makefile", "2026-10-15"), true},
		{"refused, day after its entry", "Makefile", true, entry("Makefile", "2026-10-14"), false},
		{"refused, another file excepted", "Makefile", true, entry("ci.yml", "2026-10-18"), false},
		{"glob character in the name", ".github/workflows/[bot] ci.yml", false, nil, false},
		{"backslash in the name", `.github/workflows/a\b.yml`, false, nil, false},
	} {
		if got := AdoptionDates(tc.entries, tc.path, tc.refused, timeoutsToday); got != tc.want {
			t.Errorf("%s: AdoptionDates = %v; want %v", tc.name, got, tc.want)
		}
	}
}
