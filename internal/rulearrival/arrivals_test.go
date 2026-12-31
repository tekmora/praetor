// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package rulearrival

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

const goodRow = `arrivals:
  - id: "one"
    rule: "test-timeout"
    commit: "c4dd0c4"
    category: "C"
    change: "state the timeout"
`

// Positive: the embedded register parses, holds its seeded row, and each row that names a commit
// names one the engine checkout holds.
func TestRows_Positive_EmbeddedRegister(t *testing.T) {
	rows, err := Rows()
	if err != nil {
		t.Fatal(err)
	}
	seeded, err := Find("test-timeout-verifiable")
	want := Row{ID: "test-timeout-verifiable", Rule: "test-timeout", Commit: "c4dd0c4a0", Category: "C", Change: seeded.Change}
	if err != nil || seeded != want || seeded.Days() != 10 {
		t.Fatalf("seeded row = %+v, %v", seeded, err)
	}
	engine := filepath.Join("..", "..")
	for _, row := range rows {
		if row.Commit == "" {
			continue
		}
		commit, err := util.ResolveGitCommit(t.Context(), engine, row.Commit)
		if err != nil {
			t.Skipf("the engine sources are no git checkout here: %v", err)
		}
		if commit == "" && !shallow(t, engine) {
			t.Errorf("row %s names commit %s, which the engine checkout does not hold", row.ID, row.Commit)
		}
	}
}

// shallow reports whether the checkout at dir has cut history.
func shallow(t *testing.T, dir string) bool {
	t.Helper()
	out, err := util.RunGitProbe(t.Context(), dir, 64, "rev-parse", "--is-shallow-repository")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out.Stdout)) == "true"
}

// Negative: an unknown field, a double id, an unknown category, a bad commit and missing texts
// are refused by name.
func TestParse_Negative_RefusedByName(t *testing.T) {
	swap := func(old, changed string) string { return strings.Replace(goodRow, old, changed, 1) }
	cases := map[string]struct{ body, want string }{
		"unknown field":    {goodRow + "    window: 3\n", "field window not found"},
		"double id":        {goodRow + strings.TrimPrefix(goodRow, "arrivals:\n"), `repeats id "one"`},
		"unknown category": {swap(`"C"`, `"E"`), `category "E" is unknown`},
		"category A":       {swap(`"C"`, `"A"`), `category "A" is unknown`},
		"bad commit":       {swap(`"c4dd0c4"`, `"c4dd0c4^"`), `commit "c4dd0c4^" is no commit id`},
		"upper commit":     {swap(`"c4dd0c4"`, `"C4DD0C4"`), `commit "C4DD0C4" is no commit id`},
		"short commit":     {swap(`"c4dd0c4"`, `"c4dd0c"`), `commit "c4dd0c" is no commit id`},
		"bad id":           {swap(`"one"`, `"One row"`), `id "One row"`},
		"no rule":          {swap(`"test-timeout"`, `""`), `rule "" is no exceptions rule name`},
		"bad release":      {goodRow + "    release: \"next\"\n", `release "next" is no release tag`},
		"no change":        {swap(`"state the timeout"`, `" "`), "change must be one line"},
		"long change":      {swap("state the timeout", strings.Repeat("x", maxChangeBytes+1)), "change must be one line"},
		"empty":            {"", "arrival register"},
	}
	for name, tc := range cases {
		if _, err := Parse([]byte(tc.body)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v; want %q", name, err, tc.want)
		}
	}
}

// Boundary: the longest change and commit id and a release tag are accepted; an unknown id is not
// found.
func TestParse_Boundary_Longest(t *testing.T) {
	body := strings.Replace(goodRow, "state the timeout", strings.Repeat("x", maxChangeBytes), 1)
	body = strings.Replace(body, "c4dd0c4", strings.Repeat("a", 40), 1) + "    release: \"v1.2.3\"\n"
	rows, err := Parse([]byte(body))
	if err != nil || len(rows) != 1 || rows[0].Release != "v1.2.3" {
		t.Fatalf("Parse = %+v, %v", rows, err)
	}
	if _, err := Find("no-such-row"); !errors.Is(err, ErrUnknownRow) {
		t.Fatalf("Find of an unknown row: %v", err)
	}
}

// git runs one git command of a fixture under an environment no user setting reaches.
func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	bounded, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	ctx, err := util.WithCommandEnvironment(bounded, testsupport.HermeticGitEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	argv := append([]string{"-c", "user.name=Arrival fixture", "-c", "user.email=arrival@example.invalid"}, args...)
	out, err := util.RunGitBytes(ctx, dir, 4096, argv...)
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out.Stderr)
	}
	return strings.TrimSpace(string(out.Stdout))
}

// commitRegister commits body as the register, or nothing when body is empty, and returns the commit.
func commitRegister(t *testing.T, dir, body string) string {
	t.Helper()
	if body != "" {
		full := filepath.Join(dir, filepath.FromSlash(Path))
		if err := util.MkdirAllContext(t.Context(), filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		git(t, dir, "add", "-A")
	}
	git(t, dir, "commit", "-q", "--allow-empty", "--no-gpg-sign", "-m", "engine")
	return git(t, dir, "rev-parse", "HEAD")
}

// engineHistory is three engine commits: before the register, with row one, with rows one and two.
func engineHistory(t *testing.T) (dir, none, one, two string) {
	t.Helper()
	dir = t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	none = commitRegister(t, dir, "")
	one = commitRegister(t, dir, "arrivals:\n  - id: \"one\"\n    later_field: true\n")
	two = commitRegister(t, dir, "arrivals:\n  - id: \"one\"\n  - id: \"two\"\n")
	return dir, none, one, two
}

// A row with a commit is new until the previous pin contains it; a row without one is new until
// the register at the previous pin holds its id.
func TestNewSince(t *testing.T) {
	dir, none, one, two := engineHistory(t)
	dated := Row{ID: "dated", Commit: one}
	first := Row{ID: "one"}
	added := Row{ID: "two"}
	cases := []struct {
		name string
		row  Row
		pin  string
		want bool
	}{
		{"commit newer than the pin", dated, none, true},
		{"pin is the commit", dated, one, false},
		{"pin contains the commit", dated, two, false},
		{"pin before the register", first, none, true},
		{"register at the pin holds the id", first, one, false},
		{"register at the pin lacks the id", added, one, true},
		{"later register holds the id", added, two, false},
		{"abbreviated pin", first, one[:12], false},
	}
	for _, tc := range cases {
		got, err := tc.row.NewSince(t.Context(), dir, tc.pin)
		if err != nil || got != tc.want {
			t.Errorf("%s: NewSince = %v, %v; want %v", tc.name, got, err, tc.want)
		}
	}
}

// Negative: a pin or a row commit the checkout does not hold is refused by name, and so is an
// answer a shallow checkout cannot give.
func TestNewSince_Negative_UnansweredIsRefused(t *testing.T) {
	dir, _, one, two := engineHistory(t)
	absent := strings.Repeat("0123456789", 4)
	if _, err := (Row{ID: "one"}).NewSince(t.Context(), dir, absent); err == nil || !strings.Contains(err.Error(), "the previous engine pin "+absent) {
		t.Errorf("absent pin: %v", err)
	}
	if _, err := (Row{ID: "dated", Commit: absent}).NewSince(t.Context(), dir, one); err == nil || !strings.Contains(err.Error(), "register row dated") {
		t.Errorf("absent row commit: %v", err)
	}
	clone := t.TempDir()
	git(t, clone, "clone", "-q", "--no-local", "--depth=2", dir, ".")
	if _, err := (Row{ID: "dated", Commit: two}).NewSince(t.Context(), clone, one); err == nil || !strings.Contains(err.Error(), "shallow") {
		t.Errorf("shallow checkout: %v", err)
	}
}
