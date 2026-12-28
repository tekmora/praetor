// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// shellGitWordEnd finds the places where the walk can ask for a call of git: the ends of "am" and "commit".
var shellGitWordEnd = regexp.MustCompile(`(?:am|commit)\b`)

// TestShellReaderGitCallAtCommandEndScansOnce counts the bytes read when the first query already reaches the last word.
func TestShellReaderGitCallAtCommandEndScansOnce(t *testing.T) {
	command := "git -c user.name=" + strings.Repeat("x", 32744) + " commit"
	read, before := 0, shellScanned
	shellScanned = func(step string, size int) {
		if step == "commit" {
			read += size
		}
	}
	defer func() { shellScanned = before }()
	for _, suffix := range []string{"", "\n", "   ", " -m message", " && echo done"} {
		read = 0
		walk := newShellSpans(command + suffix)
		if !walk.callsGit(len(command)) || read != len(command) {
			t.Errorf("suffix %q: git call read %d bytes, want one pass over %d", suffix, read, len(command))
		}
	}
	word := " -m" + strings.Repeat("x", 32768)
	for _, row := range []struct{ prefix, suffix string }{
		{"git -C am", word}, {"git -C am -C am", word}, {"git -c commit -C am", word}, {"git -C am -C am -C am", word},
		{"git -c user.name=" + strings.Repeat("x", 32739) + " -C am -C am", " -m '" + strings.Repeat(".", 32768) + "'"},
	} {
		read = 0
		prefix := row.prefix
		full := prefix + " commit"
		walk := newShellSpans(full + row.suffix)
		for _, match := range shellGitWordEnd.FindAllStringIndex(prefix, -1) {
			if walk.callsGit(match[1]) {
				t.Fatalf("option mistaken for a call in %q", prefix)
			}
		}
		if !walk.callsGit(len(full)) || read > 12*len(full) {
			t.Errorf("prefix %.30q: searched %d bytes for a %d-byte call before a long message", prefix, read, len(full))
		}
	}
}

// shellGitCallRows are the commands of the existing tables.
func shellGitCallRows(t *testing.T) []string {
	t.Helper()
	var rows []string
	for _, c := range shellInputCases(t) {
		rows = append(rows, c.Command)
	}
	for _, c := range slices.Concat(heredocWordCases(), heredocEndCases(), heredocReadCases()) {
		rows = append(rows, c.text())
	}
	for _, c := range slices.Concat(commitSegmentCases(), fallbackSegmentCases(), roundFourSegmentCases(), roundFiveSegmentCases(),
		roundSevenSegmentCases(), roundEightSegmentCases(), roundNineSegmentCases(), roundTenSegmentCases(), redirectSegmentCases()) {
		rows = append(rows, c.command)
	}
	for _, c := range refusalCases() {
		rows = append(rows, c.command)
	}
	return rows
}

// shellGitCallRandomCommand puts calls of git, their options, quotes, joined lines and signs together at random.
func shellGitCallRandomCommand(random *rand.Rand) string {
	words := []string{
		"git", "git", "git", "am", "am", "commit", "commit", "-c", "-C", "x", "--no-pager", "--a=b", "-p", `"p q"`, "'git am'",
		`"git`, "git'", "committed", "amx", "am-1", "\u00e9", "=", "echo", "grep", "\\\n", "\\\r\n", `\`, `"`, "'", ";", "|", "&",
		"<", ">", "(", ")", "$(", "\n", "#",
	}
	gaps := []string{" ", " ", " ", " ", "\t", "", "\n"}
	var command strings.Builder
	for range 1 + random.IntN(24) {
		command.WriteString(words[random.IntN(len(words))])
		command.WriteString(gaps[random.IntN(len(gaps))])
	}
	return command.String()
}

// compareGitCalls asks callsGit and the search it replaced at every end of "am" and "commit" behind start, in the walk's order.
func compareGitCalls(t *testing.T, command string, start int) (asked, found int) {
	t.Helper()
	walk := newShellSpans(command)
	walk.start = start
	for _, at := range shellGitWordEnd.FindAllStringIndex(command[start:], -1) {
		end := start + at[1]
		want := shellCommitPattern.MatchString(joinLineContinuations(command[start:end]))
		if got := walk.callsGit(end); got != want {
			t.Errorf("command %q from %d to %d: callsGit %v, the whole search %v", command, start, end, got, want)
		}
		asked++
		if want {
			found++
		}
	}
	return asked, found
}

// TestShellReaderGitCallMatchesTheWholeSearch holds callsGit to the search it replaced, which read the command from its start up
// to the word at every "am" and "commit": over the rows of the existing tables and 20,000 random commands of a fixed seed, from
// the start of each and from behind every line end and list sign.
func TestShellReaderGitCallMatchesTheWholeSearch(t *testing.T) {
	random := rand.New(rand.NewPCG(20261226, 1))
	commands := shellGitCallRows(t)
	// A cut that ends a word early finds a call of git that the whole command lacks: each pad puts the search window on another
	// byte of the word behind "git", with a digit, an underscore and a capital behind "am" and "commit".
	for pad := range 16 {
		for _, word := range []string{"am_", "am9", "amX", "commit_", "commit2", "commitX"} {
			commands = append(commands, strings.Repeat("x", pad)+" am git "+word+" am commit")
		}
	}
	for range 20000 {
		commands = append(commands, shellGitCallRandomCommand(random))
	}
	asked, found := 0, 0
	for _, command := range commands {
		for start := 0; start < len(command) && !t.Failed(); {
			a, f := compareGitCalls(t, command, start)
			asked, found = asked+a, found+f
			next := strings.IndexAny(command[start:], "\n;|&")
			if next < 0 {
				break
			}
			start += next + 1
		}
	}
	t.Logf("%d commands, %d questions, %d with a call of git", len(commands), asked, found)
	if found == 0 || found == asked {
		t.Fatalf("%d of %d questions find a call: the commands compare nothing", found, asked)
	}
}

// TestShellReaderGitCallEndsWithItsCommand keeps a call of git found in one command from serving the next one.
func TestShellReaderGitCallEndsWithItsCommand(t *testing.T) {
	builtin := policy(t)
	for _, command := range []string{"git am; echo am $x", "git commit -m x; echo commit $x", "git am\necho am $x"} {
		if verdict := builtin.Command(command); verdict.Outcome != Allow {
			t.Errorf("%q: outcome %v: %s", command, verdict.Outcome, verdict.Reason)
		}
	}
	if verdict := builtin.Command("echo am; git am $x"); verdict.Outcome != Deny {
		t.Errorf("arguments unknown behind git am: outcome %v, want a refusal", verdict.Outcome)
	}
}

// TestShellReaderProgramNameEndsWithItsCommand holds the name read once per command to the command it was read in. A name kept
// into the next command, or kept from before the command had a first word, changes these verdicts.
func TestShellReaderProgramNameEndsWithItsCommand(t *testing.T) {
	builtin := policy(t)
	for command, want := range map[string]Outcome{
		"git log; eval git commit -m -n": Deny,
		"grep x f; git commit -m -n":     Allow,
		"echo x\ngit commit -m -n":       Allow,
		">am git commit -m -n":           Allow,
		"<commit git commit -m -n":       Allow,
	} {
		if verdict := builtin.Command(command); verdict.Outcome != want {
			t.Errorf("%q: outcome %v, want %v: %s", command, verdict.Outcome, want, verdict.Reason)
		}
	}
}
