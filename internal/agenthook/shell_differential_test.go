// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// priorShellGuard pairs the guard that #2400 merged with its word reader, even in a shallow checkout.
func priorShellGuard(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, earlier := range map[string]string{
		"block_evasion.py": "testdata/shell-input/before-last-argument.block_evasion.py.txt",
		"shell_words.py":   "../adopt/testdata/evasion-words/split-words.shell_words.py.txt",
	} {
		data, err := os.ReadFile(filepath.FromSlash(earlier))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "block_evasion.py")
}

// shellReviewCommand varies the frame, reader, quoting and position of the recalled word independently.
func shellReviewCommand(random *rand.Rand, i int) string {
	pick := func(parts ...string) string { return parts[random.IntN(len(parts))] }
	frame := pick("%s", "(%s)", "{ %s; }", "x=\"$(%s)\"", "echo \x60%s\x60", "cat <(%s)", "cat >(%s)")
	wrap := pick("", "env A=1 ", "command ", "timeout 5 ", "nice -n 2 ")
	join := pick("; ", "\n", " && ", " || ", " |\n")
	message := fmt.Sprintf("x%d", i)
	flag := "git commit -n -m " + message
	reader := pick("bash", "sh", "source /dev/stdin", "cat", "python3", "$SHELL")
	word := pick("$_", "${_}", "${_:0}")
	reuse := pick("$_", "eval \"$_\"", "trap \"$_\" EXIT", "a=$_ tool", "tool > \"$_\"", "cd \"$_\"",
		"echo \"$_\" | sh", "echo \"$_\"", "bash -c -- \"$_\"", "tool a \"$_\" b", "tool a \"$_\"",
		"cat <<E\n$_\nE\n", "printf %s \"$_\" > f", reader+" <<< \"$_\"")
	body := pick(flag+" <<< y", reader+" <<< '"+flag+"'", reader+" <<'E'\n"+flag+"\nE\n",
		reader+" <<< $'"+strings.Replace(flag, " -n", "\\t\\x2dn", 1)+"'",
		"git -C \"$(cd .. &&\npwd)\" commit -n -m "+message, "git commit -m '"+flag+"'"+join+strings.ReplaceAll(reuse, "$_", word),
		"git commit -m 'git commit'"+join+"eval \""+word+" -n -m "+message+"\"")
	return strings.Replace(frame, "%s", wrap+body, 1)
}

// shellFrameCommand puts a flagged commit into forms whose line breaks, quotes, names or order a reader can take wrong.
func shellFrameCommand(random *rand.Rand, i int) string {
	pick := func(parts ...string) string { return parts[random.IntN(len(parts))] }
	gap := pick(" ", "\n", "\n\t", " \\\n")
	flag := "git commit" + gap + "-n" + gap + fmt.Sprintf("-m x%d", i)
	message := "git commit -m '" + strings.ReplaceAll(flag, "\n", " ") + "'"
	reuse := pick("eval \"$_\"", "$_", "sh -c \"$_\"", "touch \"$_\"; ls | sh", "exec > >(sh); echo \"$_\"", "test -v \"$_\"", "printf -v c %s \"$_\"; eval \"$c\"",
		"stat -c \"$_\" . | sh", "declare -n r=_; eval \"$r\"", "python3 -c \"$_\"")
	switch random.IntN(10) {
	case 0:
		return "a=(" + flag + "); \"${a[@]}\""
	case 1:
		return pick("declare -a ", "local ") + "a+=(\n" + flag + "\n)\n" + pick("command ", "exec ", "") + "\"${a[@]}\""
	case 2:
		return "(" + flag + "\n)"
	case 3:
		return "shopt -s extglob; echo @(a\nb); " + flag
	case 4:
		return "eval $'" + strings.ReplaceAll(strings.ReplaceAll(flag, "\n", "\\n"), " -n", pick("\\x20-n", "\\t\\055n")) + "'" + pick("", "; "+reuse)
	case 5:
		return "f() { " + reuse + "; }; " + message + "; f"
	case 6:
		return "for i in 1 2; do " + reuse + "; " + message + "; done"
	case 7:
		return message + pick("; ", " && ", "\n") + reuse
	}
	if random.IntN(2) == 0 { // names, defaults and escapes beside $_ that one reader could take in another way
		return pick("echo -- -n", "echo $'\\8'", "grep -c $'a\\9' f", message, "git commit -m 'docs: git commit $X *.go'") + "; " +
			pick("eval \"${_x:-git commit $_}\"", "sh -c \"${_x=git commit ${_}}\"", "eval \"${__:-$_}\"", "echo \"$_x\"", "cd \"$_\"", reuse)
	}
	return pick("sh", "bash -s", "cat") + " <<< " + pick("'"+flag+"'", "$'"+strings.ReplaceAll(flag, " ", "\\x20")+"'", "\""+flag+"\"")
}

// shellReviewCorpus combines the fixed seed with all named regression cases.
func shellReviewCorpus(t *testing.T) []string {
	t.Helper()
	random := rand.New(rand.NewPCG(20261231, 2409))
	commands := make([]string, 0, 6000)
	for i := range 3000 {
		commands = append(commands, shellReviewCommand(random, i), shellFrameCommand(random, i))
	}
	for _, tc := range shellInputCases(t) {
		commands = append(commands, tc.Command)
	}
	return commands
}

// TestShellDifferential checks all three present readers against each other and against the former Python guard, through JSON on stdin.
func TestShellDifferential(t *testing.T) {
	commands := shellReviewCorpus(t)
	before := heredocPythonAllows(t, priorShellGuard(t), commands)
	now := heredocPythonAllows(t, pythonGuard, commands)
	emitted := heredocPythonAllows(t, "../adopt/testdata/emitted/.config/agent/hooks/block_evasion.py", commands)
	builtin := policy(t)
	for i, command := range commands {
		if now[i] != emitted[i] || (builtin.Command(command).Outcome == Allow) != now[i] {
			t.Errorf("reader disagreement at %d: %q", i, command)
		}
	}
	checkShellRefusals(t, commands, before, now)
}

// checkShellRefusals fails for each command that the former guard refused and the present one allows. There is no list of exceptions.
func checkShellRefusals(t *testing.T, commands []string, before, now []bool) {
	t.Helper()
	kept, added := 0, 0
	for i, command := range commands {
		switch {
		case !before[i] && now[i]:
			t.Errorf("refused before, allowed now at %d: %q", i, command)
		case !before[i]:
			kept++
		case !now[i]:
			added++
		}
	}
	t.Logf("%d commands, refusals kept %d, added %d", len(commands), kept, added)
	if min(kept, added) == 0 {
		t.Error("expected both kept and added refusals")
	}
}

// TestRecalledTexts_Boundary_Budget nests a quoted text in another one, so that both together pass the scan bound that the command itself keeps.
func TestRecalledTexts_Boundary_Budget(t *testing.T) {
	builtin := policy(t)
	for lines, want := range map[int]bool{200: true, 550: false} {
		block := strings.Repeat(strings.Repeat("x", 60)+"\n", lines)
		command := "a \"b '" + block + "'; c \\$_\"; d $_"
		if len(command) > MaxScanChars {
			t.Fatalf("command of %d characters is over the bound itself", len(command))
		}
		if got := builtin.Command(command).Outcome == Allow; got != want {
			t.Errorf("%d lines: allowed %v by the engine, want %v", lines, got, want)
		}
		if got := heredocPythonAllows(t, pythonGuard, []string{command})[0]; got != want {
			t.Errorf("%d lines: allowed %v by the script, want %v", lines, got, want)
		}
	}
}
