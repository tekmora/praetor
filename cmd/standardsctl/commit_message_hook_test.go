// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

// adoptedMessageScript is the script of the commit-msg job in an adopted repository, below lefthook's default source folder.
const adoptedMessageScript = ".lefthook/commit-msg/praetor-message.sh"

// commitMessageHook runs the commit-msg job of root's lefthook.yml with the arguments git hands the hook, the way lefthook does: a
// script job gets them as the arguments of its script (lefthook 2.1.14, internal/run/controller/command/build_script.go), a run
// line gets none. It returns the exit code and the output.
func commitMessageHook(t *testing.T, root string, args ...string) (int, string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "lefthook.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		CommitMsg struct {
			Jobs []struct {
				Script string `yaml:"script"`
				Runner string `yaml:"runner"`
			} `yaml:"jobs"`
			Commands map[string]struct {
				Run string `yaml:"run"`
			} `yaml:"commands"`
		} `yaml:"commit-msg"`
	}
	if err := yaml.Unmarshal(data, &config); err != nil {
		t.Fatalf("parse lefthook.yml: %v", err)
	}
	if jobs := config.CommitMsg.Jobs; len(jobs) == 1 && jobs[0].Script != "" {
		script := filepath.Join(root, ".lefthook", "commit-msg", jobs[0].Script)
		return runProcess(t, root, jobs[0].Runner, append([]string{script}, args...)...)
	}
	command, ok := config.CommitMsg.Commands["message-policy"]
	if !ok {
		t.Fatalf("lefthook.yml has no commit-msg job:\n%s", data)
	}
	return runProcess(t, root, "sh", "-c", command.Run)
}

// adoptedForMessages is an adopted repository whose engine on PATH is the one under test.
func adoptedForMessages(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stubs required")
	}
	root, _ := adoptedRepository(t, map[string]string{"README.md": "# Demo\n"})
	t.Setenv("PATH", scannerlessPath(t))
	return root
}

// TestAdoptedCommitMessageHook runs the commit-msg job that adoption writes, in the main worktree and in a linked one whose path holds
// a blank, parentheses, a quote and a dollar sign, on the path git hands the hook there. The pass line names that file. A CRLF
// checkout of the script runs as well (Order: engine-adoption-commit-msg-render-20261229).
func TestAdoptedCommitMessageHook(t *testing.T) {
	root := adoptedForMessages(t)
	linked := filepath.Join(t.TempDir(), `my copy (2) $HOME "x"`, "kit")
	gitText(t, root, "add", "-A")
	commit := gitText(t, root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit-tree", "-m", "fixture", gitText(t, root, "write-tree"))
	gitText(t, root, "update-ref", "HEAD", commit) // plumbing: the hooks of the adopted repository are not what is tested here
	gitText(t, root, "worktree", "add", "-q", "--detach", linked)
	wide := "The body line is one hundred and nine columns wide and went as far as the landing before anything refused it."
	for _, tc := range []struct{ name, message, refusal string }{
		{"good", "fix: a\n\nA short body.\n\n" + fixtureSignoff, ""},
		{"merge by git", "Merge branch 'main' into topic\n", ""},
		{"wide body", "fix: a\n\n" + wide + "\n\n" + fixtureSignoff, "commit body line 3 is 109 columns"},
		{"no sign-off", "fix: a\n\nA short body.\n", "lacks a DCO sign-off"},
		{"no merge", "Merge stuff\n", "lacks a DCO sign-off"},
		{"other subject", "changed things\n\n" + fixtureSignoff, "Commit subject must be"},
	} {
		for _, checkout := range []string{root, linked} {
			assertMessageHook(t, checkout, gitText(t, checkout, "rev-parse", "--git-path", "COMMIT_EDITMSG"), tc.message, tc.refusal)
		}
	}
	crlfScript(t, root)
	assertMessageHook(t, root, ".git/COMMIT_EDITMSG", "fix: a\n\n"+fixtureSignoff, "")
	assertMessageHook(t, root, ".git/COMMIT_EDITMSG", "fix: a\n", "lacks a DCO sign-off")
}

// assertMessageHook writes message to file, hands file to the hook of checkout and checks the verdict: a pass names file, a refusal
// says why.
func assertMessageHook(t *testing.T, checkout, file, message, refusal string) {
	t.Helper()
	path := file
	if !filepath.IsAbs(path) {
		path = filepath.Join(checkout, path)
	}
	if err := os.WriteFile(path, []byte(message), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := commitMessageHook(t, checkout, file)
	want := refusal
	if refusal == "" {
		want = "[PASS] The commit message in " + file + " meets"
	}
	if (code == 0) != (refusal == "") || !strings.Contains(out, want) {
		t.Errorf("%s: %q: exit %d, want %q\n%s", checkout, message, code, want, out)
	}
}

// crlfScript rewrites the script of the commit-msg job in root as a checkout under core.autocrlf leaves it.
func crlfScript(t *testing.T, root string) {
	t.Helper()
	text := readFixtureFile(t, root, adoptedMessageScript)
	writeFixtureFile(t, root, adoptedMessageScript, strings.ReplaceAll(text, "\n", "\r\n"))
}

// TestAdoptedCommitMessageHook_GitGuiFile: git gui hands .git/GITGUI_EDITMSG to the commit-msg hook (git-gui lib/commit.tcl). The job
// judges that file and no other: not the COMMIT_EDITMSG an earlier commit left behind, and also where there is none
// (Order: engine-adoption-commit-msg-render-20261229).
func TestAdoptedCommitMessageHook_GitGuiFile(t *testing.T) {
	root := adoptedForMessages(t)
	good, bad := "fix: a\n\nA short body.\n\n"+fixtureSignoff, "wip\n"
	earlier := filepath.Join(root, ".git", "COMMIT_EDITMSG")
	if err := os.Remove(earlier); err != nil {
		t.Fatal(err)
	}
	assertMessageHook(t, root, ".git/GITGUI_EDITMSG", good, "")
	writeFixtureFile(t, root, ".git/COMMIT_EDITMSG", good)
	assertMessageHook(t, root, ".git/GITGUI_EDITMSG", bad, "Commit subject must be")
	writeFixtureFile(t, root, ".git/COMMIT_EDITMSG", bad)
	assertMessageHook(t, root, ".git/GITGUI_EDITMSG", good, "")
}

// TestAdoptedCommitMessageHook_OlderEngine: an engine of an earlier release takes exactly one file argument. The job hands it the file
// git handed the hook, so a repository pinned to such an engine keeps committing
// (Order: engine-adoption-commit-msg-render-20261229).
func TestAdoptedCommitMessageHook_OlderEngine(t *testing.T) {
	root := adoptedForMessages(t)
	stubs := t.TempDir()
	stub := writeFixtureFile(t, stubs, "praetorctl", "#!/bin/sh\n"+
		"[ \"$1 $2\" = \"forge check-message\" ] || exit 3\n"+
		"[ \"$#\" -eq 3 ] || { echo 'exactly one file required' >&2; exit 1; }\n"+
		"echo \"older engine read: $3\"\ntest -f \"$3\"\n")
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a stub run through PATH needs the owner execute bit
	if err := os.Chmod(stub, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", stubs+string(os.PathListSeparator)+os.Getenv("PATH"))
	handed := "a message (1) of $HOME"
	writeFixtureFile(t, root, handed, "fix: a\n")
	if code, out := commitMessageHook(t, root, handed); code != 0 || !strings.Contains(out, "older engine read: "+handed+"\n") {
		t.Errorf("the older engine did not get the file: exit %d\n%s", code, out)
	}
	if code, out := commitMessageHook(t, root, "gone"); code == 0 {
		t.Errorf("a file that is not there passed\n%s", out)
	}
}

// gitText runs git in dir and returns what it prints.
func gitText(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := util.RunGit(t.Context(), dir, args...)
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return out
}
