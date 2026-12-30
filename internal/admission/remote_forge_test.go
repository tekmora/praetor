// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// forgeProbeEnv names the folder whose forge the test binary prints instead of running tests (TestMain): that is the step
// of these tests, and it asks what an audit asks.
const forgeProbeEnv = "PRAETOR_TEST_FORGE_FOLDER"

const (
	githubOrigin  = "https://github.com/acme/kit.git"
	unknownOrigin = "https://code.example.org/acme/kit.git"
	refusedForge  = "refused"
	// forgeSSH writes down what it is given and runs the command here, as another host: without the user's git configuration.
	forgeSSH = `#!/bin/sh
for word; do command=$word; printf '%s\n' "$word"; done >"$FORGE_SENT"
export GIT_CONFIG_GLOBAL=/dev/null
exec sh -c "$command"
`
)

// forgeAnswer is the forge of folder as config.AuditedRepositoryForge gives it, or refusedForge for its named refusal.
func forgeAnswer(ctx context.Context, folder string) string {
	forge, err := config.AuditedRepositoryForge(ctx, folder)
	switch {
	case errors.Is(err, config.ErrForgeUndeclared):
		return refusedForge
	case err != nil:
		return "error: " + err.Error()
	}
	return string(forge)
}

// forgeManifestText is a manifest that declares forge, "" for none.
func forgeManifestText(forge string) string {
	if forge != "" {
		forge = "  forge: " + forge + "\n"
	}
	return "version: 1\nrepository:\n  owner: acme\n  name: kit\n" + forge
}

// writeForgeFile writes a file of a fixture and returns its path.
func writeForgeFile(t *testing.T, dir, name, text string) string {
	t.Helper()
	file := filepath.Join(dir, name)
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// forgeCheckout makes a checkout with one commit that holds a manifest declaring declared, and then runs commands in it.
func forgeCheckout(t *testing.T, declared, origin string, commands ...[]string) string {
	t.Helper()
	dir := t.TempDir()
	writeForgeFile(t, dir, config.ManifestFileName, forgeManifestText(declared))
	testsupport.InitGitRepoWithOrigin(t, dir, origin)
	testsupport.RunFixtureGit(t, dir, append([][]string{{"add", "."}, {"commit", "-q", "-m", "fixture"}}, commands...)...)
	return dir
}

// forgeRun is what a remote step gave: said is its output, told its standard error, sent the words ssh got, and all every text of the run.
type forgeRun struct {
	code                       int
	err                        error
	said, told, sent, all, own string
}

// runForge sends argv from checkout to an executor that forgeSSH stands for. The user's git configuration holds settings.
// The step asks for the forge of folder, and own is the answer here.
func runForge(t *testing.T, checkout, settings, folder string, argv ...string) forgeRun {
	t.Helper()
	skipUnlessWorkspaceHost(t)
	root, fixture := t.TempDir(), t.TempDir()
	writeForgeFile(t, fixture, "memory.max", "1\n")
	ssh, sent := writeForgeFile(t, fixture, "ssh", forgeSSH), filepath.Join(fixture, "sent")
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a stub run through PATH needs the owner execute bit
	if err := os.Chmod(ssh, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fixture+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Chdir(checkout)
	ctx, err := util.WithCommandEnvironment(t.Context(), append(testsupport.HermeticGitEnv(t), "PRAETOR_ADMIT_CGROUP_DIR="+fixture, "PRAETOR_ADMIT_GOCACHE_KIB=0",
		"FORGE_SENT="+sent, forgeProbeEnv+"="+folder, "GIT_CONFIG_GLOBAL="+writeForgeFile(t, fixture, "planted-settings", settings)))
	if err != nil {
		t.Fatal(err)
	}
	run := forgeRun{own: forgeAnswer(ctx, folder)}
	var stdout, stderr bytes.Buffer
	executor := Executor{Name: "fixture", SSHHost: "fixture", SSHUser: "fixture", WorkspaceRoot: root, MemoryGiB: 1, Class: "cpu-offload"}
	step := Step{Argv: argv, Limits: Limits{MemoryHigh: "1G", MemoryMax: "1G", MemorySwapMax: "0"}, Stdout: &stdout, Stderr: &stderr}
	run.code, run.err = RunRemote(ctx, executor, step, time.Minute, 1, 1)
	words, err := os.ReadFile(sent) // #nosec G304 -- a file of this test
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	run.said, run.told, run.sent = stdout.String(), stderr.String(), string(words)
	run.all = run.said + run.told + run.sent
	if run.err != nil {
		run.all += run.err.Error()
	}
	if files, err := os.ReadDir(root); err != nil || len(files) != 0 {
		t.Errorf("workspace was not cleaned: %v, %v", files, err)
	}
	return run
}

// probeStep is the words of a step that prints the forge and then the git configuration of the workspace.
func probeStep() []string {
	return []string{"sh", "-c", `"$1" && cat .git/config`, "probe", os.Args[0]}
}

// TestRunRemote_ForgeOfTheCheckout compares the answer an audit gets on an executor with the one it gets here. No text of the
// run, and not the configuration of the workspace, holds a part of an address or of the user's settings.
func TestRunRemote_ForgeOfTheCheckout(t *testing.T) {
	const github = string(config.ForgeGitHub)
	for _, tc := range []struct{ name, declared, origin, upstream, settings, want, goes string }{
		{"declared forge", "forgejo", unknownOrigin, "", "", "forgejo", ""},
		{"declared forge without an origin", "gitlab", "", "", "", "gitlab", ""},
		{"declared forge and GitHub origin", "forgejo", githubOrigin, "", "", "forgejo", github},
		{"GitHub origin", "", githubOrigin, "", "", github, github},
		{"GitHub in scp form", "", "git@github.com:acme/kit.git", "", "", github, github},
		{"GitHub over ssh with a port", "", "ssh://git@github.com:22/acme/kit.git", "", "", github, github},
		{"unknown host", "", unknownOrigin, "", "", refusedForge, ""},
		{"unknown host in scp form", "", "git@code.example.org:acme/kit.git", "", "", refusedForge, ""},
		{"host that starts like GitHub", "", "https://github.com.example.org/acme/kit.git", "", "", refusedForge, ""},
		{"local folder", "", "/srv/acme/kit.git", "", "", refusedForge, ""},
		{"no remote", "", "", "", "", refusedForge, ""},
		{"origin on GitHub, another remote elsewhere", "", githubOrigin, unknownOrigin, "", github, github},
		{"origin elsewhere, another remote on GitHub", "", unknownOrigin, githubOrigin, "", refusedForge, ""},
		{"no origin, another remote on GitHub", "", "", githubOrigin, "", refusedForge, ""},
		{"short form that insteadOf turns into GitHub", "", "gh:acme/kit.git", "", "[url \"https://github.com/\"]\n\tinsteadOf = gh:\n", refusedForge, ""},
		{"GitHub that insteadOf turns into a mirror", "", githubOrigin, "", "[url \"https://planted-mirror.example.org/\"]\n\tinsteadOf = https://github.com/\n", github, github},
		{"user and password on GitHub", "", "https://planted-user:planted-password@github.com/acme/kit.git", "", "", github, github},
		{"user and password on an unknown host", "", "https://planted-user:planted-password@code.example.org/acme/kit.git", "", "", refusedForge, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var commands [][]string
			if tc.upstream != "" {
				commands = append(commands, []string{"remote", "add", "upstream", tc.upstream})
			}
			run := runForge(t, forgeCheckout(t, tc.declared, tc.origin, commands...), tc.settings, ".", probeStep()...)
			answer, setting, _ := strings.Cut(run.said, "\n")
			if run.err != nil || run.code != 0 || run.own != tc.want || answer != tc.want {
				t.Fatalf("here %q, on the executor %q, want %q; status %d, %v\n%s", run.own, answer, tc.want, run.code, run.err, run.all)
			}
			if got := strings.Contains(setting, "workspaceForge = "+github+"\n"); got != (tc.goes != "") || strings.Contains(run.sent, config.WorkspaceForgeKey) != got {
				t.Errorf("the workspace names a kind: %t, want %q\n%s", got, tc.goes, run.all)
			}
			assertNoAddress(t, run)
		})
	}
}

// assertNoAddress fails when a text of the run holds a part of an address or of the user's settings.
func assertNoAddress(t *testing.T, run forgeRun) {
	t.Helper()
	for _, part := range []string{"planted", "example.org", "github.com/", "github.com:", "acme/kit", "git@"} {
		if strings.Contains(run.all, part) {
			t.Errorf("%q left the workstation or was printed:\n%s", part, run.all)
		}
	}
}

// TestRunRemote_ForgeDeclaredButNotStaged edits the manifest and stages nothing. The executor gets the staged one, so what the
// edit declares says nothing about the step.
func TestRunRemote_ForgeDeclaredButNotStaged(t *testing.T) {
	checkout := forgeCheckout(t, "", githubOrigin)
	writeForgeFile(t, checkout, config.ManifestFileName, forgeManifestText("gitlab"))
	run := runForge(t, checkout, "", ".", probeStep()...)
	if answer, _, _ := strings.Cut(run.said, "\n"); run.err != nil || run.own != "gitlab" || answer != "github" {
		t.Fatalf("here %q, on the executor %q, want gitlab and github: %v\n%s", run.own, answer, run.err, run.all)
	}
}

// TestRunRemote_ForgeOfAnotherCheckoutInside gives a folder of the tree an origin of its own. Its files are part of the workspace
// and its origin is not, so the executor refuses there and never answers with the kind of the checkout around it. The same holds
// for a submodule, which the executor gets as an empty folder.
func TestRunRemote_ForgeOfAnotherCheckoutInside(t *testing.T) {
	inside := []string{"env", "-C", "inner", os.Args[0]}
	for _, tc := range []struct {
		name, outer, inner, folder, own, want string
		submodule                             bool
		argv                                  []string
	}{
		{"folder of -C, elsewhere inside GitHub", githubOrigin, unknownOrigin, ".", "github", refusedForge, false, inside},
		{"folder of -C, GitHub inside elsewhere", unknownOrigin, githubOrigin, ".", refusedForge, refusedForge, false, inside},
		{"folder of -C is a submodule", githubOrigin, unknownOrigin, ".", "github", refusedForge, true, inside},
		{"folder the step names itself", githubOrigin, unknownOrigin, "inner", refusedForge, refusedForge, false, []string{os.Args[0]}},
		{"checkout around it", githubOrigin, unknownOrigin, ".", "github", "github", false, []string{os.Args[0]}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outer := forgeCheckout(t, "", tc.outer)
			inner := filepath.Join(outer, "inner")
			writeForgeFile(t, inner, config.ManifestFileName, forgeManifestText(""))
			if !tc.submodule {
				testsupport.RunFixtureGit(t, outer, []string{"add", "."})
			}
			testsupport.InitGitRepoWithOrigin(t, inner, tc.inner)
			if tc.submodule {
				testsupport.RunFixtureGit(t, inner, []string{"add", "."}, []string{"commit", "-q", "-m", "inner"})
				testsupport.RunFixtureGit(t, outer, []string{"add", "inner"})
			}
			run := runForge(t, outer, "", tc.folder, tc.argv...)
			if answer := strings.TrimSuffix(run.said, "\n"); run.err != nil || run.own != tc.own || answer != tc.want {
				t.Fatalf("here %q, on the executor %q, want %q and %q: %v\n%s", run.own, answer, tc.own, tc.want, run.err, run.all)
			}
		})
	}
}

// TestRunRemote_ForgeSettingsByHandStay writes both settings of a workspace into a checkout without an origin. The checkout gets
// the refusal it got before and none is sent, so the executor refuses too. The last case has all marks of a workspace, and not
// even then does admission take the kind from the setting.
func TestRunRemote_ForgeSettingsByHandStay(t *testing.T) {
	byHand := [][]string{{"config", config.RemoteWorkspaceKey, "true"}, {"config", config.WorkspaceForgeKey, "github"}}
	for _, tc := range []struct {
		name, origin, own string
		commands          [][]string
	}{
		{"on a branch", "", refusedForge, nil},
		{"on a branch, origin on another host", unknownOrigin, refusedForge, nil},
		{"on no branch", "", refusedForge, [][]string{{"checkout", "-q", "--detach"}}},
		{"like a workspace", "", "github", [][]string{{"branch", "-m", "fixture"}, {"checkout", "-q", "--detach"}, {"branch", "-q", "-D", "fixture"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := runForge(t, forgeCheckout(t, "", tc.origin, append(tc.commands, byHand...)...), "", ".", os.Args[0])
			if answer := strings.TrimSuffix(run.said, "\n"); run.err != nil || run.own != tc.own || answer != refusedForge {
				t.Fatalf("here %q, on the executor %q, want %q and %q: %v\n%s", run.own, answer, tc.own, refusedForge, run.err, run.all)
			}
			if strings.Contains(run.sent, config.WorkspaceForgeKey) {
				t.Errorf("a setting written by hand was sent:\n%s", run.sent)
			}
		})
	}
}

// TestRunRemote_ForgeOfAnOriginTheStepAdds: beside an origin remote on another host, with or without an owner in its path, the
// kind of the checkout no longer answers. A path on the executor names no host, so it leaves the kind as it is.
func TestRunRemote_ForgeOfAnOriginTheStepAdds(t *testing.T) {
	checkout := forgeCheckout(t, "", githubOrigin)
	for _, tc := range []struct{ origin, want string }{
		{"git://code.example.org/kit.git", refusedForge},
		{"git@code.example.org:kit.git", refusedForge},
		{unknownOrigin, refusedForge},
		{"/srv/acme/kit.git", "github"},
		{"file:///srv/acme/kit.git", "github"},
	} {
		run := runForge(t, checkout, "", ".", "sh", "-c", `git remote add origin "$1" && "$2"`, "origin", tc.origin, os.Args[0])
		if answer := strings.TrimSuffix(run.said, "\n"); run.err != nil || answer != tc.want {
			t.Errorf("%s: %q, want %q: %v\n%s", tc.origin, answer, tc.want, run.err, run.all)
		}
	}
}

// TestRunRemote_ForgeKeepsTheStep requires the words, the status and the landing mark of a step behind recordForge.
func TestRunRemote_ForgeKeepsTheStep(t *testing.T) {
	run := runForge(t, forgeCheckout(t, "", githubOrigin), "", ".", "sh", "-c", `printf '%s|' "$@"; exit 7`, "step", "a b", "", "$HOME", "it's")
	if run.code != 7 || run.said != "a b||$HOME|it's|" || strings.Contains(run.told, "wrote into the checkout") {
		t.Fatalf("status %d, %v, output %q\n%s", run.code, run.err, run.said, run.all)
	}
	words := forgeWords(config.ForgeGitHub, remoteStepWords(Step{Argv: []string{"true"}, Landing: true}))
	if !slices.ContainsFunc(words, func(word string) bool { return strings.Contains(word, LandingEnv+"=1") }) {
		t.Fatalf("a landing step lost its mark: %q", words)
	}
}

// TestRunRemote_ForgeUnreadable breaks the user's git configuration, which only the read of the origin remote takes in. The step
// does not start, and the error repeats nothing of what git says about the file.
func TestRunRemote_ForgeUnreadable(t *testing.T) {
	run := runForge(t, forgeCheckout(t, "", githubOrigin), "[url \"https://planted-user:planted-password@code.example.org/\"]\n[broken\n", ".", probeStep()...)
	if run.err == nil || errors.Is(run.err, config.ErrForgeUndeclared) || !strings.Contains(run.err.Error(), "origin remote") || run.sent != "" {
		t.Fatalf("an unreadable origin remote: %v, sent %q", run.err, run.sent)
	}
	if !strings.HasPrefix(run.own, "error: ") || !strings.Contains(run.own, "planted-settings") {
		t.Fatalf("git names no file here, so the test shows nothing: %q", run.own)
	}
	assertNoAddress(t, run)
}

// TestCheckoutForge_Cancelled keeps the end of the context visible to the caller.
func TestCheckoutForge_Cancelled(t *testing.T) {
	t.Chdir(forgeCheckout(t, "", githubOrigin))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if forge, err := checkoutForge(ctx); !errors.Is(err, context.Canceled) || forge != "" {
		t.Fatalf("cancelled read = %q, %v", forge, err)
	}
}

// TestForgeWords_OnlyKnownKinds sends each kind the manifest accepts and nothing else, whatever a caller passes.
func TestForgeWords_OnlyKnownKinds(t *testing.T) {
	step := []string{"go", "test"}
	for _, forge := range config.Forges() {
		if words := forgeWords(forge, step); len(words) != 7 || words[4] != string(forge) || !slices.Equal(words[5:], step) {
			t.Errorf("%s: %q", forge, words)
		}
	}
	for _, forge := range []config.Forge{"", "gitea", "GitHub", "github ", "https://planted-user:planted-password@github.com/acme/kit.git"} {
		if words := forgeWords(forge, step); !slices.Equal(words, step) {
			t.Errorf("%q went along: %q", forge, words)
		}
	}
}

// TestRecordForge_Failure starts recordForge where no repository is: the step does not run without its kind.
func TestRecordForge_Failure(t *testing.T) {
	skipUnlessWorkspaceHost(t)
	ctx, err := util.WithCommandEnvironment(t.Context(), testsupport.HermeticGitEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	words := forgeWords(config.ForgeGitHub, []string{"echo", "ran"})
	said, err := util.RunCommand(ctx, t.TempDir(), words[0], words[1:]...)
	if err == nil || said != "" || !strings.Contains(err.Error(), "cannot record the forge kind") {
		t.Fatalf("a step without a repository: %q, %v", said, err)
	}
}
