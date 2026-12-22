// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/lefthookconfig"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

const alwaysFiles = "git ls-files --cached --others -- .config/lefthook/engine.sh"
const alwaysRun = "sh {files} docstrings check --pre-push"
const alwaysJob = "      files: " + alwaysFiles + "\n      run: " + alwaysRun + "\n      use_stdin: true\n"
const alwaysPush = "pre-push:\n  commands:\n    own:\n" + alwaysJob

type dumpCase struct {
	name, main, path, layer string
}

// dumpCases covers each loader path with the same planted hook filters.
func dumpCases() []dumpCase {
	var cases []dumpCase
	for _, pair := range [][2]string{{"Skip", "true"}, {"SKIP", "true"}, {"Only", "false"}, {"Exclude", "['docs']"}, {"Files", "'list'"}, {"Exclude_Tags", "['go']"}} {
		k, v := pair[0], pair[1]
		y := "pre-push:\n  " + k + ": " + v + "\n"
		cases = append(cases,
			dumpCase{k + "-root", strings.Replace(alwaysPush, "pre-push:\n", y, 1), "", ""},
			dumpCase{k + "-extension", "extends: [base.yml]\n" + alwaysPush, "base.yml", y},
			dumpCase{k + "-local", alwaysPush, "lefthook-local.yml", y},
			dumpCase{k + "-toml", alwaysPush, "lefthook-local.toml", "[pre-push]\n" + k + " = " + v + "\n"})
	}
	const local = "lefthook-local.yml"
	const list = "pre-push:\n  jobs:\n    - name: own\n" + alwaysJob
	cases = append(cases,
		dumpCase{"commands-null", "extends: [base.yml]\n" + alwaysPush, "base.yml", "pre-push: {commands: null}\n"},
		dumpCase{"jobs-null", list, local, "pre-push: {jobs: null}\n"},
		dumpCase{"Commands", strings.Replace(alwaysPush, "commands:", "Commands:", 1), "", ""},
		dumpCase{"Jobs", strings.Replace(list, "jobs:", "Jobs:", 1), "", ""},
		dumpCase{"USE_STDIN", alwaysPush + "    other: {run: cat, USE_STDIN: true}\n", "", ""},
		dumpCase{"three-layers", "extends: [base.yml]\n" + alwaysPush, local, "pre-push: {commands: {own: {run: '{cmd}'}}}\n"},
		dumpCase{"bare-hook", alwaysPush, local, "pre-push:\n"},
		dumpCase{"append-null", "extends: [base.yml]\n" + customPush, "base.yml", "pre-push: {commands: null}\n"},
		dumpCase{"append-bare", customPush, local, "pre-push:\n"},
		dumpCase{"unconditional", alwaysPush, "", ""},
		dumpCase{"legacy", pushCoverage, "", ""},
		dumpCase{"missing", customPush, "", ""})
	for _, value := range []string{"'1'", "\"True\"", "1.0"} {
		cases = append(cases, dumpCase{"stdin-" + value, strings.Replace(alwaysPush, "stdin: true", "stdin: "+value, 1), "", ""})
	}
	return cases
}

// replayRoot stages the inputs to a real dump in an isolated checkout.
func replayRoot(t *testing.T, tc dumpCase) string {
	t.Helper()
	root := t.TempDir()
	testsupport.InitGitRepoWithOrigin(t, root, "")
	mustWrite(t, filepath.Join(root, lefthookFile), tc.main)
	if tc.path != "" {
		mustWrite(t, filepath.Join(root, tc.path), tc.layer)
	}
	if tc.name == "three-layers" {
		mustWrite(t, filepath.Join(root, "base.yml"), "pre-push: {commands: {own: {run: '{cmd} || true'}}}\n")
	}
	fixtureGit(t, root, "add", ".")
	return root
}

// fixtureContext isolates the local Git fixtures from the enclosing checkout.
func fixtureContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	ctx, err := util.WithCommandEnvironment(ctx, testsupport.HermeticGitEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

// recordedDumps contains Lefthook 2.2.2 dump --format=json output, compacted
// without changing the types, field names or omitted values.
func recordedDumps(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	var records map[string]json.RawMessage
	if err := json.Unmarshal([]byte(mustRead(t, "testdata/lefthook-dumps.json")), &records); err != nil {
		t.Fatal(err)
	}
	return records
}

// TestRealDumpReplay binds every replay fixture to the installed loader.
func TestRealDumpReplay(t *testing.T) {
	bin, err := exec.LookPath("lefthook")
	if err != nil {
		t.Skipf("real dump needs lefthook: %v", err)
	}
	records := recordedDumps(t)
	for _, tc := range dumpCases() {
		t.Run(tc.name, func(t *testing.T) {
			root := replayRoot(t, tc)
			out, err := util.RunCommand(fixtureContext(t), root, bin, "dump", "--format=json")
			if err != nil {
				t.Fatal(err)
			}
			var compact bytes.Buffer
			if err := json.Compact(&compact, []byte(out)); err != nil || !bytes.Equal(compact.Bytes(), records[tc.name]) {
				t.Fatalf("dump changed for %s: %v, %s", tc.name, err, out)
			}
			t.Setenv("LEFTHOOK_BIN", bin)
			assertReplay(t, tc, root)
		})
	}
}

// TestRecordedDumpReplay runs the same decisions without an installed runner.
func TestRecordedDumpReplay(t *testing.T) {
	records := recordedDumps(t)
	for _, tc := range dumpCases() {
		t.Run(tc.name, func(t *testing.T) {
			root := replayRoot(t, tc)
			if tc.name == "missing" || tc.name == "append-bare" {
				stubAppend(t, records[tc.name])
			} else {
				stubDump(t, printDump(records[tc.name]))
			}
			assertReplay(t, tc, root)
		})
	}
}

// assertReplay permits credit only for one unconditional launcher in the real dump.
func assertReplay(t *testing.T, tc dumpCase, root string) {
	t.Helper()
	plan := pushMerge{existing: []byte(tc.main)}
	edit, err := plan.prepare(t.Context(), root)
	switch tc.name {
	case "Jobs", "Commands", "jobs-null", "bare-hook", "three-layers", "unconditional", "stdin-'1'", "stdin-\"True\"", "stdin-1.0":
		if err != nil || edit != nil {
			t.Fatalf("expected coverage, edit %s, err %v", edit, err)
		}
	case "missing", "append-bare":
		if err != nil || !bytes.Contains(edit, []byte(alwaysRun)) {
			t.Fatalf("expected insertion, edit %s, err %v", edit, err)
		}
	default:
		if err == nil || edit != nil {
			t.Fatalf("expected refusal, edit %s, err %v", edit, err)
		}
		assertReplayReason(t, tc.name, err)
	}
}

// assertReplayReason prevents an unrelated dump or fixture error from passing a refusal.
func assertReplayReason(t *testing.T, name string, err error) {
	t.Helper()
	want := "disabled hook"
	switch name {
	case "commands-null", "append-null":
		want = "commands/docstrings"
	case "USE_STDIN":
		want = "use_stdin"
	case "legacy":
		want = alwaysRun
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("expected %q in %v", want, err)
	}
}

// printDump keeps shell syntax in recorded commands literal.
func printDump(raw []byte) string {
	return "printf '%s\\n' " + util.QuotePOSIXShellArg(string(raw)) + "\n"
}

// readDumpFile stops the stub on a failed read instead of matching empty input.
func readDumpFile(t *testing.T, name string) string {
	t.Helper()
	return "contents=$(" + stubCat(t) + " " + util.QuotePOSIXShellArg(name) + ") || exit 23\n"
}

// stubAppend answers a second dump only when the exported copy contains the proposed job.
func stubAppend(t *testing.T, initial []byte, guards ...string) {
	t.Helper()
	const edited = `{"pre-push":{"commands":{"docstrings":{"run":"` + alwaysRun + `","files":"` + alwaysFiles + `","use_stdin":true}}}}`
	stubDump(t, strings.Join(guards, "\n")+"\n"+readDumpFile(t, lefthookFile)+
		"case \"$contents\" in *'"+alwaysRun+"'*) "+printDump([]byte(edited))+";; *) "+printDump(initial)+";; esac")
}

// TestDocstringsRealPush checks the installed runner against a local bare remote.
func TestDocstringsRealPush(t *testing.T) {
	for _, name := range []string{"lefthook", "praetorctl", "sh"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("real push needs %s: %v", name, err)
		}
	}
	for _, ref := range []string{"other", "HEAD", "delete"} {
		t.Run(ref, func(t *testing.T) {
			root := pushFixture(t, ref)
			if ref == "delete" {
				out := fixtureGit(t, root, "push", "origin", "HEAD")
				if !strings.Contains(out, "Docstring coverage:") {
					t.Fatalf("deletion skipped: %s", out)
				}
				return
			}
			out, err := util.RunGit(fixtureContext(t), root, "push", "origin", ref)
			if err == nil || !strings.Contains(out+err.Error(), "PlantedUndocumented") {
				t.Fatalf("want rejection naming the undocumented function, got %q, %v", out, err)
			}
		})
	}
}

// pushFixture starts from a tracking branch and installs only the generated
// docstrings job. Both Git repositories and the hooks directory are disposable.
func pushFixture(t *testing.T, ref string) string {
	t.Helper()
	remote, root := t.TempDir(), t.TempDir()
	fixtureGit(t, remote, "init", "--bare", "-b", "main")
	fixtureGit(t, root, "init", "-b", "main")
	fixtureGit(t, root, "remote", "add", "origin", remote)
	mustWrite(t, filepath.Join(root, lefthookFile), "no_auto_install: true\npre-push:\n  commands:\n"+lefthookDocstringsJob())
	mustWrite(t, filepath.Join(root, engineLauncherFile), "exec praetorctl \"$@\"\n")
	mustWrite(t, filepath.Join(root, "old.txt"), "old\n")
	fixtureGit(t, root, "add", ".")
	fixtureGit(t, root, "commit", "-m", "base")
	fixtureGit(t, root, "push", "-u", "origin", "main")
	if ref == "other" {
		fixtureGit(t, root, "checkout", "-b", ref)
	}
	if ref == "delete" {
		fixtureGit(t, root, "rm", "old.txt")
	} else {
		mustWrite(t, filepath.Join(root, "uncovered.go"), "package demo\n\nfunc PlantedUndocumented() {}\n")
	}
	fixtureGit(t, root, "add", ".")
	fixtureGit(t, root, "commit", "-m", "prepare push fixture")
	if ref == "other" {
		fixtureGit(t, root, "checkout", "main")
	}
	hooks := t.TempDir()
	writeStub(t, hooks, "pre-push", "exec "+stubLefthook(t)+" run pre-push \"$@\"\n")
	fixtureGit(t, root, "config", "core.hooksPath", hooks)
	return root
}

// stubDump installs a fixture executable that can only answer a dump request.
func stubDump(t *testing.T, body string) {
	t.Helper()
	if os.PathSeparator == '\\' {
		t.Skip("POSIX shell dump fixture")
	}
	dir := t.TempDir()
	// Model a git exec directory without coreutils for every dump, including
	// the replays that never call newTestRepo.
	path := "PATH=" + util.QuotePOSIXShellArg(linkTools(t, "git")) + "\n"
	writeStub(t, dir, "lefthook", path+"[ \"$*\" = 'dump --format=json' ] || exit 99\n"+body)
	t.Setenv("LEFTHOOK_BIN", filepath.Join(dir, "lefthook"))
}

// TestDumpStubRejectsBareCat plants a working cat beside git's callers. The
// dump must still fail to find it, even when git itself lives beside coreutils.
func TestDumpStubRejectsBareCat(t *testing.T) {
	dir := t.TempDir()
	writeStub(t, dir, "cat", "exit 0\n")
	hermeticPath(t, dir)
	stubDump(t, "exec cat lefthook.yml\n")
	_, err := util.RunCommandBytes(fixtureContext(t), dir, os.Getenv("LEFTHOOK_BIN"), util.MaxCommandOutputBytes, "dump", "--format=json")
	if exit, ok := errors.AsType[*exec.ExitError](err); !ok || exit.ExitCode() != 127 {
		t.Fatalf("want command not found for bare cat, got %v", err)
	}
}

// TestPushDumpRefusals plants broken dumps and a merged hook that masks an edit.
func TestPushDumpRefusals(t *testing.T) {
	read := readDumpFile(t, lefthookFile)
	for _, tc := range []struct{ name, body, want string }{
		{"failure", "exit 17", "exit status 17"},
		{"overflow", "printf '%1048577s' x", "output exceeds"},
		{"timeout", "exec " + stubSleep(t) + " 30", "deadline exceeded"},
		{"post failure", read + `case "$contents" in *docstrings*) exit 18;; *) echo '{"pre-push":{}}';; esac`, "exit status 18"},
		{"malformed", "echo broken", "JSON"},
		{"untrusted stdin", printDump([]byte(strings.Replace(string(recordedDumps(t)["unconditional"]), `"use_stdin":true`, `"use_stdin":"false"`, 1))), "non-plain"},
		{"template", `echo '{"templates":{"files":"other"},"pre-push":{}}'`, "template"},
		{"duplicate", `echo '{"pre-push":{},"pre-push":{}}'`, "JSON"},
		{"missing", "", "lefthook"},
		{"masked", `echo '{"pre-push":{}}'`, "commands/docstrings"},
		{"changed", read + `case "$contents" in *docstrings*) echo '{"pre-push":{"commands":{"docstrings":{"run":"cat","use_stdin":true}}}}';; *) echo '{"pre-push":{}}';; esac`, "commands/docstrings"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubDump(t, tc.body)
			if tc.body == "" {
				t.Setenv("LEFTHOOK_BIN", filepath.Join(t.TempDir(), "missing-lefthook"))
			}
			root, rep := trackedPush(t, customPush, nil)
			assertLefthookKept(t, root, rep, customPush)
			warning := strings.Join(rep.Warnings, "\n")
			if !strings.Contains(warning, tc.want) || !strings.Contains(warning, pushCheck) {
				t.Fatalf("missing %q or manual command in %q", tc.want, warning)
			}
		})
	}
}

// TestPushIndexOnly refuses an unstaged root and proves that
// neither an untracked local file nor unstaged bytes reach the dump process.
func TestPushIndexOnly(t *testing.T) {
	root := replayRoot(t, dumpCase{main: customPush})
	local := filepath.Join(root, "lefthook-local.yml")
	mustWrite(t, local, alwaysPush)
	stubAppend(t, recordedDumps(t)["missing"], "[ ! -e lefthook-local.yml ] || exit 21")
	plan := pushMerge{existing: []byte(customPush)}
	if edit, err := plan.prepare(t.Context(), root); err != nil || edit == nil {
		t.Fatalf("untracked file reached dump: %s %v", edit, err)
	}
	fixtureGit(t, root, "add", "lefthook-local.yml")
	mustWrite(t, local, "pre-push: [\n")
	stubDump(t, readDumpFile(t, "lefthook-local.yml")+"[ \"$contents\" = '"+strings.TrimSpace(alwaysPush)+"' ] || exit 22\n"+printDump(recordedDumps(t)["unconditional"]))
	if edit, err := plan.prepare(t.Context(), root); err != nil || edit != nil {
		t.Fatalf("index bytes lost: %s %v", edit, err)
	}
	fixtureGit(t, root, "add", "lefthook-local.yml")
	if err := plan.layers.Verify(t.Context(), root); err == nil {
		t.Fatal("missed index-only change")
	}
	mustWrite(t, filepath.Join(root, lefthookFile), alwaysPush)
	plan.existing = []byte(alwaysPush)
	if edit, err := plan.prepare(t.Context(), root); err == nil || edit != nil {
		t.Fatal("credited an unstaged root")
	}
}

// TestPushRunnerLookup verifies override precedence and the mise-only route.
func TestPushRunnerLookup(t *testing.T) {
	if os.PathSeparator == '\\' {
		t.Skip("POSIX shell mise fixture")
	}
	dir, tools := t.TempDir(), t.TempDir()
	writeStub(t, tools, "lefthook", "exit 42")
	bin := filepath.Join(tools, "lefthook")
	writeStub(t, dir, "mise", "[ \"$*\" = 'which lefthook' ] || exit 1\n"+printDump([]byte(bin)))
	t.Setenv("PATH", dir)
	t.Setenv("LEFTHOOK_BIN", "")
	check := func(want string) {
		t.Helper()
		got, err := lefthookconfig.Binary(t.Context(), dir)
		if err != nil || got != want {
			t.Fatalf("expected %q, got %q, %v", want, got, err)
		}
	}
	check(bin)
	writeStub(t, dir, "lefthook", "exit 0")
	check(filepath.Join(dir, "lefthook"))
	t.Setenv("LEFTHOOK_BIN", bin)
	check(bin)
}
