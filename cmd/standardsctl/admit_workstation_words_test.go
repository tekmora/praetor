// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// The reasons a line gives for a step that stays.
const (
	noRuleReason     = "no rule lists its command"
	unlistedReason   = "its words are not all on the list"
	outsideReason    = "a path of it leaves the checkout"
	indirectReason   = "a path of it is written with .. or as an absolute path, which no rule takes"
	absentReason     = "a path of it is no file or folder of the staged tree"
	fileReason       = "a path of it is a file, and only a folder is taken there"
	folderOutReason  = "the folder of -C leaves the checkout"
	folderDotsReason = "the folder of -C is written with .. or as an absolute path, which no rule takes"
	folderReason     = "the folder of -C is no folder of the staged tree"
	goFolderReason   = "go -C is read only as go -C DIR test, vet or list"
	noFolderReason   = "-C names no folder"
	envFormReason    = "env is read only with NAME=VALUE words and no option"
	timeoutReason    = "timeout is read only with a plain duration and no option"
	niceReason       = "nice is read only alone, as nice -n N or as nice -N, with N from 0 to 19"
	ioniceReason     = "ionice is read only as ionice -c N -n N, with class 2 or 3 and level 0 to 7"
	flagReason       = "an index flag (assume-unchanged or skip-worktree) can hide an edit"
	submoduleReason  = "a submodule is in the staged tree, and an executor gets none of its files"
	untrackedReason  = "0 unstaged and 1 untracked files differ from the staged tree"
	makefileReason   = "the first makefile make finds is no tracked regular file"
	makeFolderReason = "make runs by itself only from the checkout root"
)

// notAlong is the reason for a name of env that does not travel.
func notAlong(name string) string {
	return "env sets " + name + ", which does not go along to an executor"
}

// valueNotAlong is the reason for a value of env that does not travel.
func valueNotAlong(name string) string {
	return "env sets " + name + " to a value that does not go along to an executor"
}

// keptArgv is a step that stays, with the name and the reason of its line.
type keptArgv struct {
	argv      []string
	name, why string
}

// assertAllKept expects each step to stay with its reason.
func assertAllKept(t *testing.T, cases []keptArgv) {
	t.Helper()
	for _, tc := range cases {
		assertWorkstationArgv(t, tc.argv, tc.name, tc.why)
	}
}

// plain splits a step of plain words.
func plain(step string) []string { return strings.Fields(step) }

// TestAdmitWorkstationReasons gives each class of refusal its reason.
func TestAdmitWorkstationReasons(t *testing.T) {
	workstationFixture(t)
	assertAllKept(t, []keptArgv{
		{plain("go build ./..."), "go", noRuleReason},
		{plain("bash canary"), "bash", noRuleReason},
		{plain("go test -c"), "go test", unlistedReason},
		{plain("make -j4"), "make", unlistedReason},
		{plain("cargo test canary"), "cargo test", unlistedReason},
		{plain("go test ./../canary"), "go test", outsideReason},
		{plain("go test ../canary"), "go test", outsideReason},
		{plain("go test /canary"), "go test", outsideReason},
		{plain("go test -c ../canary"), "go test", unlistedReason}, // the word refused is -c
		{plain("go test -run /canary -c"), "go test", unlistedReason},
		{plain("go test ./pkg/main.go"), "go test", fileReason},
		{plain("go list ./pkg ./nested/inner/main.go"), "go list", fileReason},
		{plain("go -C nested vet ./inner/main.go"), "go vet", fileReason},
		{plain("go test pkg/main.go"), "go test", unlistedReason},
		{plain("go test ./pkg/.."), "go test", indirectReason},
		{plain("cargo test pkg/../x"), "cargo test", indirectReason},
		{plain("python3 ../canary/test_one.py"), "python3", outsideReason},
		{plain("gofmt -l ../canary"), "gofmt", outsideReason},
		{plain("go test ./missing"), "go test", absentReason},
		{plain("go -C .. test"), "go test", folderOutReason},
		{plain("go -C missing test"), "go test", folderReason},
		{plain("go -C nested build"), "go", goFolderReason},
		{plain("go -C nested"), "go", goFolderReason},
		{plain("make -C"), "make", noFolderReason},
		{plain("make --directory= test"), "make", noFolderReason},
		{plain("make -C pkg test"), "make", makefileReason},
		{plain("make -C nested -C pkg test"), "make", unlistedReason},
		{plain("nice -n -1 go test"), "nice", niceReason},
		{plain("nice -n"), "nice", niceReason},
		{plain("ionice -c 1 -n 0 go test"), "ionice", ioniceReason},
		{plain("ionice -c3 go test"), "ionice", ioniceReason},
		{plain("timeout -s KILL 5 go test"), "timeout", timeoutReason},
		{plain("timeout --foreground 5 go test"), "timeout", timeoutReason},
		{plain("env go test"), "env", envFormReason},
		{plain("env PATH=/canary go test"), "env", notAlong("PATH")},
		{plain("env GOGC=1 LD_PRELOAD=/canary go test"), "env", notAlong("LD_PRELOAD")},
		{plain("nice nice nice nice nice go test"), "nice", "more than 4 wrappers stand in front of the command"},
		{plain("nice"), "nice", "no command stands behind the wrapper"},
	}) // the bound on words is past what admit itself takes: TestReadWords_Reasons holds it
}

// TestAdmitWorkstationPathReasons judges a path that is absolute or has ".." from the folder of the step before it names a reason: only a
// place outside the checkout leaves it.
func TestAdmitWorkstationPathReasons(t *testing.T) {
	workstationFixture(t)
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	inside, outside := filepath.Join(root, "pkg"), filepath.Dir(root)
	assertAllKept(t, []keptArgv{
		{[]string{"go", "test", inside}, "go test", indirectReason},
		{[]string{"go", "test", outside}, "go test", outsideReason},
		{[]string{"go", "-C", filepath.Join(root, "nested"), "test"}, "go test", folderDotsReason},
		{[]string{"go", "-C", outside, "test"}, "go test", folderOutReason},
		{plain("go -C nested test ./.."), "go test", indirectReason},
		{plain("go -C nested test ./../pkg"), "go test", indirectReason},
		{plain("go -C nested test ./../.."), "go test", outsideReason},
	})
	t.Chdir("nested")
	assertAllKept(t, []keptArgv{
		{plain("go test ../pkg"), "go test", indirectReason},
		{plain("go test ../..."), "go test", indirectReason},
		{plain("go test ../../canary"), "go test", outsideReason},
		{plain("go -C ../pkg test"), "go test", folderDotsReason},
		{plain("go -C ../../canary test"), "go test", folderOutReason},
	})
}

// TestAdmitWorkstationSecrets keeps a step whose env holds a user in a URL, or a name of a credential, and prints no value: each
// value here holds "canary", which no line may repeat.
func TestAdmitWorkstationSecrets(t *testing.T) {
	workstationFixture(t)
	const proxy = "https://user:canary@proxy.example"
	var cases []keptArgv
	for _, name := range []string{"GOPROXY", "npm_config_https_proxy", "NPM_CONFIG_HTTPS_PROXY", "NPM_CONFIG_PROXY", "npm_config_proxy", "CARGO_HTTP_PROXY"} {
		cases = append(cases, keptArgv{[]string{"env", name + "=" + proxy, "go", "test"}, "env", valueNotAlong(name)})
	}
	for _, name := range []string{"goproxy", "cargo_http_proxy", "CARGO_TERM_TOKEN", "CARGO_TERM_password", "CARGO_TERM_SECRET",
		"GOTOOLCHAIN_INTERNAL_KEY", "GOTOOLCHAIN_INTERNAL_Auth", "NPM_TOKEN", "npm_config__authToken"} {
		cases = append(cases, keptArgv{[]string{"env", name + "=canary", "go", "test"}, "env", notAlong(name)})
	}
	cases = append(cases,
		keptArgv{[]string{"env", "GOCACHE=/nowhere", "GOPROXY=https://canary@proxy.example,direct", "go", "test"}, "env", valueNotAlong("GOPROXY")},
		keptArgv{[]string{"env", "GOCACHE=$(touch canary)", "go", "test"}, "env", valueNotAlong("GOCACHE")},
		keptArgv{[]string{"nice", "env", "GOGC=https://u:canary@h", "go", "test"}, "nice", valueNotAlong("GOGC")})
	assertAllKept(t, cases)
	assertWorkstationRoute(t, "env GOPROXY=https://proxy.example:8443/go,direct npm_config_https_proxy=http://proxy:3128 go test", "")
}

// TestAdmitWorkstationUncounted keeps a step where Git cannot list the untracked files, and says that they cannot be counted.
func TestAdmitWorkstationUncounted(t *testing.T) {
	f := workstationFixture(t)
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip(err)
	}
	writeAdmitExecutable(t, f.bin, "git", "#!/bin/sh\nfor word; do [ \"$word\" = --others ] && exit 1; done\nexec "+util.QuotePOSIXShellArg(git)+" \"$@\"\n")
	assertAllKept(t, []keptArgv{{plain("go test ./pkg"), "go test", "the unstaged and untracked files cannot be counted"}})
}

// TestAdmitWorkstationFileReasons counts the files an executor would not get, and names an index flag, a submodule,
// a folder outside the staged tree and a checkout Git cannot read.
func TestAdmitWorkstationFileReasons(t *testing.T) {
	f := workstationFixture(t)
	writeFixtureFile(t, ".", "new.txt", "x\n")
	assertAllKept(t, []keptArgv{{plain("go test ./pkg"), "go test", untrackedReason}})
	if err := os.Rename("new.txt", filepath.Join(mkdirAll(t, "fresh"), "x.go")); err != nil {
		t.Fatal(err)
	}
	assertAllKept(t, []keptArgv{{plain("go -C fresh test"), "go test", untrackedReason}}) // an untracked folder
	if err := os.Rename(filepath.Join("fresh", "x.go"), "new.txt"); err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, ".", "tools/one.py", "edited\n")
	assertAllKept(t, []keptArgv{{plain("go test ./pkg"), "go test", "1 unstaged and 1 untracked files differ from the staged tree"}})
	if err := os.Remove("new.txt"); err != nil {
		t.Fatal(err)
	}
	assertAllKept(t, []keptArgv{{plain("go test ./pkg"), "go test", "1 unstaged and 0 untracked files differ from the staged tree"}})
	for _, flag := range []string{"assume-unchanged", "skip-worktree"} {
		admitFixtureGit(t, ".", "update-index", "--"+flag, "tools/one.py")
		assertAllKept(t, []keptArgv{{plain("go test ./pkg"), "go test", flagReason}})
		admitFixtureGit(t, ".", "update-index", "--no-"+flag, "tools/one.py")
	}
	admitFixtureGit(t, ".", "add", "tools/one.py")
	admitFixtureGit(t, ".", "update-index", "--add", "--cacheinfo", "160000,"+f.head+",vendored/sub")
	mkdirAll(t, "vendored/sub")
	assertAllKept(t, []keptArgv{
		{plain("go test ./pkg"), "go test", submoduleReason},
		{plain("go -C vendored/sub test"), "go test", submoduleReason},
		{plain("make -C vendored/sub test"), "make", submoduleReason},
	})
}

// TestAdmitWorkstationFolderReasons names what a program needs in its folder, and a folder or checkout that is not
// in the staged tree.
func TestAdmitWorkstationFolderReasons(t *testing.T) {
	workstationFixture(t)
	admitFixtureGit(t, ".", "rm", "--quiet", "--force", "package-lock.json")
	assertAllKept(t, []keptArgv{{plain("npm test"), "npm test", "package.json and a lockfile of npm are not both tracked in this folder"}})
	t.Chdir("tools")
	assertAllKept(t, []keptArgv{
		{plain("make test"), "make", makeFolderReason},
		{plain("make -C ../nested test"), "make", folderDotsReason},
		{plain("make -C ../../canary test"), "make", folderOutReason},
	})
	t.Chdir(mkdirAll(t, "empty"))
	assertAllKept(t, []keptArgv{{plain("cargo test"), "cargo test", "this folder is not in the staged tree"}})
	t.Chdir(t.TempDir())
	assertAllKept(t, []keptArgv{{plain("cargo test"), "cargo test", "no Git checkout can be read here"}})
}

// TestAdmitWorkstationHostile keeps values that try to pass for a listed form here, and takes a tracked folder
// whatever signs its name holds.
func TestAdmitWorkstationHostile(t *testing.T) {
	workstationFixture(t)
	writeFixtureFile(t, ".", ".gitignore", "ignored/\n")
	writeFixtureFile(t, ".", "a=b/x.go", "package x\n")
	writeFixtureFile(t, ".", "two words/x.go", "package x\n")
	admitFixtureGit(t, ".", "add", ".gitignore", "a=b", "two words")
	writeFixtureFile(t, ".", "ignored/Makefile", "test:\n")
	mkdirAll(t, "emptydir")
	for _, dir := range []string{"a=b", "two words", "./two words/", "sub dir"} {
		assertWorkstationArgv(t, []string{"go", "-C", dir, "test"}, "", "")
	}
	assertAllKept(t, []keptArgv{
		{plain("go -C nested/.. test"), "go test", folderDotsReason},
		{plain("go -C nested/../nested test"), "go test", folderDotsReason},
		{plain("go -C /nowhere test"), "go test", folderOutReason},
		{plain("go -C ignored test"), "go test", folderReason},
		{plain("go -C emptydir test"), "go test", folderReason},
		{plain("go -C nested/Makefile test"), "go test", folderReason},
		{plain("go -C -race test"), "go test", folderReason},
		{plain("go -C nes* test"), "go test", folderReason},
		{plain("make -C ignored test"), "make", folderReason},
		{plain("make --directory=../x test"), "make", folderOutReason},
		{[]string{"go", "-C", "", "test"}, "go", noFolderReason},
		{[]string{"go", "-C", "nested test", "test"}, "go test", folderReason},
		{[]string{"env", "GOFLAGS=-p=2 -toolexec=canary", "go", "test"}, "env", notAlong("GOFLAGS")},
		{[]string{"env", "GOFLAGS=-p=2", "-toolexec=canary", "go", "test"}, "env", envFormReason},
		{plain("env GOFLAGS=-p=1x go test"), "env", notAlong("GOFLAGS")},
		{plain("env GOFLAGS= go test"), "env", notAlong("GOFLAGS")},
		{plain("env -i go test"), "env", envFormReason},
		{plain("env - go test"), "env", envFormReason},
		{plain("env -- GOGC=1 go test"), "env", envFormReason},
		{plain("env -S GOGC=1 go test"), "env", envFormReason},
		{plain("env --unset=GOFLAGS go test"), "env", envFormReason},
		{plain("env =canary go test"), "env", envFormReason},
		{[]string{"env", "GOGC =1", "go", "test"}, "env", envFormReason},
		{[]string{"timeout", "5 ", "go", "test"}, "timeout", timeoutReason},
		{[]string{"timeout", "5;canary", "go", "test"}, "timeout", timeoutReason},
		{[]string{"nice", "-n", "5 ", "go", "test"}, "nice", niceReason},
		{[]string{"nice -n 5", "go", "test"}, "nice -n 5", noRuleReason},
	})
}

// TestAdmitWorkstationFolderLinks refuses a folder of -C that is, or leads through, a symbolic link.
func TestAdmitWorkstationFolderLinks(t *testing.T) {
	workstationFixture(t)
	if err := os.Symlink("nested", "linkdir"); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}
	admitFixtureGit(t, ".", "add", "linkdir")
	assertAllKept(t, []keptArgv{
		{plain("go -C linkdir test"), "go test", folderReason},
		{plain("go -C linkdir/inner test"), "go test", folderReason},
		{plain("make -C linkdir test"), "make", folderReason},
	})
	assertWorkstationRoute(t, "go -C nested/inner test", "")
}

// prefixFixture is a checkout with an executor and programs that say their name, their folder, two variables and
// their words.
func prefixFixture(t *testing.T) admitFixture {
	t.Helper()
	f := workstationFixture(t)
	f.inventory(t, "best")
	const says = "#!/bin/sh\nprintf '%s|' \"${0##*/}\" \"$GOCACHE\" \"$GOFLAGS\" \"$@\"\n"
	for _, name := range []string{"go", "make", "cargo"} {
		writeAdmitExecutable(t, f.bin, name, says)
	}
	return f
}

// TestAdmitWorkstationPrefixRuns sends each form to an executor: the step runs there in the same words, and the
// values of env arrive as they were written.
func TestAdmitWorkstationPrefixRuns(t *testing.T) {
	f := prefixFixture(t)
	const value, pattern = "/nowhere/a b+c:d", "$(touch canary);'q'\"r\"`id`\\"
	for _, tc := range []struct {
		argv []string
		out  string
	}{
		{[]string{"env", "GOCACHE=" + value, "GOFLAGS=-p=2", "go", "-C", "nested", "test", "./inner/"}, "go|" + value + "|-p=2|-C|nested|test|./inner/|"},
		{[]string{"env", "GOCACHE=", "go", "test", "-run", pattern}, "go|||test|-run|" + pattern + "|"},
		{plain("env GOCACHE=/nowhere make --directory=nested test"), "make|/nowhere||--directory=nested|test|"},
		{plain("env GOCACHE=/nowhere nice -n 5 ionice -c 2 -n 4 timeout 30 make -C nested test"), "make|/nowhere||-C|nested|test|"},
		{plain("nice nice -5 env GOCACHE=/nowhere env GOFLAGS=-p=3 cargo test"), "cargo|/nowhere|-p=3|test|"},
	} {
		out, log, code := runAdmitCaptured(t, append(workstationArgs(t, "automatic"), tc.argv...)...)
		if code != 0 || out != tc.out || !strings.Contains(log, "on best") {
			t.Errorf("%q: %d %q, want %q, log %q", tc.argv, code, out, tc.out, log)
		}
	}
	f.assertClean(t)
}

// TestAdmitWorkstationPrefixExit keeps the status of a timeout among the words of the step, and of the step
// behind a wrapper.
func TestAdmitWorkstationPrefixExit(t *testing.T) {
	for _, tc := range []struct {
		body, step string
		code       int
	}{
		{"exec sleep 20", "timeout 0.3 cargo test", 124},
		{"exit 7", "nice -n 3 cargo test", 7},
		{"exit 7", "timeout 30 env GOGC=50 cargo test", 7},
		{"nice", "nice -n 7 cargo test", 0},
	} {
		f := writingFixture(t, tc.body)
		out, log, code := runAdmitCaptured(t, append(workstationArgs(t, "automatic"), plain(tc.step)...)...)
		if code != tc.code || !strings.Contains(log, "on best") || tc.body == "nice" && runtime.GOOS == "linux" && strings.TrimSpace(out) == "0" {
			t.Errorf("%s: exit %d, want %d, out %q, log %q", tc.step, code, tc.code, out, log)
		}
		f.assertClean(t)
	}
}

// TestAdmitWorkstationPrefixPackages installs the locked packages for a Node step behind wrappers, by the manager of
// the step.
func TestAdmitWorkstationPrefixPackages(t *testing.T) {
	f := workstationFixture(t)
	f.inventory(t, "best")
	for _, name := range []string{"npm", "pnpm"} {
		writeAdmitExecutable(t, f.bin, name, "#!/bin/sh\necho \"${0##*/} $*\"\n")
	}
	for _, tc := range []struct{ step, install, out string }{
		{"nice -n 5 npm run check", "npm ci --ignore-scripts", "npm run check\n"},
		{"env npm_config_cache=/nowhere pnpm test", "pnpm install --frozen-lockfile", "pnpm test\n"},
		{"timeout 30 env GOGC=50 nice pnpm run lint", "pnpm install --frozen-lockfile", "pnpm run lint\n"},
	} {
		out, log, code := runAdmitCaptured(t, append(workstationArgs(t, "automatic"), plain(tc.step)...)...)
		if code != 0 || out != tc.out || !strings.Contains(log, tc.install) {
			t.Errorf("%s: %d %q, want %q, log %q", tc.step, code, out, tc.out, log)
		}
	}
	f.assertClean(t)
}

// TestAdmitWorkstationCancelledTimeout cancels a step with a timeout of its own in front, which leads a process
// group of its own, and a program that ignores TERM: nothing of the step survives on the executor.
func TestAdmitWorkstationCancelledTimeout(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the workspace script reads /proc of a Linux executor")
	}
	marker := filepath.Join(t.TempDir(), "pid")
	part := util.QuotePOSIXShellArg(marker + ".part")
	f := writingFixture(t, "trap '' TERM\necho $$ > "+part+"\nmv "+part+" "+util.QuotePOSIXShellArg(marker)+"\nexec sleep 40")
	ctx, cancel := context.WithCancel(rootCtx)
	defer cancel()
	rootCtx = ctx // the fixture puts it back
	done := make(chan remoteCancelPoll, 1)
	go func() { done <- pollRemoteCancelMarker(marker, cancel, time.Sleep) }()
	out, log, code := runAdmitCaptured(t, append(workstationArgs(t, "automatic"), plain("nice timeout 50 cargo test")...)...)
	assertRemoteCancelOutcome(t, "best", <-done, code, out, log)
	f.assertClean(t)
	assertProcessGone(t, marker)
}

// TestAdmitWorkstationLimit runs a step past --timeout whose own timeout, or nice and env, stand between admit and a program that
// ignores TERM: the program ends with the limit, before the end it would mark, and admit reports the KILL. The limit counts
// from the pid the program writes once it ignores TERM.
func TestAdmitWorkstationLimit(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the workspace script reads /proc of a Linux executor")
	}
	for _, step := range []string{"nice timeout 50 cargo test", "nice env GOGC=50 cargo test"} {
		t.Run(step, func(t *testing.T) { // its own fixture and PATH: the stand-in for bash must not find an earlier one
			marker := filepath.Join(t.TempDir(), "pid")
			ended := marker + ".end"
			f := writingFixture(t, "trap '' TERM\necho $$ > "+util.QuotePOSIXShellArg(marker)+"\nsleep 30\n: > "+util.QuotePOSIXShellArg(ended))
			countLimitFromReady(t, f.bin, marker)
			args := append([]string{"--timeout", "1s"}, workstationArgs(t, "automatic")...)
			out, log, code := runAdmitCaptured(t, append(args, plain(step)...)...)
			if _, err := os.Stat(ended); code != 137 || !strings.Contains(log, "on best") || !errors.Is(err, os.ErrNotExist) {
				t.Errorf("exit %d, end of the program %v, out %q, log %q", code, err, out, log)
			}
			f.assertClean(t)
			assertProcessGone(t, marker)
		})
	}
}

// assertProcessGone fails when the process named in file still runs after a short wait.
func assertProcessGone(t *testing.T, file string) {
	t.Helper()
	data, err := os.ReadFile(file) // #nosec G304 -- a file of this test
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	stat := filepath.Join("/proc", strconv.Itoa(pid), "stat")
	for range 300 {
		line, err := os.ReadFile(stat) // #nosec G304 -- the status file of a process of this test
		if err != nil || strings.Contains(string(line), ") Z ") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("process %d of the step survived", pid)
}
