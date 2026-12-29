// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// The steps of the limit and cancel tests. Each process that has to end writes its pid to $1. The file FIXTURE_READY says
// that what has to run before the limit counts is there.
const (
	stubbornStep = `trap '' TERM; echo $$ >>"$1"; : >>"$FIXTURE_READY"; exec sleep 40`
	willingStep  = `echo $$ >>"$1"; : >>"$FIXTURE_READY"; exec sleep 40`
	// deepChain starts $1 shells below one another, and the lowest starts the step $2 under a timeout of its own.
	deepChain = `if [ "$1" -gt 0 ]; then sh -c "$0" "$0" $(($1 - 1)) "$2" "$3"; exit; fi; exec timeout 40 sh -c "$2" step "$3"`
	// thenReady ends a handler of TERM set with trap: the step says it is ready and waits for the signal.
	thenReady = ` TERM; sleep 40 & : >>"$FIXTURE_READY"; wait`
	// renamedStep takes a name that ends in a line end and reads, up to there, like a process that has ended. It starts its
	// sleeps itself: the hangup its group gets while the wrapper stops it must not end it either.
	renamedStep = `printf 'a) Z\n' >/proc/$$/comm; trap '' TERM HUP; echo $$ >>"$1"; : >>"$FIXTURE_READY"; i=0; while [ "$i" -lt 40 ]; do sleep 1; i=$((i + 1)); done`
	// ownGroup starts the step $2 in a process group of its own and writes down the pid it got.
	ownGroup = `timeout 40 sh -c "$2" step "$1" & echo $! >>"$1"`
)

// shapeSlots holds how many steps run at once: each is a handful of processes, and a session that runs the tests has only so
// many, whatever -parallel says.
var shapeSlots = make(chan struct{}, 2)

// stepShape is a step, its words around stubbornStep or willingStep, and the status it ends with. made, when set, is a file
// the step makes before it ends.
type stepShape struct {
	name string
	argv []string
	code int
	made string
}

// shellStep is the words of a step that runs script with the pid file as $1 and more behind it.
func shellStep(pids, script string, more ...string) []string {
	return append([]string{"sh", "-c", script, "step", pids}, more...)
}

// handlerStep is a step that runs handler on TERM, with stubbornStep as $2.
func handlerStep(pids, handler string) []string {
	return shellStep(pids, "trap '"+handler+"'"+thenReady, stubbornStep)
}

// limitShapes are the steps whose every process the limit has to reach.
func limitShapes(pids string) []stepShape {
	stubborn, willing := shellStep(pids, stubbornStep), shellStep(pids, willingStep)
	orphan := shellStep(pids, `(sh -c "$2" step "$1" &); exec sleep 40`, stubbornStep)
	const waits = `trap "" TERM; timeout 40 sh -c "$2" step "$1" & wait`
	const leaves = ownGroup + "; exit 0"
	late := shellStep(pids, "sleep 4; trap '"+leaves+"'"+thenReady, stubbornStep)
	return []stepShape{
		{"own timeout, TERM ignored", append([]string{"timeout", "50"}, stubborn...), 137, ""},
		{"nice and env, TERM ignored", append([]string{"nice", "env", "GOGC=1"}, stubborn...), 137, ""},
		{"no wrapper, TERM ignored", stubborn, 137, ""},
		{"own timeout, ends on TERM", append([]string{"timeout", "50"}, willing...), 124, ""},
		{"parent ends on TERM, its own timeout ignores it", shellStep(pids, `timeout 40 sh -c "$2" step "$1"; :`, stubbornStep), 137, ""},
		{"twelve shells above a timeout", []string{"sh", "-c", deepChain, deepChain, "12", stubbornStep, pids}, 137, ""},
		{"parent gone, in the group of the step", orphan, 137, ""},
		{"parent gone, in the group of a timeout", append([]string{"timeout", "50"}, orphan...), 137, ""},
		{"a name that ends in a line end", shellStep(pids, `sh -c "$2" step "$1" & wait`, renamedStep), 137, ""},
		{"a session of its own below the step", shellStep(pids, `setsid sh -c "$2" step "$1" & wait`, stubbornStep), 137, ""},
		{"started while TERM is handled", handlerStep(pids, waits), 137, ""},
		{"started by a handler that pauses first", handlerStep(pids, "sleep 1; "+waits), 137, ""},
		{"started by a handler that ends at once", handlerStep(pids, leaves), 137, ""},
		{"handler set long after the start", late, 137, ""},
	}
}

// cancelShapes are the steps a cancel has to end, with processes that start while it runs.
func cancelShapes(pids string) []stepShape {
	const inGroup = `sh -c "$2" step "$1" & echo $! >>"$1"; exit 0`
	const leaves = ownGroup + "; exit 0"
	// A step that starts one short process after another, for longer than the run of the test lasts.
	const spawns = `trap "" TERM; : >>"$FIXTURE_READY"; i=0; while [ "$i" -lt 200 ]; do ` + ownGroup + `; i=$((i + 1)); sleep 0.5; done`
	return []stepShape{
		{"keeps starting processes", shellStep(pids, spawns, `echo $$ >>"$1"; exec sleep 2`), 143, ""},
		{"running in a group of its own", shellStep(pids, `timeout 40 sh -c "$2" step "$1" & wait`, stubbornStep), 143, ""},
		{"started on TERM in the group of the step", handlerStep(pids, inGroup), 143, ""},
		{"started on TERM in a group of its own", handlerStep(pids, leaves), 143, ""},
		{"started after a pause on TERM, in a group of its own", handlerStep(pids, "sleep 0.5; "+leaves), 143, ""},
	}
}

// TestRemoteWorkspace_LimitEndsEveryProcess runs the wrapper with a limit of one second, counted from the step's readiness,
// and real processes: nothing of a step is left behind, whatever stands between the step and its processes.
func TestRemoteWorkspace_LimitEndsEveryProcess(t *testing.T) {
	eachShape(t, remoteWorkspaceScript, time.Second, false, limitShapes)
}

// TestRemoteWorkspace_CancelEndsWhatStartsMeanwhile cancels a step while the listings of its processes are slow, so that what
// the step starts on TERM comes between a listing and the KILL: after each listing, and while one reads /proc, where the
// process born meanwhile is not in it and its parent is gone before it is read.
func TestRemoteWorkspace_CancelEndsWhatStartsMeanwhile(t *testing.T) {
	const listed = "    [ -n \"$running\" ]\n}"
	for name, script := range map[string]string{
		"pause after each listing":  replaceWorkspaceLine(t, remoteWorkspaceScript, listed, "    sleep 1\n"+listed),
		"pause within each listing": slowReading(t, "1"),
	} {
		t.Run(name, func(t *testing.T) {
			eachShape(t, script, time.Minute, true, cancelShapes)
		})
	}
}

// TestRemoteWorkspace_LimitGivesTheGraceToWhatStartsOnTERM starts work from the handler of TERM, while a listing reads /proc,
// and ends the handler: the work still gets the grace, makes its file and the step ends with 124.
func TestRemoteWorkspace_LimitGivesTheGraceToWhatStartsOnTERM(t *testing.T) {
	const work = `sleep 2.5; : >>"$1.done"`
	eachShape(t, slowReading(t, "1"), time.Second, false, func(pids string) []stepShape {
		step := shellStep(pids, "trap 'sleep 0.3; "+ownGroup+"; exit 0'"+thenReady, work)
		return []stepShape{{"work started on TERM", step, 124, pids + ".done"}}
	})
}

// TestRemoteWorkspace_CancelFollowsBirthsThroughSlowListings takes listings of three seconds. A process born during the first
// starts another during the second, and that one starts a third during the third and ends. So the third listing agrees with
// the second while a process is still to be found, and it is the fourth that sees it: stopping after two rounds, or counting an
// agreement from before the last change, leaves it running.
func TestRemoteWorkspace_CancelFollowsBirthsThroughSlowListings(t *testing.T) {
	const born = `trap "" TERM; echo $$ >>"$1"; sleep 3; (sleep 3; sh -c 'echo $$ >>"$1"; : >>"$1.born"; exec sleep 40' late "$1" &) & echo $! >>"$1"; wait`
	eachShape(t, slowReading(t, "3"), time.Minute, true, func(pids string) []stepShape {
		step := shellStep(pids, "trap 'sleep 1.5; "+ownGroup+"; exit 0'"+thenReady, born)
		return []stepShape{{"births between slow listings", step, 143, pids + ".born"}}
	})
}

// TestRemoteWorkspace_LimitAfterTheStepEnded lets the limit pass while the wrapper compares the checkout: the step has ended,
// and its status stays.
func TestRemoteWorkspace_LimitAfterTheStepEnded(t *testing.T) {
	const ended = "ran=yes\nrunner=\n"
	script := replaceWorkspaceLine(t, remoteWorkspaceScript, ended, ended+"sleep 3\n")
	eachShape(t, script, time.Second, false, func(pids string) []stepShape {
		step := shellStep(pids, `echo $$ >>"$1"; : >>"$FIXTURE_READY"; exit 7`)
		return []stepShape{{"limit passes after the step ended", step, 7, ""}}
	})
}

// TestRemoteWorkspace_StepHasDefaultSignals has the step read its own mask of ignored signals and trap SIGINT. A shell starts
// a background command with SIGINT and SIGQUIT ignored, and a step that kept that could neither be interrupted nor trap it.
func TestRemoteWorkspace_StepHasDefaultSignals(t *testing.T) {
	skipUnlessWorkspaceHost(t)
	ignored := "0000000000000000"
	if signal.Ignored(syscall.SIGHUP) { // a test run under nohup passes that on
		ignored = "0000000000000001"
	}
	const step = `grep SigIgn /proc/self/status; trap "echo trapped-INT" INT; kill -INT $$; exit 7`
	for _, shell := range []string{"dash", "bash"} {
		t.Run(shell, func(t *testing.T) {
			code, output := runStep(t, shell, remoteWorkspaceScript, time.Minute, false, []string{"sh", "-c", step})
			if code != 7 || !strings.Contains(output, "SigIgn:\t"+ignored+"\n") || !strings.Contains(output, "trapped-INT\n") {
				t.Errorf("status %d, want 7, mask %s and the trap: %q", code, ignored, output)
			}
		})
	}
}

// TestRemoteWorkspace_LeavesTheProcessThatHasTheNumberNow gives the list of the wrapper the numbers of two processes that are
// not of the step, a parent and its child, each with a start that is not theirs: as when a process of the step ended and its
// number went to another. Both run on.
func TestRemoteWorkspace_LeavesTheProcessThatHasTheNumberNow(t *testing.T) {
	skipUnlessWorkspaceHost(t)
	for _, shell := range []string{"dash", "bash"} {
		t.Run(shell, func(t *testing.T) {
			parent, child := foreignProcesses(t)
			const seeded = `known=" $runner:$born "`
			script := replaceWorkspaceLine(t, remoteWorkspaceScript, seeded, `known=" $runner:$born `+parent+`:1 `+child+`:1 "`)
			pids := filepath.Join(t.TempDir(), "pids")
			code, output := runStep(t, shell, script, time.Minute, true, shellStep(pids, stubbornStep))
			if code != 143 || !stillRunning(parent) || !stillRunning(child) {
				t.Errorf("status %d, want 143 with both foreign processes left: %q", code, output)
			}
			assertEnded(t, pids)
		})
	}
}

// TestRemoteWorkspace_LeavesTheSessionOfANumberThatWentOn gives the wrapper a start for its runner that is not the runner's:
// as when the number, and with it the session, went to another process. Nothing of that session is signalled.
func TestRemoteWorkspace_LeavesTheSessionOfANumberThatWentOn(t *testing.T) {
	skipUnlessWorkspaceHost(t)
	const read = "born_of \"$runner\"\n"
	const step = `sleep 30 & echo $! >>"$1"; : >>"$FIXTURE_READY"; exec sleep 3`
	script := replaceWorkspaceLine(t, remoteWorkspaceScript, read, read+"born=0\n")
	for _, shell := range []string{"dash", "bash"} {
		t.Run(shell, func(t *testing.T) {
			pids := filepath.Join(t.TempDir(), "pids")
			code, output := runStep(t, shell, script, time.Minute, true, shellStep(pids, step))
			data, err := os.ReadFile(pids) // #nosec G304 -- a file of this test
			if err != nil {
				t.Fatalf("no process of the step wrote its pid: %v", err)
			}
			left := strings.TrimSpace(string(data))
			if code != 143 || !stillRunning(left) {
				t.Errorf("status %d, want 143 with the process of that session left: %q", code, output)
			}
			killProcess(t, left)
		})
	}
}

// foreignProcesses starts a process and a child of it that belong to no step, and returns their numbers.
func foreignProcesses(t *testing.T) (parent, child string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "numbers")
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	done := make(chan error, 1)
	go func() {
		done <- util.RunCommandPassthrough(ctx, "", "sh", nil, nil, nil, "-c", `sleep 30 & echo "$$ $!" >"$1.part"; mv "$1.part" "$1"; wait`, "foreign", file)
	}()
	data, err := os.ReadFile(file) // #nosec G304 -- a file of this test
	for try := 0; err != nil && try < 500; try++ {
		time.Sleep(10 * time.Millisecond)
		data, err = os.ReadFile(file) // #nosec G304 -- a file of this test
	}
	numbers := strings.Fields(string(data))
	if err != nil || len(numbers) != 2 {
		cancel()
		t.Fatalf("no foreign processes: %v %q %v", err, data, <-done)
	}
	t.Cleanup(func() {
		killProcess(t, numbers[1]) // the wait of the parent ends with its child
		cancel()
		if err := <-done; err != nil {
			t.Log(err) // the context of the test is done before its cleanups run
		}
	})
	return numbers[0], numbers[1]
}

// killProcess ends the process with the number pid, and logs where there is none.
func killProcess(t *testing.T, pid string) {
	t.Helper()
	number, err := strconv.Atoi(pid)
	if err != nil {
		t.Fatal(err)
	}
	process, err := os.FindProcess(number)
	if err == nil {
		err = process.Kill()
	}
	if err != nil {
		t.Log(err)
	}
}

// slowReading is the wrapper with a pause of seconds in every listing, between the names it takes from /proc and reading them.
func slowReading(t *testing.T, seconds string) string {
	t.Helper()
	const reads = "    for stat in /proc/[0-9]*/stat; do\n"
	return replaceWorkspaceLine(t, remoteWorkspaceScript, reads, "    set -- /proc/[0-9]*/stat\n    sleep "+seconds+"\n    for stat; do\n")
}

// eachShape runs each shape under script with sh being dash and being bash, and requires its status, the file it has to make
// and that every process that wrote its pid has ended.
func eachShape(t *testing.T, script string, limit time.Duration, cancelled bool, shapes func(string) []stepShape) {
	t.Helper()
	skipUnlessWorkspaceHost(t)
	t.Parallel()
	for _, shell := range []string{"dash", "bash"} {
		for i, shape := range shapes("") {
			t.Run(shell+"/"+shape.name, func(t *testing.T) {
				t.Parallel()
				shapeSlots <- struct{}{}
				defer func() { <-shapeSlots }()
				pids := filepath.Join(t.TempDir(), "pids")
				shape = shapes(pids)[i]
				code, output := runStep(t, shell, script, limit, cancelled, shape.argv)
				if code != shape.code {
					t.Errorf("status %d, want %d; output %q", code, shape.code, output)
				}
				awaitFile(t, shape.made) // a process that was left behind makes it after the wrapper ended
				assertEnded(t, pids)
			})
		}
	}
}

// awaitFile fails when the step did not make file within ten seconds. An empty name asks for none.
func awaitFile(t *testing.T, file string) {
	t.Helper()
	if file == "" {
		return
	}
	_, err := os.Stat(file)
	for try := 0; err != nil && try < 1000; try++ {
		time.Sleep(10 * time.Millisecond)
		_, err = os.Stat(file)
	}
	if err != nil {
		t.Errorf("the step did not make its file: %v", err)
	}
}

// runStep runs the workspace wrapper script under shell, named sh, for the words of argv. The watcher of the wrapper starts
// once the step has said that it is ready, so the limit counts from there. With cancelled it finds the lease closed.
func runStep(t *testing.T, shell, script string, limit time.Duration, cancelled bool, argv []string) (int, string) {
	t.Helper()
	root, fixture := t.TempDir(), t.TempDir()
	env := limitFixture(t, shell, fixture, cancelled)
	input, lease, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := errors.Join(input.Close(), lease.Close()); err != nil {
			t.Error(err)
		}
	})
	sendRunWord(t, lease)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ctx, err = util.WithCommandEnvironment(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	// A file, not a pipe: a run that leaves a process behind ends with the wrapper, and assertEnded names the process.
	output, err := os.Create(filepath.Join(fixture, "output"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := output.Close(); err != nil {
			t.Error(err)
		}
	}()
	args := append([]string{"-c", "git() { :; }\n" + script, "workspace", "fixture", root, "0", "sha1", "head", "tree", ".",
		"1", "1", writesWord(false), limitSeconds(limit)}, remoteStepWords(Step{Argv: argv})...)
	err = util.RunCommandPassthrough(ctx, "", filepath.Join(fixture, "sh"), input, output, output, args...)
	if files, readErr := os.ReadDir(root); readErr != nil || len(files) != 0 {
		t.Errorf("workspace was not cleaned: %v, %v", files, readErr)
	}
	said, readErr := os.ReadFile(output.Name())
	var exit *exec.ExitError
	if !errors.As(err, &exit) || readErr != nil {
		t.Fatalf("wrapper ended without an exit status: %v, %v, %q", err, readErr, said)
	}
	return exit.ExitCode(), string(said)
}

// limitFixture fills fixture with shell, named sh, the stand-in for bash and the memory limit of a pod, and returns the
// environment of a wrapper run that uses them.
func limitFixture(t *testing.T, shell, fixture string, cancelled bool) []string {
	t.Helper()
	sh, shErr := exec.LookPath(shell)
	bash, bashErr := exec.LookPath("bash")
	if err := errors.Join(shErr, bashErr); err != nil {
		t.Skipf("local shell unavailable: %v", err)
	}
	err := errors.Join(os.Symlink(sh, filepath.Join(fixture, "sh")),
		os.WriteFile(filepath.Join(fixture, "memory.max"), []byte("1\n"), 0o600),
		// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a stub run through PATH needs the owner execute bit
		os.WriteFile(filepath.Join(fixture, "bash"), []byte(testsupport.ReadyWatcherBash), 0o700))
	if err != nil {
		t.Fatal(err)
	}
	closed := ""
	if cancelled {
		closed = "yes"
	}
	env := util.FilterEnvironment(os.Environ(), func(name string) bool { return strings.HasPrefix(name, "GIT_") || name == "PATH" })
	return append(env, "PATH="+fixture+string(os.PathListSeparator)+os.Getenv("PATH"), "PRAETOR_ADMIT_CGROUP_DIR="+fixture,
		"FIXTURE_BASH="+bash, "FIXTURE_READY="+filepath.Join(fixture, "ready"), "FIXTURE_CANCEL="+closed, "PRAETOR_ADMIT_GOCACHE_KIB=0")
}

// assertEnded fails for each process named in file that still runs, and ends it.
func assertEnded(t *testing.T, file string) {
	t.Helper()
	data, err := os.ReadFile(file) // #nosec G304 -- a file of this test
	if err != nil {
		t.Fatalf("no process of the step wrote its pid: %v", err)
	}
	for _, field := range strings.Fields(string(data)) {
		if !stillRunning(field) {
			continue
		}
		t.Errorf("process %s of the step survived", field)
		killProcess(t, field)
	}
}

// stillRunning reports whether the process pid runs after a short wait. One that ended and was not waited for yet does not.
func stillRunning(pid string) bool {
	stat := filepath.Join("/proc", pid, "stat")
	for range 100 {
		line, err := os.ReadFile(stat) // #nosec G304 -- the status file of a process of this test
		if text := string(line); err != nil || strings.HasPrefix(text[strings.LastIndexByte(text, ')')+1:], " Z ") {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
	return true
}

// TestLimitSeconds gives the read of the wrapper a number it takes: never 0, which means no wait, and nothing past a bound.
func TestLimitSeconds(t *testing.T) {
	for limit, want := range map[time.Duration]string{
		time.Nanosecond: "0.001", 150 * time.Millisecond: "0.150", time.Minute: "60.000", MaxRemoteStepTimeout: "1000000000.000",
	} {
		if got := limitSeconds(limit); got != want {
			t.Errorf("%s: %q, want %q", limit, got, want)
		}
	}
}

// TestRemoteWorkspace_GuideNamesTheBounds keeps the rounds and the grace that the guide names those of the wrapper.
func TestRemoteWorkspace_GuideNamesTheBounds(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "guides", "admission.md"))
	if err != nil {
		t.Fatal(err)
	}
	guide := strings.Join(strings.Fields(string(data)), " ")
	rounds := regexp.MustCompile(`\[ "\$rounds" -lt ([0-9]+) \]`).FindStringSubmatch(remoteWorkspaceScript)
	grace := regexp.MustCompile(`grace=([1-9][0-9]*); stop 124`).FindStringSubmatch(remoteWorkspaceScript)
	if rounds == nil || grace == nil {
		t.Fatalf("the wrapper has no rounds or grace: %q %q", rounds, grace)
	}
	for _, words := range []string{"at most " + rounds[1] + " times", "KILL " + grace[1] + " seconds later"} {
		if !strings.Contains(guide, words) {
			t.Errorf("the guide does not say %q", words)
		}
	}
}
