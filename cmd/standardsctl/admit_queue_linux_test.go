// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/admission"
)

// Planted: a word that names no program is refused at once with exit 2 and takes no place, while every builder is busy and a real step would
// wait. The word behind a memory scope counts too.
func TestRunAdmit_Negative_UnknownProgramNeverQueues(t *testing.T) {
	localBuilderFixture(t, "1")
	defer holdLocalBuilder(t)()
	for _, step := range [][]string{
		{"status"}, {"--local", "state"}, {"--local", "--", "./no-such-script"},
		{"--local", "--", "systemd-run", "--user", "--scope", "-p", "MemoryHigh=8G", "no-such-program"},
		{"--local", "--", "systemd-run", "--user", "--scope", "-p", "MemoryHigh=8G", "./no-such-script"},
	} {
		start := time.Now()
		_, log, code := runAdmitCaptured(t, append([]string{"--wait=5s", "--poll=100ms"}, step...)...)
		if code != 2 || strings.Count(log, "\n") != 1 || !strings.Contains(log, "names no program here, so nothing was queued; praetorctl admit --list") {
			t.Errorf("%q: exit %d, %q", step, code, log)
		}
		if took := time.Since(start); took > time.Second {
			t.Errorf("%q: refused after %s", step, took)
		}
	}
	queue, err := admission.ReadLocalQueue(rootContext())
	if err != nil || queue.Builders != 1 || len(queue.Waiting) != 0 {
		t.Errorf("queue %+v, %v; want the one builder alone", queue, err)
	}
}

// Positive and boundary: a program on the PATH and a path to one pass, also behind a memory scope. A name that only the working directory holds
// does not, although the PATH names that folder: neither Go nor systemd-run starts it.
func TestCheckProgram_Boundary(t *testing.T) {
	dir := t.TempDir()
	writeAdmitExecutable(t, dir, "own-tool", "exit 0\n")
	writeAdmitExecutable(t, dir, "systemd-run", "exit 0\n")
	t.Chdir(dir)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	for name, argv := range map[string][]string{
		"on the PATH":    {"sh", "-c", "no-such-program"},
		"absolute path":  {filepath.Join(dir, "own-tool")},
		"relative path":  {"./own-tool"},
		"behind a scope": {"systemd-run", "--user", "--scope", "-p", "MemoryHigh=8G", "./own-tool"},
	} {
		if err := (admitOptions{argv: argv}).checkProgram(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	t.Setenv("PATH", "."+string(os.PathListSeparator)+"/nowhere")
	for word, named := range map[string]string{"own-tool": "own-tool", "own-\ntool": `own-\ntool`} {
		err := admitOptions{argv: []string{word}}.checkProgram()
		if exitCodeOf(err) != 2 || !strings.Contains(err.Error(), named+" names no program") {
			t.Errorf("%q: %v", word, err)
		}
	}
}

// Boundary: a step that goes to an executor is not judged here, sent by its kind or with --remote. This host has no such program, and the call
// gets as far as the list of executors.
func TestRunAdmit_Boundary_ProgramOfAnExecutor(t *testing.T) {
	workstationFixture(t)
	bin := t.TempDir()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not available")
	}
	if err := os.Symlink(git, filepath.Join(bin, "git")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	for _, step := range [][]string{{"--", "cargo", "check"}, {"--remote", "--", "status"}} {
		if _, log, code := runAdmitCaptured(t, step...); code == 2 || !strings.Contains(log, "missing-inventory.json") {
			t.Errorf("%q: exit %d, %q", step, code, log)
		}
	}
}

// TestRunAdmit_List prints the running builders and each waiting step, and takes no command beside it.
func TestRunAdmit_List(t *testing.T) {
	localBuilderFixture(t, "1")
	defer holdLocalBuilder(t)()
	for _, spelled := range []string{"--list", "-list"} {
		out, log, code := runAdmitCaptured(t, spelled)
		if code != 0 || out != "1 local builder(s) running, 0 step(s) waiting\n" {
			t.Errorf("%s: exit %d, %q, %q", spelled, code, out, log)
		}
	}
	for _, more := range [][]string{{"--list", "--", "true"}, {"--list", "--local"}} {
		if out, log, code := runAdmitCaptured(t, more...); code == 0 || out != "" || !strings.Contains(log, "--list takes no other flag and no command") {
			t.Errorf("%q: exit %d, %q, %q", more, code, out, log)
		}
	}
	if _, log, _ := runAdmitCaptured(t, "--help"); !strings.Contains(log, "-list") {
		t.Errorf("--help names no --list: %q", log)
	}
}

// Each state of a waiting step has its words. A limit that a ticket of an earlier release does not name is left out.
func TestQueueText(t *testing.T) {
	got := queueText(admission.LocalQueue{Builders: 3, Waiting: []admission.QueuedStep{
		{PID: 7, Waited: 47*time.Minute + 15*time.Second + 400*time.Millisecond, Limit: 4, Lands: true},
		{PID: 8, Waited: 31 * time.Minute, Limit: 4, Parked: true}, {PID: 9},
	}})
	want := "3 local builder(s) running, 3 step(s) waiting\n1. push or landing of pid 7, waits 47m15s, builder limit 4\n" +
		"2. step of pid 8, waits 31m0s, builder limit 4, held by its own host check\n3. step of pid 9, waits 0s\n"
	if got != want {
		t.Errorf("got\n%swant\n%s", got, want)
	}
}
