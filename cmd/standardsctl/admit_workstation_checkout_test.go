// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// gitPlant is a change of the checkout that comes with one call of Git.
type gitPlant struct {
	word   string // a word of the call
	nth    int    // which of the calls with that word
	before bool   // run before Git answers, else after it
	script string // shell, run in the checkout, with $real naming Git
}

// plantGit puts a git in front of the real one that runs each plant at its call. The returned function
// names the plants that did not run to their end.
func plantGit(t *testing.T, bin string, plants ...gitPlant) func() []string {
	t.Helper()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	var before, after strings.Builder
	for i, plant := range plants {
		calls, done := filepath.Join(state, fmt.Sprint("calls", i)), filepath.Join(state, fmt.Sprint("done", i))
		block := &after
		if plant.before {
			block = &before
		}
		fmt.Fprintf(block, "case \" $* \" in *\" %s \"*)\n    echo x >> '%s'\n    if [ \"$(wc -l < '%[2]s')\" -eq %d ]; then\n        ( set -e\n%s\n        ) >/dev/null 2>&1 && : > '%s'\n    fi ;;\nesac\n",
			plant.word, calls, plant.nth, plant.script, done)
	}
	writeAdmitExecutable(t, bin, "git", "#!/bin/sh\nreal="+util.QuotePOSIXShellArg(real)+"\n"+before.String()+"\"$real\" \"$@\"\nrc=$?\n"+after.String()+"exit \"$rc\"\n")
	return func() (missing []string) {
		for i, plant := range plants {
			if _, err := os.Stat(filepath.Join(state, fmt.Sprint("done", i))); err != nil {
				missing = append(missing, plant.word)
			}
		}
		return missing
	}
}

const (
	plantEditFile = "echo edited > pkg/main.go"
	plantStage    = "echo edited > pkg/main.go\n\"$real\" add pkg/main.go"
	plantMoveHead = `"$real" update-ref HEAD "$("$real" -c user.name=Fixture -c user.email=fixture@example.invalid commit-tree 'HEAD^{tree}' -p HEAD -m moved)"`
)

// plantInPlace stages an edit and keeps the file, the size and the time of the index, as two writes of an index
// within one tick of the file system's clock can. Only the content of the index tells then.
func plantInPlace(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	keep, next := util.QuotePOSIXShellArg(filepath.Join(dir, "keep")), util.QuotePOSIXShellArg(filepath.Join(dir, "next"))
	return strings.Join([]string{"cp -p .git/index " + keep, "cp .git/index " + next, "echo edited > pkg/main.go",
		"GIT_INDEX_FILE=" + next + " \"$real\" add pkg/main.go", "cat " + next + " > .git/index", "touch -r " + keep + " .git/index",
		"[ \"$(wc -c < .git/index)\" -eq \"$(wc -c < " + keep + ")\" ]"}, "\n")
}

// TestAdmitWorkstationMovedDuringCheck moves the checkout between the reading of the snapshot and the comparisons
// with it. Each move leaves the checkout clean by what the index or HEAD says at that moment, and the snapshot is
// another one.
func TestAdmitWorkstationMovedDuringCheck(t *testing.T) {
	for _, tc := range []struct {
		name, local string
		plants      func(t *testing.T, blob string) []gitPlant
	}{
		{"nothing moved", "", func(*testing.T, string) []gitPlant { return []gitPlant{{word: "ls-tree", nth: 1, script: "true"}} }},
		{"edit staged", "cargo test", func(*testing.T, string) []gitPlant { return []gitPlant{{word: "ls-tree", nth: 1, script: plantStage}} }},
		{"staged and taken back", "cargo test", func(_ *testing.T, blob string) []gitPlant {
			return []gitPlant{{word: "--modified", nth: 1, before: true, script: plantStage},
				{word: "--modified", nth: 1, script: `"$real" update-index --cacheinfo 100644,` + blob + `,pkg/main.go`}}
		}},
		{"index rewritten in place", "cargo test", func(t *testing.T, _ string) []gitPlant {
			return []gitPlant{{word: "ls-tree", nth: 1, script: plantInPlace(t)}}
		}},
		{"edited after the untracked files were listed", "cargo test", func(*testing.T, string) []gitPlant {
			return []gitPlant{{word: "--others", nth: 1, script: plantEditFile}}
		}},
		{"HEAD moved", "cargo test", func(*testing.T, string) []gitPlant {
			return []gitPlant{{word: "ls-tree", nth: 1, script: plantMoveHead}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := workstationFixture(t)
			missing := plantGit(t, f.bin, tc.plants(t, admitFixtureGit(t, ".", "rev-parse", ":pkg/main.go"))...)
			assertWorkstationRoute(t, "cargo test", tc.local)
			if left := missing(); left != nil {
				t.Errorf("not planted: %v", left)
			}
		})
	}
}

// TestAdmitWorkstationMovedAtTheRecheck moves the checkout while the bundle is compared with it: the step then
// runs here, on what is here.
func TestAdmitWorkstationMovedAtTheRecheck(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local execution requires Linux")
	}
	for _, tc := range []struct {
		name, body, here string
		plant            gitPlant
	}{
		{"edit staged during the second comparison", "cat pkg/main.go", "edited\n", gitPlant{word: "ls-tree", nth: 2, script: plantStage}},
		{"HEAD moved after the bundle", "git log -1 --format=%s", "moved\n", gitPlant{word: "bundle", nth: 1, script: plantMoveHead}},
		{"edited after the second list of untracked files", "cat pkg/main.go", "edited\n", gitPlant{word: "--others", nth: 2, script: plantEditFile}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := writingFixture(t, tc.body)
			missing := plantGit(t, f.bin, tc.plant)
			out, log, code := runAdmitCaptured(t, append(workstationArgs(t, "automatic"), "cargo", "test")...)
			if code != 0 || out != tc.here || !strings.Contains(log, "running on local after the checkout changed while the step waited") {
				t.Errorf("%d %q %q", code, out, log)
			}
			if left := missing(); left != nil {
				t.Errorf("not planted: %v", left)
			}
		})
	}
}

// chmodFixtureFile sets the mode of a file of the fixture.
func chmodFixtureFile(t *testing.T, name string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(filepath.FromSlash(name), mode); err != nil {
		t.Fatal(err)
	}
}

// TestAdmitWorkstationExecutableBit keeps a step here when a file lost or gained its executable bit, also where
// core.filemode tells Git to overlook it: the executor checks the file out with the staged bit.
func TestAdmitWorkstationExecutableBit(t *testing.T) {
	f := workstationFixture(t)
	writeFixtureFile(t, ".", "tools/run.sh", "#!/bin/sh\n")
	admitFixtureGit(t, ".", "add", "tools/run.sh")
	admitFixtureGit(t, ".", "update-index", "--chmod=+x", "tools/run.sh")
	chmodFixtureFile(t, "tools/run.sh", 0o700)
	for _, honoured := range []string{"true", "false"} {
		admitFixtureGit(t, ".", "config", "core.filemode", honoured)
		assertWorkstationRoute(t, "make test", "")
		chmodFixtureFile(t, "tools/run.sh", 0o600)
		assertWorkstationRoute(t, "make test", "make")
		chmodFixtureFile(t, "tools/run.sh", 0o700)
		chmodFixtureFile(t, "pkg/main.go", 0o700)
		assertWorkstationRoute(t, "make test", "make")
		chmodFixtureFile(t, "pkg/main.go", 0o600)
		assertWorkstationRoute(t, "make test", "")
	}
	f.inventory(t, "best")
	chmodFixtureFile(t, "tools/run.sh", 0o600)
	if _, log, code := runAdmitCaptured(t, "--remote", "--", "true"); code != 0 || !strings.Contains(log, "1 unstaged and 0 untracked") {
		t.Errorf("summary: %d %q", code, log)
	}
}

// TestAdmitWorkstationLinkAsFile keeps a step here when core.symlinks checked a link out as a plain file: the
// executor gets the link.
func TestAdmitWorkstationLinkAsFile(t *testing.T) {
	workstationFixture(t)
	if err := os.Symlink("Makefile", "alias"); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}
	admitFixtureGit(t, ".", "add", "alias")
	assertWorkstationRoute(t, "make test", "")
	admitFixtureGit(t, ".", "config", "core.symlinks", "false")
	if err := os.Remove("alias"); err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, ".", "alias", "Makefile")
	assertWorkstationRoute(t, "make test", "make")
}

// useGlobalExcludes names ignore as the user's excludes file, by the key of the global configuration or by the
// default place of Git.
func useGlobalExcludes(t *testing.T, source, patterns string) {
	t.Helper()
	dir := t.TempDir()
	ignore := writeFixtureFile(t, dir, "git/ignore", patterns)
	if source != "core.excludesFile" {
		t.Setenv("XDG_CONFIG_HOME", dir)
		return
	}
	config := writeFixtureFile(t, dir, "config", "[core]\n\texcludesFile = "+filepath.ToSlash(ignore)+"\n")
	user, err := util.WithCommandEnvironmentEntry(rootCtx, "GIT_CONFIG_GLOBAL", config)
	if err != nil {
		t.Fatal(err)
	}
	rootCtx = user // the fixture puts it back
}

// TestAdmitWorkstationGlobalExcludes treats a file the user's own excludes hide as ignored, as git status does.
// Another untracked file still counts, and no pattern hides an edit of a tracked file.
func TestAdmitWorkstationGlobalExcludes(t *testing.T) {
	for _, source := range []string{"core.excludesFile", "XDG_CONFIG_HOME"} {
		t.Run(source, func(t *testing.T) {
			f := workstationFixture(t)
			useGlobalExcludes(t, source, "cache.local\nMakefile\n")
			writeFixtureFile(t, ".", "cache.local", "x")
			assertWorkstationRoute(t, "make test", "")
			writeFixtureFile(t, ".", "other.local", "x")
			assertWorkstationRoute(t, "make test", "make")
			if err := os.Remove("other.local"); err != nil {
				t.Fatal(err)
			}
			f.inventory(t, "best")
			if _, log, code := runAdmitCaptured(t, "--remote", "--", "true"); code != 0 || !strings.Contains(log, "0 unstaged and 0 untracked") {
				t.Errorf("summary: %d %q", code, log)
			}
			t.Setenv(admitExecutorsEnv, "missing-inventory.json")
			writeFixtureFile(t, ".", "Makefile", "test:\n\ttrue\n")
			assertWorkstationRoute(t, "make test", "make")
		})
	}
}

// scopedStep is a step behind a scope with the given options.
func scopedStep(options string) []string {
	return strings.Fields("systemd-run --user --scope --expand-environment=no " + options + " -- go test ./...")
}

// TestAdmitWorkstationScopeCovered reads through a scope whose limits an executor does not loosen: its pod holds
// the MemoryMax of the step, and the throttle, the swap bound and the weights guard the host they run on.
func TestAdmitWorkstationScopeCovered(t *testing.T) {
	workstationFixture(t)
	for _, tc := range []struct{ flag, options string }{
		{"", "-p MemoryHigh=8G"}, {"", "-p MemoryMax=24G"}, {"", "-p MemoryMax=24576M"}, {"", "-p MemoryMax=1T"}, {"", "-p MemoryMax=infinity"},
		{"", "-p MemorySwapMax=infinity -p CPUWeight=50 -p IOWeight=10 --nice=5"},
		{"--memory-max=10G", "-p MemoryMax=10G"},
	} {
		args := []string{"--max-local-builders=0"}
		if tc.flag != "" {
			args = append(args, tc.flag)
		}
		_, log, code := runAdmitCaptured(t, append(append(args, "--"), scopedStep(tc.options)...)...)
		if code != 1 || !strings.Contains(log, "missing-inventory.json") {
			t.Errorf("%s %s: %d %q", tc.flag, tc.options, code, log)
		}
	}
}

// TestAdmitWorkstationScopeHeld keeps a step here, and refuses --remote, when its scope bounds it in a way an
// executor would not: the line names the property.
func TestAdmitWorkstationScopeHeld(t *testing.T) {
	workstationFixture(t)
	for _, tc := range []struct{ options, property string }{
		{"-p TasksMax=99", "TasksMax=99"}, {"--property=CPUQuota=200%", "CPUQuota=200%"}, {"-pMemoryMax=10G", "MemoryMax=10G"},
		{"--property MemoryMax=24575M", "MemoryMax=24575M"},
		{"-p MemoryHigh=8G -p TasksMax=infinity", "TasksMax=infinity"}, {"-p MemoryMax=32G -p MemoryMax=1G", "MemoryMax=1G"},
	} {
		said := "the scope sets " + tc.property + ", which an executor does not enforce"
		_, log, code := runAdmitCaptured(t, append([]string{"--max-local-builders=0", "--"}, scopedStep(tc.options)...)...)
		if code != 1 || !strings.Contains(log, "may need the workstation: go test; "+said+"\n") || strings.Contains(log, "missing-inventory.json") {
			t.Errorf("%s: %d %q", tc.options, code, log)
		}
		_, log, code = runAdmitCaptured(t, append([]string{"--max-local-builders=0", "--remote", "--"}, scopedStep(tc.options)...)...)
		if code != 2 || !strings.Contains(log, "--remote: "+said) || strings.Contains(log, "missing-inventory.json") {
			t.Errorf("--remote %s: %d %q", tc.options, code, log)
		}
	}
}

// TestAdmitWorkstationWritesCountOnce counts a path once, also one that Git lists as removed and as new.
func TestAdmitWorkstationWritesCountOnce(t *testing.T) {
	for _, tc := range []struct{ body, count string }{
		{"git rm -qf tools/one.py; mkdir -p tools; echo x > tools/one.py", "(1 files)"},
		{"git rm -qf tools/one.py; mkdir -p tools; echo x > tools/one.py; echo y > report.json", "(2 files)"},
	} {
		f := writingFixture(t, tc.body)
		_, log, code := runAdmitCaptured(t, append(workstationArgs(t, "automatic"), "cargo", "test")...)
		if code != 1 || !strings.Contains(log, "the step wrote into the checkout "+tc.count) {
			t.Errorf("%s: %d %q", tc.body, code, log)
		}
		f.assertClean(t)
	}
}
