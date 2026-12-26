// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package config

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/util"
)

var unreadToday = time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)

// shellUnreadEntry is a shell-unread entry for path that expires on expires.
func shellUnreadEntry(path, expires string) Exception {
	return Exception{Rule: ExceptionRuleShellUnread, Path: path, Category: "C", Entered: "2026-12-20", Expires: expires,
		Reason: "not followed yet"}
}

// A live entry turns the failure of a touched unit into a notice; it holds on its expires day, and one for an untouched unit is
// used and says nothing.
func TestJudgeUnreadShell_Positive_LiveEntryExcuses(t *testing.T) {
	unread := []hiss.UnreadUnit{{Path: "a.sh", Line: 4, Cause: "x"}, {Path: "b.sh", Cause: "y"}}
	entries := []Exception{shellUnreadEntry("a.sh", "2026-12-24"), shellUnreadEntry("b.sh", "2026-12-30")}
	got := JudgeUnreadShell(unread, []string{"a.sh", "c.sh"}, entries, unreadToday)
	want := "[UNSCANNED] touched a.sh:4: x; no shell rule ran over it, so it is not verified. Excused until 2026-12-24: not followed yet"
	if got.Err() != nil || !slices.Equal(got.Notices, []string{want}) || got.Held != 1 {
		t.Errorf("verdict %+v", got)
	}
}

// A touched unit without a live entry fails with both ways out; an expired entry says so; an entry that no unit uses fails too,
// and one of another rule is not read.
func TestJudgeUnreadShell_Negative_Failures(t *testing.T) {
	unread := []hiss.UnreadUnit{{Path: "a.sh", Line: 4, Cause: "x"}}
	other := Exception{Rule: "HISS-21", Path: "a.sh", Reason: "r", Expires: "2027-01-01"}
	for name, tc := range map[string]struct {
		entries []Exception
		touched []string
		wants   []string
	}{
		"no entry": {[]Exception{other}, []string{"a.sh"}, []string{"[FAIL] Unread shell: touched a.sh:4: x;",
			"rewrite the construct", "path: \"a.sh\"", "expires: \"2027-01-03\""}},
		"expired": {[]Exception{shellUnreadEntry("a.sh", "2026-12-23")}, []string{"a.sh"},
			[]string{"(rule shell-unread, a.sh) expired on 2026-12-23"}},
		"stale": {[]Exception{shellUnreadEntry("gone.sh", "2026-12-30")}, nil,
			[]string{"(rule shell-unread, gone.sh) excuses nothing"}},
	} {
		t.Run(name, func(t *testing.T) {
			got := JudgeUnreadShell(unread, tc.touched, tc.entries, unreadToday)
			if got.Err() == nil || len(got.Notices) != 0 {
				t.Fatalf("verdict %+v", got)
			}
			for _, want := range tc.wants {
				if !strings.Contains(got.Err().Error(), want) {
					t.Errorf("failure lacks %q:\n%v", want, got.Err())
				}
			}
		})
	}
}

// Without a change set nothing fails; two units of one file are one held file; each list is bounded on its own.
func TestJudgeUnreadShell_Boundary_ChangeSetAndBound(t *testing.T) {
	blocks := []hiss.UnreadUnit{{Path: "w.yml", Line: 3, Cause: "x"}, {Path: "w.yml", Line: 9, Cause: "y"}}
	if got := JudgeUnreadShell(blocks, nil, nil, unreadToday); got.Err() != nil || got.Held != 0 {
		t.Errorf("no change set: %+v", got)
	}
	// Two unit lines and the remedy.
	if got := JudgeUnreadShell(blocks, []string{"w.yml", "other.sh"}, nil, unreadToday); got.Held != 1 || len(got.Failures) != 3 {
		t.Errorf("two blocks of one file: %+v", got)
	}
	many := slices.Repeat(blocks[:1], maxNamedUnread+2)
	got := JudgeUnreadShell(many, []string{"w.yml"}, []Exception{shellUnreadEntry("w.yml", "2026-12-30")}, unreadToday)
	if len(got.Notices) != maxNamedUnread+1 || got.Notices[maxNamedUnread] != "[UNSCANNED] 2 more excused touched unit(s) not read." {
		t.Errorf("excused past the bound: %q", got.Notices)
	}
}

// worktreeUnreadRepo is a repository with one commit and no other file, and a unit of a.sh no rule ran over.
func worktreeUnreadRepo(t *testing.T) (string, []hiss.UnreadUnit, func(args ...string)) {
	t.Helper()
	root := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		if out, err := util.RunGit(t.Context(), root, args...); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "--no-gpg-sign", "-m", "base")
	return root, []hiss.UnreadUnit{{Path: "a.sh", Cause: "x"}}, git
}

// The change set of the working tree is what git diff lists plus the new files among the units: a file is judged before and after
// it is added, and nothing is outside a repository.
func TestJudgeUnreadShellInWorktree_3D(t *testing.T) {
	root, unread, git := worktreeUnreadRepo(t)
	if err := os.WriteFile(filepath.Join(root, "a.sh"), []byte("echo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"new file not added yet", "added file"} {
		got, err := JudgeUnreadShellInWorktree(t.Context(), root, unread, nil, unreadToday)
		if err != nil || got.Err() == nil || got.Held != 1 {
			t.Errorf("%s: %+v %v", state, got, err)
		}
		git("add", "a.sh")
	}
	if got, err := JudgeUnreadShellInWorktree(t.Context(), t.TempDir(), unread, nil, unreadToday); err != nil || got.Err() != nil {
		t.Errorf("outside a repository: %+v %v", got, err)
	}
}

// Before the first commit every unread unit is new: git diff has nothing to compare with, and an added file is no untracked one.
func TestJudgeUnreadShellInWorktree_Boundary_NoCommitYet(t *testing.T) {
	root, unread := t.TempDir(), []hiss.UnreadUnit{{Path: "a.sh", Cause: "x"}, {Path: "a.sh", Line: 3, Cause: "y"}}
	if err := os.WriteFile(filepath.Join(root, "a.sh"), []byte("echo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init", "-q"}, {"add", "a.sh"}} {
		if out, err := util.RunGit(t.Context(), root, args...); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		got, err := JudgeUnreadShellInWorktree(t.Context(), root, unread, nil, unreadToday)
		if err != nil || got.Err() == nil || got.Held != 1 {
			t.Errorf("after git %v: %+v %v", args, got, err)
		}
	}
}

// A cut-off git read is an error, with or without an unread unit; an entry that excuses nothing fails when none is unread.
func TestJudgeUnreadShellInWorktree_Boundary_CutOffRead(t *testing.T) {
	root, unread, _ := worktreeUnreadRepo(t)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := JudgeUnreadShellInWorktree(canceled, root, unread, nil, unreadToday); err == nil {
		t.Error("a cut-off git read passed as an empty change set")
	}
	if _, err := JudgeUnreadShellInWorktree(canceled, root, nil, nil, unreadToday); err == nil {
		t.Error("with nothing unread the change set was not read")
	}
	stale := []Exception{shellUnreadEntry("a.sh", "2026-12-30")}
	if got, err := JudgeUnreadShellInWorktree(t.Context(), root, nil, stale, unreadToday); err != nil || got.Err() == nil {
		t.Errorf("nothing unread: %+v %v", got, err)
	}
}

// numberedPaths is count distinct paths of a change set.
func numberedPaths(count int) []string {
	paths := make([]string, count)
	for i := range paths {
		paths[i] = fmt.Sprintf("bulk/%05d", i)
	}
	return paths
}

// unbornUnits is a repository without a commit and count units of as many files.
func unbornUnits(t *testing.T, count int) (string, []hiss.UnreadUnit) {
	t.Helper()
	root := t.TempDir()
	if out, err := util.RunGit(t.Context(), root, "init", "-q"); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	units := make([]hiss.UnreadUnit, 0, count)
	for _, path := range numberedPaths(count) {
		units = append(units, hiss.UnreadUnit{Path: path, Cause: "x"})
	}
	return root, units
}

// The bound holds for the set with the new files in it: at the bound it is judged, one past it refused. A file both lists name
// counts once, and before the first commit the units alone can pass the bound.
func TestUnreadShellChangeSet_Boundary_Bound(t *testing.T) {
	root, unread, _ := worktreeUnreadRepo(t)
	if err := os.WriteFile(filepath.Join(root, "a.sh"), []byte("echo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	unborn, units := unbornUnits(t, util.MaxChangedFiles+1)
	for name, tc := range map[string]struct {
		root    string
		unread  []hiss.UnreadUnit
		touched []string
		refused bool
	}{
		"new file up to the bound":  {root, unread, numberedPaths(util.MaxChangedFiles - 1), false},
		"new file past the bound":   {root, unread, numberedPaths(util.MaxChangedFiles), true},
		"new file already listed":   {root, unread, append(numberedPaths(util.MaxChangedFiles-1), "a.sh"), false},
		"no commit, at the bound":   {unborn, units[:util.MaxChangedFiles], nil, false},
		"no commit, past the bound": {unborn, units, nil, true},
	} {
		got, err := UnreadShellChangeSet(t.Context(), tc.root, "", tc.unread, tc.touched)
		refused := err != nil && got == nil && strings.Contains(err.Error(), "more than the bound of 10000")
		whole := err == nil && len(got) == util.MaxChangedFiles
		if (tc.refused && !refused) || (!tc.refused && !whole) {
			t.Errorf("%s: %d files, %v", name, len(got), err)
		}
	}
}

// A repository git cannot read is an error, never a change set that leaves the unread units out or calls each of them new.
func TestUnreadShellChangeSet_Negative_DamagedRepository(t *testing.T) {
	for part, file := range map[string]string{"config": "config", "branch ref": "", "empty HEAD": "HEAD"} {
		root, unread, _ := worktreeUnreadRepo(t)
		content := map[string]string{"config": "[\n", "branch ref": "junk\n", "empty HEAD": ""}[part]
		if part == "branch ref" {
			ref, err := util.RunGit(t.Context(), root, "symbolic-ref", "HEAD")
			if err != nil {
				t.Fatal(err)
			}
			file = filepath.FromSlash(ref)
		}
		if err := os.WriteFile(filepath.Join(root, ".git", file), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := UnreadShellChangeSet(t.Context(), root, "", unread, nil); err == nil {
			t.Errorf("%s: change set %q", part, got)
		}
		if got, err := JudgeUnreadShellInWorktree(t.Context(), root, nil, nil, unreadToday); err == nil {
			t.Errorf("%s: verdict %+v", part, got)
		}
	}
}

// literalBackslashRepo is a repository with dir/script.sh committed and the new file dir\script.sh beside it, both unread.
func literalBackslashRepo(t *testing.T) (string, []hiss.UnreadUnit) {
	t.Helper()
	root, _, git := worktreeUnreadRepo(t)
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(filepath.Join(root, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join("dir", "script.sh"), "#!/bin/sh\n:\x00\n")
	git("add", "dir/script.sh")
	git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--no-gpg-sign", "-m", "script")
	write(`dir\script.sh`, "#!/bin/sh\nset -eu\ncat <<EOF<(x)\nEOF<(x)\n")
	scan, err := hiss.Scan(t.Context(), root, hiss.ScanOptions{})
	if err != nil || len(scan.Unread) != 2 {
		t.Fatalf("the scan of both names: %+v %v", scan, err)
	}
	return root, scan.Unread
}

// A Unix file name may hold a backslash, so dir/script.sh and dir\script.sh are two files. Git is asked about the literal name,
// not about the path a slash would make of it, and an entry for the slash path excuses nothing of the other file.
func TestJudgeUnreadShellInWorktree_Boundary_LiteralBackslash(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Windows file name holds no backslash")
	}
	root, unread := literalBackslashRepo(t)
	entries := []Exception{shellUnreadEntry("dir/script.sh", "2026-12-30")}
	got, err := JudgeUnreadShellInWorktree(t.Context(), root, unread, entries, unreadToday)
	if err != nil || got.Err() == nil || got.Held != 1 || len(got.Notices) != 0 {
		t.Fatalf("verdict %+v %v", got, err)
	}
	// No entry can name the literal file, so the failure offers none for it.
	failure := got.Err().Error()
	if !strings.Contains(failure, `touched dir\script.sh:3: `) || !strings.Contains(failure, "rename the file") ||
		strings.Contains(failure, "- rule: ") {
		t.Errorf("failure of the literal name:\n%s", failure)
	}
}

// The change set and the count take the two spellings as the platform does: two files on Unix, one on Windows.
func TestJudgeUnreadShell_Boundary_BackslashInTheChangeSet(t *testing.T) {
	unread := []hiss.UnreadUnit{{Path: `dir\script.sh`, Cause: "x"}}
	for name, tc := range map[string]struct {
		touched       []string
		unix, windows int
	}{
		"the slash path alone": {[]string{"dir/script.sh"}, 0, 1},
		"both spellings":       {[]string{"dir/script.sh", `dir\script.sh`}, 1, 2},
		"the literal name":     {[]string{`dir\script.sh`}, 1, 1},
	} {
		want := tc.unix
		if runtime.GOOS == "windows" {
			want = tc.windows
		}
		got := JudgeUnreadShell(unread, tc.touched, nil, unreadToday)
		if got.Held != want || (got.Err() != nil) != (want > 0) {
			t.Errorf("%s: want %d held, got %+v", name, want, got)
		}
	}
}

// An entry names one file by path: a glob, a tool and a missing category are refused.
func TestValidateExceptions_ShellUnreadTargets(t *testing.T) {
	good := shellUnreadEntry("tools/run.sh", "2026-12-30")
	if err := ValidateExceptions([]Exception{good}, unreadToday); err != nil {
		t.Errorf("file entry refused: %v", err)
	}
	glob, tool, bare := good, good, good
	glob.Path, glob.Glob = "", "tools/*.sh"
	tool.Tool = "semgrep"
	bare.Category, bare.Entered = "", ""
	for name, entry := range map[string]Exception{"glob": glob, "tool": tool, "no category": bare} {
		if err := ValidateExceptions([]Exception{entry}, unreadToday); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// committedScripts is a repository whose one commit holds each name with the same text, and a unit of each no rule ran over.
func committedScripts(t *testing.T, names ...string) (string, []hiss.UnreadUnit, func(args ...string)) {
	t.Helper()
	root, _, git := worktreeUnreadRepo(t)
	units := make([]hiss.UnreadUnit, 0, len(names))
	for _, name := range names {
		writeUnderRoot(t, root, name, "echo one\n")
		units = append(units, hiss.UnreadUnit{Path: name, Cause: "x"})
	}
	git("add", "-A")
	git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--no-gpg-sign", "-m", "scripts")
	return root, units, git
}

// writeUnderRoot writes content to the slash-separated name below root.
func writeUnderRoot(t *testing.T, root, name, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(name))
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A unit counts as changed unless the base holds its file as it lies on disk: a script the change set does not list is held when
// it differs, although git was told to assume it unchanged, and one committed since the base is held against the merge base.
func TestUnreadShellChangeSet_3D_ProvenUnchanged(t *testing.T) {
	root, units, git := committedScripts(t, "same.sh", "edited.sh", "assumed.sh")
	if got, err := UnreadShellChangeSet(t.Context(), root, "", units, nil); err != nil || len(got) != 0 {
		t.Errorf("nothing changed: %q %v", got, err)
	}
	writeUnderRoot(t, root, "edited.sh", "echo two\n")
	writeUnderRoot(t, root, "assumed.sh", "echo two\n")
	git("update-index", "--assume-unchanged", "assumed.sh")
	if got, err := UnreadShellChangeSet(t.Context(), root, "", units, nil); err != nil ||
		!slices.Equal(got, []string{"assumed.sh", "edited.sh"}) {
		t.Errorf("changed in the worktree: %q %v", got, err)
	}
	git("add", "edited.sh")
	git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--no-gpg-sign", "-m", "edit")
	if got, err := UnreadShellChangeSet(t.Context(), root, "", units[:2], nil); err != nil || len(got) != 0 {
		t.Errorf("committed, held against HEAD: %q %v", got, err)
	}
	if got, err := UnreadShellChangeSet(t.Context(), root, "HEAD~1", units[:2], nil); err != nil ||
		!slices.Equal(got, []string{"edited.sh"}) {
		t.Errorf("committed, held against the base: %q %v", got, err)
	}
	if got, err := UnreadShellChangeSet(t.Context(), root, "nosuch", units, nil); err == nil {
		t.Errorf("unknown base: %q", got)
	}
}

// A committed file whose name holds a backslash is asked for by that name: unchanged it is not held, although dir/a.sh beside it
// changed, and changed it is held alone.
func TestUnreadShellChangeSet_Boundary_CommittedBackslashName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Windows file name holds no backslash")
	}
	root, units, _ := committedScripts(t, `dir\a.sh`, "dir/a.sh")
	writeUnderRoot(t, root, "dir/a.sh", "echo two\n")
	if got, err := UnreadShellChangeSet(t.Context(), root, "", units, nil); err != nil || !slices.Equal(got, []string{"dir/a.sh"}) {
		t.Errorf("unchanged backslash name: %q %v", got, err)
	}
	writeUnderRoot(t, root, "dir/a.sh", "echo one\n")
	writeUnderRoot(t, root, `dir\a.sh`, "echo two\n")
	if got, err := UnreadShellChangeSet(t.Context(), root, "", units, nil); err != nil || !slices.Equal(got, []string{`dir\a.sh`}) {
		t.Errorf("changed backslash name: %q %v", got, err)
	}
}
