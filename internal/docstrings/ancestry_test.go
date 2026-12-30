// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package docstrings_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/docstrings"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// ancestryStandIn is a git that gives no answer whether one commit holds another when STANDIN_ANCESTRY says so: it fails, or it takes
// longer than one read may. Every other call goes to the real git. installAncestryStandIn writes its path into the program, because an
// isolated inspection hands on PATH and little else.
const ancestryStandIn = `package main

import (
	"os"
	"os/exec"
	"slices"
	"time"
)

func main() {
	if slices.Contains(os.Args, "--is-ancestor") {
		switch os.Getenv("STANDIN_ANCESTRY") {
		case "fail":
			os.Exit(128)
		case "hang":
			time.Sleep(time.Minute)
		}
	}
	cmd := exec.Command(%q, os.Args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		os.Exit(cmd.ProcessState.ExitCode())
	}
}
`

// installAncestryStandIn builds the stand-in and returns a function that puts it in front of git, so that the fixture of a test is built
// with git alone.
func installAncestryStandIn(t *testing.T) (install func()) {
	t.Helper()
	bin := t.TempDir()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	testsupport.BuildExecutable(t, bin, "git", fmt.Sprintf(ancestryStandIn, git))
	return func() { t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH")) }
}

// movedBehindAnotherBranch is a push that holds no merge of the default branch, but a commit that the remote already has, of another
// branch, and that moves a bare function to another file.
func movedBehindAnotherBranch(t *testing.T) (dir, pushed, head string) {
	t.Helper()
	dir = newDocstringTestRepo(t, map[string]string{"a.go": goFile("func Moved() {}\n"), "b.go": goFile("")})
	pushed = runGitOut(t, dir, "rev-parse", "HEAD")
	runGitCmd(t, dir, "checkout", "-q", "-b", "other")
	writeTestFile(t, dir, "other.txt", "x\n")
	runGitCmd(t, dir, "add", "-A")
	runGitCmd(t, dir, "commit", "-q", "-m", "other")
	runGitCmd(t, dir, "update-ref", "refs/remotes/origin/other", "HEAD")
	runGitCmd(t, dir, "checkout", "-q", "main")
	runGitCmd(t, dir, "merge", "-q", "--no-ff", "--no-edit", "other")
	writeTestFile(t, dir, "a.go", goFile(""))
	writeTestFile(t, dir, "b.go", goFile("func Moved() {}\n"))
	runGitCmd(t, dir, "add", "-A")
	runGitCmd(t, dir, "commit", "-q", "-m", "move")
	return dir, pushed, runGitOut(t, dir, "rev-parse", "HEAD")
}

// TestLandedMerge_Negative_AncestryNotRead: only git's own answer says whether the old head holds a merge base of the default branch. A
// failed read and a read past its time limit are not the answer no: the note names them and the changed lines count. Read as no, the
// moved function of the first range passed as inherited.
func TestLandedMerge_Negative_AncestryNotRead(t *testing.T) {
	install := installAncestryStandIn(t)
	moved, movedFrom, movedTo := movedBehindAnotherBranch(t)
	merge := newLandedRepo(t)
	install()
	defer docstrings.SetGitReadTimeoutForTest(5 * time.Second)()
	for _, tc := range []struct {
		name, ancestry, dir, base, head, note string
		compared                              bool
		counted                               int
	}{
		{"exit 0: the old head holds the default branch", "", moved, movedFrom, movedTo, "", false, 1},
		{"exit 1: the range merged the default branch", "", merge.dir, merge.pushed, merge.merged, "", true, 0},
		{"failed read", "fail", moved, movedFrom, movedTo, "not read", false, 1},
		{"failed read of a range with a merge", "fail", merge.dir, merge.pushed, merge.merged, "not read", false, 2},
		{"read past its time limit", "hang", moved, movedFrom, movedTo, "not read", false, 1},
	} {
		t.Setenv("STANDIN_ANCESTRY", tc.ancestry)
		landed, note := docstrings.LandedMerge(t.Context(), tc.dir, "origin", tc.base, tc.head, knownDefault)
		if (landed.Old != "") != tc.compared || tc.note == "" && note != "" || !strings.Contains(note, tc.note) {
			t.Errorf("%s: got %+v note %q, want compared %v and the note %q", tc.name, landed, note, tc.compared, tc.note)
		}
		rep, err := docstrings.Check(t.Context(), docstrings.Options{RepoDir: tc.dir, BaseRef: tc.base, HeadRef: tc.head,
			LandedMerge: func() docstrings.Landed { return landed }})
		if err != nil || rep.Counted != tc.counted {
			t.Errorf("%s: %v, %+v, want %d counted", tc.name, err, rep, tc.counted)
		}
	}
}

// TestResolvePrePushBase_Negative_AncestryNotRead: without git's answer the replaced head is not the base. The merge base with the default
// branch is, which leaves out only what that branch holds, and a check that then has no base says why both times.
func TestResolvePrePushBase_Negative_AncestryNotRead(t *testing.T) {
	install := installAncestryStandIn(t)
	r := newLandedRepo(t)
	next := r.commit("pkg/c.go", "func C() {}\n")
	install()
	noDefault := func() (docstrings.DefaultRef, error) { return docstrings.DefaultRef{}, errors.New("no default branch") }
	for _, tc := range []struct{ name, ancestry, want string }{
		{"answered", "", r.merged},
		{"not read", "fail", r.defaultHead},
	} {
		t.Setenv("STANDIN_ANCESTRY", tc.ancestry)
		base, reason := docstrings.ResolvePrePushBase(t.Context(), r.dir, next, r.merged, knownDefault)
		if base != tc.want || reason != "" {
			t.Errorf("%s: got base %q reason %q, want %s", tc.name, base, reason, tc.want)
		}
	}
	base, reason := docstrings.ResolvePrePushBase(t.Context(), r.dir, next, r.merged, noDefault)
	if base != "" || !strings.HasPrefix(reason, "no default branch; whether ") || !strings.Contains(reason, "not read") {
		t.Errorf("no base: got base %q reason %q, want both reasons", base, reason)
	}
}

// TestNoMergeBase_Boundary_FailedReadIsNamed: two histories without a common commit are git's answer, and a ref that cannot be read is
// none: the reason of a failed read carries git's error, for the base of a new branch and for the comparison.
func TestNoMergeBase_Boundary_FailedReadIsNamed(t *testing.T) {
	r := newLandedRepo(t)
	runGitCmd(t, r.dir, "checkout", "-q", "--orphan", "island")
	runGitCmd(t, r.dir, "update-ref", "refs/remotes/origin/island", r.commit("pkg/i.go", "func I() {}\n"))
	for _, tc := range []struct {
		branch string
		failed bool
	}{{"origin/island", false}, {"origin/trunk", true}} {
		named := func() (docstrings.DefaultRef, error) {
			return docstrings.DefaultRef{Name: tc.branch, Source: "remote"}, nil
		}
		_, skipped := docstrings.ResolvePrePushBase(t.Context(), r.dir, r.merged, strings.Repeat("0", 40), named)
		_, note := docstrings.LandedMerge(t.Context(), r.dir, "origin", r.pushed, r.merged, named)
		for got, want := range map[string]string{
			skipped: "no merge base with " + tc.branch + " (remote)",
			note:    "no merge base with " + tc.branch,
		} {
			if tc.failed && !strings.HasPrefix(got, want+": ") || !tc.failed && got != want {
				t.Errorf("%s: got %q, want %q, followed by the error: %v", tc.branch, got, want, tc.failed)
			}
		}
	}
}
