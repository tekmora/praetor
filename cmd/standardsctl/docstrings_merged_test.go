// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// originClone is a clone whose bare origin names main as its default branch.
type originClone struct {
	t           *testing.T
	dir, remote string
}

// newOriginClone commits files on main and pushes them to a new bare origin.
func newOriginClone(t *testing.T, files map[string]string) *originClone {
	t.Helper()
	c := &originClone{t: t, dir: initDocstringsFixtureRepo(t, files), remote: filepath.Join(t.TempDir(), "remote.git")}
	c.git("init", "-q", "--bare", "-b", "main", c.remote)
	c.git("config", "remote.origin.url", c.remote)
	c.git("config", "remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*")
	c.git("push", "-q", "origin", "main")
	return c
}

// git runs git in the clone and returns its output.
func (c *originClone) git(args ...string) string {
	c.t.Helper()
	return runDocstringsGitOut(c.t, c.dir, args...)
}

// commit writes one file, commits everything and returns the new head.
func (c *originClone) commit(rel, body string) string {
	c.t.Helper()
	writeDocstringsFixtureFile(c.t, c.dir, rel, body)
	c.git("add", "-A")
	c.git("commit", "-q", "-m", rel)
	return c.git("rev-parse", "HEAD")
}

// topic starts the branch topic with one documented function and pushes it.
func (c *originClone) topic() string {
	c.t.Helper()
	c.git("checkout", "-q", "-b", "topic")
	head := c.commit("pkg/own.go", "package pkg\n\n// Own is documented.\nfunc Own() {}\n")
	c.git("push", "-q", "origin", "topic")
	return head
}

// advanceMain commits one file on main, pushes it and returns to topic.
func (c *originClone) advanceMain(rel, body string) string {
	c.t.Helper()
	c.git("checkout", "-q", "main")
	head := c.commit(rel, body)
	c.git("push", "-q", "origin", "main")
	c.git("checkout", "-q", "topic")
	return head
}

// mergeMain merges the default branch of origin into the current branch and returns the new head.
func (c *originClone) mergeMain() string {
	c.t.Helper()
	c.git("merge", "-q", "--no-edit", "origin/main")
	return c.git("rev-parse", "HEAD")
}

// resolve merges origin/main, which has to stop on a conflict, writes body to rel and finishes the merge.
func (c *originClone) resolve(rel, body string) string {
	c.t.Helper()
	if _, err := util.RunGit(c.t.Context(), c.dir, "merge", "-q", "--no-edit", "origin/main"); err == nil {
		c.t.Fatal("the merge was expected to stop on a conflict")
	}
	writeDocstringsFixtureFile(c.t, c.dir, rel, body)
	c.git("add", "-A")
	c.git("commit", "-q", "--no-edit")
	return c.git("rev-parse", "HEAD")
}

// prePush runs --pre-push for one ref that moves from old to head.
func (c *originClone) prePush(old, head string) (string, int) {
	c.t.Helper()
	line := "refs/heads/topic " + head + " refs/heads/topic " + old + "\n"
	return runDocstringsWithStdin(c.t, line, "check", "--path="+c.dir, "--pre-push")
}

// expect wants the same exit status and texts from --pre-push and from --own-functions.
func (c *originClone) expect(label, old, head string, code int, texts ...string) {
	c.t.Helper()
	out, got := c.prePush(old, head)
	ranged, rangedCode := runDocstringsCaptured(c.t, "check", "--path="+c.dir, "--base="+old, "--head="+head, "--own-functions")
	for _, run := range []struct {
		name, out string
		code      int
	}{{"--pre-push", out, got}, {"--own-functions", ranged, rangedCode}} {
		if run.code != code {
			c.t.Errorf("%s, %s: want exit %d, got %d:\n%s", label, run.name, code, run.code, run.out)
		}
		for _, text := range texts {
			if !strings.Contains(run.out, text) {
				c.t.Errorf("%s, %s: want %q in:\n%s", label, run.name, text, run.out)
			}
		}
	}
}

// cFunction renders one C function with its brace on a line of its own, so the signature stands above the measured span.
func cFunction(name string, body ...string) string {
	return "void " + name + "(void)\n{\n    " + strings.Join(body, "\n    ") + "\n}\n"
}

// TestRunDocstrings_OwnFunctionsSameText: the branch adds text that the default branch added as well. A comparison of line numbers placed
// that text on different lines and let the own function pass.
func TestRunDocstrings_OwnFunctionsSameText(t *testing.T) {
	grown := cFunction("close_a", "flush();", "flush();")
	locked := cFunction("close_a", "lock();", "flush();")
	f0 := cFunction("F0", "y++;", "y++;")
	f0main := cFunction("F0", "y++;", "y++;", "log();")
	f1 := cFunction("F1", "return 0;", "y++;", "y++;")
	for _, tc := range []struct{ name, path, fork, pushed, main, head, want string }{
		{"wrapper behind a grown one", "src/f.c", cFunction("close_a", "flush();"), "", grown,
			grown + "\n" + cFunction("close_b", "flush();"), "close_b"},
		{"wrapper behind a new call", "src/f.c", cFunction("close_a", "flush();"), "", locked,
			locked + "\n" + cFunction("close_b", "flush();"), "close_b"},
		{"same body as the one above", "src/f.c", cFunction("F0", "y++;") + "\n" + cFunction("F1", "return 0;"), "",
			cFunction("F0", "y++;") + "\n" + cFunction("F1", "return 0;", "return 0;"),
			cFunction("F0", "y++;") + "\n" + cFunction("F1", "return 0;", "return 0;") + "\n" + cFunction("H1", "return 0;"), "H1"},
		{"behind a pushed change", "src/f.c", f0 + "\n" + cFunction("F1", "y++;"), f0 + "\n" + f1, f0main + "\n" + cFunction("F1", "y++;"),
			f0main + "\n" + f1 + "\n" + cFunction("H1", "y++;"), "H1"},
		{"Go line repeated next to a line of main", "pkg/count.go", "package pkg\n\nfunc Count(c *counter) {\n\tc.add(1)\n}\n", "",
			"package pkg\n\nfunc Count(c *counter) {\n\tc.lock()\n\tc.add(1)\n}\n",
			"package pkg\n\nfunc Count(c *counter) {\n\tc.lock()\n\tc.add(1)\n\tc.add(1)\n}\n", "Count"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newOriginClone(t, map[string]string{tc.path: tc.fork})
			pushed := c.topic()
			if tc.pushed != "" {
				pushed = c.commit(tc.path, tc.pushed)
				c.git("push", "-q", "origin", "topic")
			}
			c.advanceMain(tc.path, tc.main)
			c.mergeMain()
			c.expect(tc.name, pushed, c.commit(tc.path, tc.head), 1, "counted: 1", " "+tc.want+"\n")
		})
	}
}

// TestRunDocstrings_OwnFunctionsConflict: after a conflict a function counts when its text is that of neither side. Taking the text of the
// default branch or of the old head whole adds nothing.
func TestRunDocstrings_OwnFunctionsConflict(t *testing.T) {
	file := func(value string, more ...string) string {
		return "package pkg\n\nfunc Legacy() {}\n\n// pad\n\nfunc M() int {\n\treturn " + value + "\n}\n" + strings.Join(more, "")
	}
	for _, tc := range []struct {
		name, resolution string
		code             int
		texts            []string
	}{
		{"a new line", file("4"), 1, []string{"counted: 1,", " M\n"}},
		{"the text of the default branch", file("3"), 0, []string{"counted: 0,"}},
		{"the text of the branch", file("2"), 0, []string{"counted: 0,"}},
		{"a function added by the resolution", file("3", "\nfunc InMerge() {}\n"), 1, []string{"counted: 1,", " InMerge\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newOriginClone(t, map[string]string{"pkg/m.go": file("1")})
			c.topic()
			pushed := c.commit("pkg/m.go", file("2"))
			c.git("push", "-q", "origin", "topic")
			c.advanceMain("pkg/m.go", file("3"))
			c.expect(tc.name, pushed, c.resolve("pkg/m.go", tc.resolution), tc.code, tc.texts...)
		})
	}
}

// TestRunDocstrings_OwnFunctionsConflictWithoutMarkers: a file that one side changed and the other removed has no markers. Keeping the
// version of the side that changed it adds no function.
func TestRunDocstrings_OwnFunctionsConflictWithoutMarkers(t *testing.T) {
	kept := "package pkg\n\nfunc Kept() {\n\t_ = 2\n}\n"
	c := newOriginClone(t, map[string]string{"pkg/d.go": "package pkg\n\nfunc Kept() {\n\t_ = 1\n}\n"})
	c.topic()
	pushed := c.commit("pkg/d.go", kept)
	c.git("push", "-q", "origin", "topic")
	c.git("checkout", "-q", "main")
	c.git("rm", "-q", "pkg/d.go")
	c.git("commit", "-q", "-m", "remove d")
	c.git("push", "-q", "origin", "main")
	c.git("checkout", "-q", "topic")
	c.expect("kept against a removal", pushed, c.resolve("pkg/d.go", kept), 0, "counted: 0,")
}

// TestRunDocstrings_OwnFunctionsMergeShapes: several merges of the default branch in one push, and a first push after one.
func TestRunDocstrings_OwnFunctionsMergeShapes(t *testing.T) {
	c := newOriginClone(t, map[string]string{"pkg/a.go": "package pkg\n"})
	pushed := c.topic()
	c.advanceMain("pkg/one.go", "package pkg\n\nfunc One() {}\n")
	c.mergeMain()
	c.commit("pkg/c.go", "package pkg\n\n// C is documented.\nfunc C() {}\n")
	c.advanceMain("pkg/two.go", "package pkg\n\nfunc Two() {}\n")
	c.mergeMain()
	head := c.commit("pkg/d.go", "package pkg\n\nfunc D() {}\n")
	c.expect("two merges in one push", pushed, head, 1, "counted: 2, covered: 1", " D\n")
	first, code := c.prePush(strings.Repeat("0", 40), head)
	if code != 1 || !strings.Contains(first, "counted: 3, covered: 2") {
		t.Errorf("first push: want exit 1 and 3 counted, got %d:\n%s", code, first)
	}
}

// TestRunDocstrings_OwnFunctionsShallowClone: a clone of depth 2 has no common ancestor of the pushed head and the default branch. Git
// answers that they have no merge base, which history that is cut off gives too, so the check says so and counts the changed lines. With
// the whole history fetched, the same push is compared by function, also for a file that both hold differently.
func TestRunDocstrings_OwnFunctionsShallowClone(t *testing.T) {
	c := newOriginClone(t, map[string]string{"pkg/a.go": "package pkg\n"})
	pushed := c.topic()
	for _, name := range []string{"H1", "H2", "H3", "H4"} {
		c.advanceMain("pkg/"+name+".go", "package pkg\n\n// "+name+" is documented.\nfunc "+name+"() {}\n")
	}
	shallow := &originClone{t: t, dir: filepath.Join(t.TempDir(), "shallow"), remote: c.remote}
	c.git("clone", "-q", "--no-local", "--depth=2", "--no-single-branch", c.remote, shallow.dir)
	shallow.git("checkout", "-q", "topic")
	shallow.advanceMain("pkg/main.go", "package pkg\n\nfunc FromMain() {}\n")
	shallow.git("merge", "-q", "--no-edit", "--allow-unrelated-histories", "origin/main")
	if got := shallow.git("rev-parse", "--is-shallow-repository"); got != "true" {
		t.Fatalf("the fixture is not shallow: %s", got)
	}
	alone := shallow.git("rev-parse", "HEAD")
	shallow.expect("merge alone, history cut off", pushed, alone, 0, "in a shallow clone", "counted: 5, covered: 4")
	shallow.git("fetch", "-q", "--unshallow", "origin")
	shallow.expect("merge alone, history whole", pushed, alone, 0, "counted: 0,")
	shallow.expect("own bare function", pushed, shallow.commit("pkg/c.go", "package pkg\n\nfunc C() {}\n"), 1, "counted: 1,", " C\n")
	shallow.advanceMain("pkg/a.go", "package pkg\n\nfunc Changed() {}\n")
	shallow.git("merge", "-q", "--no-edit", "--allow-unrelated-histories", "-X", "theirs", "origin/main")
	shallow.expect("a file that differs on both sides", pushed, shallow.git("rev-parse", "HEAD"), 1, "counted: 1,", " C\n")
}

// TestRunDocstrings_OwnFunctionsLocalNamesake: a local branch or tag that is called origin/main does not take the place of origin's branch.
func TestRunDocstrings_OwnFunctionsLocalNamesake(t *testing.T) {
	for _, kind := range []string{"branch", "tag"} {
		c := newOriginClone(t, map[string]string{"pkg/a.go": "package pkg\n"})
		pushed := c.topic()
		c.advanceMain("pkg/main.go", "package pkg\n\nfunc FromMain() {}\n")
		c.mergeMain()
		head := c.commit("pkg/c.go", "package pkg\n\nfunc C() {}\n")
		c.git(kind, "origin/main", head)
		out, code := c.prePush(pushed, head)
		if code != 1 || !strings.Contains(out, " C\n") {
			t.Errorf("%s, pushed again: want exit 1 naming C, got %d:\n%s", kind, code, out)
		}
		out, code = c.prePush(strings.Repeat("0", 40), head)
		if code != 1 || !strings.Contains(out, " C\n") {
			t.Errorf("%s, new ref: want exit 1 naming C, got %d:\n%s", kind, code, out)
		}
		out, code = runDocstringsCaptured(t, "check", "--path="+c.dir, "--head="+head)
		if code != 1 || !strings.Contains(out, " C\n") {
			t.Errorf("%s, default base: want exit 1 naming C, got %d:\n%s", kind, code, out)
		}
	}
}

// TestRunDocstrings_OwnFunctionsReadFailure: a compared file that cannot be listed or read is never read as holding nothing. The check says
// why and counts the changed lines of the range, so what the default branch brought counts too.
func TestRunDocstrings_OwnFunctionsReadFailure(t *testing.T) {
	for _, tc := range []struct{ name, command, answer, want string }{
		{"no list of files", "--raw", "exit 128", "files that differ between"},
		{"a record without a path", "--raw", "echo garbage; exit 0", "ends without a path"},
		{"cat-file fails", "cat-file", "exit 128", "git cat-file --batch-check"},
		{"a blob that is not there", "cat-file", `sed "s/$/ missing/"; exit 0`, "cannot be read"},
		{"a blob cut short", "cat-file", `case "$*" in *-check) ;; *) head -c 20; exit 0 ;; esac`, "was not read whole"},
		{"the tracking ref not read", "symbolic-ref", "exit 128", "symbolic ref refs/remotes/origin/main not read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newOriginClone(t, map[string]string{"pkg/a.go": "package pkg\n"})
			pushed := c.topic()
			c.advanceMain("pkg/main.go", "package pkg\n\nfunc FromMain() {}\n")
			head := c.mergeMain()
			standInGit(t, tc.command, tc.answer)
			c.expect(tc.name, pushed, head, 1, "functions of merged commits count too (", tc.want, "counted: 1,", " FromMain\n")
		})
	}
}

// TestRunDocstrings_OwnFunctionsDeclinedFile: a compared version that its scanner declines is named and the changed lines are counted; a
// declined file of the pushed head is named as not read, since no count holds its functions.
func TestRunDocstrings_OwnFunctionsDeclinedFile(t *testing.T) {
	const fn = "function f() {\n  return 1;\n}\n"
	c := newOriginClone(t, map[string]string{"pkg/a.go": "package pkg\n"})
	c.topic()
	pushed := c.commit("web/a.ts", fn+"if (x) {\n")
	c.git("push", "-q", "origin", "topic")
	c.advanceMain("pkg/main.go", "package pkg\n\nfunc FromMain() {}\n")
	c.mergeMain()
	head := c.commit("web/a.ts", fn)
	c.expect("old head declined", pushed, head, 1, "functions of merged commits count too (extract functions from web/a.ts",
		"declined the file", "counted: 1,", " FromMain\n")
	broken := c.commit("web/a.ts", fn+"if (y) {\n  g();\n")
	c.expect("pushed head declined", pushed, broken, 1, "Docstring check: web/a.ts not read, its scanner declines it", "counted: 1,")
}

// TestRunDocstrings_PrePushAncestryNotRead: the third merge-base read of this push asks whether the old head holds the default branch. It
// fails here, and the push is charged for the function it moved, with the failed read named. Read as no, the moved function passed.
func TestRunDocstrings_PrePushAncestryNotRead(t *testing.T) {
	c := newOriginClone(t, map[string]string{"pkg/a.go": "package pkg\n\nfunc Moved() {}\n", "pkg/b.go": "package pkg\n"})
	pushed := c.topic()
	c.git("checkout", "-q", "-b", "other", "main")
	c.commit("other.txt", "x\n")
	c.git("push", "-q", "origin", "other")
	c.git("checkout", "-q", "topic")
	c.git("merge", "-q", "--no-edit", "origin/other")
	writeDocstringsFixtureFile(t, c.dir, "pkg/a.go", "package pkg\n")
	head := c.commit("pkg/b.go", "package pkg\n\nfunc Moved() {}\n")
	standInGit(t, "merge-base", `[ "$(grep -c . "${0%/*}/calls")" -eq 3 ] && exit 128`)
	out, code := c.prePush(pushed, head)
	for _, want := range []string{"functions of merged commits count too (whether ", "not read", "counted: 1,", " Moved\n"} {
		if code != 1 || !strings.Contains(out, want) {
			t.Fatalf("want exit 1 and %q, got %d:\n%s", want, code, out)
		}
	}
}

// TestRunDocstrings_OwnFunctionsMissingObject: a partial or damaged clone that lacks one compared blob says so and counts the changed lines.
// Here it lacks the version of the common ancestor, which the changed lines do not need.
func TestRunDocstrings_OwnFunctionsMissingObject(t *testing.T) {
	file := func(top, bottom string) string {
		return "package pkg\n\n" + top + "// pad one\n\n// pad two\n\n// pad three\n" + bottom
	}
	c := newOriginClone(t, map[string]string{"pkg/a.go": file("", "")})
	forked := c.git("rev-parse", "HEAD:pkg/a.go")
	c.git("checkout", "-q", "-b", "topic")
	pushed := c.commit("pkg/a.go", file("// Own is documented.\nfunc Own() {}\n\n", ""))
	c.git("push", "-q", "origin", "topic")
	c.advanceMain("pkg/a.go", file("", "\nfunc FromMain() {}\n"))
	head := c.mergeMain()
	if err := os.Remove(filepath.Join(c.dir, ".git", "objects", forked[:2], forked[2:])); err != nil {
		t.Fatal(err)
	}
	c.expect("ancestor blob missing", pushed, head, 1, "cannot be read", "counted: 1,", " FromMain\n")
}

// TestRunDocstrings_PrePushRefsShareDefault: two refs that both merged the default branch ask the remote once between them.
func TestRunDocstrings_PrePushRefsShareDefault(t *testing.T) {
	c := newOriginClone(t, map[string]string{"pkg/a.go": "package pkg\n"})
	first := c.topic()
	c.git("checkout", "-q", "-b", "second")
	second := c.commit("pkg/s.go", "package pkg\n\n// S is documented.\nfunc S() {}\n")
	c.git("push", "-q", "origin", "second")
	c.advanceMain("pkg/main.go", "package pkg\n\nfunc FromMain() {}\n")
	var lines strings.Builder
	for _, ref := range []struct{ name, old string }{{"topic", first}, {"second", second}} {
		c.git("checkout", "-q", ref.name)
		fmt.Fprintf(&lines, "refs/heads/%s %s refs/heads/%s %s\n", ref.name, c.mergeMain(), ref.name, ref.old)
	}
	calls := standInGit(t, "ls-remote", "printf 'ref: refs/heads/main\\tHEAD\\n'; exit 0")
	out, code := runDocstringsWithStdin(t, lines.String(), "check", "--path="+c.dir, "--pre-push")
	if code != 0 || strings.Count(out, "counted: 0,") != 2 {
		t.Fatalf("two merged branches: want exit 0 and two empty reports, got %d:\n%s", code, out)
	}
	asked, err := os.ReadFile(calls)
	if err != nil || strings.Count(string(asked), "asked") != 1 {
		t.Errorf("the remote was asked %q (%v), want once", asked, err)
	}
}

// TestRunDocstrings_PrePushOtherRemote: only what origin has makes a range ask for the default branch; another remote's refs do not.
func TestRunDocstrings_PrePushOtherRemote(t *testing.T) {
	c := newOriginClone(t, map[string]string{"pkg/a.go": "package pkg\n"})
	pushed := c.topic()
	head := c.commit("pkg/c.go", "package pkg\n\nfunc C() {}\n")
	c.git("update-ref", "refs/remotes/upstream/topic", head)
	calls := standInGit(t, "ls-remote", "exit 1")
	if out, code := c.prePush(pushed, head); code != 1 || !strings.Contains(out, "counted: 1,") {
		t.Fatalf("want exit 1 and C counted, got %d:\n%s", code, out)
	}
	if asked, err := os.ReadFile(calls); !os.IsNotExist(err) {
		t.Errorf("the remote was asked %q (%v), want no question", asked, err)
	}
}

// sideCommits makes count commits on top of main that are independent of each other, each adding one bare function.
func sideCommits(c *originClone, count int) []string {
	c.t.Helper()
	var sides []string
	for i := range count {
		c.git("checkout", "-q", "--detach", "main")
		sides = append(sides, c.commit(fmt.Sprintf("pkg/s%d.go", i), fmt.Sprintf("package pkg\n\nfunc S%d() {}\n", i)))
	}
	return sides
}

// joinSides returns a commit that holds first and every side, with the tree of their union.
func joinSides(c *originClone, first string, sides []string) string {
	c.t.Helper()
	c.git("checkout", "-q", "--detach", first)
	for _, side := range sides {
		c.git("merge", "-q", "--no-edit", side)
	}
	return c.git("rev-parse", "HEAD")
}

// TestRunDocstrings_OwnFunctionsSeveralMergeBases: the branch and the default branch merged the same side commits one by one, so they have
// that many merge bases. Up to 16 are compared and none of them is charged; 17 are over the cap, which is said.
func TestRunDocstrings_OwnFunctionsSeveralMergeBases(t *testing.T) {
	for _, tc := range []struct {
		sides, code int
		want        string
	}{{2, 1, "counted: 1,"}, {16, 1, "counted: 1,"}, {17, 1, "17 merge bases with origin/main, more than 16"}} {
		t.Run(fmt.Sprint(tc.sides), func(t *testing.T) {
			c := newOriginClone(t, map[string]string{"pkg/a.go": "package pkg\n"})
			pushed := c.topic()
			sides := sideCommits(c, tc.sides)
			c.git("push", "-q", "-f", "origin", joinSides(c, "main", sides)+":refs/heads/main")
			joinSides(c, pushed, sides)
			head := c.commit("pkg/c.go", "package pkg\n\nfunc C() {}\n")
			if got := len(strings.Fields(c.git("merge-base", "--all", head, "origin/main"))); got != tc.sides {
				t.Fatalf("the fixture has %d merge bases, want %d", got, tc.sides)
			}
			c.expect(fmt.Sprintf("%d merge bases", tc.sides), pushed, head, tc.code, tc.want, " C\n")
		})
	}
}
