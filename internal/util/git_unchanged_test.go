// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// unchangedRepo is a repository whose one commit holds names with LF endings below sub, a script committed with CRLF endings and
// a folder.
func unchangedRepo(t *testing.T) (string, []string) {
	t.Helper()
	root := t.TempDir()
	statusGit(t, root, "init", "-q")
	statusGit(t, root, "config", "core.autocrlf", "false")
	names := []string{"sub/lf.sh", "sub/:colon.sh", "sub/ü b.sh"}
	if runtime.GOOS == "windows" {
		names = []string{"sub/lf.sh", "sub/ü b.sh"}
	}
	writeChanged(t, root, "one\ntwo\n", names...)
	writeChanged(t, root, "one\r\ntwo\r\n", "sub/crlf.sh")
	commitAll(t, root, "one")
	return root, append(names, "sub/crlf.sh")
}

// unchangedSince is GitUnchangedSince below root against HEAD, sorted.
func unchangedSince(t *testing.T, root string, paths []string) []string {
	t.Helper()
	got, err := GitUnchangedSince(t.Context(), root, "HEAD", paths)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	return got
}

// A file holds what the commit holds when its bytes are the committed ones, CRLF ones included, or when git's line endings make
// them so: from the root, from a folder below it, past one query and with the index told to assume it unchanged.
func TestGitUnchangedSince_Positive(t *testing.T) {
	root, names := unchangedRepo(t)
	want := slices.Sorted(slices.Values(names))
	if got := unchangedSince(t, root, names); !slices.Equal(got, want) {
		t.Errorf("as committed: %q, want %q", got, want)
	}
	if got := unchangedSince(t, filepath.Join(root, "sub"), []string{"lf.sh", "crlf.sh"}); !slices.Equal(got, []string{"crlf.sh", "lf.sh"}) {
		t.Errorf("below sub: %q", got)
	}
	writeChanged(t, root, "one\r\ntwo\r\n", "sub/lf.sh")
	statusGit(t, root, "update-index", "--assume-unchanged", "sub/ü b.sh")
	if got := unchangedSince(t, root, []string{"sub/lf.sh", "sub/ü b.sh"}); len(got) != 2 {
		t.Errorf("CRLF checkout of an LF blob and an assumed file: %q", got)
	}
	many := make([]string, 2*maxGitTrackedQueryPaths+1)
	for i := range many {
		many[i] = fmt.Sprintf("many/%03d", i)
	}
	writeChanged(t, root, "1\n", many...)
	commitAll(t, root, "many")
	if got := unchangedSince(t, root, many); !slices.Equal(got, many) {
		t.Errorf("past one query: %d of %d", len(got), len(many))
	}
}

// A file with other content, one the commit does not hold, staged or not, one that is gone and a folder are not unchanged,
// whatever the index says.
func TestGitUnchangedSince_Negative(t *testing.T) {
	root, _ := unchangedRepo(t)
	writeChanged(t, root, "one\nTWO\n", "sub/lf.sh")
	statusGit(t, root, "update-index", "--assume-unchanged", "sub/lf.sh")
	writeChanged(t, root, "one\ntwo\n", "staged.sh", "untracked.sh")
	statusGit(t, root, "add", "staged.sh")
	if err := os.Remove(filepath.Join(root, "sub", "crlf.sh")); err != nil {
		t.Fatal(err)
	}
	asked := []string{"sub/lf.sh", "staged.sh", "untracked.sh", "sub/crlf.sh", "sub"}
	if got := unchangedSince(t, root, asked); len(got) != 0 {
		t.Errorf("changed files answered as unchanged: %q", got)
	}
}

// No path is no query; a revision that reads as an option, an empty path, a cut-off read and a folder outside a repository are
// errors, never "unchanged".
func TestGitUnchangedSince_Boundary(t *testing.T) {
	root, names := unchangedRepo(t)
	if got := unchangedSince(t, root, nil); len(got) != 0 {
		t.Errorf("no path: %q", got)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for name, tc := range map[string]struct {
		ctx          context.Context
		root, commit string
		paths        []string
	}{
		"option as commit":     {t.Context(), root, "--name-only", names},
		"no such commit":       {t.Context(), root, strings.Repeat("0", 40), names},
		"empty path":           {t.Context(), root, "HEAD", []string{""}},
		"cut off":              {canceled, root, "HEAD", names},
		"outside a repository": {t.Context(), t.TempDir(), "HEAD", names},
	} {
		if got, err := GitUnchangedSince(tc.ctx, tc.root, tc.commit, tc.paths); err == nil {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// identLine holds the keyword the ident attribute expands on checkout and folds away again on add.
const identLine = "echo \"$Id$\"\n"

// utf16Text is text as UTF-16 with a byte order mark, in the byte order of order.
func utf16Text(order binary.AppendByteOrder, text string) string {
	out := order.AppendUint16(nil, 0xfeff)
	for _, unit := range utf16.Encode([]rune(text)) {
		out = order.AppendUint16(out, unit)
	}
	return string(out)
}

// convertedRepo is a repository whose one commit holds, under the attributes that make git rewrite a file, ident.sh with the
// ident keyword and wide.sh, committed from UTF-16, and lf.sh with no attribute, checked out as CRLF by core.autocrlf.
func convertedRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	statusGit(t, root, "init", "-q")
	statusGit(t, root, "config", "core.autocrlf", "false")
	writeChanged(t, root, "ident.sh ident\nwide.sh text working-tree-encoding=UTF-16\n", ".gitattributes")
	writeChanged(t, root, identLine, "ident.sh")
	writeChanged(t, root, utf16Text(binary.LittleEndian, "one\n"), "wide.sh")
	writeChanged(t, root, "one\ntwo\n", "lf.sh")
	commitAll(t, root, "one")
	statusGit(t, root, "config", "core.autocrlf", "true")
	if err := os.Remove(filepath.Join(root, "lf.sh")); err != nil {
		t.Fatal(err)
	}
	statusGit(t, root, "checkout", "--", "lf.sh")
	if data, err := os.ReadFile(filepath.Join(root, "lf.sh")); err != nil || string(data) != "one\r\ntwo\r\n" {
		t.Fatalf("no CRLF checkout: %q %v", data, err)
	}
	return root
}

// Files as they were committed, and a CRLF checkout of an LF blob, are unchanged: in a SHA-1 and in a SHA-256 repository.
func TestGitUnchangedSince_Positive_WithoutGitConversion(t *testing.T) {
	root := convertedRepo(t)
	if got := unchangedSince(t, root, []string{"ident.sh", "lf.sh"}); !slices.Equal(got, []string{"ident.sh", "lf.sh"}) {
		t.Errorf("committed ident file and CRLF checkout: %q", got)
	}
	long := t.TempDir()
	statusGit(t, long, "init", "-q", "--object-format=sha256")
	statusGit(t, long, "config", "core.autocrlf", "false")
	writeChanged(t, long, "one\ntwo\n", "lf.sh", "edited.sh")
	commitAll(t, long, "one")
	writeChanged(t, long, "one\r\ntwo\r\n", "lf.sh")
	writeChanged(t, long, "one\r\nTWO\r\n", "edited.sh")
	if got := unchangedSince(t, long, []string{"edited.sh", "lf.sh"}); !slices.Equal(got, []string{"lf.sh"}) {
		t.Errorf("SHA-256 repository: %q", got)
	}
}

// An edit that a conversion of git would read back into the committed blob counts as changed: below the ident keyword, in the
// byte order of a UTF-16 file and in a file checked out with CRLF.
func TestGitUnchangedSince_Negative_EditGitWouldConvertAway(t *testing.T) {
	root := convertedRepo(t)
	for name, content := range map[string]string{
		"ident.sh": "echo \"$Id: changed $\"\n",
		"wide.sh":  utf16Text(binary.BigEndian, "one\n"),
		"lf.sh":    "one\r\nTWO\r\n",
	} {
		writeChanged(t, root, content, name)
		if name != "lf.sh" {
			converted, err := RunGit(t.Context(), root, "hash-object", "--", name)
			committed, revErr := RunGit(t.Context(), root, "rev-parse", "HEAD:"+name)
			if err != nil || revErr != nil || converted != committed {
				t.Fatalf("%s: git does not convert the edit away: %q %q %v %v", name, converted, committed, err, revErr)
			}
		}
		if got := unchangedSince(t, root, []string{name}); len(got) != 0 {
			t.Errorf("edited %s answered as unchanged", name)
		}
	}
	writeChanged(t, root, utf16Text(binary.LittleEndian, "two\n"), "wide.sh")
	if got := unchangedSince(t, root, []string{"wide.sh"}); len(got) != 0 {
		t.Errorf("UTF-16 file with other text answered as unchanged")
	}
}

// A carriage return that ends no line is content: an edit that adds one counts as changed, with CRLF line ends and with LF ones.
func TestGitUnchangedSince_Negative_LoneCarriageReturn(t *testing.T) {
	root, _ := unchangedRepo(t)
	for _, content := range []string{"one\r\ntw\ro\r\n", "one\r\r\ntwo\r\n", "one\ntw\ro\n"} {
		writeChanged(t, root, content, "sub/lf.sh")
		if got := unchangedSince(t, root, []string{"sub/lf.sh"}); len(got) != 0 {
			t.Errorf("%q answered as unchanged", content)
		}
	}
}

// A file that only a conversion of git makes equal to its blob counts as changed although nobody edited it, an expanded ident
// keyword and a UTF-16 checkout. A CRLF file is read up to MaxCommandOutputBytes and counts as changed past it.
func TestGitUnchangedSince_Boundary_ConvertedCheckoutAndSize(t *testing.T) {
	root := convertedRepo(t)
	if err := os.Remove(filepath.Join(root, "ident.sh")); err != nil {
		t.Fatal(err)
	}
	statusGit(t, root, "checkout", "--", "ident.sh")
	if data, err := os.ReadFile(filepath.Join(root, "ident.sh")); err != nil || !strings.Contains(string(data), "$Id: ") {
		t.Fatalf("no expanded keyword: %q %v", data, err)
	}
	if got := unchangedSince(t, root, []string{"ident.sh", "wide.sh"}); len(got) != 0 {
		t.Errorf("converted checkouts: %q", got)
	}
	lines := MaxCommandOutputBytes / 16
	writeChanged(t, root, strings.Repeat("0123456789abcd\n", lines), "at.sh")
	writeChanged(t, root, strings.Repeat("0123456789abcd\n", lines+1), "past.sh")
	commitAll(t, root, "large")
	writeChanged(t, root, strings.Repeat("0123456789abcd\r\n", lines), "at.sh")
	writeChanged(t, root, strings.Repeat("0123456789abcd\r\n", lines+1), "past.sh")
	if got := unchangedSince(t, root, []string{"at.sh", "past.sh"}); !slices.Equal(got, []string{"at.sh"}) {
		t.Errorf("around the read bound: %q", got)
	}
}

// The base of a change set is HEAD, or the commit HEAD and the given ref share; no answer is an error.
func TestGitChangeBase_3D(t *testing.T) {
	root := changedRepo(t)
	rev := func(name string) string {
		t.Helper()
		out, err := RunGit(t.Context(), root, "rev-parse", name)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	shared := rev("HEAD")
	own, err := RunGit(t.Context(), root, "symbolic-ref", "--short", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	statusGit(t, root, "branch", "main-line")
	writeChanged(t, root, "2\n", "c")
	commitAll(t, root, "own")
	if got, err := GitChangeBase(t.Context(), root, ""); err != nil || got != rev("HEAD") {
		t.Errorf("without a base: %q %v", got, err)
	}
	statusGit(t, root, "checkout", "-q", "main-line")
	writeChanged(t, root, "3\n", "c")
	commitAll(t, root, "theirs")
	if got, err := GitChangeBase(t.Context(), root, own); err != nil || got != shared {
		t.Errorf("merge base: %q %v, want %q", got, err, shared)
	}
	for _, base := range []string{"nosuch", "--all"} {
		if got, err := GitChangeBase(t.Context(), root, base); err == nil {
			t.Errorf("base %q: %q", base, got)
		}
	}
	if got, err := GitChangeBase(t.Context(), t.TempDir(), ""); err == nil {
		t.Errorf("outside a repository: %q", got)
	}
}

// programRepo is a repository that configures a program for every way a diff of the working tree can start one: a filesystem
// monitor, a hook, an external diff, a text conversion, a clean filter, a long-running filter and, inside a submodule, a filter
// of its own. Each program adds its name to the returned marker file. a.c, a.p and vendor/s hold their committed bytes under a
// new time, so git has to read them; b.c is changed.
func programRepo(t *testing.T) (string, string) {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "ran")
	runs := func(name, then string) string {
		return fmt.Sprintf("echo %s >>'%s'; %s", name, filepath.ToSlash(marker), then)
	}
	module := t.TempDir()
	statusGit(t, module, "init", "-q")
	writeChanged(t, module, "s\n", "s")
	commitAll(t, module, "module")
	root := t.TempDir()
	statusGit(t, root, "init", "-q")
	writeChanged(t, root, "*.c filter=m diff=m\n*.p filter=n\n", ".gitattributes")
	writeChanged(t, root, "1\n", "a.c", "a.p", "b.c")
	statusGit(t, root, "-c", "protocol.file.allow=always", "submodule", "add", "-q", module, "vendor")
	commitAll(t, root, "one")
	for key, value := range map[string]string{
		"core.fsmonitor": runs("fsmonitor", "false"), "diff.external": runs("external", "true"),
		"diff.m.textconv": runs("textconv", "cat"), "filter.m.clean": runs("clean", "cat"), "filter.m.required": "true",
		"filter.n.process": runs("process", "false"), "filter.n.required": "true",
	} {
		statusGit(t, root, "config", key, value)
	}
	statusGit(t, filepath.Join(root, "vendor"), "config", "filter.s.clean", runs("submodule", "cat"))
	gitDir, err := RunGit(t.Context(), filepath.Join(root, "vendor"), "rev-parse", "--absolute-git-dir")
	if err != nil {
		t.Fatal(err)
	}
	writeChanged(t, filepath.FromSlash(gitDir), "* filter=s\n", "info/attributes")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(filepath.Join(root, ".git", "hooks"), 0o700); err != nil {
		t.Fatal(err)
	}
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission, go_file-permissions_rule-fileperm -- git runs only an executable hook
	if err := os.WriteFile(filepath.Join(root, ".git", "hooks", "post-index-change"),
		[]byte("#!/bin/sh\n"+runs("hook", "true")+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeChanged(t, root, "2\n", "b.c")
	old := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, name := range []string{"a.c", "a.p", "vendor/s"} {
		if err := os.Chtimes(filepath.Join(root, filepath.FromSlash(name)), old, old); err != nil {
			t.Fatal(err)
		}
	}
	return root, marker
}

// Listing a change set and comparing its files run no program the repository or a submodule configures.
func TestGitChangeSet_Negative_RunsNoConfiguredProgram(t *testing.T) {
	root, marker := programRepo(t)
	ran := func() string {
		data, err := os.ReadFile(marker)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(string(data)), " ")
	}
	got, err := GitChangeSet(t.Context(), root, "HEAD")
	if err != nil || !slices.Equal(got, []string{"b.c"}) || ran() != "" {
		t.Errorf("change set %q %v, programs run: %q", got, err, ran())
	}
	same, err := GitUnchangedSince(t.Context(), root, "HEAD", []string{"a.c", "a.p", "b.c"})
	if err != nil || !slices.Equal(same, []string{"a.c", "a.p"}) || ran() != "" {
		t.Errorf("unchanged files %q %v, programs run: %q", same, err, ran())
	}
}

// filterRepo is changedRepo whose configuration defines a clean filter for count drivers and for each of names.
func filterRepo(t *testing.T, count int, names ...string) string {
	t.Helper()
	for i := range count {
		names = append(names, fmt.Sprintf("d%03d", i))
	}
	var drivers strings.Builder
	for _, name := range names {
		fmt.Fprintf(&drivers, "[filter \"%s\"]\n\tclean = cat\n", name)
	}
	root := changedRepo(t)
	file, err := os.OpenFile(filepath.Join(root, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.WriteString(drivers.String())
	if err := errors.Join(writeErr, file.Close()); err != nil {
		t.Fatal(err)
	}
	return root
}

// A filter that no -c argument can switch off, and more filters than the bound, stop the diff before git runs one; at the
// bound it runs. The file comparison runs no filter at all, so neither stops it.
func TestGitChangeSet_Boundary_FilterNotSwitchedOff(t *testing.T) {
	for want, root := range map[string]string{
		"cannot be switched off":     filterRepo(t, 0, "a=b"),
		"more than the bound of 128": filterRepo(t, maxGitFilterOverrides+1),
	} {
		if got, err := GitChangeSet(t.Context(), root, ""); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q: %q %v", want, got, err)
		}
		if got, err := GitUnchangedSince(t.Context(), root, "HEAD", []string{"c"}); err != nil || !slices.Equal(got, []string{"c"}) {
			t.Errorf("file comparison beside %q: %q %v", want, got, err)
		}
	}
	if got, err := GitChangeSet(t.Context(), filterRepo(t, maxGitFilterOverrides), ""); err != nil || len(got) != 0 {
		t.Errorf("at the bound: %q %v", got, err)
	}
}

// A clone without the blobs of the base lists its change set: the isolated read fetches nothing, so it must need no blob.
func TestGitChangeSet_Boundary_PartialClone(t *testing.T) {
	source := t.TempDir()
	statusGit(t, source, "init", "-q")
	statusGit(t, source, "config", "uploadpack.allowFilter", "true")
	writeChanged(t, source, strings.Repeat("line\n", 100), "old")
	commitAll(t, source, "one")
	statusGit(t, source, "mv", "old", "new")
	writeChanged(t, source, strings.Repeat("line\n", 100)+"more\n", "new")
	commitAll(t, source, "two")
	clone := filepath.Join(t.TempDir(), "clone")
	address := "file://" + filepath.ToSlash(source)
	if runtime.GOOS == "windows" {
		address = "file:///" + filepath.ToSlash(source)
	}
	statusGit(t, source, "clone", "-q", "--filter=blob:none", address, clone)
	got, err := GitChangeSet(t.Context(), clone, "HEAD~1")
	if err != nil || !slices.Equal(got, []string{"new", "old"}) {
		t.Errorf("renamed file in a partial clone: %q %v", got, err)
	}
}

// Git prints a root with forward slashes on every platform; the path returned has the separators of the platform, so it equals
// one filepath builds. A trailing blank stays, and no answer stays no path.
func TestGitRootPath_3D(t *testing.T) {
	for answer, want := range map[string]string{
		"C:/Users/runner/repo\n": filepath.FromSlash("C:/Users/runner/repo"),
		"/work/a/../repo/\n":     filepath.FromSlash("/work/repo"),
		"/work/repo \n":          filepath.FromSlash("/work/repo "),
		"":                       "",
		"\n":                     "",
	} {
		if got := gitRootPath(answer); got != want {
			t.Errorf("gitRootPath(%q) = %q, want %q", answer, got, want)
		}
	}
}
