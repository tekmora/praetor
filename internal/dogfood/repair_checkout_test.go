// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package dogfood

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// An include of the retained checkout's own configuration, plain, conditional or from config.worktree, would open a file outside
// the report folder. The manifest is read without that configuration, so the report loads although the file does not parse.
func TestRepairReadsNoConfigurationOfTheRetainedCheckout(t *testing.T) {
	report := waivedUnreadReport(t)
	checkout := report.Cases[0].Public.Results[0].Checkout
	gitDir := filepath.Join(checkout, ".git")
	saved := marshalReport(t, report)
	outside := filepath.Join(t.TempDir(), "outside.cfg")
	publicWrite(t, outside, "[broken\n", 0o600)
	include := "[include]\n\tpath = " + filepath.ToSlash(outside) + "\n"
	plain := publicRead(t, filepath.Join(gitDir, "config"))
	for name, planted := range map[string]struct{ config, worktree string }{
		"include":         {include, ""},
		"includeIf":       {"[includeIf \"gitdir:**/.git\"]\n\tpath = " + filepath.ToSlash(outside) + "\n", ""},
		"config.worktree": {"[extensions]\n\tworktreeConfig = true\n", include},
	} {
		publicWrite(t, filepath.Join(gitDir, "config"), plain+planted.config, 0o600)
		publicWrite(t, filepath.Join(gitDir, "config.worktree"), planted.worktree, 0o600)
		listed, err := util.RunGitProbe(t.Context(), checkout, 1<<16, "rev-parse", "--git-dir")
		if err == nil || !strings.Contains(string(listed.Stderr), "outside.cfg") {
			t.Fatalf("%s: git in the checkout does not open the planted file: %v %s", name, err, listed.Stderr)
		}
		if _, err := loadBesideRun(t, report, saved); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The repository the manifest is read with lies in the temporary folder and is gone after the read, whether git answered or not.
func TestRepairRemovesItsReadingRepository(t *testing.T) {
	report := waivedUnreadReport(t)
	item := &report.Cases[0].Public.Results[0]
	saved := marshalReport(t, report)
	blob := fixtureRevision(t, item.Checkout, item.SourceSHA+":.standards.yaml")
	temp := t.TempDir()
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, temp)
	}
	left := func(after string) {
		t.Helper()
		if entries, err := os.ReadDir(temp); err != nil || len(entries) != 0 {
			t.Errorf("%s: left in the temporary folder: %v %v", after, entries, err)
		}
	}
	if _, err := loadBesideRun(t, report, saved); err != nil {
		t.Fatal(err)
	}
	left("a read")
	if err := os.Remove(filepath.Join(item.Checkout, ".git", "objects", blob[:2], blob[2:])); err != nil {
		t.Fatal(err)
	}
	if _, err := loadBesideRun(t, report, saved); !errors.Is(err, errRepairUnreadManifest) ||
		!strings.Contains(err.Error(), "git cat-file blob") {
		t.Errorf("a manifest the checkout no longer holds: %v", err)
	}
	left("a failed read")
}

// fixtureRevision is the object name git gives revision in the repository at dir.
func fixtureRevision(t *testing.T, dir, revision string) string {
	t.Helper()
	out, err := util.RunGit(t.Context(), dir, "rev-parse", revision)
	if err != nil {
		t.Fatalf("git rev-parse %s: %v", revision, err)
	}
	return strings.TrimSpace(out)
}

// The object format of the reading repository follows the length of the commit name, so a SHA-256 checkout is read as a SHA-1
// one is. A name the commit does not hold is an error.
func TestRepairCommittedBlob_3D(t *testing.T) {
	for _, format := range []string{"sha1", "sha256"} {
		dir := t.TempDir()
		fixtureGit(t, dir, "init", "-q", "--template=", "--object-format="+format)
		publicWrite(t, filepath.Join(dir, "held"), "content\n", 0o600)
		fixtureGit(t, dir, "add", "held")
		fixtureGit(t, dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--no-gpg-sign", "-m", "one")
		commit := fixtureRevision(t, dir, "HEAD")
		if data, err := repairCommittedBlob(t.Context(), dir, commit, commit+":held"); err != nil || string(data) != "content\n" {
			t.Errorf("%s: %q %v", format, data, err)
		}
		if data, err := repairCommittedBlob(t.Context(), dir, commit, commit+":absent"); err == nil {
			t.Errorf("%s: a name the commit does not hold: %q", format, data)
		}
	}
}

// A line end ends a line of the alternates file, and a leading quote or hash changes how git reads it; each is refused by name.
// The same characters further in are part of the name.
func TestRepairAlternateLine_3D(t *testing.T) {
	held := filepath.Join(t.TempDir(), "a #b \"c")
	if line, err := repairAlternateLine(held); err != nil || line != filepath.ToSlash(held)+"\n" {
		t.Errorf("%q: %q %v", held, line, err)
	}
	for _, path := range []string{"a\nb", "a\rb", "\"a", "#a"} {
		if line, err := repairAlternateLine(path); err == nil || !strings.Contains(err.Error(), strconv.Quote(path)) {
			t.Errorf("%q: %q %v", path, line, err)
		}
	}
}

// A retained checkout whose path holds a line end cannot be named to git, and the report is refused with that path.
func TestRepairRefusesACheckoutPathWithALineEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a Windows file name holds no line end")
	}
	report := waivedUnreadReport(t)
	item := &report.Cases[0].Public.Results[0]
	moved := filepath.Join(runFolder(report), "line\nend")
	copyFixtureTree(t, item.Checkout, moved)
	item.Checkout = moved
	_, err := loadBesideRun(t, report, marshalReport(t, report))
	if !errors.Is(err, errRepairUnreadManifest) || !strings.Contains(err.Error(), `line\nend`) ||
		!strings.Contains(err.Error(), "alternates file") {
		t.Errorf("checkout path with a line end: %v", err)
	}
}

// linkAway moves path out of the report folder, leaves a link to it, and returns what undoes both.
func linkAway(t *testing.T, path string) func() {
	t.Helper()
	moved := filepath.Join(t.TempDir(), filepath.Base(path))
	if err := os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, path); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("this Windows account cannot make a symbolic link: %v", err)
		}
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := errors.Join(os.Remove(path), os.Rename(moved, path)); err != nil {
			t.Fatal(err)
		}
	}
}

// Git follows a link below .git/objects, so a fan-out folder, a loose object or a pack that is one is refused by name. A
// checkout with its own loose objects and packs loads.
func TestRepairRefusesLinkedObjects(t *testing.T) {
	report := waivedUnreadReport(t)
	item := &report.Cases[0].Public.Results[0]
	saved := marshalReport(t, report)
	checkout, err := util.ResolveAbsolutePath(item.Checkout)
	if err != nil {
		t.Fatal(err)
	}
	objects := filepath.Join(checkout, ".git", "objects")
	passes := func(name string) {
		t.Helper()
		if _, err := loadBesideRun(t, report, saved); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	refused := func(name, path string) {
		t.Helper()
		restore := linkAway(t, path)
		defer restore()
		_, err := loadBesideRun(t, report, saved)
		if !errors.Is(err, errRepairUnreadManifest) || !strings.Contains(err.Error(), "neither a folder nor a regular file") ||
			!strings.Contains(err.Error(), strconv.Quote(path)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	blob := fixtureRevision(t, checkout, item.SourceSHA+":.standards.yaml")
	passes("loose objects")
	refused("fan-out folder", filepath.Join(objects, blob[:2]))
	refused("loose object", filepath.Join(objects, blob[:2], blob[2:]))

	fixtureGit(t, checkout, "repack", "-a", "-d", "-q")
	loose := repairTestFile(t, "one loose object beside the pack\n")
	fixtureGit(t, checkout, "hash-object", "-w", loose)
	packs, err := filepath.Glob(filepath.Join(objects, "pack", "*.pack"))
	if err != nil || len(packs) != 1 {
		t.Fatalf("no pack after repack: %v %v", packs, err)
	}
	passes("a pack and a loose object")
	refused("pack", packs[0])
	refused("pack folder", filepath.Join(objects, "pack"))
}

// The walk counts the folders and files below the object folder: as many as the bound pass, one more is refused, and a folder
// that cannot be read or a canceled read is an error.
func TestRepairObjectWalk_Boundary_EntryBound(t *testing.T) {
	objects := t.TempDir()
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(filepath.Join(objects, "ab"), 0o700); err != nil {
		t.Fatal(err)
	}
	publicWrite(t, filepath.Join(objects, "ab", "cd"), "x", 0o600)
	publicWrite(t, filepath.Join(objects, "ab", "ef"), "x", 0o600)
	if err := requireOwnObjects(t.Context(), objects, 3); err != nil {
		t.Errorf("at the bound: %v", err)
	}
	if err := requireOwnObjects(t.Context(), objects, 2); err == nil || !strings.Contains(err.Error(), "holds more than 2 entries") {
		t.Errorf("past the bound: %v", err)
	}
	if err := requireOwnObjects(t.Context(), filepath.Join(objects, "absent"), 3); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no object folder: %v", err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := requireOwnObjects(canceled, objects, 3); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
}

// movePackOutside moves the one pack of packs into a folder of its own, outside the report folder, and renames it in the
// multi-pack index to the path that leads there from packs, which is as long as the name it replaces.
func movePackOutside(t *testing.T, packs string) {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(packs, "pack-*.idx"))
	if err != nil || len(found) != 1 {
		t.Fatalf("one pack: %v %v", found, err)
	}
	old := filepath.Base(found[0])
	outside, err := util.ResolveAbsolutePath(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	back, err := filepath.Rel(packs, outside)
	if err != nil {
		t.Fatal(err)
	}
	way := filepath.ToSlash(back) + "/"
	pad := len(old) - len(way) - len(".idx")
	if pad < 1 {
		t.Fatalf("the way out %q is longer than the pack name %q", way, old)
	}
	short := strings.Repeat("p", pad)
	for _, suffix := range []string{".idx", ".pack"} {
		if err := os.Rename(filepath.Join(packs, strings.TrimSuffix(old, ".idx")+suffix), filepath.Join(outside, short+suffix)); err != nil {
			t.Fatal(err)
		}
	}
	index := filepath.Join(packs, "multi-pack-index")
	data := []byte(publicRead(t, index))
	if bytes.Count(data, []byte(old)) != 1 {
		t.Fatalf("the multi-pack index does not name %q once", old)
	}
	if err := os.Chmod(index, 0o600); err != nil {
		t.Fatal(err)
	}
	publicWrite(t, index, string(bytes.Replace(data, []byte(old), []byte(way+short+".idx"), 1)), 0o600)
}

// A multi-pack index can name a pack by a path that leaves the object folder, and git follows it. The manifest is read without
// one, so a manifest that lies in such a pack alone is not read. A checkout with its own index loads.
func TestRepairReadsNoPackThroughAMultiPackIndex(t *testing.T) {
	report := waivedUnreadReport(t)
	item := &report.Cases[0].Public.Results[0]
	saved := marshalReport(t, report)
	checkout, err := util.ResolveAbsolutePath(item.Checkout)
	if err != nil {
		t.Fatal(err)
	}
	fixtureGit(t, checkout, "repack", "-a", "-d", "-q")
	fixtureGit(t, checkout, "multi-pack-index", "write")
	if _, err := loadBesideRun(t, report, saved); err != nil {
		t.Fatalf("its own pack and multi-pack index: %v", err)
	}
	movePackOutside(t, filepath.Join(checkout, ".git", "objects", "pack"))
	blob := item.SourceSHA + ":.standards.yaml"
	if shown, err := util.RunGitProbe(t.Context(), checkout, 1<<16, "cat-file", "blob", blob); err != nil ||
		!strings.Contains(string(shown.Stdout), "shell-unread") {
		t.Fatalf("git does not reach the pack outside: %v %s", err, shown.Stderr)
	}
	if _, err := loadBesideRun(t, report, saved); !errors.Is(err, errRepairUnreadManifest) ||
		!strings.Contains(err.Error(), "git cat-file blob") {
		t.Errorf("a manifest in a pack outside: %v", err)
	}
}
