// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package decisions

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/contextopt"
)

// errDisk is what a test lets a disk call return.
var errDisk = errors.New("the disk refused")

// testOps are the disk calls of an export with their warnings in the returned buffer.
func testOps() (corpusOps, *bytes.Buffer) {
	ops, warnings := diskOps(), &bytes.Buffer{}
	ops.warn = log.New(warnings, "", 0)
	return ops, warnings
}

// namesIn lists the names in dir.
func namesIn(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// withPrefix lists the names in dir that begin with prefix.
func withPrefix(t *testing.T, dir, prefix string) []string {
	t.Helper()
	var found []string
	for _, name := range namesIn(t, dir) {
		if strings.HasPrefix(name, prefix) {
			found = append(found, name)
		}
	}
	return found
}

// changedAfterExport exports two records and then changes one, so that the next export has something to write.
func changedAfterExport(t *testing.T) (repo, base string, before map[string]string) {
	t.Helper()
	repo = t.TempDir()
	sources(t, repo, map[string]string{"0001.md": "one\n", "0002.md": "two\n"})
	mustExport(t, repo)
	base = corpusRoot(repo, "")
	before = corpusAt(t, base)
	sources(t, repo, map[string]string{"0001.md": "one, changed\n"})
	return repo, base, before
}

// canExchange reports whether this platform and filesystem swap two names in one step.
func canExchange(t *testing.T) bool {
	t.Helper()
	dir := t.TempDir()
	mustWriteDecision(t, filepath.Join(dir, "a", "x"), "a")
	mustWriteDecision(t, filepath.Join(dir, "b", "x"), "b")
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	err = exchangeNames(root, "a", "b")
	if closeErr := root.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil && !exchangeRefused(err) {
		t.Fatal(err)
	}
	return err == nil
}

// TestExchangeNames_3D: two names swap, a missing one is refused, and a platform without the call says so.
func TestExchangeNames_3D(t *testing.T) {
	dir := t.TempDir()
	mustWriteDecision(t, filepath.Join(dir, "a", "from-a"), "a")
	mustWriteDecision(t, filepath.Join(dir, "b", "from-b"), "b")
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	}()
	if !canExchange(t) {
		if err := exchangeNames(root, "a", "b"); !exchangeRefused(err) {
			t.Fatalf("no exchange here, got %v", err)
		}
		return
	}
	if err := exchangeNames(root, "a", "b"); err != nil || namesIn(t, filepath.Join(dir, "a"))[0] != "from-b" {
		t.Errorf("exchange: %v", err)
	}
	if err := exchangeNames(root, "a", "missing"); err == nil || exchangeRefused(err) {
		t.Errorf("a missing name: %v", err)
	}
}

// onlyRemoval lets ops treat the export folder as an overlay treats a folder of its lower layer: no exchange and no rename.
func onlyRemoval(ops *corpusOps) {
	ops.exchange = func(*os.Root, string, string) error { return syscall.EXDEV }
	ops.rename = func(root *os.Root, from, to string) error {
		if from == exportFolder {
			return &os.LinkError{Op: "renameat", Old: from, New: to, Err: syscall.EXDEV}
		}
		return root.Rename(from, to)
	}
}

// failingSwaps are the ways in which putting a new export in place can fail.
var failingSwaps = map[string]func(ops *corpusOps){
	"the second record cannot be written": func(ops *corpusOps) {
		ops.write = func(root *os.Root, name string, data []byte, mode os.FileMode) error {
			if strings.HasSuffix(name, "adr-0002.md") {
				return errDisk
			}
			return createFile(root, name, data, mode)
		}
	},
	"the folders cannot be exchanged": func(ops *corpusOps) {
		ops.exchange = func(*os.Root, string, string) error { return errDisk }
	},
	"the old folder cannot be moved away": func(ops *corpusOps) {
		ops.exchange = func(*os.Root, string, string) error { return errNoExchange }
		ops.rename = func(root *os.Root, from, to string) error {
			if from == exportFolder {
				return errDisk
			}
			return root.Rename(from, to)
		}
	},
	"the old folder can neither be moved nor removed": func(ops *corpusOps) {
		onlyRemoval(ops)
		ops.remove = func(root *os.Root, name string) error {
			if name == exportFolder {
				return errDisk
			}
			return root.RemoveAll(name)
		}
	},
	"the new folder cannot take its place": func(ops *corpusOps) {
		ops.exchange = func(*os.Root, string, string) error { return errNoExchange }
		ops.rename = func(root *os.Root, from, to string) error {
			if strings.HasPrefix(from, exportBuild) && to == exportFolder {
				return errDisk
			}
			return root.Rename(from, to)
		}
	},
}

// TestExport_Negative_FailedChangeLeavesTheExportAsItWas: a write, an exchange or a rename that fails is reported, the export folder
// holds what it held, and nothing of the attempt stays.
func TestExport_Negative_FailedChangeLeavesTheExportAsItWas(t *testing.T) {
	for name, broken := range failingSwaps {
		t.Run(name, func(t *testing.T) {
			repo, base, before := changedAfterExport(t)
			ops, _ := testOps()
			broken(&ops)
			if _, err := exportWith(t.Context(), repo, "", ops); !errors.Is(err, errDisk) {
				t.Errorf("export error = %v", err)
			}
			if got := corpusAt(t, base); !maps.Equal(got, before) {
				t.Errorf("the export holds %q, want %q", got, before)
			}
			if left := append(withPrefix(t, base, exportBuild), withPrefix(t, base, exportRetired)...); len(left) != 0 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}

// TestServe_Negative_FailedBuildPublishesNothing: a folder that cannot be written or renamed gives no server, and no part of it stays.
func TestServe_Negative_FailedBuildPublishesNothing(t *testing.T) {
	broken := map[string]func(ops *corpusOps){
		"write":  failingSwaps["the second record cannot be written"],
		"rename": func(ops *corpusOps) { ops.rename = func(*os.Root, string, string) error { return errDisk } },
	}
	for name, breakIt := range broken {
		t.Run(name, func(t *testing.T) {
			repo := t.TempDir()
			sources(t, repo, map[string]string{"0001.md": "one\n", "0002.md": "two\n"})
			first := servedRoot(t, repo, "")
			before := corpusAt(t, first)
			sources(t, repo, map[string]string{"0001.md": "one, changed\n"})
			ops, _ := testOps()
			breakIt(&ops)
			if root, err := serveCorpus(t.Context(), repo, "", ops); !errors.Is(err, errDisk) || root != "" {
				t.Errorf("serveCorpus = %q, %v", root, err)
			}
			if got := namesIn(t, filepath.Dir(first)); len(got) != 1 || got[0] != filepath.Base(first) {
				t.Errorf("folders after the failure: %v", got)
			}
			if got := corpusAt(t, first); !maps.Equal(got, before) {
				t.Errorf("the earlier folder holds %q", got)
			}
		})
	}
}

// age sets the time of a folder as far back as given.
func age(t *testing.T, path string, back time.Duration) {
	t.Helper()
	then := time.Now().Add(-back)
	if err := os.Chtimes(path, then, then); err != nil {
		t.Fatal(err)
	}
}

// TestExport_Negative_RemovalThatFailsIsReported: the export is in place, and the folder that could not be removed is named.
func TestExport_Negative_RemovalThatFailsIsReported(t *testing.T) {
	repo, base, _ := changedAfterExport(t)
	stale := filepath.Join(base, exportRetired+"stale")
	mustWriteDecision(t, filepath.Join(stale, "adr", "x.md"), "old")
	age(t, stale, corpusRetention+time.Hour)
	ops, warnings := testOps()
	ops.remove = func(*os.Root, string) error { return errDisk }
	if _, err := exportWith(t.Context(), repo, "", ops); err != nil {
		t.Fatal(err)
	}
	if got := corpusAt(t, base)["adr-0001.md"]; got != "one, changed\n" {
		t.Errorf("the export holds %q", got)
	}
	if text := warnings.String(); !strings.Contains(text, "warning: remove corpus folder") || !strings.Contains(text, errDisk.Error()) {
		t.Errorf("warnings = %q", text)
	}
}

// TestExport_Negative_BusyLockChangesNothing: while another export holds the lock, this one writes nothing and says why. The context stays
// open, so nothing but the lock can stop it.
func TestExport_Negative_BusyLockChangesNothing(t *testing.T) {
	repo, base, before := changedAfterExport(t)
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := lockCorpus(t.Context(), base, root)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := contextopt.WithDirectoryLockBudget(t.Context(), 0) // on Windows the wait is the usual one
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Export(ctx, repo, ""); err == nil || !strings.Contains(err.Error(), "wait for another export") {
		t.Errorf("export while another holds the lock: %v", err)
	}
	if got := corpusAt(t, base); !maps.Equal(got, before) {
		t.Errorf("the export holds %q, want %q", got, before)
	}
	if err := errors.Join(unlock(), root.Close()); err != nil {
		t.Fatal(err)
	}
}

// lockHolderEnv names the output directory whose lock TestLockHolderHelper takes and keeps until it is killed.
const lockHolderEnv = "PRAETOR_DECISION_LOCK_HOLDER"

// TestLockHolderHelper is the process that TestExport_Positive_LockOfAKilledProcessIsFree kills.
func TestLockHolderHelper(t *testing.T) {
	base := os.Getenv(lockHolderEnv)
	if base == "" {
		return
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockCorpus(t.Context(), base, root); err != nil {
		t.Fatal(err)
	}
	mustWriteDecision(t, filepath.Join(base, "locked"), "")
	time.Sleep(time.Minute)
}

// waitForFile waits until path exists, ten seconds at most.
func waitForFile(t *testing.T, path string) {
	t.Helper()
	for range 1000 {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s did not appear", path)
}

// TestExport_Positive_LockOfAKilledProcessIsFree: a client that ends the server while it exports blocks no later export.
func TestExport_Positive_LockOfAKilledProcessIsFree(t *testing.T) {
	repo, base, _ := changedAfterExport(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	t.Setenv(lockHolderEnv, base)
	running, kill := context.WithCancel(ctx)
	defer kill()
	ended := make(chan error, 1)
	go func() {
		ended <- runChild(running, os.Args[0], []string{"-test.run=^TestLockHolderHelper$"}, strings.NewReader(""), io.Discard, io.Discard)
	}()
	waitForFile(t, filepath.Join(base, "locked"))
	short, stop := context.WithTimeout(ctx, 200*time.Millisecond)
	defer stop()
	if _, err := Export(short, repo, ""); err == nil {
		t.Error("an export ran while another process held the lock")
	}
	kill()
	if err := <-ended; err == nil {
		t.Fatal("the holder ended on its own")
	}
	mustExport(t, repo)
	if got := corpusAt(t, base)["adr-0001.md"]; got != "one, changed\n" {
		t.Errorf("the export holds %q", got)
	}
}

// TestExport_Boundary_TwoRenamesLeaveAMomentWithoutTheFolder pins what holds where two names cannot be exchanged: between the renames the
// export folder is absent, never partial. A refusal by a filesystem is reported; a platform that never exchanges says nothing.
func TestExport_Boundary_TwoRenamesLeaveAMomentWithoutTheFolder(t *testing.T) {
	for refusal, warned := range map[error]bool{errNoExchange: false, syscall.EINVAL: true, syscall.EPERM: true, syscall.EXDEV: true, errors.ErrUnsupported: true} {
		repo, base, _ := changedAfterExport(t)
		ops, warnings := testOps()
		ops.exchange = func(*os.Root, string, string) error { return refusal }
		var between []error
		ops.rename = func(root *os.Root, from, to string) error {
			if to == exportFolder {
				_, err := root.Lstat(exportFolder)
				between = append(between, err)
			}
			return root.Rename(from, to)
		}
		if _, err := exportWith(t.Context(), repo, "", ops); err != nil {
			t.Fatal(err)
		}
		if len(between) != 1 || !errors.Is(between[0], os.ErrNotExist) {
			t.Errorf("%v: the folder before the second rename: %v", refusal, between)
		}
		if got := corpusAt(t, base)["adr-0001.md"]; got != "one, changed\n" {
			t.Errorf("%v: the export holds %q", refusal, got)
		}
		if got := strings.Contains(warnings.String(), "two renames"); got != warned {
			t.Errorf("%v: warnings = %q", refusal, warnings)
		}
	}
}

// TestExport_Boundary_FolderOfALowerLayerIsReplaced: the export folder of a container image can only be removed. The new one takes its place,
// and a warning says so.
func TestExport_Boundary_FolderOfALowerLayerIsReplaced(t *testing.T) {
	repo, base, _ := changedAfterExport(t)
	ops, warnings := testOps()
	onlyRemoval(&ops)
	if _, err := exportWith(t.Context(), repo, "", ops); err != nil {
		t.Fatal(err)
	}
	if got := corpusAt(t, base); got["adr-0001.md"] != "one, changed\n" || len(got) != 2 {
		t.Errorf("the export holds %q", got)
	}
	if text := warnings.String(); !strings.Contains(text, "warning: removing the export folder before") {
		t.Errorf("warnings = %q", text)
	}
	if left := append(withPrefix(t, base, exportBuild), withPrefix(t, base, exportRetired)...); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// TestWriteCorpus_Negative_TwoRecordsWithOneNameAreAnError: where the filesystem ignores case, 0001-A.md and 0001-a.md are one file. The
// second record must not take the place of the first in silence.
func TestWriteCorpus_Negative_TwoRecordsWithOneNameAreAnError(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ops, _ := testOps()
	err = writeCorpus(t.Context(), ops, root, "build", []exportedRecord{{name: "adr-0001.md", content: []byte("upper")}, {name: "adr-0001.md", content: []byte("lower")}})
	if !errors.Is(err, os.ErrExist) {
		t.Errorf("writeCorpus = %v", err)
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestExport_Negative_ALinkIsNoRecord: a link with the size and the text of the record is replaced by the record.
func TestExport_Negative_ALinkIsNoRecord(t *testing.T) {
	const text = "7 long\n" // as long as the target of the link
	repo := t.TempDir()
	sources(t, repo, map[string]string{"0001.md": text})
	mustExport(t, repo)
	base := corpusRoot(repo, "")
	record := filepath.Join(base, exportFolder, recordFolder, "adr-0001.md")
	mustWriteDecision(t, filepath.Join(base, "x"), text)
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../x", record); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	mustExport(t, repo)
	if info, err := os.Lstat(record); err != nil || !info.Mode().IsRegular() {
		t.Errorf("the record is %v, %v", info, err)
	}
}

// TestExport_Positive_ReplacedFolderStaysForReadersUntilItIsOld: who holds the old folder open still reads all of it, and a later export
// removes it when it is old.
func TestExport_Positive_ReplacedFolderStaysForReadersUntilItIsOld(t *testing.T) {
	repo, base, before := changedAfterExport(t)
	// The age of the replaced folder counts from the time it was replaced, not from the time it was written.
	age(t, filepath.Join(base, exportFolder), corpusRetention+time.Hour)
	mustExport(t, repo)
	retired := withPrefix(t, base, exportRetired)
	if len(retired) != 1 {
		t.Fatalf("replaced folders: %v", retired)
	}
	old := filepath.Join(base, retired[0])
	if got := corpusTexts(t, filepath.Join(old, "adr")); !maps.Equal(got, before) {
		t.Errorf("the replaced folder holds %q, want %q", got, before)
	}
	age(t, old, corpusRetention+time.Hour)
	mustWriteDecision(t, filepath.Join(base, "notes", "kept.md"), "not praetor's")
	age(t, filepath.Join(base, "notes"), corpusRetention+time.Hour)
	sources(t, repo, map[string]string{"0001.md": "one, again\n"})
	mustExport(t, repo)
	if left := withPrefix(t, base, exportRetired); len(left) != 1 || left[0] == retired[0] {
		t.Errorf("replaced folders after the age: %v", left)
	}
	if got := namesIn(t, filepath.Join(base, "notes")); len(got) != 1 {
		t.Errorf("a folder that praetor did not make: %v", got)
	}
}

// TestServe_Boundary_FoldersGoByAge: a new folder removes those that no start used for the retention, keeps younger ones and foreign ones,
// and clears what a killed start left. A start on an old folder makes it young again.
func TestServe_Boundary_FoldersGoByAge(t *testing.T) {
	repo := t.TempDir()
	var roots []string
	for _, text := range []string{"one\n", "two\n", "three\n"} {
		sources(t, repo, map[string]string{"0001.md": text})
		roots = append(roots, servedRoot(t, repo, ""))
	}
	served := filepath.Dir(roots[0])
	mustWriteDecision(t, filepath.Join(served, servedBuild+"killed", "x.md"), "half")
	mustWriteDecision(t, filepath.Join(served, servedDiscard+"killed", "x.md"), "half removed")
	mustWriteDecision(t, filepath.Join(served, "notes", "x.md"), "foreign")
	age(t, filepath.Join(served, "notes"), corpusRetention+time.Hour)
	age(t, roots[0], corpusRetention+time.Hour)
	age(t, roots[1], corpusRetention-time.Hour)
	age(t, roots[2], corpusRetention+time.Hour)
	sources(t, repo, map[string]string{"0001.md": "three\n"})
	if again := servedRoot(t, repo, ""); again != roots[2] {
		t.Fatalf("equal records started on %s, want %s", again, roots[2])
	}
	sources(t, repo, map[string]string{"0001.md": "four\n"})
	fourth := servedRoot(t, repo, "")
	got := namesIn(t, served)
	want := []string{filepath.Base(roots[1]), filepath.Base(roots[2]), filepath.Base(fourth), "notes"}
	if !sameNames(got, want) {
		t.Errorf("folders = %v, want %v", got, want)
	}
}

// TestSweep_Boundary_TheFolderInUseStaysAtAnyAge: the folder named to keep is not removed however old it looks.
func TestSweep_Boundary_TheFolderInUseStaysAtAnyAge(t *testing.T) {
	dir := t.TempDir()
	keep, other := strings.Repeat("a", 32), strings.Repeat("b", 32)
	for _, name := range []string{keep, other} {
		mustWriteDecision(t, filepath.Join(dir, name, "x"), "x")
		age(t, filepath.Join(dir, name), corpusRetention+time.Hour)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	ops, _ := testOps()
	if err := errors.Join(sweep(t.Context(), ops, root, servedLeftovers, keep), root.Close()); err != nil {
		t.Fatal(err)
	}
	if got := namesIn(t, dir); len(got) != 1 || got[0] != keep {
		t.Errorf("folders = %v", got)
	}
}

// TestSweep_Negative_AFolderLeavesItsNameBeforeItIsRemoved: when the removal fails, no folder with half of its records stands under the name
// that a server or a reader knows.
func TestSweep_Negative_AFolderLeavesItsNameBeforeItIsRemoved(t *testing.T) {
	for _, rule := range []struct {
		name string
		leftovers
	}{{strings.Repeat("a", 32), servedLeftovers}, {exportRetired + "x", exportLeftovers}} {
		dir := t.TempDir()
		mustWriteDecision(t, filepath.Join(dir, rule.name, "x"), "x")
		age(t, filepath.Join(dir, rule.name), corpusRetention+time.Hour)
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		ops, _ := testOps()
		ops.remove = func(*os.Root, string) error { return errDisk }
		if err := sweep(t.Context(), ops, root, rule.leftovers, ""); !errors.Is(err, errDisk) {
			t.Errorf("%s: sweep = %v", rule.name, err)
		}
		if err := root.Close(); err != nil {
			t.Fatal(err)
		}
		if got := namesIn(t, dir); len(got) != 1 || !strings.HasPrefix(got[0], rule.discard) {
			t.Errorf("%s: folders = %v, want one below %s", rule.name, got, rule.discard)
		}
	}
}

// sameNames compares two lists of names without their order.
func sameNames(got, want []string) bool {
	count := map[string]int{}
	for _, name := range got {
		count[name]++
	}
	for _, name := range want {
		count[name]--
	}
	for _, n := range count {
		if n != 0 {
			return false
		}
	}
	return true
}

// TestServe_Boundary_SameRecordsStartOnTheSameFolder: nothing in the folder is written again.
func TestServe_Boundary_SameRecordsStartOnTheSameFolder(t *testing.T) {
	repo := t.TempDir()
	sources(t, repo, map[string]string{"0001.md": "one\n"})
	first := servedRoot(t, repo, "")
	names := []string{filepath.Join(first, "decisions"), filepath.Join(first, "decisions", "adr", "adr-0001.md")}
	before := statAll(t, names)
	if second := servedRoot(t, repo, ""); second != first {
		t.Fatalf("second start on %s, first on %s", second, first)
	}
	for i, after := range statAll(t, names) {
		if !os.SameFile(before[i], after) || !before[i].ModTime().Equal(after.ModTime()) {
			t.Errorf("%s was written again", names[i])
		}
	}
}

// TestServe_Negative_ChangedFolderIsNotRepairedInPlace: a folder that holds something else than its name says stays as it is, a sibling
// takes its place, and when every sibling is wrong no server starts.
func TestServe_Negative_ChangedFolderIsNotRepairedInPlace(t *testing.T) {
	repo := t.TempDir()
	sources(t, repo, map[string]string{"0001.md": "one\n"})
	first := servedRoot(t, repo, "")
	root := first
	for copyNumber := 1; copyNumber < generationCopies; copyNumber++ {
		mustWriteDecision(t, filepath.Join(root, "decisions", "adr", "adr-0001.md"), "edited\n")
		root = servedRoot(t, repo, "")
		if !strings.HasPrefix(root, first+"-") || corpusAt(t, root)["adr-0001.md"] != "one\n" {
			t.Fatalf("start %d on %s", copyNumber, root)
		}
	}
	if got := corpusAt(t, first)["adr-0001.md"]; got != "edited\n" {
		t.Errorf("the changed folder was written: %q", got)
	}
	mustWriteDecision(t, filepath.Join(root, "decisions", "adr", "adr-0001.md"), "edited\n")
	ops, _ := testOps()
	if got, err := serveCorpus(t.Context(), repo, "", ops); err == nil || got != "" {
		t.Errorf("serveCorpus = %q, %v", got, err)
	}
}

// TestServe_Negative_AFileBesideTheRecordsIsNotServed: decided-mcp serves whatever stands in its folder, so a start leaves a folder with
// something beside the records. A name that begins with a dot is not read and does not count.
func TestServe_Negative_AFileBesideTheRecordsIsNotServed(t *testing.T) {
	repo := t.TempDir()
	sources(t, repo, map[string]string{"0001.md": "one\n"})
	first := servedRoot(t, repo, "")
	mustWriteDecision(t, filepath.Join(first, ".hidden"), "x")
	if again := servedRoot(t, repo, ""); again != first {
		t.Errorf("a hidden name: started on %s, want %s", again, first)
	}
	mustWriteDecision(t, filepath.Join(first, "more", "adr-0009.md"), "foreign")
	if again := servedRoot(t, repo, ""); again != first+"-1" {
		t.Errorf("a foreign folder: started on %s, want %s-1", again, first)
	}
}

// TestServe_Boundary_AFileInTheWayOfTheServedFolderIsReplaced: a file named .served does not stop the servers for good.
func TestServe_Boundary_AFileInTheWayOfTheServedFolderIsReplaced(t *testing.T) {
	repo := t.TempDir()
	sources(t, repo, map[string]string{"0001.md": "one\n"})
	mustWriteDecision(t, filepath.Join(corpusRoot(repo, ""), servedFolder), "a file")
	if got := corpusAt(t, servedRoot(t, repo, "")); got["adr-0001.md"] != "one\n" {
		t.Errorf("served %q", got)
	}
}

// TestServe_Positive_StartsAtTheSameTimeShareOneFolder: clients that start together get one whole folder and no error.
func TestServe_Positive_StartsAtTheSameTimeShareOneFolder(t *testing.T) {
	repo := t.TempDir()
	writeRecords(t, repo, 0)
	roots, results := make([]string, 6), make([]error, 6)
	var clients sync.WaitGroup
	for i := range roots {
		clients.Go(func() {
			ops, _ := testOps()
			roots[i], results[i] = serveCorpus(t.Context(), repo, "", ops)
		})
	}
	clients.Wait()
	if err := errors.Join(results...); err != nil {
		t.Fatal(err)
	}
	for _, root := range roots {
		if root != roots[0] {
			t.Errorf("folders %v", roots)
		}
	}
	if err := readCorpus(filepath.Join(roots[0], "decisions", "adr")); err != nil {
		t.Fatal(err)
	}
}

// TestServe_Boundary_ServerEndsBeforeItsFolderMayGo: the server has a time limit that is shorter than the retention of its folder.
func TestServe_Boundary_ServerEndsBeforeItsFolderMayGo(t *testing.T) {
	if corpusRetention <= maxServeLifetime {
		t.Fatalf("retention %s, server %s", corpusRetention, maxServeLifetime)
	}
	repo := t.TempDir()
	sources(t, repo, map[string]string{"0001.md": "one\n"})
	var left time.Duration
	check := func(context.Context) (string, error) { return "server", nil }
	run := func(ctx context.Context, _ string, _ []string, _ io.Reader, _, _ io.Writer) error {
		deadline, limited := ctx.Deadline()
		if limited {
			left = time.Until(deadline)
		}
		return nil
	}
	if err := serve(t.Context(), repo, "", check, run); err != nil {
		t.Fatal(err)
	}
	if left <= 0 || left > maxServeLifetime {
		t.Errorf("the server may run %s", left)
	}
}

// TestExport_Boundary_ExportAndServeShareAnOutputDirectory: an export into the directory a server folder is below leaves it alone, and the
// server folder has a name that decided-mcp does not read from the output directory.
func TestExport_Boundary_ExportAndServeShareAnOutputDirectory(t *testing.T) {
	repo, out := t.TempDir(), t.TempDir()
	sources(t, repo, map[string]string{"0001.md": "one\n"})
	served := servedRoot(t, repo, out)
	if rel, err := filepath.Rel(out, served); err != nil || !strings.HasPrefix(rel, ".") {
		t.Errorf("server folder %s below %s: %v", served, out, err)
	}
	sources(t, repo, map[string]string{"0001.md": "one, changed\n"})
	if _, err := Export(t.Context(), repo, out); err != nil {
		t.Fatal(err)
	}
	if got := corpusAt(t, served)["adr-0001.md"]; got != "one\n" {
		t.Errorf("the server folder holds %q", got)
	}
	if got := corpusAt(t, out)["adr-0001.md"]; got != "one, changed\n" {
		t.Errorf("the export holds %q", got)
	}
}

// TestCorpusDigest_3D: equal records give one name, and moving a byte between name and content or between records gives another.
func TestCorpusDigest_3D(t *testing.T) {
	record := func(name, content string) exportedRecord { return exportedRecord{name: name, content: []byte(content)} }
	base := corpusDigest([]exportedRecord{record("ab", "c")})
	if base != corpusDigest([]exportedRecord{record("ab", "c")}) || !generationName.MatchString(base) {
		t.Errorf("digest %q", base)
	}
	seen := map[string]bool{base: true, corpusDigest(nil): true}
	for _, records := range [][]exportedRecord{{record("a", "bc")}, {record("Ab", "c")}, {record("ab", "c"), record("d", "")}} {
		digest := corpusDigest(records)
		if seen[digest] {
			t.Errorf("%v repeats %s", records, digest)
		}
		seen[digest] = true
	}
}
