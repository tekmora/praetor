// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package decisions

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/adr"
)

// startServer runs serve with a server that calls body with the corpus root it was started on.
func startServer(t *testing.T, repo, outDir string, body func(root string)) {
	t.Helper()
	check := func(context.Context) (string, error) { return "server", nil }
	run := func(_ context.Context, _ string, args []string, _ io.Reader, _, _ io.Writer) error {
		body(args[1])
		return nil
	}
	if err := serve(t.Context(), repo, outDir, check, run); err != nil {
		t.Fatal(err)
	}
}

// servedRoot starts a server, ends it and returns the corpus root it was given.
func servedRoot(t *testing.T, repo, outDir string) string {
	t.Helper()
	var served string
	startServer(t, repo, outDir, func(root string) { served = root })
	return served
}

// corpusAt reads every record below a corpus root.
func corpusAt(t *testing.T, root string) map[string]string {
	t.Helper()
	return corpusTexts(t, filepath.Join(root, "decisions", "adr"))
}

// sources writes each name with its text as an ADR of repo, and returns the record folder.
func sources(t *testing.T, repo string, texts map[string]string) string {
	t.Helper()
	records := filepath.Join(repo, filepath.FromSlash(adr.RecordDirectory))
	for name, text := range texts {
		mustWriteDecision(t, filepath.Join(records, name), text)
	}
	return records
}

// TestServe_Positive_RunningServerKeepsItsCorpusWhileOthersStart: the next start after changed records gets a folder of its own, and the
// folder of the running server stays byte for byte.
func TestServe_Positive_RunningServerKeepsItsCorpusWhileOthersStart(t *testing.T) {
	repo := t.TempDir()
	records := sources(t, repo, map[string]string{"0001.md": "one\n", "0002.md": "two\n"})
	startServer(t, repo, "", func(first string) {
		before := corpusAt(t, first)
		sources(t, repo, map[string]string{"0001.md": "one, changed\n", "0003.md": "three\n"})
		if err := os.Remove(filepath.Join(records, "0002.md")); err != nil {
			t.Fatal(err)
		}
		second := servedRoot(t, repo, "")
		if got := corpusAt(t, first); !maps.Equal(got, before) {
			t.Errorf("the corpus of the running server changed to %q from %q", got, before)
		}
		want := map[string]string{"adr-0001.md": "one, changed\n", "adr-0003.md": "three\n"}
		if got := corpusAt(t, second); second == first || !maps.Equal(got, want) {
			t.Errorf("the second server got %s with %q, want its own folder with %q", second, got, want)
		}
	})
}

// TestExport_Positive_ExportThatWaitedReadsTheSourcesOfThatMoment: an export that waits for another one must not write what the sources
// were before the wait, or a removed record returns.
func TestExport_Positive_ExportThatWaitedReadsTheSourcesOfThatMoment(t *testing.T) {
	waitThenRead(t, func(repo string) (string, error) {
		_, err := Export(t.Context(), repo, "")
		return corpusRoot(repo, ""), err
	})
}

// TestServe_Positive_StartThatWaitedReadsTheSourcesOfThatMoment: the same for a start of the server.
func TestServe_Positive_StartThatWaitedReadsTheSourcesOfThatMoment(t *testing.T) {
	waitThenRead(t, func(repo string) (string, error) { return serveCorpus(t.Context(), repo, "", diskOps()) })
}

// waitThenRead removes a source while work waits for the lock, and expects the corpus root that work returns to be without it.
func waitThenRead(t *testing.T, work func(repo string) (root string, err error)) {
	t.Helper()
	repo := t.TempDir()
	records := sources(t, repo, map[string]string{"0001.md": "one\n", "0002.md": "two\n"})
	mustExport(t, repo)
	base := corpusRoot(repo, "")
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := lockCorpus(t.Context(), base, root)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	var written string
	go func() {
		var workErr error
		written, workErr = work(repo)
		done <- workErr
	}()
	time.Sleep(500 * time.Millisecond) // the work has started and waits for the lock
	if err := errors.Join(os.Remove(filepath.Join(records, "0002.md")), unlock(), <-done, root.Close()); err != nil {
		t.Fatal(err)
	}
	if got, want := corpusAt(t, written), map[string]string{"adr-0001.md": "one\n"}; !maps.Equal(got, want) {
		t.Errorf("the corpus holds %q, want %q", got, want)
	}
}

// renameInTwoSteps changes the name of a file also where the filesystem takes both spellings for one file.
func renameInTwoSteps(t *testing.T, from, to string) {
	t.Helper()
	aside := from + ".moving"
	if err := errors.Join(os.Rename(from, aside), os.Rename(aside, to)); err != nil {
		t.Fatal(err)
	}
}

// TestExport_Boundary_CaseOnlyRenameKeepsTheRecord: on a filesystem that ignores case, both spellings open the same file.
func TestExport_Boundary_CaseOnlyRenameKeepsTheRecord(t *testing.T) {
	repo := t.TempDir()
	records := sources(t, repo, map[string]string{"0001-choice.md": "one\n"})
	mustExport(t, repo)
	first := servedRoot(t, repo, "")
	renameInTwoSteps(t, filepath.Join(records, "0001-choice.md"), filepath.Join(records, "0001-Choice.md"))
	mustExport(t, repo)
	want := map[string]string{"adr-0001-Choice.md": "one\n"}
	if got := corpusAt(t, corpusRoot(repo, "")); !maps.Equal(got, want) {
		t.Errorf("the export holds %q, want %q", got, want)
	}
	if got := corpusAt(t, servedRoot(t, repo, "")); !maps.Equal(got, want) {
		t.Errorf("the next server has %q, want %q", got, want)
	}
	if got := corpusAt(t, first); !maps.Equal(got, map[string]string{"adr-0001-choice.md": "one\n"}) {
		t.Errorf("the corpus of the first server changed to %q", got)
	}
}

// skipUnlessPermissionsBind skips where a folder without write permission does not keep its entries.
func skipUnlessPermissionsBind(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("folder permissions do not stop a removal here (Windows or root)")
	}
}

// restoreOnCleanup makes every folder below dir writable again, wherever an export moved it, so that the test can remove it.
func restoreOnCleanup(t *testing.T, dir string) {
	t.Helper()
	t.Cleanup(func() {
		err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil || !entry.IsDir() {
				return walkErr
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			return os.Chmod(path, info.Mode().Perm()|0o200)
		})
		if err != nil {
			t.Error(err)
		}
	})
}

// TestExport_Negative_FailureNeverLeavesAMix: one entry of the corpus cannot be cleared. Whether the export then fails or not, the other
// records are all old or all new.
func TestExport_Negative_FailureNeverLeavesAMix(t *testing.T) {
	skipUnlessPermissionsBind(t)
	repo := t.TempDir()
	sources(t, repo, map[string]string{"0001.md": "old\n", "0002.md": "old\n", "0003.md": "old\n"})
	mustExport(t, repo)
	folder := filepath.Join(corpusRoot(repo, ""), "decisions", "adr")
	stuck := filepath.Join(folder, "adr-0002.md")
	if err := os.Remove(stuck); err != nil {
		t.Fatal(err)
	}
	mustWriteDecision(t, filepath.Join(stuck, "held"), "held")
	restoreOnCleanup(t, repo)
	if err := os.Chmod(stuck, 0o555); err != nil {
		t.Fatal(err)
	}
	sources(t, repo, map[string]string{"0001.md": "new\n", "0003.md": "new\n"})
	_, exportErr := Export(t.Context(), repo, "")
	texts := make([]string, 0, 2)
	for _, name := range []string{"adr-0001.md", "adr-0003.md"} {
		data, err := os.ReadFile(filepath.Join(folder, name))
		if err != nil {
			t.Fatal(err)
		}
		texts = append(texts, strings.TrimSpace(string(data)))
	}
	if texts[0] != texts[1] {
		t.Errorf("the corpus is mixed, records %q after export error %v", texts, exportErr)
	}
}
