// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package decisions

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/adr"
)

// recordCount is the number of records of the exports below: enough that an export that empties the folder first is seen by a reader.
const recordCount = 60

// writeRecords gives every record of the repository the text of one generation.
func writeRecords(t *testing.T, repo string, generation int) {
	t.Helper()
	for i := range recordCount {
		name := filepath.Join(repo, filepath.FromSlash(adr.RecordDirectory), fmt.Sprintf("%04d.md", i+1))
		mustWriteDecision(t, name, fmt.Sprintf("# Record\n\n%s\nend %d\n", strings.Repeat("text\n", 200), generation))
	}
}

// readCorpus is one read of another client: the listing has every record, and each one is whole.
func readCorpus(folder string) error {
	entries, err := os.ReadDir(folder)
	if err != nil {
		return err
	}
	if len(entries) != recordCount {
		return fmt.Errorf("%d of %d records listed", len(entries), recordCount)
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(folder, entry.Name()))
		if err != nil {
			return err
		}
		if lines := strings.Split(strings.TrimSpace(string(data)), "\n"); !strings.HasPrefix(lines[len(lines)-1], "end ") {
			return fmt.Errorf("%s holds %d bytes and no last line", entry.Name(), len(data))
		}
	}
	return nil
}

// otherClient calls read again and again while work runs, and fails the test on the first read that is wrong. Where the folder is replaced
// by renames the client pauses between reads: Windows moves no folder in which a file is open.
func otherClient(t *testing.T, read func() error, work func()) {
	t.Helper()
	ctx, stop := context.WithCancel(t.Context())
	type reads struct {
		count int
		err   error
	}
	seen := make(chan reads, 1)
	go func() {
		result := reads{}
		for ctx.Err() == nil && result.err == nil {
			result.err = read()
			result.count++
			if runtime.GOOS == "windows" {
				time.Sleep(5 * time.Millisecond)
			}
		}
		seen <- result
	}()
	work()
	stop()
	if result := <-seen; result.err != nil {
		t.Fatalf("read %d of the other client: %v", result.count, result.err)
	}
}

// absentBetweenRenames forgives a missing folder or file only where the folder is replaced by two renames.
func absentBetweenRenames(err error, atomic bool) error {
	if !atomic && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// TestExport_Positive_ReaderSeesEveryRecordDuringTheNextExport: another client reads the corpus while it is exported again and again with
// new text. No listing is short and no record half written. Where two folders cannot be exchanged, the folder may be absent for a moment.
func TestExport_Positive_ReaderSeesEveryRecordDuringTheNextExport(t *testing.T) {
	repo := t.TempDir()
	writeRecords(t, repo, 0)
	mustExport(t, repo)
	folder := filepath.Join(corpusRoot(repo, ""), "decisions", "adr")
	atomic := canExchange(t)
	otherClient(t, func() error { return absentBetweenRenames(readCorpus(folder), atomic) }, func() {
		for generation := 1; generation <= 20; generation++ {
			writeRecords(t, repo, generation)
			if _, err := Export(t.Context(), repo, ""); err != nil {
				t.Errorf("export %d: %v", generation, err)
				return
			}
		}
	})
	data, err := os.ReadFile(filepath.Join(folder, "adr-0001.md"))
	if err != nil || !strings.HasSuffix(string(data), "end 20\n") {
		t.Fatalf("the last export is not in place: %v", err)
	}
}

// TestExport_Positive_ReaderNeverSeesARenamedRecordTwice: while one record changes its name again and again, every listing has as many
// records as there are.
func TestExport_Positive_ReaderNeverSeesARenamedRecordTwice(t *testing.T) {
	repo := t.TempDir()
	writeRecords(t, repo, 0)
	mustExport(t, repo)
	folder := filepath.Join(corpusRoot(repo, ""), "decisions", "adr")
	records := filepath.Join(repo, filepath.FromSlash(adr.RecordDirectory))
	names := []string{filepath.Join(records, "0001.md"), filepath.Join(records, "0001-renamed.md")}
	atomic := canExchange(t)
	list := func() error {
		entries, err := os.ReadDir(folder)
		if err == nil && len(entries) != recordCount {
			err = fmt.Errorf("%d records listed, want %d", len(entries), recordCount)
		}
		return absentBetweenRenames(err, atomic)
	}
	otherClient(t, list, func() {
		for turn := range 40 {
			renameInTwoSteps(t, names[turn%2], names[(turn+1)%2])
			mustExport(t, repo)
		}
	})
}

// TestExport_Boundary_EqualContentWritesNothing: a second start on the same records leaves every file and folder as it was.
func TestExport_Boundary_EqualContentWritesNothing(t *testing.T) {
	repo := t.TempDir()
	writeRecords(t, repo, 0)
	if _, err := Export(t.Context(), repo, ""); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(corpusRoot(repo, ""), "decisions", "adr")
	names := []string{folder, filepath.Join(folder, "adr-0001.md"), filepath.Join(folder, "adr-0060.md")}
	before := statAll(t, names)
	if _, err := Export(t.Context(), repo, ""); err != nil {
		t.Fatal(err)
	}
	for i, after := range statAll(t, names) {
		if !os.SameFile(before[i], after) || !before[i].ModTime().Equal(after.ModTime()) {
			t.Errorf("%s was written again", names[i])
		}
	}
}

// statAll reads the state of each path.
func statAll(t *testing.T, names []string) []os.FileInfo {
	t.Helper()
	infos := make([]os.FileInfo, 0, len(names))
	for _, name := range names {
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		infos = append(infos, info)
	}
	return infos
}

// mustExport brings the corpus of the repository to its records.
func mustExport(t *testing.T, repo string) {
	t.Helper()
	if _, err := Export(t.Context(), repo, ""); err != nil {
		t.Fatal(err)
	}
}

// corpusTexts reads every record of the corpus. Anything that is no file fails the test.
func corpusTexts(t *testing.T, folder string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	texts := make(map[string]string, len(entries))
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(folder, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		texts[entry.Name()] = string(data)
	}
	return texts
}

// TestExport_Boundary_ANewFolderHoldsExactlyTheRecords: a changed record is replaced, a removed one goes, others stay, and what is no
// record is gone, also a folder at the name of one and the rest of an export that was killed.
func TestExport_Boundary_ANewFolderHoldsExactlyTheRecords(t *testing.T) {
	repo := t.TempDir()
	records := filepath.Join(repo, filepath.FromSlash(adr.RecordDirectory))
	for _, name := range []string{"0001.md", "0002.md", "0003.md", "0004.md"} {
		mustWriteDecision(t, filepath.Join(records, name), "# "+name+"\n")
	}
	mustExport(t, repo)
	root := corpusRoot(repo, "")
	folder := filepath.Join(root, "decisions", "adr")
	mustWriteDecision(t, filepath.Join(records, "0002.md"), "# 0002.MD\n")
	for _, gone := range []string{filepath.Join(records, "0003.md"), filepath.Join(folder, "adr-0004.md")} {
		if err := os.Remove(gone); err != nil {
			t.Fatal(err)
		}
	}
	mustWriteDecision(t, filepath.Join(folder, "adr-0004.md", "inner.md"), "folder at the name of a record")
	mustWriteDecision(t, filepath.Join(folder, "stray", "x.md"), "stray")
	mustWriteDecision(t, filepath.Join(root, exportBuild+"killed", "adr", "adr-0002.md"), "half")
	mustExport(t, repo)
	want := map[string]string{"adr-0001.md": "# 0001.md\n", "adr-0002.md": "# 0002.MD\n", "adr-0004.md": "# 0004.md\n"}
	if got := corpusTexts(t, folder); !maps.Equal(got, want) {
		t.Errorf("the corpus holds %q, want %q", got, want)
	}
	if left := withPrefix(t, root, exportBuild); len(left) != 0 {
		t.Errorf("the folder of a build stays: %v", left)
	}
}

// TestExport_Negative_FailureLeavesTheCorpusAlone: a record that cannot be exported, and a server that cannot start, change nothing.
func TestExport_Negative_FailureLeavesTheCorpusAlone(t *testing.T) {
	repo := t.TempDir()
	writeRecords(t, repo, 0)
	if _, err := Export(t.Context(), repo, ""); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(corpusRoot(repo, ""), "decisions", "adr")
	first := func() string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(folder, "adr-0001.md"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	before := first()
	writeRecords(t, repo, 1)
	missing := errors.New("no server")
	err := serve(t.Context(), repo, "", func(context.Context) (string, error) { return "", missing },
		func(context.Context, string, []string, io.Reader, io.Writer, io.Writer) error { return nil })
	if !errors.Is(err, missing) || first() != before {
		t.Errorf("a server that cannot start changed the corpus: %v", err)
	}
	if _, err := os.Stat(filepath.Join(corpusRoot(repo, ""), servedFolder)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a server that cannot start published a folder: %v", err)
	}
	mustWriteDecision(t, filepath.Join(repo, filepath.FromSlash(adr.RecordDirectory), "9999.md"), strings.Repeat("x", MaxRecordBytes+1))
	if _, err := Export(t.Context(), repo, ""); err == nil || first() != before {
		t.Errorf("an export that failed changed the corpus: %v", err)
	}
}

// TestExport_Positive_ExportsAtTheSameTimeTakeTurns: clients that start together leave one whole corpus and report no error.
func TestExport_Positive_ExportsAtTheSameTimeTakeTurns(t *testing.T) {
	repo := t.TempDir()
	writeRecords(t, repo, 0)
	results := make([]error, 6)
	var clients sync.WaitGroup
	for i := range results {
		clients.Go(func() { _, results[i] = Export(t.Context(), repo, "") })
	}
	clients.Wait()
	if err := errors.Join(results...); err != nil {
		t.Fatal(err)
	}
	if err := readCorpus(filepath.Join(corpusRoot(repo, ""), "decisions", "adr")); err != nil {
		t.Fatal(err)
	}
}

// TestWhileRead_Positive_OnlyWindowsTriesAgain: a file in use is another attempt on Windows and an error elsewhere.
func TestWhileRead_Positive_OnlyWindowsTriesAgain(t *testing.T) {
	calls := 0
	busyTwice := func() error {
		if calls++; calls <= 2 {
			return os.ErrPermission
		}
		return nil
	}
	if err := whileRead(t.Context(), "windows", busyTwice); err != nil || calls != 3 {
		t.Errorf("windows: %v after %d calls, want success at the third", err, calls)
	}
	calls = 0
	if err := whileRead(t.Context(), "linux", busyTwice); !errors.Is(err, os.ErrPermission) || calls != 1 {
		t.Errorf("linux: %v after %d calls, want the first error", err, calls)
	}
}

// TestWhileRead_Boundary_WaitIsBounded: an end of the context stops the wait, and the attempts are bounded.
func TestWhileRead_Boundary_WaitIsBounded(t *testing.T) {
	calls := 0
	always := func() error { calls++; return os.ErrPermission }
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := whileRead(ctx, "windows", always); !errors.Is(err, context.Canceled) || !errors.Is(err, os.ErrPermission) || calls != 1 {
		t.Errorf("ended context: %v after %d calls", err, calls)
	}
	calls = 0
	if err := whileRead(t.Context(), "windows", always); !errors.Is(err, os.ErrPermission) || calls != readerAttempts {
		t.Errorf("always busy: %v after %d calls, want %d", err, calls, readerAttempts)
	}
}
