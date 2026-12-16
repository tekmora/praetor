// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package hisscoverage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// TestLanguageIdentityDeadline rejects a late second language while its parent is live.
func TestLanguageIdentityDeadline(t *testing.T) {
	requireNativeReplay(t)
	for _, nativeErr := range [...]error{nil, os.ErrPermission} {
		synctest.Test(t, func(t *testing.T) {
			parent := t.Context()
			seen := make(languageDirectories)
			first := fixtureStage{ruleID: "HISS-01", language: "go"}
			second := fixtureStage{ruleID: first.ruleID, language: "python"}
			if err := seen.register(parent, first, delayedLanguageIdentity(t, contextopt.MaxDuration-time.Second, nil)); err != nil {
				t.Fatal(err)
			}
			err := seen.register(parent, second, delayedLanguageIdentity(t, contextopt.MaxDuration+time.Second, nativeErr))
			if !errors.Is(err, context.DeadlineExceeded) || len(seen) != 1 || parent.Err() != nil {
				t.Fatalf("late identity: err=%v registered=%v parent=%v", err, seen, parent.Err())
			}
			if nativeErr != nil && !errors.Is(err, nativeErr) {
				t.Fatalf("lost identity error %v: %v", nativeErr, err)
			}
		})
	}
}

// delayedLanguageIdentity opens a distinct directory and delays its query result on the test clock.
func delayedLanguageIdentity(t *testing.T, delay time.Duration, nativeErr error) func(context.Context) (contextopt.DirectoryIdentity, error) {
	t.Helper()
	dir, err := contextopt.OpenSnapshotDirectoryIn(t.Context(), t.TempDir(), ".")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	})
	return func(ctx context.Context) (contextopt.DirectoryIdentity, error) {
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > contextopt.MaxDuration {
			t.Fatal("descriptor query did not receive the identity deadline")
		}
		id, err := dir.Identity(ctx)
		time.Sleep(delay)
		return id, errors.Join(err, nativeErr)
	}
}

// TestLanguageIdentitySkipsCanceledLookup keeps an expired claim out of the native query.
func TestLanguageIdentitySkipsCanceledLookup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	seen := make(languageDirectories)
	err := seen.register(ctx, fixtureStage{}, func(context.Context) (contextopt.DirectoryIdentity, error) {
		t.Fatal("identity lookup started after cancellation")
		return contextopt.DirectoryIdentity{}, nil
	})
	if !errors.Is(err, context.Canceled) || len(seen) != 0 {
		t.Fatalf("canceled identity: registered=%v err=%v", seen, err)
	}
}

// TestVerifyShortBucketReadsPreserveOverflow supplies 4096 entries followed by the sentinel
// through the same cursor. Each call must request only the remaining entry allowance.
func TestVerifyShortBucketReadsPreserveOverflow(t *testing.T) {
	requireNativeReplay(t)
	root := t.TempDir()
	bucket := bucketPath(root, "HISS-01", "go", bucketNegative)
	if err := contextopt.EnsureDirectory(t.Context(), bucket, 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(bucket)
	if err != nil {
		t.Fatal(err)
	}
	dir := fs.FileInfoToDirEntry(info)
	reads := 0
	next := func(path string, n int) ([]os.DirEntry, error) {
		if filepath.Base(path) != bucketNegative {
			t.Fatalf("unexpected listing of %q", path)
		}
		reads++
		return shortDirectoryChunk(t, dir, reads, n)
	}
	ctx := context.WithValue(t.Context(), bucketReaderKey{}, next)
	requireDirectoryOverflow(t, ctx, root, "z-overflow")
	if reads != 2 {
		t.Fatalf("reads = %d, want 2", reads)
	}
}

// namedTestDirectory gives each synthetic directory entry its own flat name.
type namedTestDirectory struct {
	os.DirEntry
	name string
}

// Name returns the unique directory name supplied by the stub.
func (e namedTestDirectory) Name() string { return e.name }

// shortDirectoryChunk serves a short first batch and a one-entry overflow batch.
func shortDirectoryChunk(t *testing.T, dir os.DirEntry, read, n int) ([]os.DirEntry, error) {
	t.Helper()
	switch {
	case read == 1 && n == 4097:
		chunk := make([]os.DirEntry, 4096)
		for i := range chunk {
			chunk[i] = namedTestDirectory{dir, fmt.Sprintf("dir-%04d", i)}
		}
		return chunk, nil
	case read == 2 && n == 1:
		return []os.DirEntry{namedTestDirectory{dir, "z-overflow"}}, nil
	default:
		t.Fatalf("unexpected read %d requesting %d entries", read, n)
		return nil, io.EOF
	}
}

// TestBucketListingRejectsStalledCursor refuses to certify an empty successful read as EOF.
func TestBucketListingRejectsStalledCursor(t *testing.T) {
	reads := 0
	next := func(int) ([]os.DirEntry, error) {
		reads++
		return nil, nil
	}
	entries, err := collectBucketEntries(t.Context(), next)
	if !errors.Is(err, io.ErrNoProgress) || entries != nil || reads != 1 {
		t.Fatalf("stalled cursor: %v, entries %v, reads %d", err, entries, reads)
	}
}

// TestBucketListingChecksCancellationBetweenReads cancels a partially consumed cursor.
func TestBucketListingChecksCancellationBetweenReads(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reads := 0
	next := func(int) ([]os.DirEntry, error) {
		reads++
		cancel()
		return []os.DirEntry{nil}, nil
	}
	entries, err := collectBucketEntries(ctx, next)
	if !errors.Is(err, context.Canceled) || entries != nil || reads != 1 {
		t.Fatalf("canceled cursor: %v, entries %v, reads %d", err, entries, reads)
	}
}

// TestBucketListingChecksCancellationAtEOF preserves cancellation and the terminal
// read result, including a filesystem error, through the bucket reader used by Verify.
func TestBucketListingChecksCancellationAtEOF(t *testing.T) {
	dir := listingCursor(t, t.TempDir())
	for _, readErr := range [...]error{io.EOF, os.ErrPermission} {
		ctx, cancel := context.WithCancel(t.Context())
		next := func(string, int) ([]os.DirEntry, error) {
			cancel()
			return nil, readErr
		}
		ctx = context.WithValue(ctx, bucketReaderKey{}, next)
		entries, err := readBucketEntries(ctx, dir)
		cancel()
		if entries != nil || !errors.Is(err, context.Canceled) || !errors.Is(err, readErr) {
			t.Fatalf("final directory read: entries=%v err=%v, want cancellation and %v", entries, err, readErr)
		}
	}
}

// TestCompoundEOFDiscardsPartialListing exercises both the collector and Verify's bucket
// boundary. A live context cannot turn a terminal permission failure into a partial success.
func TestCompoundEOFDiscardsPartialListing(t *testing.T) {
	dir := listingCursor(t, t.TempDir())
	ctx, cancel := context.WithTimeout(t.Context(), contextopt.MaxDuration)
	defer cancel()
	next := func(int) ([]os.DirEntry, error) {
		return []os.DirEntry{namedTestDirectory{name: "partial"}}, errors.Join(io.EOF, os.ErrPermission)
	}
	t.Run("collector", func(t *testing.T) {
		entries, err := collectBucketEntries(ctx, next)
		requireCompoundEOF(t, entries, err)
	})
	t.Run("corpus", func(t *testing.T) {
		stub := func(_ string, n int) ([]os.DirEntry, error) { return next(n) }
		entries, err := readBucketEntries(context.WithValue(ctx, bucketReaderKey{}, stub), dir)
		requireCompoundEOF(t, entries, err)
		if !strings.Contains(err.Error(), dir.Name()) {
			t.Fatalf("bucket missing from listing error: %v", err)
		}
	})
}

// TestFinalDirectorySlotRequiresBareEOF checks completion when the last chunk fills
// the allowance. A wrapper around EOF still carries a diagnostic that must survive.
func TestFinalDirectorySlotRequiresBareEOF(t *testing.T) {
	readErr := io.EOF
	next := func(int) ([]int, error) { return []int{42}, readErr }
	entries, err := contextopt.CollectDirectoryEntries(t.Context(), 1, next)
	if err != nil || len(entries) != 1 || entries[0] != 42 {
		t.Fatalf("bare EOF at final slot: entries=%v err=%v", entries, err)
	}
	readErr = fmt.Errorf("directory cursor: %w", io.EOF)
	entries, err = contextopt.CollectDirectoryEntries(t.Context(), 1, next)
	if entries != nil || !errors.Is(err, readErr) {
		t.Fatalf("wrapped EOF at final slot: entries=%v err=%v", entries, err)
	}
}

// requireCompoundEOF requires both causes and discards every entry from the failed read.
func requireCompoundEOF(t *testing.T, entries []os.DirEntry, err error) {
	t.Helper()
	if entries != nil || !errors.Is(err, io.EOF) || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("partial listing: entries=%v err=%v, want EOF and permission denied", entries, err)
	}
}

// cancelAfterRead cancels the real context on the first status check after the cursor read.
type cancelAfterRead struct {
	context.Context
	cancel  context.CancelFunc
	checked atomic.Bool
}

// Err admits the initial read and delivers cancellation at its completion boundary.
func (c *cancelAfterRead) Err() error {
	if c.checked.Swap(true) {
		c.cancel()
	}
	return c.Context.Err()
}

// TestNativeListingPreservesTerminalEOF reads an empty directory with the platform's
// native reader. Returning only cancellation from that reader loses the observed EOF.
func TestNativeListingPreservesTerminalEOF(t *testing.T) {
	requireNativeReplay(t)
	dir := listingCursor(t, t.TempDir())
	ctx, cancel := context.WithTimeout(t.Context(), contextopt.MaxDuration)
	defer cancel()
	entries, err := dir.ReadEntries(&cancelAfterRead{Context: ctx, cancel: cancel}, 1)
	if entries != nil || !errors.Is(err, io.EOF) || !errors.Is(err, context.Canceled) {
		t.Fatalf("native terminal read: entries=%v err=%v, want EOF and cancellation", entries, err)
	}
}

// listingCursor opens an independent pinned cursor in the test bucket.
func listingCursor(t *testing.T, path string) *contextopt.SnapshotDirectory {
	t.Helper()
	cursor, err := contextopt.OpenSnapshotDirectoryIn(t.Context(), path, ".")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := cursor.Close(); err != nil {
			t.Error(err)
		}
	})
	return cursor
}

// failedLookup wraps a regular entry with the supplied metadata lookup failure.
type failedLookup struct {
	os.DirEntry
	cause error
}

// Info associates the lookup failure with the entry that produced it.
func (e failedLookup) Info() (os.FileInfo, error) {
	return nil, &os.PathError{Op: "stat", Path: e.Name(), Err: e.cause}
}

// TestVerifyNamesFailedLookups requires a finding for every listed lookup failure.
func TestVerifyNamesFailedLookups(t *testing.T) {
	root := corpusRoot(t, "HISS-01", "go", bucketNegative, "a.go", cleanGo)
	writeCorpusFixture(t, root, "HISS-01", "go", bucketNegative, "b.go", cleanGo)
	ctx := withBucketReader(t.Context(), func(_ string, entries []os.DirEntry) []os.DirEntry {
		for i, entry := range entries {
			entries[i] = failedLookup{entry, os.ErrPermission}
		}
		return entries
	})
	report := verifySnapshot(t, ctx, root)
	if report.Fixtures != 0 || len(report.Findings) != 2 {
		t.Fatalf("expected two failed lookups, got %+v", report)
	}
	for i, name := range [...]string{"a.go", "b.go"} {
		finding := report.Findings[i]
		if finding.Fixture != name || !strings.Contains(finding.Detail, "incomplete replay") {
			t.Fatalf("expected a named lookup failure on %q, got %+v", name, finding)
		}
	}
}

// TestVerifyMissingLookupPreservesClose checks the complete diagnostic through Verify.
func TestVerifyMissingLookupPreservesClose(t *testing.T) {
	const name = "missing.go"
	root := corpusRoot(t, "HISS-01", "go", bucketNegative, name, cleanGo)
	closeErr := errors.New("close metadata handle failed")
	ctx := withBucketReader(t.Context(), func(_ string, entries []os.DirEntry) []os.DirEntry {
		for i, entry := range entries {
			entries[i] = failedLookup{entry, errors.Join(os.ErrNotExist, closeErr)}
		}
		return entries
	})
	report := verifySnapshot(t, ctx, root)
	requireSnapshotFinding(t, report, 0, name, closeErr.Error())
	if !strings.Contains(report.Findings[0].Detail, os.ErrNotExist.Error()) {
		t.Fatalf("missing lookup cause: %+v", report.Findings)
	}
}

// failedCapture returns the read and close result that captureFile must report.
type failedCapture struct{ err error }

// ReadListedSnapshot returns the fixture handle's terminal diagnostic.
func (r failedCapture) ReadListedSnapshot(context.Context, string, os.FileInfo) ([]byte, error) {
	return nil, r.err
}

// TestCaptureFailurePreservesClose distinguishes a single wrapped change from
// the same change joined to a close failure at the fixture reader boundary.
func TestCaptureFailurePreservesClose(t *testing.T) {
	const name = "child.go"
	root := t.TempDir()
	writeCorpusFixture(t, root, "HISS-01", "go", bucketNegative, name, cleanGo)
	listed, err := os.Stat(filepath.Join(bucketPath(root, "HISS-01", "go", bucketNegative), name))
	if err != nil {
		t.Fatal(err)
	}
	bucket := bucketSnapshot{stage: fixtureStage{ruleID: "HISS-01", language: "go"}}
	closeErr := errors.New("close fixture handle failed")
	for _, cause := range [...]error{os.ErrNotExist, contextopt.ErrSourceNotRegular} {
		for _, cleanup := range [...]error{nil, closeErr} {
			var report Report
			err := errors.Join(fmt.Errorf("read fixture: %w", cause), cleanup)
			if err := bucket.captureFile(t.Context(), failedCapture{err}, bucketNegative, listed, &report); err != nil {
				t.Fatal(err)
			}
			if cleanup == nil {
				requireSnapshotFinding(t, &report, 0, name, "changed during verification")
				continue
			}
			requireSnapshotFinding(t, &report, 0, name, "incomplete replay")
			detail := report.Findings[0].Detail
			if !strings.Contains(detail, cause.Error()) || !strings.Contains(detail, closeErr.Error()) {
				t.Fatalf("lost a capture or close diagnostic: %q", detail)
			}
		}
	}
}

// TestVerifyUnionBucketIsIncomplete requires the native refusal to name the bucket
// in the report even when a reader also returns entries from that directory.
func TestVerifyUnionBucketIsIncomplete(t *testing.T) {
	root := corpusRoot(t, "HISS-01", "go", bucketNegative, "ignored.go", cleanGo)
	stub := func(_ string, _ int) ([]os.DirEntry, error) {
		return []os.DirEntry{namedTestDirectory{name: "partial"}}, contextopt.ErrUnionDirectory
	}
	report := verifySnapshot(t, context.WithValue(t.Context(), bucketReaderKey{}, stub), root)
	requireSnapshotFinding(t, report, 0, "", "incomplete replay")
	finding := report.Findings[0]
	if finding.Bucket != bucketNegative || !strings.Contains(finding.Detail, "MNT_UNION") ||
		!strings.Contains(finding.Detail, bucketNegative) || report.Passed() {
		t.Fatalf("union-mounted bucket: %+v", report)
	}
}

func TestCatalogFIFOParent(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, ".config")
	err := readWithFIFO(t, path, func(ctx context.Context) error {
		_, err := LoadCatalog(ctx, root)
		return err
	})
	if err == nil || errors.Is(err, ErrCatalogAbsent) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("FIFO parent: %v, want immediate refusal", err)
	}
}

func TestWorkflowFIFO(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".github", "workflows")
	if err := contextopt.EnsureDirectory(t.Context(), filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	err := readWithFIFO(t, path, func(ctx context.Context) error {
		ctx, cancel := context.WithCancel(ctx)
		cancel()
		_, err := util.ReadOptionalDir(ctx, path)
		return err
	})
	if !errors.Is(util.SoleCause(err), context.Canceled) {
		t.Fatalf("workflow FIFO: %v, want cancellation", err)
	}
}

func TestLiveWorkflowFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "workflows")
	err := readWithFIFO(t, path, func(ctx context.Context) error {
		_, err := util.ReadOptionalDir(ctx, path)
		return err
	})
	if err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("workflow FIFO: %v, want immediate refusal", err)
	}
}

// readWithFIFO releases a blocked reader on regression and waits for it to exit.
func readWithFIFO(t *testing.T, path string, read func(context.Context) error) error {
	t.Helper()
	testsupport.MakeFIFO(t, path)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- read(ctx) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		writer, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		result := <-done
		if err := writer.Close(); err != nil {
			t.Error(err)
		}
		t.Fatalf("blocked on FIFO %q until writer attached: %v", path, result)
		return nil
	}
}

func TestVerifyCorpusDescriptorMissing(t *testing.T) {
	requireNativeReplay(t)
	root := t.TempDir()
	path := filepath.Join(root, filepath.FromSlash(FixtureDir))
	if err := contextopt.EnsureDirectory(t.Context(), path, 0o700); err != nil {
		t.Fatal(err)
	}
	inspection := &os.PathError{Op: "fstat", Path: path, Err: os.ErrNotExist}
	open := func(ctx context.Context, base, rel string) (*contextopt.SnapshotDirectory, error) {
		dir, err := contextopt.OpenSnapshotDirectoryIn(ctx, base, rel)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(dir.Close(), os.Remove(path)); err != nil {
			t.Fatal(err)
		}
		return nil, errors.Join(inspection)
	}
	ctx := context.WithValue(t.Context(), corpusOpenerKey{}, open)
	report, err := Verify(ctx, root, catalogFor("HISS-01", "go", StateEnforced))
	if report != nil || !errors.Is(err, inspection) {
		t.Fatalf("lost descriptor failure after corpus disappeared: report=%v err=%v", report, err)
	}
}

type canceledCapture struct{ cancel context.CancelFunc }

func (r canceledCapture) ReadListedSnapshot(ctx context.Context, _ string, _ os.FileInfo) ([]byte, error) {
	r.cancel()
	return nil, errors.Join(os.ErrNotExist, ctx.Err())
}

func TestCaptureFailurePreservesCancellation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "child.go")
	if err := os.WriteFile(path, []byte(cleanGo), 0o600); err != nil {
		t.Fatal(err)
	}
	listed, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var bucket bucketSnapshot
	var report Report
	err = bucket.captureFile(ctx, canceledCapture{cancel}, bucketNegative, listed, &report)
	if !errors.Is(err, os.ErrNotExist) || !errors.Is(err, context.Canceled) || len(report.Findings) != 0 {
		t.Fatalf("lost canceled fixture open: err=%v findings=%v", err, report.Findings)
	}
}

func TestCatalogJoinedMissing(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := LoadCatalog(testsupport.MissingCancellation{Context: ctx}, t.TempDir())
	if !errors.Is(err, os.ErrNotExist) || !errors.Is(err, context.Canceled) || errors.Is(err, ErrCatalogAbsent) {
		t.Fatalf("lost joined catalog failure: %v", err)
	}
}
