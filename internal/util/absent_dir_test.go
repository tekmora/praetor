// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

// readDirError returns the error the host itself produces reading dir, so every case below
// asserts against the real platform behaviour rather than a constructed error.
func readDirError(t *testing.T, dir string) error {
	t.Helper()
	_, err := os.ReadDir(dir)
	if err == nil {
		t.Fatalf("reading %s unexpectedly succeeded", dir)
	}
	return err
}

func TestDirectoryAbsent_Positive_MissingUnderExistingDirectory(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{
		filepath.Join(root, "missing"),
		filepath.Join(root, "missing", "deeper", "leaf"),
	} {
		if !DirectoryAbsent(dir, readDirError(t, dir)) {
			t.Fatalf("a directory that does not exist was not reported absent: %s", dir)
		}
	}
}

func TestDirectoryAbsent_Negative_RegularFileIsNotAbsence(t *testing.T) {
	file := filepath.Join(t.TempDir(), "brain.txt")
	if err := os.WriteFile(file, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	// On Windows both reads fail with an error that satisfies fs.ErrNotExist; on POSIX they
	// fail with ENOTDIR. Either way the path is misconfigured, not absent.
	for _, dir := range []string{file, filepath.Join(file, "logs")} {
		if DirectoryAbsent(dir, readDirError(t, dir)) {
			t.Fatalf("a path naming or running through a regular file was reported absent: %s", dir)
		}
	}
}

func TestDirectoryAbsent_Negative_OtherErrorsAreNotAbsence(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	cases := map[string]error{
		"nil error":           nil,
		"unrelated error":     errors.New("permission denied"),
		"wrapped unrelated":   fmt.Errorf("read: %w", fs.ErrPermission),
		"empty directory arg": fs.ErrNotExist,
	}
	for name, err := range cases {
		dir := missing
		if name == "empty directory arg" {
			dir = ""
		}
		if DirectoryAbsent(dir, err) {
			t.Fatalf("%s: reported absent", name)
		}
	}
}

func TestDirectoryAbsent_Boundary_ExistingDirectoryAndWrappedError(t *testing.T) {
	root := t.TempDir()
	// A directory that exists by the time absence is judged is not absent, whatever the
	// earlier read said: the caller must surface its error rather than read nothing.
	if DirectoryAbsent(root, fs.ErrNotExist) {
		t.Fatal("an existing directory was reported absent")
	}
	missing := filepath.Join(root, "missing") + string(filepath.Separator)
	wrapped := fmt.Errorf("read transcripts root: %w", readDirError(t, missing))
	if !DirectoryAbsent(missing, wrapped) {
		t.Fatal("a wrapped not-exist error for a missing directory with a trailing separator was not reported absent")
	}
}

// TestDirectoryAbsent_Negative_BlockedStat checks that a stat waiting on the
// caller's deadline has exited when the walk reports the timeout.
func TestDirectoryAbsent_Negative_BlockedStat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const timeout = MaxIODuration / 2
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		defer cancel()
		done := make(chan struct{})
		absent, err := directoryAbsentContext(ctx, "missing", fs.ErrNotExist, func(string) (os.FileInfo, error) {
			defer close(done)
			<-ctx.Done()
			synctest.Wait() // Let cancellation reach the walk's child context.
			return nil, fs.ErrPermission
		})
		if elapsed := time.Since(start); absent || !errors.Is(err, context.DeadlineExceeded) || elapsed != timeout {
			t.Fatalf("blocked stat: absent=%v err=%v elapsed=%v, want false and deadline exceeded at %v", absent, err, elapsed, timeout)
		}
		select {
		case <-done:
		default:
			t.Fatal("walk returned while stat was still blocked")
		}
	})
}

func TestDirectoryAbsentContextCanceledRead(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, readErr := range []error{nil, fs.ErrPermission, errors.Join(fs.ErrNotExist, fs.ErrPermission)} {
		absent, err := DirectoryAbsentContext(ctx, ".", readErr)
		if absent || !errors.Is(err, context.Canceled) || (readErr != nil && !errors.Is(err, readErr)) {
			t.Errorf("read=%v: absent=%v err=%v, want cancellation and any read error", readErr, absent, err)
		}
	}
}

// TestSoleCause checks wrapped and singleton joins as well as the depth limit.
// A distinct close cause anywhere in the chain must prevent abbreviation.
func TestSoleCause(t *testing.T) {
	change := errors.New("changed entry")
	closeErr := errors.New("close failed")
	single := fmt.Errorf("stat: %w", errors.Join(change))
	if !errors.Is(SoleCause(single), change) || SoleCause(nil) != nil {
		t.Fatalf("wrong single-cause classification: %v", single)
	}
	if SoleCause(fmt.Errorf("stat: %w", errors.Join(single, closeErr))) != nil {
		t.Fatal("compound failure classified as an isolated change")
	}
	deep := change
	for range 63 {
		deep = errors.Join(deep)
	}
	if !errors.Is(SoleCause(deep), change) || SoleCause(errors.Join(deep)) != nil {
		t.Fatal("expected a single leaf within 64 inspected errors only")
	}
}

type optionalDirTestFile struct {
	fs.ReadDirFile
	read  func(int) ([]os.DirEntry, error)
	close func() error
}

func (f optionalDirTestFile) ReadDir(n int) ([]os.DirEntry, error) { return f.read(n) }
func (f optionalDirTestFile) Close() error                         { return f.close() }

type optionalDirTestEntry struct {
	os.DirEntry
	name string
}

func (e optionalDirTestEntry) Name() string { return e.name }

func TestReadOptionalDirOpenFailure(t *testing.T) {
	root := t.TempDir()
	if entries, err := ReadOptionalDir(t.Context(), filepath.Join(root, "missing", "leaf")); entries != nil || err != nil {
		t.Fatalf("missing directory: entries=%v err=%v", entries, err)
	}
	file := filepath.Join(root, "brain.txt")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{file, filepath.Join(file, "logs")} {
		if _, err := ReadOptionalDir(t.Context(), path); err == nil {
			t.Errorf("misconfigured path %q was treated as absent", path)
		}
	}
}

func TestReadOptionalDirCanceledBeforeOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	entries, err := readOptionalDir(ctx, ".github/workflows", func(string) (fs.ReadDirFile, error) {
		t.Fatal("started directory open after cancellation")
		return nil, nil
	}, nil)
	if entries != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("entries=%v err=%v, want cancellation", entries, err)
	}
}

func TestReadOptionalDirCanceledDuringOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	openErr := &os.PathError{Op: "open", Path: "missing", Err: fs.ErrNotExist}
	entries, err := readOptionalDir(ctx, "missing", func(string) (fs.ReadDirFile, error) {
		cancel()
		return nil, openErr
	}, func(string) (os.FileInfo, error) {
		t.Fatal("inspected absence after cancellation")
		return nil, nil
	})
	if entries != nil || !errors.Is(err, openErr) || !errors.Is(err, context.Canceled) {
		t.Fatalf("entries=%v err=%v, want nil entries and both the open error and cancellation", entries, err)
	}
}

func TestReadOptionalDirSorted(t *testing.T) {
	closes := 0
	entries, err := readOptionalDir(t.Context(), "workflows", func(string) (fs.ReadDirFile, error) {
		return optionalDirTestFile{
			read: func(n int) ([]os.DirEntry, error) {
				if n != -1 {
					t.Fatalf("ReadDir(%d), want ReadDir(-1)", n)
				}
				return []os.DirEntry{
					optionalDirTestEntry{name: "z.yaml"},
					optionalDirTestEntry{name: "a.yaml"},
					optionalDirTestEntry{name: "B.yaml"},
				}, nil
			},
			close: func() error { closes++; return nil },
		}, nil
	}, nil)
	if err != nil || len(entries) != 3 || closes != 1 {
		t.Fatalf("entries=%v closes=%d err=%v", entries, closes, err)
	}
	for i, want := range []string{"B.yaml", "a.yaml", "z.yaml"} {
		if got := entries[i].Name(); got != want {
			t.Errorf("entry %d = %q, want %q", i, got, want)
		}
	}
}

func TestReadOptionalDirOpenedErrors(t *testing.T) {
	readErr := fmt.Errorf("enumerate: %w", fs.ErrNotExist)
	closeErr := fmt.Errorf("close: %w", fs.ErrNotExist)
	for _, tc := range []optionalDirOpenedErrorCase{
		{name: "enumeration missing", readErr: readErr},
		{name: "close missing", closeErr: closeErr},
		{name: "enumeration, close and cancellation", readErr: readErr, closeErr: closeErr, cancelOnClose: true},
		{name: "canceled while opening", closeErr: closeErr, cancelOnOpen: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runOptionalDirOpenedErrorCase(t, tc)
		})
	}
}

// optionalDirOpenedErrorCase specifies the injected errors and when to cancel.
type optionalDirOpenedErrorCase struct {
	name                        string
	readErr, closeErr           error
	cancelOnOpen, cancelOnClose bool
}

// runOptionalDirOpenedErrorCase verifies that an opened file is closed once
// and that errors and cancellation are reported rather than treated as absence.
func runOptionalDirOpenedErrorCase(t *testing.T, tc optionalDirOpenedErrorCase) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	closes := 0
	entries, err := readOptionalDir(ctx, "workflows", func(string) (fs.ReadDirFile, error) {
		if tc.cancelOnOpen {
			cancel()
		}
		return optionalDirTestFile{
			read: func(int) ([]os.DirEntry, error) {
				if tc.cancelOnOpen {
					t.Error("enumeration ran after cancellation on open")
				}
				return []os.DirEntry{optionalDirTestEntry{name: "partial.yaml"}}, tc.readErr
			},
			close: func() error {
				closes++
				if tc.cancelOnClose {
					cancel()
				}
				return tc.closeErr
			},
		}, nil
	}, func(string) (os.FileInfo, error) {
		t.Fatal("inspected absence after a successful open")
		return nil, nil
	})
	if entries != nil || err == nil || closes != 1 {
		t.Fatalf("entries=%v closes=%d err=%v", entries, closes, err)
	}
	for _, cause := range []error{tc.readErr, tc.closeErr, ctx.Err()} {
		if cause != nil && !errors.Is(err, cause) {
			t.Errorf("%v does not preserve %v", err, cause)
		}
	}
}

func TestReadOptionalDirSharedDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		closes := 0
		_, err := readOptionalDir(t.Context(), "workflows", func(string) (fs.ReadDirFile, error) {
			time.Sleep(3 * MaxIODuration / 5)
			return optionalDirTestFile{
				read: func(int) ([]os.DirEntry, error) {
					time.Sleep(3 * MaxIODuration / 5)
					return nil, fs.ErrPermission
				},
				close: func() error { closes++; return nil },
			}, nil
		}, nil)
		if closes != 1 || !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, fs.ErrPermission) || t.Context().Err() != nil {
			t.Fatalf("closes=%d err=%v parent err=%v", closes, err, t.Context().Err())
		}
	})
}

// TestMissingDirectoryWalkHasSharedDeadline spends most of the budget at the
// leaf, then expires it at the parent. The third stat must never start.
func TestMissingDirectoryWalkHasSharedDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		missing := fmt.Errorf("open corpus: %w", fs.ErrNotExist)
		last := fmt.Errorf("stat parent: %w", fs.ErrNotExist)
		calls := 0
		absent, err := directoryAbsentContext(t.Context(), "missing/parent/leaf", missing, func(string) (os.FileInfo, error) {
			calls++
			time.Sleep(MaxIODuration/2 + time.Second)
			return nil, last
		})
		if absent || calls != 2 || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("ancestor walk: absent=%v calls=%d err=%v", absent, calls, err)
		}
		if !errors.Is(err, missing) || !errors.Is(err, last) || t.Context().Err() != nil {
			t.Fatalf("ancestor walk lost a cause or canceled its parent: %v", err)
		}
	})
}

func TestAfterOpenPreservesOrigin(t *testing.T) {
	missing := &os.PathError{Op: "fstat", Path: "testdata", Err: os.ErrNotExist}
	for _, err := range []error{missing, errors.Join(missing, context.Canceled), os.ErrPermission} {
		got := AfterOpen(err)
		if SoleNotExist(got) || !errors.Is(got, err) {
			t.Errorf("after open: %v, want failure preserving %v", got, err)
		}
	}
	if err := AfterOpen(nil); err != nil {
		t.Fatalf("successful inspection: %v", err)
	}
}
