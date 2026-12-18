// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeIdentityFile writes a small file below dir and returns its path.
func writeIdentityFile(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("same bytes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Positive: a hard link and a path against itself are one file; so is a symlink alias, which a
// spelling compare also separates. A second file with the same bytes is not.
func TestSameFile_Positive_OneFileUnderTwoNames(t *testing.T) {
	dir := t.TempDir()
	original, copied := writeIdentityFile(t, dir, "original"), writeIdentityFile(t, dir, "copy")
	link := filepath.Join(dir, "link")
	if err := os.Link(original, link); err != nil {
		t.Skipf("hard links unavailable on this host: %v", err)
	}
	for name, pair := range map[string][2]string{
		"hard link":          {original, link},
		"hard link reversed": {link, original},
		"a path itself":      {original, original},
	} {
		if same, err := SameFile(t.Context(), pair[0], pair[1]); err != nil || !same {
			t.Errorf("%s: SameFile = %v, %v; want true", name, same, err)
		}
	}
	if same, err := SameFile(t.Context(), original, copied); err != nil || same {
		t.Errorf("a copy with the same bytes: SameFile = %v, %v; want false, nil", same, err)
	}
}

// Negative: a path that does not exist is an error wrapping fs.ErrNotExist, whichever side it
// is, never a match; a path against a missing path of the same name is no match either.
func TestSameFile_Negative_MissingPathIsAnErrorNotAMatch(t *testing.T) {
	dir := t.TempDir()
	present, absent := writeIdentityFile(t, dir, "present"), filepath.Join(dir, "absent")
	for name, pair := range map[string][2]string{
		"first missing":  {absent, present},
		"second missing": {present, absent},
		"both missing":   {absent, absent},
	} {
		same, err := SameFile(t.Context(), pair[0], pair[1])
		if same || !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: SameFile = %v, %v; want false and fs.ErrNotExist", name, same, err)
		}
	}
}

// Boundary: an ended or missing context refuses before any stat, and a stat that outlasts the
// deadline ends at the deadline with the context's error while the stat is still held.
func TestSameFile_Boundary_ContextBoundsTheStat(t *testing.T) {
	path := writeIdentityFile(t, t.TempDir(), "file")
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if same, err := SameFile(ended, path, path); same || !errors.Is(err, context.Canceled) {
		t.Errorf("ended context: SameFile = %v, %v; want false and context.Canceled", same, err)
	}
	var missing context.Context
	if _, err := StatContext(missing, path); err == nil {
		t.Error("StatContext(no context) answered; want an error")
	}
	release := make(chan struct{})
	held := func(string) (fs.FileInfo, error) {
		<-release
		return nil, errors.New("released")
	}
	deadline, stop := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer stop()
	returned := make(chan error, 1)
	go func() {
		_, err := statWithin(deadline, path, held)
		returned <- err
	}()
	select {
	case err := <-returned:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("held stat: err = %v; want context.DeadlineExceeded", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("a held stat outlasted its deadline; want the deadline to end the wait")
	}
	close(release)
}
