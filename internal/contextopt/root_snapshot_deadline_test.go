// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package contextopt

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// captureRootReadDeadline replaces the pinned read with one that records its context deadline, for the test's duration.
func captureRootReadDeadline(t *testing.T) *time.Time {
	t.Helper()
	var seen time.Time
	previous := readRootSnapshot
	readRootSnapshot = func(ctx context.Context, root *os.Root, name string) ([]byte, error) {
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Errorf("pinned read of %s ran without a deadline", name)
		}
		seen = deadline
		return previous(ctx, root, name)
	}
	t.Cleanup(func() { readRootSnapshot = previous })
	return &seen
}

// rootWithFile pins a temporary directory holding one small UTF-8 file.
func rootWithFile(t *testing.T) *os.Root {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "fixture.txt"), []byte("fixture\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

// TestReadRootSnapshot_BoundsEachRead plants the CodeRabbit finding on PR 2059 (verify.go:671): a pinned read gets a
// deadline at most MaxDuration ahead when its caller has none, and keeps an earlier caller deadline; the read still
// returns the file.
func TestReadRootSnapshot_BoundsEachRead(t *testing.T) {
	root := rootWithFile(t)
	seen := captureRootReadDeadline(t)

	start := time.Now()
	data, err := ReadRootSnapshot(context.Background(), root, "fixture.txt")
	if err != nil || string(data) != "fixture\n" {
		t.Fatalf("read without a caller deadline: %q, %v", data, err)
	}
	if seen.IsZero() || seen.Before(start) || seen.After(start.Add(MaxDuration+time.Second)) {
		t.Fatalf("deadline %v not within MaxDuration of %v", *seen, start)
	}

	earlier := time.Now().Add(2 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), earlier)
	defer cancel()
	if _, err := ReadRootSnapshot(ctx, root, "fixture.txt"); err != nil {
		t.Fatalf("read with an earlier caller deadline: %v", err)
	}
	if !seen.Equal(earlier) {
		t.Fatalf("earlier caller deadline %v replaced by %v", earlier, *seen)
	}
}

// TestReadRootSnapshot_RefusesBeforeReading keeps the argument checks ahead of the bound: no pinned read runs for a
// nil context, a nil root or a nested name.
func TestReadRootSnapshot_RefusesBeforeReading(t *testing.T) {
	root := rootWithFile(t)
	seen := captureRootReadDeadline(t)
	cases := []struct {
		name string
		ctx  context.Context
		root *os.Root
		file string
	}{
		{"nil context", nil, root, "fixture.txt"},
		{"nil root", context.Background(), nil, "fixture.txt"},
		{"nested name", context.Background(), root, "a/fixture.txt"},
	}
	for _, tc := range cases {
		if _, err := ReadRootSnapshot(tc.ctx, tc.root, tc.file); err == nil {
			t.Errorf("%s: read accepted", tc.name)
		}
	}
	if !seen.IsZero() {
		t.Fatalf("a refused read reached the pinned read (deadline %v)", *seen)
	}
}
