// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// plantCacheEntry writes a file of 64 KiB into the build cache that was last changed age ago.
func plantCacheEntry(t *testing.T, cache, name string, age time.Duration) {
	t.Helper()
	file := filepath.Join(cache, name)
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, randomBytes(t, 64<<10), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(file, time.Now().Add(-age), time.Now().Add(-age)); err != nil {
		t.Fatal(err)
	}
}

// trimCache runs a step of the workspace script with cache as the Go build cache and a cap in KiB, and returns the files
// left in the cache.
func trimCache(t *testing.T, cache, capKiB string) []string {
	t.Helper()
	skipUnlessWorkspaceHost(t)
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("the trim asks go for its cache: %v", err)
	}
	root, fixture := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(fixture, "memory.max"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	input, lease, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	sendRunWord(t, lease)
	env := util.FilterEnvironment(os.Environ(), func(name string) bool { return strings.HasPrefix(strings.ToUpper(name), "GIT_") })
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	ctx, err = util.WithCommandEnvironment(ctx, append(env, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"PRAETOR_ADMIT_CGROUP_DIR="+fixture, "GOCACHE="+cache, "PRAETOR_ADMIT_GOCACHE_KIB="+capKiB))
	if err != nil {
		t.Fatal(err)
	}
	err = util.RunCommandPassthrough(ctx, "", "sh", input, io.Discard, io.Discard, "-c", "git() { :; }\n"+remoteWorkspaceScript,
		"workspace", "fixture", root, "0", "sha1", "head", "tree", ".", "1", "1", writesWord(false), limitSeconds(time.Minute), "true")
	if err := errors.Join(err, input.Close(), closeLease(lease)); err != nil {
		t.Fatalf("workspace script: %v", err)
	}
	var left []string
	cache, err = filepath.EvalSymlinks(cache) // WalkDir follows no link
	if err != nil {
		t.Fatal(err)
	}
	walk := func(path string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() {
			left = append(left, strings.TrimPrefix(path, cache+"/"))
		}
		return err
	}
	if err := filepath.WalkDir(cache, walk); err != nil {
		t.Fatal(err)
	}
	slices.Sort(left)
	return left
}

// cacheEntry is the path of an entry as Go names it, in the folder of the first two digits of its hash.
func cacheEntry(folder, kind string) string {
	return folder + "/" + strings.Repeat(folder, 32) + "-" + kind
}

// TestRemoteWorkspace_TrimsGoCache removes the oldest entries of a build cache over its cap before the step: never an entry
// changed within the last two hours, never a file that is no entry, and nothing from a cache under its cap.
func TestRemoteWorkspace_TrimsGoCache(t *testing.T) {
	oldest, older, recent := cacheEntry("00", "d"), cacheEntry("01", "a"), cacheEntry("02", "d")
	// Of someone who keeps more than the cache there: in a folder of any name, in one named like a folder of the cache, and a hash in a
	// folder of two characters that are no hex digits.
	foreign := []string{"00/notes.txt", "backup/important-d", "de/Anlage-a", "de/" + strings.Repeat("0", 63) + "-a", "zz/" + strings.Repeat("0", 64) + "-d"}
	left := func(entries ...string) []string { return slices.Sorted(slices.Values(append(entries, foreign...))) }
	for _, tc := range []struct {
		name, cap string
		want      []string
	}{
		{"under its cap", "4096", left(oldest, older, recent)},
		{"over by one entry: the oldest goes", "150", left(older, recent)},
		{"far over: what is recent and what is no entry stay", "1", left(recent)},
		{"no trim", "0", left(oldest, older, recent)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := filepath.Join(t.TempDir(), "ab", "go build") // a blank in the path, and a folder above named like one of the cache
			plantCacheEntry(t, cache, oldest, 72*time.Hour)
			plantCacheEntry(t, cache, older, 3*time.Hour)
			plantCacheEntry(t, cache, recent, 90*time.Minute)
			for _, name := range foreign {
				plantCacheEntry(t, cache, name, 96*time.Hour)
			}
			if got := trimCache(t, cache, tc.cap); !slices.Equal(got, tc.want) {
				t.Errorf("cap %s KiB: left %q, want %q", tc.cap, got, tc.want)
			}
		})
	}
}

// TestRemoteWorkspace_TrimsGoCacheBehindALink trims a cache whose own path is a link, and follows none inside it.
func TestRemoteWorkspace_TrimsGoCacheBehindALink(t *testing.T) {
	entry, inside := cacheEntry("00", "d"), cacheEntry("01", "d")
	folder, elsewhere := t.TempDir(), t.TempDir()
	cache, link := filepath.Join(folder, "real"), filepath.Join(folder, "link")
	plantCacheEntry(t, cache, entry, 72*time.Hour)
	plantCacheEntry(t, elsewhere, "kept-d", 72*time.Hour)
	if err := errors.Join(os.Symlink(cache, link), os.Symlink(elsewhere, filepath.Join(cache, "02"))); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	plantCacheEntry(t, cache, inside, 90*time.Minute)
	if got := trimCache(t, link, "1"); !slices.Equal(got, []string{inside, "02"}) {
		t.Errorf("left %q, want the recent entry and the link", got)
	}
	if _, err := os.Stat(filepath.Join(elsewhere, "kept-d")); err != nil {
		t.Errorf("a file behind a link inside the cache: %v", err)
	}
}
