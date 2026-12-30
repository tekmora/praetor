//go:build unix

package util

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func platformDifferentialFixtures() []gitFixture {
	return []gitFixture{
		{"fifo", here(func(t *testing.T, dir string) {
			// git before 2.56 reports a FIFO .git as a discovery failure and walks on;
			// 2.56 dies with "not a regular file", which is the behavior mirrored here.
			if !gitVersionAtLeast(t, 2, 56) {
				t.Skip("git before 2.56 skips a FIFO .git entry; the mirrored behavior is 2.56")
			}
			if err := syscall.Mkfifo(filepath.Join(dir, ".git"), 0o600); err != nil {
				t.Skipf("mkfifo unavailable: %v", err)
			}
		})},
	}
}

// gitVersionAtLeast reports whether the installed git is at least major.minor.
func gitVersionAtLeast(t *testing.T, major, minor int) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", "--version").Output()
	if err != nil {
		t.Fatalf("git --version: %v", err)
	}
	var gotMajor, gotMinor int
	if _, err := fmt.Sscanf(strings.TrimSpace(string(out)), "git version %d.%d", &gotMajor, &gotMinor); err != nil {
		t.Fatalf("parse git version %q: %v", out, err)
	}
	return gotMajor > major || (gotMajor == major && gotMinor >= minor)
}
