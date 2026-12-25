// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// Positive and Negative: the words that push or land, alone and behind another program, and their neighbours.
func TestLandingStep_3D(t *testing.T) {
	for step, want := range map[string]bool{
		"git push": true, "git push --force-with-lease origin HEAD:refs/heads/x": true, "/usr/bin/git -C /x -c a.b=c --no-pager push": true,
		"env A=1 nice -n 5 git push origin x": true, "systemd-run --user --scope -p MemoryHigh=8G git push": true, "python3 -B guard.py git push": true,
		"gh pr merge 7 --squash": true, "gh -R o/r pr merge 7": true, "gh --repo=o/r pr merge 7": true, "gh --repo o/r pr merge 7": true, "gh -Ro/r pr merge 7": true, "gh pr -R o/r merge 7": true, "gh pr --repo=o/r merge 7": true, "git --git-dir .git --work-tree . push": true, "timeout 60 gh pr merge 7": true,
		"git commit": true, "git -C /x commit -s -S -F message.txt": true, "nice git commit -m push": true,
		"": false, "git": false, "git -C": false, "git -C push": false, "git --git-dir push": false, "gh -R pr merge": false, "git stash commit": false, "git -c commit": false, "git commit-tree x": false, "git stash push": false, "git fetch": false, "gh pr view 7": false, "gh pr view merge": false, "gh -R o/r pr": false, "gh pr -R merge": false,
		"gh pr": false, "gh merge": false, "gh release merge": false, "go test ./...": false, "make push": false, "bash push.sh": false, "digit push": false,
	} {
		if got := LandingStep(strings.Fields(step)); got != want {
			t.Errorf("%q: %v, want %v", step, got, want)
		}
	}
}

// Positive and Negative: both forms of an admitted push tell what runs inside them.
func TestLandingEnvironment(t *testing.T) {
	for _, tc := range []struct {
		landing, label string
		want           bool
	}{{"", "", false}, {"1", "", true}, {"0", "", false}, {"", "git-push", true}} {
		t.Setenv(LandingEnv, tc.landing)
		t.Setenv(PushLabelEnv, tc.label)
		if got := LandingEnvironment(); got != tc.want {
			t.Errorf("%+v: %v", tc, got)
		}
	}
}

// Positive: the reader of the host fills in the running threads where Linux tells them.
func TestHostReader_ReadsRunningThreads(t *testing.T) {
	stats, err := HostReader(".")(t.Context())
	if err != nil || stats.RunningMeasured != (runtime.GOOS == "linux") {
		t.Fatalf("measured %v, %v", stats.RunningMeasured, err)
	}
}

// Negative: a disk that cannot be read is an error, never a reading.
func TestHostReader_RefusesAnUnreadableDisk(t *testing.T) {
	if stats, err := HostReader(filepath.Join(t.TempDir(), "missing"))(t.Context()); err == nil || stats.RunningMeasured {
		t.Fatalf("reading of a missing path: %+v, %v", stats, err)
	}
}

// Boundary: the reading ends with its context, so no reading outlasts the wait it belongs to.
func TestHostReader_EndsWithItsContext(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only Linux tells the running threads, which takes the time")
	}
	synctest.Test(t, func(t *testing.T) {
		const limit = 7 * time.Millisecond
		ctx, cancel := context.WithTimeout(t.Context(), limit)
		defer cancel()
		start := time.Now()
		if stats, err := HostReader(".")(ctx); err != nil || !stats.RunningMeasured || time.Since(start) != limit {
			t.Errorf("measured %v after %s, %v", stats.RunningMeasured, time.Since(start), err)
		}
	})
}
