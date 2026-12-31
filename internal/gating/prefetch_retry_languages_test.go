// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package gating

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// downloadAttempt answers the numbered download of a language's dependencies, the first one being 1.
type downloadAttempt func(ctx context.Context, number int) (string, error)

// prefetchedLanguage is the prefetch part of one language with its downloads counted.
type prefetchedLanguage struct {
	cfg      *stageConfig
	prefetch func(context.Context, *stageConfig) (string, error)
	passed   string
	dirs     *[]string
}

// prefetchedLanguages seeds one repository per language whose downloads attempt answers.
func prefetchedLanguages(t *testing.T, attempt downloadAttempt) map[string]prefetchedLanguage {
	t.Helper()
	goRepo, cargoRepo, nodeRepo := newGoModuleDir(t), t.TempDir(), newHermeticGitRepo(t)
	seedCargoWorkspace(t, cargoRepo, true)
	seedNodeWorkspace(t, nodeRepo, "package-lock.json", nil)
	languages := map[string]prefetchedLanguage{
		languageGo:    {prefetch: runGoPrefetch, passed: "go.mod: passed"},
		languageCargo: {prefetch: runCargoPrefetch, passed: "cargo fetch --locked passed"},
		languageNode:  {prefetch: runNodePrefetch, passed: "npm ci --ignore-scripts passed"},
	}
	for name, repo := range map[string]string{languageGo: goRepo, languageCargo: cargoRepo, languageNode: nodeRepo} {
		language := languages[name]
		language.cfg, _ = newTestConfig(t, repo, false)
		language.dirs = &[]string{}
		language.cfg.run = func(ctx context.Context, dir, _ string, args ...string) (string, error) {
			if slices.Contains(args, "verify") {
				return "", nil
			}
			*language.dirs = append(*language.dirs, dir)
			return attempt(ctx, len(*language.dirs))
		}
		languages[name] = language
	}
	return languages
}

// Positive: a download that a slow host killed runs once more, in every language, and the message says what ended the first run. Node gets a
// new worktree for it, and neither is left behind.
func TestPrefetchLanguages_Positive_KilledDownloadRunsOnceMore(t *testing.T) {
	languages := prefetchedLanguages(t, func(_ context.Context, number int) (string, error) {
		if number == 1 {
			return "", errors.New("signal: killed")
		}
		return "", nil
	})
	for name, language := range languages {
		msg, err := language.prefetch(t.Context(), language.cfg)
		if want := language.passed + " after retry (first attempt: signal: killed)"; err != nil || !strings.Contains(msg, want) {
			t.Errorf("%s: %q, %v; want %q", name, msg, err, want)
		}
		if len(*language.dirs) != 2 {
			t.Errorf("%s: %d downloads, want 2", name, len(*language.dirs))
		}
	}
	dirs := *languages[languageNode].dirs
	if len(dirs) != 2 || dirs[0] == dirs[1] {
		t.Fatalf("Node ran in %q, want two worktrees", dirs)
	}
	for _, dir := range dirs {
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("worktree %s is left: %v", dir, err)
		}
	}
}

// Negative: a second kill fails with both runs named, and a command that fails by itself is not repeated.
func TestPrefetchLanguages_Negative_SecondKillAndPlainFailure(t *testing.T) {
	kills := []string{"exit status 137: first cut", "signal: terminated: second cut"}
	for name, language := range prefetchedLanguages(t, func(_ context.Context, number int) (string, error) {
		return "", errors.New(kills[(number-1)%len(kills)])
	}) {
		msg, err := language.prefetch(t.Context(), language.cfg)
		if err == nil || len(*language.dirs) != 2 {
			t.Errorf("%s: killed twice: %q, %v after %d downloads", name, msg, err, len(*language.dirs))
			continue
		}
		for _, want := range []string{"second attempt", "first attempt", kills[0], kills[1]} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v does not name %q", name, err, want)
			}
		}
	}
	plain := errors.New("exit status 1")
	for name, language := range prefetchedLanguages(t, func(context.Context, int) (string, error) { return "lock file is stale", plain }) {
		_, err := language.prefetch(t.Context(), language.cfg)
		if err == nil || !strings.Contains(err.Error(), "lock file is stale") || strings.Contains(err.Error(), "attempt") || len(*language.dirs) != 1 {
			t.Errorf("%s: plain failure: %v after %d downloads", name, err, len(*language.dirs))
		}
	}
}

// Boundary: nothing runs again once the caller's context has ended.
func TestPrefetchLanguages_Boundary_CancelledCallerIsNotRetried(t *testing.T) {
	var cancel context.CancelFunc
	for name, language := range prefetchedLanguages(t, func(context.Context, int) (string, error) {
		cancel()
		return "", errors.New("signal: killed")
	}) {
		var ctx context.Context
		ctx, cancel = context.WithCancel(t.Context())
		_, err := language.prefetch(ctx, language.cfg)
		if err == nil || len(*language.dirs) != 1 {
			t.Errorf("%s: %v after %d downloads, want an error after 1", name, err, len(*language.dirs))
		}
		cancel()
	}
}

// Positive and boundary: a bound that ran out is transient whatever status the killed command reports, and the second run has the whole bound
// again. A killed process exits with status 1 on Windows.
func TestPrefetchLanguages_BoundRanOutWithAPlainStatus(t *testing.T) {
	const note = " after retry (first attempt: its 1m0s bound ran out)"
	for _, name := range []string{languageGo, languageCargo} {
		var windows []time.Duration
		language := prefetchedLanguages(t, func(ctx context.Context, number int) (string, error) {
			deadline, _ := ctx.Deadline()
			windows = append(windows, time.Until(deadline))
			if number == 1 {
				<-ctx.Done()
				return "", errors.New("exit status 1")
			}
			return "", nil
		})[name]
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				msg, err := language.prefetch(t.Context(), language.cfg)
				if err != nil || !strings.Contains(msg, language.passed+note) {
					t.Errorf("%q, %v", msg, err)
				}
			})
			if !slices.Equal(windows, []time.Duration{DefaultPrefetchTimeout, DefaultPrefetchTimeout}) {
				t.Errorf("windows %v", windows)
			}
		})
	}

	// The Node part makes a real worktree, so its bound is held until the install runs.
	var arm func()
	node := prefetchedLanguages(t, func(ctx context.Context, number int) (string, error) {
		if number == 1 {
			arm()
			<-ctx.Done()
			return "", errors.New("exit status 1")
		}
		return "", ctx.Err()
	})[languageNode]
	var bound time.Duration
	arm = holdStageBoundAt(node.cfg, time.Millisecond, &bound)
	if msg, err := node.prefetch(t.Context(), node.cfg); err != nil || msg != node.passed+note || bound != DefaultPrefetchTimeout {
		t.Errorf("node: %q, %v, bound %s", msg, err, bound)
	}
}

// Boundary: go mod verify, the first of the two Go commands, is repeated in the same way.
func TestPrefetchLanguages_Boundary_BoundRanOutInGoModVerify(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var ran []string
		rep, err := prefetchDependencies(t.Context(), "", func(ctx context.Context, _, _ string, args ...string) (string, error) {
			ran = append(ran, args[1])
			if len(ran) == 1 {
				<-ctx.Done()
				return "", errors.New("exit status 1")
			}
			return "", nil
		})
		if err != nil || rep.Message != "passed after retry (first attempt: its 1m0s bound ran out)" || !slices.Equal(ran, []string{"verify", "verify", "download"}) {
			t.Errorf("%+v, %v after %q", rep, err, ran)
		}
	})
}

// Negative: a worktree whose removal fails, here because it is gone already, fails the stage at once, whether a kill or the bound ended the
// install. A passing second run would hide that.
func TestPrefetchLanguages_Negative_LeftWorktreeIsNotRetried(t *testing.T) {
	for _, bound := range []bool{false, true} {
		node := prefetchedLanguages(t, nil)[languageNode]
		arm := holdStageBoundAt(node.cfg, time.Millisecond, nil)
		node.cfg.run = func(ctx context.Context, dir, _ string, _ ...string) (string, error) {
			*node.dirs = append(*node.dirs, dir)
			if out, err := util.RunGit(ctx, node.cfg.repoDir, "worktree", "remove", "--force", dir); err != nil {
				t.Errorf("remove %s: %v: %s", dir, err, out)
			}
			if bound {
				arm()
				<-ctx.Done()
			}
			return "", errors.New("signal: killed")
		}
		_, err := node.prefetch(t.Context(), node.cfg)
		if _, left := errors.AsType[worktreeLeftError](err); !left || len(*node.dirs) != 1 {
			t.Errorf("bound %v: %v after %d downloads in %s", bound, err, len(*node.dirs), filepath.Base(node.cfg.repoDir))
		}
	}
}

// Boundary: the bound that runs out while the worktree is made, before the install starts, is transient too.
func TestPrefetchLanguages_Boundary_BoundRanOutBeforeTheInstall(t *testing.T) {
	node := prefetchedLanguages(t, func(context.Context, int) (string, error) { return "", nil })[languageNode]
	bounds := 0
	node.cfg.boundStage = func(ctx context.Context, bound time.Duration) (context.Context, context.CancelFunc) {
		bounds++
		if bounds == 1 {
			bound = 0
		}
		return withStageBound(ctx, bound)
	}
	msg, err := node.prefetch(t.Context(), node.cfg)
	if err != nil || msg != node.passed+" after retry (first attempt: its 1m0s bound ran out)" || len(*node.dirs) != 1 {
		t.Errorf("%q, %v after %d downloads", msg, err, len(*node.dirs))
	}
}

// Planted: a bound that ends git while it writes the files of the worktree leaves the branch git made first. The second run passes, and
// neither run leaves a branch or a folder.
func TestPrefetchLanguages_Boundary_CutCreationLeavesNothing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a killed git leaves its filter process running on Windows, which holds the folder")
	}
	node := prefetchedLanguages(t, func(context.Context, int) (string, error) { return "", nil })[languageNode]
	repo, started := node.cfg.repoDir, filepath.Join(t.TempDir(), "started")
	git := func(args ...string) string {
		t.Helper()
		out, err := util.RunGit(t.Context(), repo, args...)
		if err != nil {
			t.Fatalf("git %q: %v: %s", args, err, out)
		}
		return out
	}
	writeFile(t, filepath.Join(repo, ".git", "info", "attributes"), "README.md filter=slow\n")
	git("config", "filter.slow.smudge", fmt.Sprintf("if [ -e '%[1]s' ]; then cat; else : > '%[1]s'; sleep 3; fi", started))
	node.cfg.boundStage = func(ctx context.Context, bound time.Duration) (context.Context, context.CancelFunc) {
		if _, err := os.Stat(started); err == nil {
			return withStageBound(ctx, bound)
		}
		cut, cancel := context.WithCancelCause(ctx)
		go func() {
			for range 3000 {
				if _, err := os.Stat(started); err == nil {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			cancel(errStageBoundFired)
		}()
		return cut, func() { cancel(nil) }
	}
	msg, err := node.prefetch(t.Context(), node.cfg)
	if err != nil || !strings.HasSuffix(msg, "(first attempt: its 1m0s bound ran out)") {
		t.Fatalf("%q, %v", msg, err)
	}
	if out := git("for-each-ref", "--format=%(refname)"); strings.TrimSpace(out) != "refs/heads/main" {
		t.Errorf("branches left: %s", out)
	}
	if out := git("worktree", "list", "--porcelain"); strings.Count(out, "worktree ") != 1 {
		t.Errorf("worktrees left: %s", out)
	}
}
