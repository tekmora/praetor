// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mergecheck

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

const stageFixedTestHelperEnv = "PRAETOR_TEST_STAGE_FIXED_HELPER"

const stageFixedBaseGo = "package p\n\nvar a = 1\n\n// sep 1\n// sep 2\n// sep 3\n\nvar b = 1\n"

// stageFixedMergeFixture holds a repository paused at git merge --no-commit with two parent commits.
type stageFixedMergeFixture struct {
	dir   string
	p1SHA string
	p2SHA string
}

// TestMergeCheck_StageFixed_CLIHelper runs Check(--staged --stage-fixed) inside a real Lefthook pre-commit hook.
func TestMergeCheck_StageFixed_CLIHelper(t *testing.T) {
	repoDir := os.Getenv(stageFixedTestHelperEnv)
	if repoDir == "" {
		return
	}
	res, err := Check(t.Context(), Options{RepoDir: repoDir, Staged: true, StageFixed: true})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if len(res.Findings) > 0 {
		for i := 0; i < len(res.Findings) && i < 16; i++ {
			fmt.Fprintln(os.Stderr, FormatFinding(res.Findings[i]))
		}
		os.Exit(1)
	}
	os.Exit(0)
}

// setupStageFixedDropMerge creates a paused merge where P2's spacing edit on relFile collapses if formatted.
func setupStageFixedDropMerge(t *testing.T, relFile string, initialFiles map[string]string) stageFixedMergeFixture {
	t.Helper()
	dir := initTestRepo(t)
	writeFile(t, dir, relFile, stageFixedBaseGo)
	for rel, body := range initialFiles {
		writeFile(t, dir, rel, body)
	}
	testsupport.RunFixtureGit(t, dir, []string{"add", "."}, []string{"commit", "-m", "base"}, []string{"branch", "-M", "main"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "p1"})
	writeFile(t, dir, relFile, strings.Replace(stageFixedBaseGo, "var a = 1", "var a = 2", 1))
	testsupport.RunFixtureGit(t, dir, []string{"add", relFile}, []string{"commit", "-m", "p1"})
	p1SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "p2", "main"})
	writeFile(t, dir, relFile, strings.Replace(stageFixedBaseGo, "var b = 1", "var  b  =  1", 1))
	testsupport.RunFixtureGit(t, dir, []string{"add", relFile}, []string{"commit", "-m", "p2"})
	p2SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "p1"}, []string{"merge", "--no-commit", "p2"})
	return stageFixedMergeFixture{dir: dir, p1SHA: p1SHA, p2SHA: p2SHA}
}

// TestMergeCheck_StageFixed_ExtendedFormatterRestagesFormattedIndex verifies extends and remotes stage_fixed rules restage into the shadow index.
func TestMergeCheck_StageFixed_ExtendedFormatterRestagesFormattedIndex(t *testing.T) {
	extendedCfg := "pre-commit:\n  parallel: false\n  commands:\n    gofmt:\n      glob: \"*.go\"\n      priority: 1\n      run: gofmt -w {staged_files}\n      stage_fixed: true\n"
	fx := setupStageFixedDropMerge(t, "alpha.go", map[string]string{
		"lefthook.yml":                    "extends:\n  - .config/lefthook/formatters.yml\n",
		".config/lefthook/formatters.yml": extendedCfg,
	})
	writeFile(t, fx.dir, "alpha.go", strings.Replace(stageFixedBaseGo, "var a = 1", "var a = 2", 1))

	res, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true, StageFixed: true})
	if err != nil {
		t.Fatalf("extended formatter Check failed: %v", err)
	}
	assertSingleParentFinding(t, res, "alpha.go", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")

	verifyStageFixedRemoteConfigRestages(t, extendedCfg)
	verifyRealLefthookExtendedFormatterDropRefused(t, extendedCfg)
}

// verifyStageFixedRemoteConfigRestages verifies a synced Lefthook remote config under .git/info/lefthook-remotes restages.
func verifyStageFixedRemoteConfigRestages(t *testing.T, remoteBody string) {
	t.Helper()
	fx := setupStageFixedDropMerge(t, "alpha.go", map[string]string{
		"lefthook.yml": "remotes:\n  - git_url: https://example.com/org/shared-hooks.git\n    ref: feat/v1-0\n    configs:\n      - hooks/format.yml\n",
	})
	gitInfoDir, err := resolveGitPath(t.Context(), fx.dir, "info")
	if err != nil {
		t.Fatal(err)
	}
	remoteFile := filepath.Join(gitInfoDir, "lefthook-remotes", "shared-hooks-feat-v1--0", "hooks", "format.yml")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a directory needs owner execute bit
	if err := os.MkdirAll(filepath.Dir(remoteFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(remoteFile, []byte(remoteBody), 0o600); err != nil {
		t.Fatal(err)
	}
	writeFile(t, fx.dir, "alpha.go", strings.Replace(stageFixedBaseGo, "var a = 1", "var a = 2", 1))

	res, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true, StageFixed: true})
	if err != nil {
		t.Fatalf("remote formatter Check failed: %v", err)
	}
	assertSingleParentFinding(t, res, "alpha.go", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")
}

// verifyRealLefthookExtendedFormatterDropRefused reproduces the real Lefthook git commit formatting drop when gofmt lives in an extended file.
func verifyRealLefthookExtendedFormatterDropRefused(t *testing.T, extendedCfg string) {
	t.Helper()
	if os.PathSeparator == '\\' {
		t.Skip("POSIX shell hook wrapper unsupported on Windows (HISS-21)")
	}
	for _, tool := range []string{"lefthook", "gofmt", "git", "sh"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not on PATH: %v", tool, err)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fx := setupStageFixedDropMerge(t, "alpha.go", nil)
	checkCmd := fmt.Sprintf("%s=%s %s -test.run=^TestMergeCheck_StageFixed_CLIHelper$",
		stageFixedTestHelperEnv, util.QuotePOSIXShellArg(fx.dir), util.QuotePOSIXShellArg(exe))
	rootCfg := "extends:\n  - .config/lefthook/formatters.yml\npre-commit:\n  parallel: false\n  commands:\n    merge-check:\n      priority: 2\n      run: " + strconv.Quote(checkCmd) + "\n"
	writeFile(t, fx.dir, "lefthook.yml", rootCfg)
	writeFile(t, fx.dir, ".config/lefthook/formatters.yml", extendedCfg)

	ctx, err := util.WithCommandEnvironment(t.Context(), testsupport.HermeticGitEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	if res, err := util.RunCommandBytes(ctx, fx.dir, "lefthook", util.MaxCommandOutputBytes, "install"); err != nil {
		t.Fatalf("lefthook install: %v (%s%s)", err, string(res.Stdout), string(res.Stderr))
	}
	res, commitErr := util.RunCommandBytes(ctx, fx.dir, "git", util.MaxCommandOutputBytes, "commit", "-m", "merge: extended gofmt drops p2")
	out := string(res.Stdout) + string(res.Stderr)
	if commitErr == nil || !strings.Contains(out, "dropped second-parent changes") {
		t.Fatalf("want pre-commit to refuse drop from extended gofmt restage, got err=%v out=%q", commitErr, out)
	}
}

// TestMergeCheck_StageFixed_LocalOverrideDisablesFormatterJudgesOriginalIndex verifies local overrides disabling a formatter judge the original staged index.
func TestMergeCheck_StageFixed_LocalOverrideDisablesFormatterJudgesOriginalIndex(t *testing.T) {
	inlineCfg := "pre-commit:\n  commands:\n    gofmt:\n      glob: \"*.go\"\n      tags: [fmt]\n      run: gofmt -w {staged_files}\n      stage_fixed: true\n"
	localOverrides := []struct {
		file     string
		body     string
		extended bool
	}{
		{"lefthook-local.yml", "pre-commit:\n  commands:\n    gofmt:\n      stage_fixed: false\n", false},
		{".lefthook-local.yml", "pre-commit:\n  commands:\n    gofmt:\n      skip: true\n", false},
		{".config/lefthook-local.yml", "pre-commit:\n  exclude_tags: [fmt]\n", true},
	}
	for i := 0; i < len(localOverrides); i++ {
		ov := localOverrides[i]
		fx := setupStageFixedCleanStagedWithDirtyDropWorktree(t, inlineCfg, ov.extended)
		writeFile(t, fx.dir, ov.file, ov.body)
		res, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true, StageFixed: true})
		if err != nil || res.MergesCount != 1 || len(res.Findings) != 0 {
			t.Fatalf("%s override must judge clean original index without restaging dirty worktree: res=%+v err=%v", ov.file, res, err)
		}
	}
	verifyLocalOverrideEnablingFormatterRestages(t)
}

// setupStageFixedCleanStagedWithDirtyDropWorktree stages a clean merge in the index while leaving a P2-dropping worktree edit unstaged.
func setupStageFixedCleanStagedWithDirtyDropWorktree(t *testing.T, formatterCfg string, viaExtends bool) stageFixedMergeFixture {
	t.Helper()
	dir := initTestRepo(t)
	writeFile(t, dir, "alpha.go", stageFixedBaseGo)
	if viaExtends {
		writeFile(t, dir, "lefthook.yml", "extends:\n  - .config/lefthook/formatters.yml\n")
		writeFile(t, dir, ".config/lefthook/formatters.yml", formatterCfg)
	} else {
		writeFile(t, dir, "lefthook.yml", formatterCfg)
	}
	testsupport.RunFixtureGit(t, dir, []string{"add", "."}, []string{"commit", "-m", "base"}, []string{"branch", "-M", "main"})

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "p1"})
	writeFile(t, dir, "alpha.go", strings.Replace(stageFixedBaseGo, "var a = 1", "var a = 2", 1))
	testsupport.RunFixtureGit(t, dir, []string{"add", "alpha.go"}, []string{"commit", "-m", "p1"})
	p1SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "-b", "p2", "main"})
	writeFile(t, dir, "alpha.go", strings.Replace(stageFixedBaseGo, "var b = 1", "var b = 2", 1))
	testsupport.RunFixtureGit(t, dir, []string{"add", "alpha.go"}, []string{"commit", "-m", "p2"})
	p2SHA := gitRevParse(t, dir, "HEAD")

	testsupport.RunFixtureGit(t, dir, []string{"checkout", "p1"}, []string{"merge", "--no-commit", "p2"})
	// Index holds clean merge (a=2, b=2); worktree holds unstaged drop of P2 (a=2, b=1).
	writeFile(t, dir, "alpha.go", strings.Replace(stageFixedBaseGo, "var a = 1", "var a = 2", 1))
	return stageFixedMergeFixture{dir: dir, p1SHA: p1SHA, p2SHA: p2SHA}
}

// verifyLocalOverrideEnablingFormatterRestages checks that lefthook-local.yml enabling stage_fixed overlays the formatted index.
func verifyLocalOverrideEnablingFormatterRestages(t *testing.T) {
	t.Helper()
	fx := setupStageFixedDropMerge(t, "alpha.go", map[string]string{
		"lefthook.yml": "pre-commit:\n  commands:\n    gofmt:\n      glob: \"*.go\"\n      run: gofmt -w {staged_files}\n      stage_fixed: false\n",
	})
	writeFile(t, fx.dir, "lefthook-local.yml", "pre-commit:\n  commands:\n    gofmt:\n      stage_fixed: true\n")
	writeFile(t, fx.dir, "alpha.go", strings.Replace(stageFixedBaseGo, "var a = 1", "var a = 2", 1))

	res, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true, StageFixed: true})
	if err != nil {
		t.Fatalf("local-enabled formatter Check failed: %v", err)
	}
	assertSingleParentFinding(t, res, "alpha.go", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")
}

// TestMergeCheck_StageFixed_BraceAndDoublestarGlobsSelectFilesLikeLefthook verifies brace and doublestar globs match Lefthook v2.2.2 filter semantics.
func TestMergeCheck_StageFixed_BraceAndDoublestarGlobsSelectFilesLikeLefthook(t *testing.T) {
	// Default gobwas matcher with brace alternation "*.{go,rs}".
	braceCfg := "pre-commit:\n  commands:\n    fmt:\n      glob: \"*.{go,rs}\"\n      run: gofmt -w {staged_files}\n      stage_fixed: true\n"
	fx := setupStageFixedDropMerge(t, "alpha.go", map[string]string{"lefthook.yml": braceCfg})
	writeFile(t, fx.dir, "alpha.go", strings.Replace(stageFixedBaseGo, "var a = 1", "var a = 2", 1))
	res, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true, StageFixed: true})
	if err != nil {
		t.Fatalf("brace glob Check failed: %v", err)
	}
	assertSingleParentFinding(t, res, "alpha.go", fx.p1SHA, fx.p2SHA, 2, "dropped second-parent changes")

	// doublestar matcher with "**/*.{go,rs}" matches both root and nested files.
	dsCfg := "glob_matcher: doublestar\npre-commit:\n  commands:\n    fmt:\n      glob: \"**/*.{go,rs}\"\n      run: gofmt -w {staged_files}\n      stage_fixed: true\n"
	for _, rel := range []string{"alpha.go", "pkg/sub/lib.rs"} {
		dsFx := setupStageFixedDropMerge(t, rel, map[string]string{"lefthook.yml": dsCfg})
		writeFile(t, dsFx.dir, rel, strings.Replace(stageFixedBaseGo, "var a = 1", "var a = 2", 1))
		dsRes, dsErr := Check(t.Context(), Options{RepoDir: dsFx.dir, Staged: true, StageFixed: true})
		if dsErr != nil {
			t.Fatalf("doublestar brace glob Check(%s) failed: %v", rel, dsErr)
		}
		assertSingleParentFinding(t, dsRes, rel, dsFx.p1SHA, dsFx.p2SHA, 2, "dropped second-parent changes")
	}

	verifyMalformedGlobsFailClosed(t)
}

// verifyMalformedGlobsFailClosed checks malformed glob patterns and unknown glob_matcher values return errors rather than skipping restaging.
func verifyMalformedGlobsFailClosed(t *testing.T) {
	t.Helper()
	badConfigs := []string{
		"pre-commit:\n  commands:\n    fmt:\n      glob: \"*.{go,rs\"\n      run: true\n      stage_fixed: true\n",
		"pre-commit:\n  commands:\n    fmt:\n      glob: \"*.[go\"\n      run: true\n      stage_fixed: true\n",
		"glob_matcher: regex\npre-commit:\n  commands:\n    fmt:\n      glob: \"*.go\"\n      run: true\n      stage_fixed: true\n",
	}
	for i := 0; i < len(badConfigs); i++ {
		fx := setupStageFixedDropMerge(t, "alpha.go", nil)
		writeFile(t, fx.dir, "lefthook.yml", badConfigs[i])
		if _, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true, StageFixed: true}); err == nil {
			t.Fatalf("bad glob config #%d must fail closed, got nil error", i)
		}
	}
}

// TestMergeCheck_StageFixed_UnresolvableExtendsReturnsErrorNamingFile verifies missing, unsupported, escaping, or cyclic extends targets fail closed naming the file.
func TestMergeCheck_StageFixed_UnresolvableExtendsReturnsErrorNamingFile(t *testing.T) {
	cases := []struct {
		name      string
		files     map[string]string
		wantError string
	}{
		{
			name:      "missing extends target",
			files:     map[string]string{"lefthook.yml": "extends:\n  - .config/lefthook/missing-hooks.yml\n"},
			wantError: ".config/lefthook/missing-hooks.yml",
		},
		{
			name: "unsupported extends extension",
			files: map[string]string{
				"lefthook.yml":               "extends:\n  - .config/lefthook/hooks.txt\n",
				".config/lefthook/hooks.txt": "pre-commit: {}\n",
			},
			wantError: ".config/lefthook/hooks.txt",
		},
		{
			name:      "escaping extends target",
			files:     map[string]string{"lefthook.yml": "extends:\n  - ../outside-hooks.yml\n"},
			wantError: "../outside-hooks.yml",
		},
		{
			name: "cyclic extends target",
			files: map[string]string{
				"lefthook.yml": "extends:\n  - a.yml\n",
				"a.yml":        "extends:\n  - b.yml\n",
				"b.yml":        "extends:\n  - a.yml\n",
			},
			wantError: "a.yml",
		},
		{
			name: "missing remote config",
			files: map[string]string{
				"lefthook.yml": "remotes:\n  - git_url: https://example.com/org/shared.git\n    configs:\n      - missing-remote.yml\n",
			},
			wantError: "missing-remote.yml",
		},
	}
	for i := 0; i < len(cases); i++ {
		tc := cases[i]
		fx := setupStageFixedDropMerge(t, "alpha.go", nil)
		for rel, body := range tc.files {
			writeFile(t, fx.dir, rel, body)
		}
		_, err := Check(t.Context(), Options{RepoDir: fx.dir, Staged: true, StageFixed: true})
		if err == nil || !strings.Contains(err.Error(), tc.wantError) {
			t.Fatalf("%s: want error naming %q, got %v", tc.name, tc.wantError, err)
		}
	}
}
