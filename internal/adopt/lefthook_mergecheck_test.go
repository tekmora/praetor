// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/hisscatalog"
	"github.com/cordanaLLM/praetor/internal/mergecheck"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

const adoptMergeCheckHelperEnv = "PRAETOR_TEST_ADOPT_MERGECHECK_ENGINE"

// TestAdoptMergeCheckEngineHelper acts as a real pinned standardsctl engine in subprocess commit tests.
func TestAdoptMergeCheckEngineHelper(t *testing.T) {
	mode := os.Getenv(adoptMergeCheckHelperEnv)
	if mode == "" {
		return
	}
	args := helperCLIArgs(os.Args)
	if mode == "old" {
		runOldEngineHelper(args)
		return
	}
	runCurrentEngineHelper(args)
}

// helperCLIArgs returns arguments passed after the test binary's "--" separator.
func helperCLIArgs(argv []string) []string {
	for i := 0; i < len(argv) && i < 64; i++ {
		if argv[i] == "--" {
			return argv[i+1:]
		}
	}
	return nil
}

// runOldEngineHelper simulates a pinned Praetor engine predating merge-check --staged.
func runOldEngineHelper(args []string) {
	if len(args) == 0 || args[0] != "merge-check" {
		os.Exit(0)
	}
	fs := flag.NewFlagSet("merge-check", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	_ = fs.String("dir", ".", "Repository root directory")
	_ = fs.String("range", "", "Commit range")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}
	os.Exit(0)
}

// parseHelperMergeCheckOpts parses merge-check flags for the current-engine test helper.
func parseHelperMergeCheckOpts(args []string) mergecheck.Options {
	fs := flag.NewFlagSet("merge-check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dir := fs.String("dir", ".", "Repository root directory")
	commitRange := fs.String("range", "", "Commit range")
	staged := fs.Bool("staged", false, "Staged merge index")
	stageFixed := fs.Bool("stage-fixed", false, "Overlay stage_fixed outputs")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(os.Stderr, "Usage of merge-check:\n  -dir string\n  -range string\n  -staged\n  -stage-fixed\n")
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	return mergecheck.Options{RepoDir: *dir, Range: *commitRange, Staged: *staged, StageFixed: *stageFixed}
}

// runCurrentEngineHelper runs real mergecheck.Check for merge-check and exits 0 for other pre-commit jobs.
func runCurrentEngineHelper(args []string) {
	if len(args) == 0 || args[0] != "merge-check" {
		os.Exit(0)
	}
	opts := parseHelperMergeCheckOpts(args[1:])
	res, err := mergecheck.Check(context.Background(), opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if len(res.Findings) > 0 {
		for i := 0; i < len(res.Findings) && i < mergecheck.DefaultMaxMerges; i++ {
			fmt.Println(mergecheck.FormatFinding(res.Findings[i]))
		}
		os.Exit(1)
	}
	if res.MergesCount > len(res.Notices) {
		fmt.Printf("[PASS] merge-check: %d merge commit(s) verified in %s: clean\n", res.MergesCount-len(res.Notices), res.Range)
	}
	os.Exit(0)
}

// lefthookOrderedCommand holds one command entry from a decoded pre-commit commands map.
type lefthookOrderedCommand struct {
	name       string
	priority   int
	stageFixed bool
	run        string
}

// yamlBool extracts a bool value from an untyped map or returns false.
func yamlBool(m map[string]any, key string) bool {
	val, ok := m[key].(bool)
	return ok && val
}

// yamlInt extracts an int value from an untyped map or returns 0.
func yamlInt(m map[string]any, key string) int {
	val, ok := m[key].(int)
	if !ok {
		return 0
	}
	return val
}

// lefthookPreCommitOrderFault checks that pre-commit runs sequentially and orders merge-check after every stage_fixed job.
func lefthookPreCommitOrderFault(rendering string) string {
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(rendering), &parsed); err != nil {
		return "decode yaml: " + err.Error()
	}
	section, ok := parsed["pre-commit"].(map[string]any)
	if !ok {
		return "missing pre-commit section"
	}
	if yamlBool(section, "parallel") {
		return "pre-commit sets parallel: true, so stage_fixed jobs race with merge-check"
	}
	cmdsMap, ok := section["commands"].(map[string]any)
	if !ok {
		return "missing pre-commit commands map"
	}
	return checkStageFixedBeforeMergeCheck(sortLefthookCommands(cmdsMap))
}

// sortLefthookCommands orders commands using Lefthook v2 CommandsToJobs priority and name rules.
func sortLefthookCommands(cmdsMap map[string]any) []lefthookOrderedCommand {
	list := make([]lefthookOrderedCommand, 0, len(cmdsMap))
	for name, raw := range cmdsMap {
		entry, ok := raw.(map[string]any)
		if !ok {
			entry = map[string]any{}
		}
		list = append(list, lefthookOrderedCommand{
			name:       name,
			priority:   yamlInt(entry, "priority"),
			stageFixed: yamlBool(entry, "stage_fixed"),
			run:        yamlString(entry["run"]),
		})
	}
	slices.SortFunc(list, compareLefthookCommands)
	return list
}

// compareLefthookCommands mirrors github.com/evilmartians/lefthook/v2/internal/config.CommandsToJobs.
func compareLefthookCommands(a, b lefthookOrderedCommand) int {
	if a.priority != 0 || b.priority != 0 {
		if a.priority == 0 {
			return 1
		}
		if b.priority == 0 {
			return -1
		}
		if c := cmp.Compare(a.priority, b.priority); c != 0 {
			return c
		}
	}
	return strings.Compare(a.name, b.name)
}

// checkStageFixedBeforeMergeCheck verifies merge-check exists with --stage-fixed and follows all stage_fixed jobs.
func checkStageFixedBeforeMergeCheck(ordered []lefthookOrderedCommand) string {
	mergeIdx := -1
	lastStageFixed := -1
	for i := 0; i < len(ordered) && i < maxLefthookJobs; i++ {
		if ordered[i].stageFixed {
			lastStageFixed = i
		}
		if ordered[i].name == "merge-check" {
			mergeIdx = i
		}
	}
	if mergeIdx < 0 {
		return "missing merge-check command"
	}
	if lastStageFixed >= mergeIdx {
		return fmt.Sprintf("stage_fixed job at index %d does not precede merge-check at index %d", lastStageFixed, mergeIdx)
	}
	if !strings.Contains(ordered[mergeIdx].run, "--staged") || !strings.Contains(ordered[mergeIdx].run, "--stage-fixed") {
		return fmt.Sprintf("merge-check run %q lacks --staged --stage-fixed", ordered[mergeIdx].run)
	}
	return ""
}

// A1: rendered lefthook config runs merge-check sequentially after formatting jobs that restage,
// and the order checker rejects parallel or mis-prioritized planted mutations (Rule 13).
func TestLefthookPreCommit_MergeCheckOrderedAfterRestagingJobs(t *testing.T) {
	for _, languages := range lefthookLanguageSets {
		for _, reuse := range []bool{false, true} {
			for _, checkpoint := range []bool{false, true} {
				rendered := buildLefthookYAMLFor(lefthookShape{languages: languages, reuse: reuse}, checkpoint)
				if fault := lefthookPreCommitOrderFault(rendered); fault != "" {
					t.Fatalf("languages=%v reuse=%v checkpoint=%v: %s", languages, reuse, checkpoint, fault)
				}
			}
		}
	}
	verifyPlantedPreCommitOrderMutations(t)
}

// verifyPlantedPreCommitOrderMutations proves lefthookPreCommitOrderFault rejects parallel and inverted-priority configs.
func verifyPlantedPreCommitOrderMutations(t *testing.T) {
	t.Helper()
	mutants := map[string]string{
		"parallel-true":                  "pre-commit:\n  parallel: true\n  commands:\n    gofmt:\n      priority: 1\n      run: gofmt -w {staged_files}\n      stage_fixed: true\n    merge-check:\n      priority: 2\n      run: sh .config/lefthook/engine.sh merge-check --staged --stage-fixed\n",
		"unprioritized-gofmt-sorts-last": "pre-commit:\n  parallel: false\n  commands:\n    gofmt:\n      run: gofmt -w {staged_files}\n      stage_fixed: true\n    merge-check:\n      priority: 2\n      run: sh .config/lefthook/engine.sh merge-check --staged --stage-fixed\n",
		"inverted-priority":              "pre-commit:\n  parallel: false\n  commands:\n    gofmt:\n      priority: 3\n      run: gofmt -w {staged_files}\n      stage_fixed: true\n    merge-check:\n      priority: 2\n      run: sh .config/lefthook/engine.sh merge-check --staged --stage-fixed\n",
		"missing-stage-fixed-flag":       "pre-commit:\n  parallel: false\n  commands:\n    gofmt:\n      priority: 1\n      run: gofmt -w {staged_files}\n      stage_fixed: true\n    merge-check:\n      priority: 2\n      run: sh .config/lefthook/engine.sh merge-check --staged\n",
	}
	for name, mutant := range mutants {
		if fault := lefthookPreCommitOrderFault(mutant); fault == "" {
			t.Fatalf("planted mutant %s unexpectedly passed order check", name)
		}
	}
}

// adoptedHookRepo bundles a temporary Git repository wired with rendered lefthook.yml, engine.sh, and a pinned helper engine.
type adoptedHookRepo struct {
	dir   string
	cache string
}

// setupAdoptedHookRepo initializes a Git repository with the rendered Go lefthook.yml, engine.sh, and pinned helper engine.
func setupAdoptedHookRepo(t *testing.T, engineMode string) adoptedHookRepo {
	t.Helper()
	if os.PathSeparator == '\\' {
		t.Skip("POSIX shell hook stub wrapper unsupported on Windows (HISS-21)")
	}
	for _, tool := range []string{"lefthook", "gofmt", "git", "sh"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not on PATH: %v", tool, err)
		}
	}
	dir := t.TempDir()
	cache := filepath.Join(t.TempDir(), "cache")
	testsupport.InitGitRepoWithOrigin(t, dir, "")
	testsupport.RunFixtureGit(t, dir,
		[]string{"config", "user.name", "Test"},
		[]string{"config", "user.email", "test@example.com"},
		[]string{"config", "init.defaultBranch", "main"},
		[]string{"config", "commit.gpgsign", "false"},
	)
	mustWrite(t, filepath.Join(dir, lefthookFile), buildLefthookYAMLFor(lefthookShape{languages: hisscatalog.LanguageGo}, false))
	mustWrite(t, filepath.Join(dir, filepath.FromSlash(engineLauncherFile)), engineLauncherScript)
	mustWrite(t, filepath.Join(dir, ".github", "workflows", "standards-gate.yml"), "env:\n  PRAETOR_REF: "+enginePin+"\n")
	installPinnedTestBinary(t, cache, enginePin, engineMode)
	testsupport.RunFixtureGit(t, dir, []string{"add", "."}, []string{"commit", "-m", "chore: adopt"})
	testsupport.RunFixtureGit(t, dir, []string{"branch", "-M", "main"})
	return adoptedHookRepo{dir: dir, cache: cache}
}

// activate installs Lefthook git hooks in r right before exercising a real git commit.
func (r adoptedHookRepo) activate(t *testing.T) {
	t.Helper()
	if out, err := runRepoGitEnv(t, r.dir, r.cache, "lefthook", "install"); err != nil {
		t.Fatalf("lefthook install: %v (%s)", err, out)
	}
}

// installPinnedTestBinary writes a standardsctl wrapper in cache invoking TestAdoptMergeCheckEngineHelper.
func installPinnedTestBinary(t *testing.T, cache, pin, mode string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pinDir := filepath.Join(cache, "praetor", "engine", pin)
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- directory needs owner execute bit
	if err := os.MkdirAll(pinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf("export %s=%s\nexec %s -test.run=^TestAdoptMergeCheckEngineHelper$ -- \"$@\"\n",
		adoptMergeCheckHelperEnv, strconv.Quote(mode), util.QuotePOSIXShellArg(exe))
	writeStub(t, pinDir, "standardsctl", body)
}

// runRepoGitEnv executes name with args in dir under HermeticGitEnv plus XDG_CACHE_HOME=cache.
func runRepoGitEnv(t *testing.T, dir, cache, name string, args ...string) (string, error) {
	t.Helper()
	env := append(testsupport.HermeticGitEnv(t), "XDG_CACHE_HOME="+cache)
	ctx, err := util.WithCommandEnvironment(t.Context(), env)
	if err != nil {
		t.Fatal(err)
	}
	res, runErr := util.RunCommandBytes(ctx, dir, name, util.MaxCommandOutputBytes, args...)
	return string(res.Stdout) + string(res.Stderr), runErr
}

// A1 end-to-end: real git commit running Lefthook pre-commit (gofmt stage_fixed + merge-check)
// refuses a merge where gofmt restaging drops P2's formatting edit, and accepts a merge where
// gofmt restaging normalizes unformatted conflict resolution to match P2.
func TestLefthookPreCommit_RealGofmtRestage_MergeCheckJudgesFinalIndex(t *testing.T) {
	repo := setupAdoptedHookRepo(t, "current")
	baseGo := "package p\n\nvar a = 1\n\n// sep 1\n// sep 2\n// sep 3\n\nvar b = 1\n"
	mustWrite(t, filepath.Join(repo.dir, "alpha.go"), baseGo)
	testsupport.RunFixtureGit(t, repo.dir, []string{"add", "alpha.go"}, []string{"commit", "-m", "chore: base go"})

	// Case 1: P2 makes an unformatted spacing change on var b; gofmt collapses it back to base, dropping P2.
	testsupport.RunFixtureGit(t, repo.dir, []string{"checkout", "-b", "p1-drop"})
	mustWrite(t, filepath.Join(repo.dir, "alpha.go"), strings.Replace(baseGo, "var a = 1", "var a = 2", 1))
	testsupport.RunFixtureGit(t, repo.dir, []string{"add", "alpha.go"}, []string{"commit", "-m", "feat: p1"})

	testsupport.RunFixtureGit(t, repo.dir, []string{"checkout", "-b", "p2-drop", "main"})
	mustWrite(t, filepath.Join(repo.dir, "alpha.go"), strings.Replace(baseGo, "var b = 1", "var  b  =  1", 1))
	testsupport.RunFixtureGit(t, repo.dir, []string{"add", "alpha.go"}, []string{"commit", "-m", "feat: p2 unformatted"})

	testsupport.RunFixtureGit(t, repo.dir, []string{"checkout", "p1-drop"}, []string{"merge", "--no-commit", "p2-drop"})
	repo.activate(t)
	out, err := runRepoGitEnv(t, repo.dir, repo.cache, "git", "commit", "-m", "merge: gofmt drops p2")
	if err == nil || !strings.Contains(out, "dropped second-parent changes") {
		t.Fatalf("want pre-commit to refuse drop introduced by gofmt restage, got err=%v out=%q", err, out)
	}
	testsupport.RunFixtureGit(t, repo.dir, []string{"merge", "--abort"})

	verifyGofmtRestageCleanResolutionPasses(t, baseGo)
}

// verifyGofmtRestageCleanResolutionPasses proves gofmt restaging an unformatted clean resolution passes pre-commit and range check.
func verifyGofmtRestageCleanResolutionPasses(t *testing.T, baseGo string) {
	t.Helper()
	repo := setupAdoptedHookRepo(t, "current")
	mustWrite(t, filepath.Join(repo.dir, "alpha.go"), baseGo)
	testsupport.RunFixtureGit(t, repo.dir, []string{"add", "alpha.go"}, []string{"commit", "-m", "chore: base go"})
	testsupport.RunFixtureGit(t, repo.dir, []string{"checkout", "-b", "p1-clean", "main"})
	mustWrite(t, filepath.Join(repo.dir, "alpha.go"), strings.Replace(baseGo, "var a = 1", "var a = 2", 1))
	testsupport.RunFixtureGit(t, repo.dir, []string{"add", "alpha.go"}, []string{"commit", "-m", "feat: p1"})

	testsupport.RunFixtureGit(t, repo.dir, []string{"checkout", "-b", "p2-clean", "main"})
	p2Go := strings.Replace(strings.Replace(baseGo, "var a = 1", "var a = 3", 1), "var b = 1", "var b = 2", 1)
	mustWrite(t, filepath.Join(repo.dir, "alpha.go"), p2Go)
	testsupport.RunFixtureGit(t, repo.dir, []string{"add", "alpha.go"}, []string{"commit", "-m", "feat: p2"})

	testsupport.RunFixtureGit(t, repo.dir, []string{"checkout", "p1-clean"})
	if _, mergeErr := runRepoGitEnv(t, repo.dir, repo.cache, "git", "merge", "--no-commit", "p2-clean"); mergeErr == nil {
		t.Fatal("expected two-sided merge conflict on var a")
	}

	// Stage unformatted "var  b  =  2"; gofmt restages it to "var b = 2", matching P2.
	unformattedClean := strings.Replace(strings.Replace(baseGo, "var a = 1", "var a = 2 + 3", 1), "var b = 1", "var  b  =  2", 1)
	mustWrite(t, filepath.Join(repo.dir, "alpha.go"), unformattedClean)
	testsupport.RunFixtureGit(t, repo.dir, []string{"add", "alpha.go"})

	repo.activate(t)
	out, err := runRepoGitEnv(t, repo.dir, repo.cache, "git", "commit", "-m", "merge: gofmt normalizes clean resolution")
	if err != nil {
		t.Fatalf("want clean merge after gofmt restage to pass git commit, got err=%v out=%q", err, out)
	}
	res, rangeErr := mergecheck.Check(t.Context(), mergecheck.Options{RepoDir: repo.dir, Range: "main..HEAD"})
	if rangeErr != nil || res.MergesCount != 1 || len(res.Findings) != 0 {
		t.Fatalf("committed merge must pass range check: res=%+v err=%v", res, rangeErr)
	}
}

// A2 end-to-end: with an old pinned engine predating --staged, ordinary commits (no MERGE_HEAD)
// pass rendered pre-commit, while merge continuations (MERGE_HEAD present) are refused with the pin update message.
func TestLefthookPreCommit_OldPinnedEngine_OrdinaryCommitPassesMergeRefused(t *testing.T) {
	repo := setupAdoptedHookRepo(t, "old")
	testsupport.RunFixtureGit(t, repo.dir, []string{"checkout", "-b", "side", "main"})
	mustWrite(t, filepath.Join(repo.dir, "side.txt"), "side work\n")
	testsupport.RunFixtureGit(t, repo.dir, []string{"add", "side.txt"}, []string{"commit", "-m", "feat: side"})
	testsupport.RunFixtureGit(t, repo.dir, []string{"checkout", "main"})
	repo.activate(t)

	// Ordinary commit (no MERGE_HEAD) with old pinned engine must succeed.
	mustWrite(t, filepath.Join(repo.dir, "note.txt"), "ordinary change\n")
	testsupport.RunFixtureGit(t, repo.dir, []string{"add", "note.txt"})
	out, err := runRepoGitEnv(t, repo.dir, repo.cache, "git", "commit", "-m", "feat: ordinary commit on old engine")
	if err != nil {
		t.Fatalf("ordinary commit with old pinned engine must pass rendered pre-commit: err=%v out=%q", err, out)
	}

	// Merge continuation (MERGE_HEAD exists) with old pinned engine must fail visibly naming the pin update.
	testsupport.RunFixtureGit(t, repo.dir, []string{"merge", "--no-commit", "side"})
	mergeOut, mergeErr := runRepoGitEnv(t, repo.dir, repo.cache, "git", "commit", "-m", "merge: conclude on old engine")
	if mergeErr == nil {
		t.Fatalf("merge continuation with old pinned engine must be refused, got nil error (out=%q)", mergeOut)
	}
	for _, want := range []string{"PRAETOR_REF=" + enginePin, "standards-gate.yml", "merge-check --staged", "update"} {
		if !strings.Contains(mergeOut, want) {
			t.Fatalf("old engine merge refusal %q lacks %q", mergeOut, want)
		}
	}
}
