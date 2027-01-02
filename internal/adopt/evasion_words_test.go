package adopt

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// wordsBeside is where the interceptor at script looks for its part.
func wordsBeside(script string) string {
	return filepath.Join(filepath.Dir(script), filepath.Base(evasionWordsFile))
}

// writeInterceptor writes text as an interceptor, with the part it loads beside it.
func writeInterceptor(t *testing.T, script, text string) {
	t.Helper()
	mustWrite(t, script, text)
	mustWrite(t, wordsBeside(script), evasionShellWords)
}

// writeInterceptorMutant writes an interceptor whose script or part, whichever holds before, has
// after in its place.
func writeInterceptorMutant(t *testing.T, before, after string) string {
	t.Helper()
	script := filepath.Join(t.TempDir(), "mutant_block_evasion.py")
	text := buildBlockEvasionPY()
	writeInterceptor(t, script, strings.Replace(text, before, after, 1))
	if !strings.Contains(text, before) {
		mutant := strings.Replace(evasionShellWords, before, after, 1)
		if mutant == evasionShellWords {
			t.Fatal("mutation changed neither the script nor its part")
		}
		mustWrite(t, wordsBeside(script), mutant)
	}
	return script
}

// damagedWords are the states of the part in which nothing may pass. damage leaves words in it.
func damagedWords() map[string]func(t *testing.T, words string) {
	text := func(content string) func(*testing.T, string) {
		return func(t *testing.T, words string) { mustWrite(t, words, content) }
	}
	return map[string]func(*testing.T, string){
		"missing": func(t *testing.T, words string) {
			if err := os.Remove(words); err != nil {
				t.Fatal(err)
			}
		},
		"a folder": func(t *testing.T, words string) {
			if err := os.Remove(words); err != nil {
				t.Fatal(err)
			}
			// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a folder needs the owner search bit; 0o700 is least privilege
			if err := os.Mkdir(words, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"empty":            text(""),
		"cut at its end":   text(strings.TrimSuffix(evasionShellWords, evasionWordsNumber(evasionShellWords)+"\n")),
		"another number":   text(strings.Replace(evasionShellWords, evasionWordsNumber(evasionShellWords), `REVISION = "0"`, 1)),
		"cut in a word":    text(evasionShellWords[:len(evasionShellWords)/2]),
		"without one name": text(strings.Replace(evasionShellWords, "def hands_on(", "def hands_off(", 1)),
		"no text":          text("\xff\xfe\x00"),
		"raises":           text("raise KeyError(1)\n"),
		"ends the program": text("import sys\n\nsys.exit(0)\n"),
	}
}

// evasionWordsNumber is the last line of a part, which holds its number.
func evasionWordsNumber(part string) string {
	lines := strings.Split(strings.TrimSpace(part), "\n")
	return lines[len(lines)-1]
}

// priorEvasionWordsFixtures holds every earlier text of the part.
const priorEvasionWordsFixtures = "testdata/evasion-words"

// samePartValues prints each name of the first part that the second lacks or gives another value.
const samePartValues = `import importlib.util, inspect, sys

def names(path):
    spec = importlib.util.spec_from_file_location("part", path)
    part = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(part)
    return {k: inspect.getsource(v) if inspect.isfunction(v) else v for k, v in vars(part).items()
            if not k.startswith("__") and not inspect.ismodule(v)}

older, newer = names(sys.argv[1]), names(sys.argv[2])
print(" ".join(k for k in older if k not in newer or newer[k] != older[k]))
`

// A script takes the part of its own number, whatever release wrote it. So two parts of one number say the same: no name of the older one is
// gone or has another value. Every text a release wrote stands in the fixtures, apart from the current one. One of another number is only recorded.
func TestInterceptorPartNumber(t *testing.T) {
	python, number := testsupport.PythonInterpreter(t), evasionWordsNumber(evasionShellWords)
	if !strings.Contains(evasionWordsLoader, "WORDS_LOADED = REVISION == "+strings.TrimPrefix(number, "REVISION = ")) {
		t.Errorf("evasionWordsLoader asks for another number than %q", number)
	}
	older, err := filepath.Glob(filepath.Join(priorEvasionWordsFixtures, "*.shell_words.py.txt"))
	if err != nil || len(older) != len(priorEvasionWordsDigests)-1 {
		t.Fatalf("%d fixtures for %d recorded texts, %v", len(older), len(priorEvasionWordsDigests), err)
	}
	current := filepath.Join(t.TempDir(), "shell_words.py")
	mustWrite(t, current, evasionShellWords)
	for _, path := range older {
		text := mustRead(t, path)
		if !isPriorRendering([]byte(text), priorEvasionWordsDigests) {
			t.Errorf("%s: not recorded", path)
		}
		if evasionWordsNumber(text) != number {
			continue
		}
		older := filepath.Join(t.TempDir(), "shell_words.py")
		mustWrite(t, older, text)
		out, err := util.RunCommand(t.Context(), ".", python, "-I", "-B", "-c", samePartValues, older, current)
		if err != nil || strings.TrimSpace(out) != "" {
			t.Errorf("%s: a new number is due, other values for %s, %v", path, strings.TrimSpace(out), err)
		}
	}
}

// Planted: a part of another release locked the shell tool: the script beside it refused every command. An earlier script works beside the
// current part, which answers it with a hint. The current script needs names that an earlier part lacks, so it refuses, and adoption never
// leaves the two together (TestAdoptLeavesNoScriptBesideAnEarlierPart).
func TestInterceptorBesideThePartOfAnotherRelease(t *testing.T) {
	python, _ := emittedInterceptor(t)
	earlier := func(folder, name string) string { return mustRead(t, filepath.Join(folder, name)) }
	part := earlier(priorEvasionWordsFixtures, "split-words.shell_words.py.txt")
	for name, tc := range map[string]struct {
		script, words string
		harmless      int
	}{
		"first script":                    {earlier(priorEvasionFixtures, "before-ruff-collections.block_evasion.py.txt"), evasionShellWords, 0},
		"script of the release before":    {earlier(priorEvasionFixtures, "before-last-argument.block_evasion.py.txt"), evasionShellWords, 0},
		"both of the release before":      {earlier(priorEvasionFixtures, "before-last-argument.block_evasion.py.txt"), part, 0},
		"current script, an earlier part": {buildBlockEvasionPY(), part, 2},
	} {
		dir := t.TempDir()
		hook := filepath.Join(dir, filepath.Base(evasionHookFile))
		mustWrite(t, hook, tc.script)
		mustWrite(t, filepath.Join(dir, filepath.Base(evasionWordsFile)), tc.words)
		for command, want := range map[string]int{"git status": tc.harmless, "git commit --no-" + "verify": 2} {
			if code, stderr := runInterceptorOutput(t, python, hook, []byte(`{"tool_input":{"command":"`+command+`"}}`), nil); (code != 0) != (want != 0) {
				t.Errorf("%s, %s: exit %d, want %d, %s", name, command, code, want, stderr)
			}
		}
	}
}

// adoptBesidePart runs the interceptor step over a repository that holds script and words, each left out when it is empty, the second behind a
// link when linked. It returns the path of the script and the warnings.
func adoptBesidePart(t *testing.T, script, words string, linked, vendored bool) (hook, said string) {
	t.Helper()
	repo := t.TempDir()
	hook, part := filepath.Join(repo, filepath.FromSlash(evasionHookFile)), filepath.Join(repo, filepath.FromSlash(evasionWordsFile))
	for path, text := range map[string]string{hook: script, part: words} {
		if text != "" {
			mustWrite(t, path, text)
		}
	}
	if linked {
		if err := errors.Join(os.Rename(part, part+".own"), os.Symlink(filepath.Base(part)+".own", part)); err != nil {
			t.Fatal(err)
		}
	}
	s := &adoptSession{repoPath: repo, report: &AdoptReport{DebtBreakdown: map[string]int{}}}
	if err := reconcileEvasionHook(t.Context(), s, vendored); err != nil {
		t.Fatal(err)
	}
	return hook, strings.Join(s.report.Warnings, "\n")
}

// Planted: adoption refreshed the script beside a part it kept, an edited, a linked or an unreadable one, and the script then refused every
// command. It stays as it is there, a new one is not written, and the report says what to do. Each pair that is left judges a command.
// Beside the canonical policy, which keeps its files, the missing script was written beside the part of the release before.
func TestAdoptLeavesNoScriptBesideAnEarlierPart(t *testing.T) {
	python, _ := emittedInterceptor(t)
	script := mustRead(t, filepath.Join(priorEvasionFixtures, "before-last-argument.block_evasion.py.txt"))
	part := mustRead(t, filepath.Join(priorEvasionWordsFixtures, "split-words.shell_words.py.txt"))
	edited := strings.Replace(part, "\nPART = ", "\n# own line\nPART = ", 1)
	for name, tc := range map[string]struct {
		script, words                  string
		linked, vendored, warns, stays bool
	}{
		"both earlier":                 {script: script, words: part},
		"an edited part":               {script: script, words: edited, warns: true, stays: true},
		"a linked part":                {script: script, words: part, linked: true, warns: true, stays: true},
		"an edited part and no script": {words: edited, warns: true},
		"no part":                      {script: script},
		"an edited current part":       {script: script, words: "# own line\n" + evasionShellWords},
		"a line behind a current part": {script: script, words: evasionShellWords + "# own line\n"},
		"a linked current part":        {script: script, words: evasionShellWords, linked: true},
		"vendored, both earlier":       {script: script, words: part, vendored: true, stays: true},
		"vendored, no script":          {words: part, vendored: true, warns: true},
		"vendored, edited, no script":  {words: edited, vendored: true, warns: true},
	} {
		if tc.linked && runtime.GOOS == "windows" {
			continue // a link needs a right of its own there
		}
		hook, said := adoptBesidePart(t, tc.script, tc.words, tc.linked, tc.vendored)
		if strings.Contains(said, "delete "+evasionWordsFile) != tc.warns {
			t.Errorf("%s: warnings %q", name, said)
		}
		if tc.script == "" {
			if fileExists(hook) {
				t.Errorf("%s: a script was written beside it", name)
			}
			continue
		}
		code, stderr := runInterceptorOutput(t, python, hook, []byte(`{"tool_input":{"command":"git status"}}`), nil)
		if got := mustRead(t, hook) == buildBlockEvasionPY(); got == tc.stays || code != 0 {
			t.Errorf("%s: script refreshed %t, a harmless command ends with %d, %s", name, got, code, stderr)
		}
	}
}

// Negative: a file of the part's name elsewhere on the import path stands in for no missing part. Boundary: loading the part leaves
// no byte code beside it, which a repository would find untracked.
func TestInterceptorTakesThePartBesideItAlone(t *testing.T) {
	python := testsupport.PythonInterpreter(t)
	elsewhere := t.TempDir()
	mustWrite(t, filepath.Join(elsewhere, filepath.Base(evasionWordsFile)), evasionShellWords)
	script := filepath.Join(t.TempDir(), "block_evasion.py")
	writeInterceptor(t, script, buildBlockEvasionPY())
	run := func() (int, string) {
		ctx, cancel := context.WithTimeout(t.Context(), interceptorWallClock)
		defer cancel()
		environment := []string{"PATH=" + os.Getenv("PATH"), "SYSTEMROOT=" + os.Getenv("SYSTEMROOT"), "PYTHONPATH=" + elsewhere}
		ctx, err := util.WithCommandEnvironment(ctx, environment)
		if err != nil {
			t.Fatal(err)
		}
		// Without -B, as a harness that knows nothing of Python runs it.
		result, err := util.RunCommandBytes(ctx, "", python, util.MaxCommandOutputBytes, script, "git status")
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode(), string(result.Stderr)
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0, string(result.Stderr)
	}
	if code, said := run(); code != 0 {
		t.Fatalf("with its part: exit %d, %s", code, said)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(script), "__pycache__")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("loading the part left byte code beside it: %v", err)
	}
	if err := os.Remove(wordsBeside(script)); err != nil {
		t.Fatal(err)
	}
	if code, said := run(); code != 2 {
		t.Errorf("a part elsewhere on the import path was taken: exit %d, %s", code, said)
	}
}

// Negative: an interceptor whose part is missing or damaged refuses a harmless command with the one
// text, in the rendering and in the engine's own guard. Boundary: with the part both let it pass.
func TestInterceptorRefusesWithoutItsPart(t *testing.T) {
	python := testsupport.PythonInterpreter(t)
	guard := mustRead(t, filepath.Join("..", "..", filepath.FromSlash(evasionHookFile)))
	for _, copied := range []struct {
		name, text string
		refused    int
	}{{"rendering", buildBlockEvasionPY(), 2}, {"engine guard", guard, 1}} {
		for state, damage := range damagedWords() {
			t.Run(copied.name+"/"+state, func(t *testing.T) {
				script := filepath.Join(t.TempDir(), "block_evasion.py")
				writeInterceptor(t, script, copied.text)
				if code, said := runInterceptorOutput(t, python, script, nil, nil, "git status"); code != 0 {
					t.Fatalf("with its part: exit %d, %s", code, said)
				}
				damage(t, wordsBeside(script))
				code, said := runInterceptorOutput(t, python, script, nil, nil, "git status")
				if code != copied.refused || strings.TrimSpace(said) != evasionWordsRefusal {
					t.Errorf("exit %d, want %d; said %q", code, copied.refused, said)
				}
			})
		}
	}
}

// TestInterceptorPartMutant proves that the refusal comes from main: without it a script without its part
// ends with exit code 1, which a client takes for a call that may pass.
func TestInterceptorPartMutant(t *testing.T) {
	python := testsupport.PythonInterpreter(t)
	script := writeInterceptorMutant(t, "        if not WORDS_LOADED:\n", "        if False:\n")
	if err := os.Remove(wordsBeside(script)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), interceptorWallClock)
	defer cancel()
	_, err := util.RunCommandBytes(ctx, "", python, util.MaxCommandOutputBytes, "-B", script, "git commit -n")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Errorf("the mutant ended with %v: the case would not notice a script that lets go", err)
	}
}

// The engine's guard loads the very text adoption writes.
func TestEngineGuardLoadsTheEmittedPart(t *testing.T) {
	path := filepath.Join("..", "..", filepath.FromSlash(evasionWordsFile))
	if os.Getenv(updateEmittedFixturesEnv) == "1" {
		mustWrite(t, path, evasionShellWords)
	}
	if got := strings.ReplaceAll(mustRead(t, path), "\r\n", "\n"); got != evasionShellWords {
		t.Errorf("%s differs from the text adoption writes; regenerate it with %s=1", evasionWordsFile, updateEmittedFixturesEnv)
	}
	if !isPriorRendering([]byte(evasionShellWords), priorEvasionWordsDigests) {
		t.Errorf("digest %s of the current part is not recorded", fixtureDigest(t, "current part", []byte(evasionShellWords)))
	}
}

// Positive: a repository with an earlier interceptor gets the part and the script that loads it.
// Boundary: a second run changes neither. Negative: a file of the repository's own in the place of
// the part is kept and named, and so is an edited part under a vendored policy.
func TestAdoptWritesThePartBesideTheInterceptor(t *testing.T) {
	step := func(t *testing.T, repo string, vendored bool) *AdoptReport {
		t.Helper()
		report, err := adoptOrStep(t, AdoptOptions{LockSourceRoot: newAdoptLockSource(t), Path: repo}, false,
			func(ctx context.Context, s *adoptSession) error { return reconcileEvasionHook(ctx, s, vendored) })
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	repo := newTestRepo(t, "evasion-words")
	script := filepath.Join(repo, filepath.FromSlash(evasionHookFile))
	words := filepath.Join(repo, filepath.FromSlash(evasionWordsFile))
	mustWrite(t, script, string(readFixtureDir(t, priorEvasionFixtures)["before-adjacent-pairs.block_evasion.py.txt"]))
	step(t, repo, false)
	if mustRead(t, words) != evasionShellWords || mustRead(t, script) != buildBlockEvasionPY() {
		t.Fatal("an earlier interceptor was not refreshed together with its part")
	}
	if report := step(t, repo, false); hasAction(report, evasionWordsFile, actionReplace) || contains(report.CreatedFiles, evasionWordsFile) {
		t.Errorf("a second run wrote the part again: %+v", report.ActionDetails)
	}
	for _, vendored := range []bool{false, true} {
		const own = "# the repository's own text\n"
		mustWrite(t, words, own)
		report := step(t, repo, vendored)
		if mustRead(t, words) != own || !strings.Contains(strings.Join(report.Warnings, "\n"), evasionWordsFile+": existing file differs") {
			t.Errorf("vendored %v: a foreign part was replaced or passed without a warning: %v", vendored, report.Warnings)
		}
	}
}
