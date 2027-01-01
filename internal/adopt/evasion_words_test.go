package adopt

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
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
		"another number":   text(strings.Replace(evasionShellWords, evasionWordsNumber(evasionShellWords), `PART = "0"`, 1)),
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
// gone or has another value. Every text a release wrote stands in the fixtures, apart from the current one.
func TestInterceptorPartNumber(t *testing.T) {
	python, number := testsupport.PythonInterpreter(t), evasionWordsNumber(evasionShellWords)
	if !strings.Contains(evasionWordsLoader, "WORDS_LOADED = PART == "+strings.TrimPrefix(number, "PART = ")) {
		t.Errorf("evasionWordsLoader asks for another number than %q", number)
	}
	older, err := filepath.Glob(filepath.Join(priorEvasionWordsFixtures, "*.shell_words.py.txt"))
	if err != nil || len(older) != len(priorEvasionWordsDigests)-1 {
		t.Fatalf("%d fixtures for %d recorded texts, %v", len(older), len(priorEvasionWordsDigests), err)
	}
	current := filepath.Join(t.TempDir(), "shell_words.py")
	mustWrite(t, current, evasionShellWords)
	for _, path := range older {
		if text := mustRead(t, path); !isPriorRendering([]byte(text), priorEvasionWordsDigests) || evasionWordsNumber(text) != number {
			t.Errorf("%s: not recorded, or of another number than %q", path, number)
			continue
		}
		older := filepath.Join(t.TempDir(), "shell_words.py")
		mustWrite(t, older, mustRead(t, path))
		out, err := util.RunCommand(t.Context(), ".", python, "-I", "-B", "-c", samePartValues, older, current)
		if err != nil || strings.TrimSpace(out) != "" {
			t.Errorf("%s: a new number is due, other values for %s, %v", path, strings.TrimSpace(out), err)
		}
	}
}

// Planted: adoption refreshed one file of the interceptor beside an edited, linked or read-only other one, and the script then refused every
// command, since the part had got a new number for the same content. Each mixture judges commands.
func TestInterceptorWorksBesideThePartOfAnotherRelease(t *testing.T) {
	python, _ := emittedInterceptor(t)
	script, part := mustRead(t, filepath.Join(priorEvasionFixtures, "before-ruff-collections.block_evasion.py.txt")),
		mustRead(t, filepath.Join(priorEvasionWordsFixtures, "split-literals.shell_words.py.txt"))
	for name, pair := range map[string][2]string{
		"earlier script": {script, evasionShellWords},
		"earlier part":   {buildBlockEvasionPY(), part},
		"both earlier":   {script, part},
	} {
		dir := t.TempDir()
		hook := filepath.Join(dir, filepath.Base(evasionHookFile))
		mustWrite(t, hook, pair[0])
		mustWrite(t, filepath.Join(dir, filepath.Base(evasionWordsFile)), pair[1])
		for command, want := range map[string]int{"git status": 0, "git commit --no-" + "verify": 2} {
			if code, stderr := runInterceptorOutput(t, python, hook, []byte(`{"tool_input":{"command":"`+command+`"}}`), nil); code != want {
				t.Errorf("%s, %s: exit %d, want %d, %s", name, command, code, want, stderr)
			}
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
