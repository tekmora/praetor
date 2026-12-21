// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// conflictSideFixture sets up a governed temporary Git repository with linguist-generated attributes.
func conflictSideFixture(t *testing.T) string {
	t.Helper()
	root := repository(t, true)
	attrs := strings.Join([]string{
		"*.pb.go linguist-generated",
		"api_gen.go linguist-generated=true",
		"not_gen.go linguist-generated=false",
		"unset_gen.go -linguist-generated",
		"gendir linguist-generated=true",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(root, ".gitattributes"), []byte(attrs), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"src", "sub", "gendir"} {
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- fixture directory traversal requires owner execute bit
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "sub", ".gitattributes"), []byte("local.gen.c linguist-generated=true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stageConflictFixtureFiles(
		t, root,
		"gen.pb.go", "a.pb.go", "api_gen.go", "not_gen.go", "unset_gen.go",
		"README.md", "src/a.c", "src/model.pb.go", "src/service.pb.go",
		"sub/local.gen.c", "local.gen.c", "sub/x", "x", "f", "gendir/gen.pb.go",
	)
	return root
}

// conflictGuardEnv returns an isolated fixture environment for Python guard invocations.
func conflictGuardEnv(extra ...string) []string {
	base := []string{"GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_CONFIG_NOSYSTEM=1"}
	return guardEnvironment(append(base, extra...)...)
}

// runConflictGuardInDir executes a Python guard script in dir with payload on stdin.
func runConflictGuardInDir(t *testing.T, interpreter, script, dir string, payload []byte, env []string) guardResult {
	t.Helper()
	ctx := testsupport.DeadlineContext(t)
	ctx, err := util.WithCommandEnvironment(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	if ctx, err = util.WithCommandStdin(ctx, payload); err != nil {
		t.Fatal(err)
	}
	result, err := util.RunCommandBytes(ctx, dir, interpreter, 1<<16, "-B", script)
	guard := guardResult{marker: bytes.Contains(result.Stdout, []byte(CommandPolicyMarker+"\n")), stderr: result.Stderr}
	if err == nil {
		return guard
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("python guard did not run: %v", err)
	}
	guard.exit = exit.ExitCode()
	return guard
}

// assertConflictParity asserts Go and Python pre-tool verdicts and refusal wording agree on command.
func assertConflictParity(t *testing.T, interpreter, script, workDir, payloadCwd, command string, wantAllow bool) []byte {
	t.Helper()
	fields := map[string]any{"tool_input": map[string]string{"command": command}}
	if payloadCwd != "" {
		fields["cwd"] = payloadCwd
	}
	raw := commandPayload(t, fields)
	python := runConflictGuardInDir(t, interpreter, script, workDir, raw, conflictGuardEnv())
	response := Run(context.Background(), Invocation{
		Client: "lefthook", Event: "pre-tool", Stdin: bytes.NewReader(raw),
		Getenv: noEnvironment, WorkDir: workDir, Policy: policy(t),
	})
	goAllow := response.ExitCode == 0 && bytes.Equal(response.Stdout, []byte(CommandPolicyMarker+"\n"))
	pyAllow := python.exit == 0 && python.marker
	if goAllow != wantAllow || pyAllow != wantAllow || python.exit != response.ExitCode {
		t.Errorf("%q (cwd=%q): wantAllow=%v, go=(exit %d allow %v stderr %q), py=(exit %d allow %v stderr %q)",
			command, payloadCwd, wantAllow, response.ExitCode, goAllow, response.Stderr, python.exit, pyAllow, python.stderr)
	}
	if !wantAllow && !bytes.Contains(response.Stderr, []byte(evasionMessage)) {
		t.Errorf("%q: expected evasion refusal wording, got %q", command, response.Stderr)
	}
	if drift := refusalDrift(command, python.stderr, response.Stderr); drift != "" {
		t.Error(drift)
	}
	return response.Stderr
}

// conflictRefusedCases returns whole-side conflict resolution commands that must be refused.
func conflictRefusedCases() []struct{ name, command string } {
	return []struct{ name, command string }{
		{"checkout theirs plain", "git checkout --theirs README.md"},
		{"checkout ours plain", "git checkout --ours README.md"},
		{"checkout short 3", "git checkout -3 README.md"},
		{"checkout 3q", "git checkout -3q f"},
		{"checkout 23", "git checkout -23 f"},
		{"checkout 2q", "git checkout -2q f"},
		{"restore 3W", "git restore -3W f"},
		{"restore 3q", "git restore -3q f"},
		{"restore middle digit", "git restore -q3W f"},
		{"restore ours plain", "git restore --ours src/a.c"},
		{"restore theirs plain", "git restore --theirs src/a.c"},
		{"restore short 2", "git restore -2 src/a.c"},
		{"git -C checkout theirs plain", "git -C sub checkout --theirs x"},
		{"cd subdir checkout theirs plain", "cd sub && git checkout --theirs x"},
		{"checkout-index stage=3 plain", "git checkout-index --stage=3 x"},
		{"checkout-index stage=2 plain", "git checkout-index --stage=2 x"},
		{"checkout-index stage space 3", "git checkout-index -f --stage 3 -- x"},
		{"merge -s ours", "git merge -s ours main"},
		{"pull short strategy", "git pull -s ours origin main"},
		{"pull long strategy", "git pull --strategy=ours"},
		{"rebase short strategy", "git rebase -s ours main"},
		{"rebase long strategy", "git rebase --strategy=ours main"},
		{"cherry-pick short ours", "git cherry-pick -s ours"},
		{"cherry-pick long strategy", "git cherry-pick --strategy=ours HEAD"},
		{"chained pull strategy", "git checkout -3 a.pb.go && git pull -sours"},
		{"chained pull bundle", "git checkout -3 a.pb.go && git pull -fs ours"},
		{"chained rebase bundle", "git checkout -3 a.pb.go && git rebase -msours main"},
		{"chained hidden flag", "git checkout -3 a.pb.go && git rebase -kfs ours"},
		{"chained revert signoff", "git checkout -3 a.pb.go && git revert -s --strategy=ours HEAD"},
		{"chained split prefix", "git checkout -3 a.pb.go && nice env --sp 'git status'"},
		{"chained cherry-pick strategy", "git checkout -3 a.pb.go && git cherry-pick --strategy ours HEAD"},
		{"chained split", "git checkout -3 a.pb.go && nice env -Sgit checkout -3 f"},
		{"merge -sours attached", "git merge -sours main"},
		{"merge --strategy=ours", "git merge --strategy=ours main"},
		{"merge --strategy ours", "git merge --strategy ours main"},
		{"merge -s ours after branch", "git merge main -s ours"},
		{"merge -s ours naming generated file", "git merge -s ours gen.pb.go"},
		{"mixed generated and plain", "git checkout --theirs gen.pb.go README.md"},
		{"mixed after separator", "git restore --ours -- api_gen.go src/a.c"},
		{"linguist-generated=false", "git checkout --theirs not_gen.go"},
		{"linguist-generated unset", "git checkout --theirs unset_gen.go"},
		{"chained generated then plain", "git checkout --theirs gen.pb.go && git checkout --theirs README.md"},
		{"comment line continuation smuggling", "git checkout --theirs gen.pb.go #\\\ngit checkout --theirs README.md"},
		{"quoted command substitution", `echo "$(git checkout --theirs README.md)"`},
		{"loop command word", `for f in a b; do git checkout --theirs "$f"; done`},
		{"xargs wrapper", "git diff --name-only | xargs git checkout --theirs"},
	}
}

// conflictFailClosedCases returns malformed, glob, magic, dot, directory and missing-operand cases.
func conflictFailClosedCases() []struct{ name, command string } {
	return []struct{ name, command string }{
		{"missing operand checkout", "git checkout --theirs"},
		{"missing operand after dashdash", "git restore --ours --"},
		{"missing operand checkout-index", "git checkout-index --stage=3"},
		{"dot operand", "git checkout --theirs ."},
		{"parent dot operand", "git checkout --theirs .."},
		{"nested dot operand", "git checkout --theirs sub/."},
		{"existing directory operand", "git checkout --theirs gendir"},
		{"trailing slash directory", "git checkout --theirs gendir/"},
		{"unquoted glob star", "git checkout --theirs *.pb.go"},
		{"quoted glob star", "git checkout --theirs '*.pb.go'"},
		{"question glob", "git restore --ours 'gen?.pb.go'"},
		{"bracket glob", "git restore --theirs '[g]en.pb.go'"},
		{"brace expansion", "git checkout --theirs {gen.pb.go,README.md}"},
		{"pathspec magic long", "git checkout --theirs ':(glob)gen.pb.go'"},
		{"pathspec magic top", "git checkout --theirs ':/gen.pb.go'"},
		{"pathspec magic exclude", "git checkout --theirs ':!README.md'"},
		{"backslash escape differential", `git checkout --theirs 'gen\.pb.go'`},
		{"variable operand", `git checkout --theirs "$gen"`},
		{"pathspec from file", "git checkout --theirs --pathspec-from-file=paths.txt"},
		{"checkout-index all", "git checkout-index --stage=2 -a"},
		{"checkout-index stdin", "git checkout-index --stage=3 --stdin"},
		{"missing git -C target", "git -C nonexistent_dir checkout --theirs gen.pb.go"},
		{"git-dir global override", "git --git-dir=.git checkout --theirs gen.pb.go"},
		{"inline GIT_DIR override", "GIT_DIR=.git git checkout --theirs gen.pb.go"},
		{"cd background", "cd sub & git checkout -3 local.gen.c"},
		{"cd pipeline", "cd sub | git checkout -3 local.gen.c"},
		{"cd on failure", "cd sub || git checkout -3 local.gen.c"},
		{"cd in pipeline", "true | cd sub && git checkout -3 local.gen.c"},
		{"cd conditional then list", "false && cd sub; git checkout -3 local.gen.c"},
		{"unparsed wrapper in chain", "git checkout -3 a.pb.go && nice git checkout -3 f"},
		{"unparsed env in chain", "git checkout -3 a.pb.go && env -iu X git checkout -3 f"},
		{"export git", "export GIT_DIR=.git; git checkout -3 a.pb.go"},
		{"declare git", "declare -x GIT_WORK_TREE=sub && git restore --ours a.pb.go"},
		{"export existing git", "export GIT_DIR; git checkout -3 a.pb.go"},
		{"standalone git assignment", "GIT_DIR=.git; git checkout -3 a.pb.go"},
		{"include config", "git -c include.path=other checkout -3 a.pb.go"},
		{"conditional include", "git -cIncludeIf.gitdir:./.path=other checkout -3 a.pb.go"},
		{"unsafe bundle", "git restore -3S a.pb.go"},
	}
}

// conflictAllowedCases returns generated-only exemptions and non-conflict commands that must pass.
func conflictAllowedCases() []struct{ name, command string } {
	return []struct{ name, command string }{
		{"checkout theirs generated set", "git checkout --theirs gen.pb.go"},
		{"digit first generated", "git restore -3W a.pb.go"},
		{"checkout bundle generated", "git checkout -23q a.pb.go"},
		{"env chdir generated", "env -C sub git restore -3 local.gen.c"},
		{"export unrelated", "export OTHER=1; git checkout -3 a.pb.go"},
		{"unrelated config", "git -c color.ui=false checkout -3 a.pb.go"},
		{"cherry-pick signoff", "git cherry-pick -s HEAD"},
		{"per-hunk pull", "git pull -X ours"},
		{"rebase other strategy", "git rebase --strategy=ort main"},
		{"checkout ours generated nested", "git checkout --ours src/model.pb.go"},
		{"checkout theirs after dashdash", "git checkout --theirs -- gen.pb.go api_gen.go"},
		{"checkout operand before flag", "git checkout gen.pb.go --theirs"},
		{"checkout generated line continuation", "git checkout --theirs \\\n  gen.pb.go"},
		{"restore ours generated true", "git restore --ours api_gen.go"},
		{"restore theirs multiple generated", "git restore -W --theirs -- gen.pb.go src/service.pb.go"},
		{"git -C subdir generated", "git -C sub checkout --theirs local.gen.c"},
		{"cd subdir generated", "cd sub && git checkout --theirs local.gen.c"},
		{"git -C subdir parent generated", "git -C sub restore --ours ../gen.pb.go"},
		{"checkout-index stage=2 generated", "git checkout-index -f --stage=2 -- gen.pb.go"},
		{"checkout-index stage 3 generated", "git checkout-index --stage 3 api_gen.go"},
		{"chained generated then git add", "git checkout --theirs gen.pb.go && git add gen.pb.go"},
		{"merge -X theirs allowed", "git merge -X theirs main"},
		{"merge -X ours allowed", "git merge -X ours main"},
		{"merge --strategy-option=theirs", "git merge --strategy-option=theirs main"},
		{"merge -s ort allowed", "git merge -s ort main"},
		{"checkout branch allowed", "git checkout main"},
		{"checkout file after dashdash", "git checkout HEAD -- README.md"},
		{"checkout file literally named --theirs", "git checkout HEAD -- --theirs"},
		{"restore staged allowed", "git restore --staged x"},
		{"checkout-index stage=1 base allowed", "git checkout-index --stage=1 x"},
		{"quoted echo naming --theirs", `echo "resolve conflicts without --theirs"`},
		{"quoted echo naming git checkout --theirs", `echo "never run git checkout --theirs README.md"`},
		{"commit message naming --theirs", `git commit -s -m "fix: refuse git checkout --theirs README.md"`},
	}
}

// TestConflictSideWholeFileRefused verifies whole-side conflict resolution is refused in Go and Python.
func TestConflictSideWholeFileRefused(t *testing.T) {
	root := conflictSideFixture(t)
	scriptAbs, err := filepath.Abs(pythonGuard)
	if err != nil {
		t.Fatal(err)
	}
	interpreter := testsupport.PythonInterpreter(t)
	for _, tc := range append(conflictRefusedCases(), conflictFailClosedCases()...) {
		t.Run(tc.name, func(t *testing.T) {
			assertConflictParity(t, interpreter, scriptAbs, root, root, tc.command, false)
		})
	}
}

// TestConflictSideAllowedAndGeneratedExemption verifies generated paths and per-hunk/benign commands pass.
func TestConflictSideAllowedAndGeneratedExemption(t *testing.T) {
	root := conflictSideFixture(t)
	scriptAbs, err := filepath.Abs(pythonGuard)
	if err != nil {
		t.Fatal(err)
	}
	interpreter := testsupport.PythonInterpreter(t)
	for _, tc := range conflictAllowedCases() {
		t.Run(tc.name, func(t *testing.T) {
			assertConflictParity(t, interpreter, scriptAbs, root, root, tc.command, true)
		})
	}
}

// TestConflictSideCwdFallbackAndGitFailure checks process cwd fallback and fail-closed git errors.
func TestConflictSideCwdFallbackAndGitFailure(t *testing.T) {
	root := conflictSideFixture(t)
	scriptAbs, err := filepath.Abs(pythonGuard)
	if err != nil {
		t.Fatal(err)
	}
	interpreter := testsupport.PythonInterpreter(t)

	// Omitted payload cwd falls back to process/invocation workDir.
	assertConflictParity(t, interpreter, scriptAbs, root, "", "git checkout --theirs gen.pb.go", true)
	assertConflictParity(t, interpreter, scriptAbs, root, "", "git checkout --theirs README.md", false)

	// Payload cwd overrides process workDir when pointing to another directory.
	otherPlain := repository(t, true)
	assertConflictParity(t, interpreter, scriptAbs, otherPlain, root, "git checkout --theirs gen.pb.go", true)
	assertConflictParity(t, interpreter, scriptAbs, root, otherPlain, "git checkout --theirs gen.pb.go", false)

	// Outside any git repository (git check-attr exits 128): fails closed in both engines.
	nonRepo := t.TempDir()
	raw := commandPayload(t, map[string]any{"cwd": nonRepo, "tool_input": map[string]string{"command": "git checkout --theirs gen.pb.go"}})
	pyOut := runConflictGuardInDir(t, interpreter, scriptAbs, nonRepo, raw, conflictGuardEnv())
	goVerdict := policy(t).CommandIn(context.Background(), "git checkout --theirs gen.pb.go", nonRepo)
	if pyOut.exit == 0 || goVerdict.Outcome != Deny {
		t.Fatalf("non-repo check-attr did not fail closed: py=%d go=%+v", pyOut.exit, goVerdict)
	}
}

// TestConflictSideLaunchers covers every admission wrapper, including nested and absolute launchers.
func TestConflictSideLaunchers(t *testing.T) {
	root := conflictSideFixture(t)
	script, err := filepath.Abs(pythonGuard)
	if err != nil {
		t.Fatal(err)
	}
	python := testsupport.PythonInterpreter(t)
	for _, prefix := range []string{
		"nice", "nice -n 10", "timeout 5", "stdbuf -o L", "ionice -c 2", "flock -w 1 lock",
		"chrt 1", "taskset 1", "systemd-run --user -p MemoryHigh=1G --", "xargs -n 1",
		"command -p", "time -p", "builtin", "exec -a name", "nohup", "setsid",
		"env --ignore-environment", "env --", "env -", "env -i --", "env -iu X",
		"env -ivu X", "env -iC sub", "env --debug", "env -S 'nice -n 1'",
		"env -S", "env --split-string", "env -S nice", "xargs --replace", "xargs --max-lines",
		"/usr/bin/env A=1 timeout -s TERM 5 /usr/bin/nice -n 10",
	} {
		t.Run(prefix, func(t *testing.T) {
			assertConflictParity(t, python, script, root, root, prefix+" git checkout --theirs f", false)
		})
	}
}

// TestConflictStrategyGitHelp checks installed Git's argument-free switches independently
// of the policy tables. A generated first operand also exercises the exemption parser.
func TestConflictStrategyGitHelp(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git unavailable on PATH: cannot derive short flags from git -h (HISS-21)")
	}
	root := conflictSideFixture(t)
	script, err := filepath.Abs(pythonGuard)
	if err != nil {
		t.Fatal(err)
	}
	python := testsupport.PythonInterpreter(t)
	for _, sub := range []string{"merge", "pull", "rebase", "cherry-pick", "revert"} {
		for _, letter := range gitHelpSwitches(t, root, sub) {
			t.Run(sub+"/"+letter, func(t *testing.T) {
				command := "git " + sub + " -" + letter + "s ours"
				assertConflictParity(t, python, script, root, root, command, false)
				assertConflictParity(t, python, script, root, root, "git checkout -3 a.pb.go && "+command, false)
			})
		}
	}
}

// gitHelpSwitches reads the option column. An argument follows a single space or
// an attached equals sign, whereas descriptions follow padding or a newline.
func gitHelpSwitches(t *testing.T, root, sub string) []string {
	t.Helper()
	ctx, err := util.WithCommandEnvironment(testsupport.DeadlineContext(t), conflictGuardEnv("LANG=C"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := util.RunCommandBytes(ctx, root, "git", 1<<16, sub, "-h")
	var exit *exec.ExitError
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 129) {
		t.Fatalf("git %s -h: %v", sub, err)
	}
	help := string(result.Stdout) + string(result.Stderr)
	switches := regexp.MustCompile(`(?m)^[ \t]+-([a-zA-Z0-9])(?:, +--[^= \t\r\n]+)?(?:  |\r?$)`)
	var letters []string
	for _, match := range switches.FindAllStringSubmatch(help, -1) {
		letters = append(letters, match[1])
	}
	if len(letters) == 0 {
		t.Fatalf("git %s -h: no argument-free short options found", sub)
	}
	return letters
}

// TestConflictSideLimits exercises tokens and statements at the hook and operands directly.
// A 256-token statement cannot contain 256 operands plus the git invocation.
func TestConflictSideLimits(t *testing.T) {
	root := conflictSideFixture(t)
	script, err := filepath.Abs(pythonGuard)
	if err != nil {
		t.Fatal(err)
	}
	python := testsupport.PythonInterpreter(t)
	for _, count := range []int{255, 256, 257} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			want := count <= 256
			tokens := "git checkout -3" + strings.Repeat(" a.pb.go", count-3)
			statements := strings.Repeat(":;", count-1) + "git checkout -3 a.pb.go"
			assertConflictParity(t, python, script, root, root, tokens, want)
			assertConflictParity(t, python, script, root, root, statements, want)
			checkConflictOperands(t, root, slices.Repeat([]string{"a.pb.go"}, count), want)
		})
	}
}

// TestConflictSideAttrOutput constructs 256 NUL-delimited records totaling exactly 64 KiB, plus or minus one byte.
func TestConflictSideAttrOutput(t *testing.T) {
	root := conflictSideFixture(t)
	blob := strings.TrimSpace(testsupport.RunFixtureGit(t, root, []string{"rev-parse", ":gen.pb.go"}))
	const padding = 256 - len(".pb.go\x00linguist-generated\x00set\x00")
	for _, delta := range []int{-1, 0, 1} {
		longName := strings.Repeat("a", padding+delta) + ".pb.go"
		testsupport.RunFixtureGit(t, root, []string{"update-index", "--add", "--cacheinfo", "100644," + blob + "," + longName})
	}
	for _, delta := range []int{-1, 0, 1} {
		t.Run(strconv.Itoa(maxConflictAttrBytes+delta), func(t *testing.T) {
			ops := slices.Repeat([]string{strings.Repeat("a", padding) + ".pb.go"}, 256)
			ops[0] = strings.Repeat("a", padding+delta) + ".pb.go"
			checkConflictOperands(t, root, ops, delta <= 0)
		})
	}
}

func checkConflictOperands(t *testing.T, root string, ops []string, want bool) {
	t.Helper()
	if got := allOperandsLinguistGenerated(t.Context(), root, ops); got != want {
		t.Errorf("Go generated operands: got %v, want %v", got, want)
	}
	runConflictModule(t, root, commandPayload(t, map[string]any{"ops": ops, "want": want}), `
data = json.load(sys.stdin)
assert guard["all_operands_linguist_generated"](sys.argv[2], data["ops"]) == data["want"]
`)
}

// TestConflictSideAttrIsolation inspects child arguments without pointing Git at user configuration.
func TestConflictSideAttrIsolation(t *testing.T) {
	data := commandPayload(t, map[string]any{"args": util.GitProbeArgs("check-attr", "-z", "linguist-generated", "--", "f")})
	// Plain attribute swap, no unittest: the gate's toolchain container ships a Python without it.
	runConflictModule(t, conflictSideFixture(t), data, `
calls = []
def fake_run(*args, **kwargs):
    calls.append((args, kwargs))
    return guard["subprocess"].CompletedProcess(args[0], 0, b"", b"")
guard["subprocess"].run = fake_run
guard["run_conflict_check_attr"](sys.argv[2], ["f"])
args, kwargs = calls[-1]
assert kwargs["env"] == {
    "PATH": os.environ["PATH"], "LANG": "C.UTF-8",
    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_ATTR_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
    "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1",
}
assert args[0] == ["git", *json.load(sys.stdin)["args"]]
assert kwargs["timeout"] == 5
`)
}

func runConflictModule(t *testing.T, root string, data []byte, program string) {
	t.Helper()
	script := filepath.Join(t.TempDir(), "conflict.py")
	source := "import json, os, runpy, sys\nguard = runpy.run_path(sys.argv[1])\n" + program
	if err := os.WriteFile(script, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result := runGuardScript(t, testsupport.PythonInterpreter(t), script, data, []string{pythonGuard, root}, conflictGuardEnv())
	if result.exit != 0 {
		t.Fatalf("Python conflict guard: %s", result.stderr)
	}
}

// TestConflictSidePatternBinding removes the declaration's list entry while leaving other rules intact.
func TestConflictSidePatternBinding(t *testing.T) {
	source, err := os.ReadFile(pythonGuard)
	if err != nil {
		t.Fatal(err)
	}
	mutant := strings.Replace(strings.ReplaceAll(string(source), "\r\n", "\n"), "    CONFLICT_SIDE_PATTERN,\n", "", 1)
	script := filepath.Join(t.TempDir(), "missing.py")
	if err := os.WriteFile(script, []byte(mutant), 0o600); err != nil {
		t.Fatal(err)
	}
	result := runGuardScript(t, testsupport.PythonInterpreter(t), script, nil, nil, conflictGuardEnv())
	if result.exit == 0 || !bytes.Contains(result.stderr, []byte("missing conflict-side rule")) {
		t.Fatalf("missing conflict-side binding: exit %d, stderr %s", result.exit, result.stderr)
	}
}

// assertAllThreeConflictGuards verifies Go, engine Python and emitted Python agree on command in cwd.
func assertAllThreeConflictGuards(
	t *testing.T, interpreter, engineAbs, emittedAbs, cwd, command string, wantAllow bool,
) {
	t.Helper()
	assertConflictParity(t, interpreter, engineAbs, cwd, cwd, command, wantAllow)
	raw := commandPayload(t, map[string]any{"cwd": cwd, "tool_input": map[string]string{"command": command}})
	emitted := runConflictGuardInDir(t, interpreter, emittedAbs, cwd, raw, conflictGuardEnv())
	if (emitted.exit == 0) != wantAllow {
		t.Errorf("emitted %q (cwd=%q): exit=%d wantAllow=%v stderr=%q",
			command, cwd, emitted.exit, wantAllow, emitted.stderr)
	}
}

// stageConflictFixtureFiles writes and stages each relative file path in repo.
func stageConflictFixtureFiles(t *testing.T, repo string, relPaths ...string) {
	t.Helper()
	for _, rel := range relPaths {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- fixture directory traversal requires owner execute bit
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("fixture\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	testsupport.RunFixtureGit(t, repo, append([]string{"add", "--"}, relPaths...))
}

// TestConflictSideCommandList checks that only stable, independently judged calls share the exemption.
func TestConflictSideCommandList(t *testing.T) {
	const side = "git checkout -3 a.pb.go"
	runLexScenarioSuite(t, []lexScenario{
		{"config_attributes", "git config core.attributesFile other && " + side, false},
		{"config_worktree", "git config --local core.worktree sub; " + side, false},
		{"config_set", "git config set core.bare true && " + side, false},
		{"config_unset", "git -C . config --unset include.path && " + side, false},
		{"config_file_value", "git config --file --get core.worktree sub && " + side, false},
		{"write_from_diff", "git diff --output=.gitattributes && " + side, false},
		{"read_tree", "git read-tree HEAD && " + side, false},
		{"stage_before", "git add .gitattributes && " + side, false},
		{"restore_attributes", "git restore .gitattributes && " + side, false},
		{"replace_attributes", "cp other .gitattributes && " + side, false},
		{"second_side", side + " && git restore --theirs gen.pb.go", false},
		{"write_between", side + " && git config core.worktree sub && " + side, false},
		{"query_bare", "git config core.worktree && " + side, true},
		{"query_legacy", "git config --local --get core.attributesFile && " + side, true},
		{"query_file", "git config --file .git/config --get-all core.worktree && " + side, true},
		{"query_modern", "git config get --all include.path && " + side, true},
		{"query_list", "git config --list && " + side, true},
		{"status_before", "git status && " + side, true},
		{"no_write", side, true},
		{"alias_after", side + " && git -c 'alias.x=checkout --theirs README.md' x", false},
		{"tainted_status", side + " && git -c core.worktree=sub status", false},
		{"rebase_exec", side + " && git rebase --exec='git restore -3 README.md' main", false},
		{"rebase_bundle", side + " && git rebase -ix 'git checkout -3 README.md' main", false},
		{"submodule_foreach", side + " && git submodule foreach 'git checkout -3 README.md'", false},
		{"nested_generated", side + " && git submodule foreach 'git checkout -3 a.pb.go'", false},
		{"bisect_run", side + " && git bisect run git checkout -3 README.md", false},
		{"add_after", side + " && git add a.pb.go", true},
		{"status_after", side + " && git status", true},
		{"merge_hunks", side + " && git merge -X theirs main", true},
	})
}

// TestConflictEnvFinalChdir distinguishes a plain root file from its generated subdirectory twin.
func TestConflictEnvFinalChdir(t *testing.T) {
	const side = " git restore -3 local.gen.c"
	runLexScenarioSuite(t, []lexScenario{
		{"separate_short", "env -C sub -C ." + side, false},
		{"attached_short", "env -Csub -C." + side, false},
		{"separate_long", "env --chdir sub --chdir ." + side, false},
		{"attached_long", "env --chdir=sub --chdir=." + side, false},
		{"mixed_final", "env -Csrc --chdir sub" + side, true},
		{"ignored_missing", "env -C missing --chdir=sub" + side, true},
		{"nested_env", "env -C sub env -C ." + side, true},
		{"git_sequential", "git -C sub -C . restore -3 local.gen.c", true},
	})
}

// TestConflictEnvGovernedTarget checks discovery before the side rule runs outside a repository.
func TestConflictEnvGovernedTarget(t *testing.T) {
	root := repository(t, true)
	command := "env -C missing --chdir=" + filepath.Base(root) + " git checkout --ours README.md"
	got, err := commandTargetRoot(t.Context(), command, filepath.Dir(root))
	if err != nil || got != root {
		t.Fatalf("final env target = %q, %v, want %q", got, err, root)
	}
}

// TestConflictSidePhysicalChdirHops checks physical Git hops and the effective env directory.
func TestConflictSidePhysicalChdirHops(t *testing.T) {
	outer := repository(t, true)
	sibling := repository(t, true)
	if err := os.WriteFile(filepath.Join(outer, ".gitattributes"), []byte("f linguist-generated=true\n*.pb.go linguist-generated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sibling, ".gitattributes"), []byte("*.pb.go linguist-generated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stageConflictFixtureFiles(t, outer, "f", "gen.pb.go")
	stageConflictFixtureFiles(t, sibling, "f", "gen.pb.go", "sub/keep.txt")
	interpreter := testsupport.PythonInterpreter(t)
	engineAbs, err := filepath.Abs(pythonGuard)
	if err != nil {
		t.Fatal(err)
	}
	emittedAbs, err := filepath.Abs(emittedPythonGuard)
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{
		"git -C missing_hop -C .. checkout --theirs gen.pb.go",
		"env -C . -C missing_hop git checkout --theirs gen.pb.go",
	} {
		assertAllThreeConflictGuards(t, interpreter, engineAbs, emittedAbs, outer, cmd, false)
	}
	if err := os.Symlink(filepath.Join(sibling, "sub"), filepath.Join(outer, "link")); err != nil {
		t.Skipf("symlink creation unavailable on current platform (%v) (HISS-21)", err)
	}
	for _, tc := range []struct {
		name, command string
		wantAllow     bool
	}{
		{"git_C_two_hops_plain_refused", "git -C link -C .. checkout --theirs f", false},
		{"git_C_joined_hop_plain_refused", "git -C link/.. checkout --theirs f", false},
		{"env_C_final_link_plain_refused", "env -C . -C link/.. git checkout --theirs f", false},
		{"env_chdir_eq_final_link_plain_refused", "env --chdir=. --chdir=link/.. git checkout --theirs f", false},
		{"twin_git_C_two_hops_generated_allow", "git -C link -C .. checkout --theirs gen.pb.go", true},
		{"twin_env_C_final_dot_generated_allow", "env -C link -C . git checkout --theirs gen.pb.go", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertAllThreeConflictGuards(t, interpreter, engineAbs, emittedAbs, outer, tc.command, tc.wantAllow)
		})
	}
}

// TestConflictSideAbsentDirectoryAndIndexOperands verifies absent worktree directory operands fail closed while missing generated index files pass.
func TestConflictSideAbsentDirectoryAndIndexOperands(t *testing.T) {
	root := conflictSideFixture(t)
	stageConflictFixtureFiles(t, root, "gendir/plain.c", "missing_gen.pb.go", "gen.pb.go")
	if err := os.RemoveAll(filepath.Join(root, "gendir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "missing_gen.pb.go")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "untracked.pb.go"), []byte("untracked\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	interpreter := testsupport.PythonInterpreter(t)
	engineAbs, err := filepath.Abs(pythonGuard)
	if err != nil {
		t.Fatal(err)
	}
	emittedAbs, err := filepath.Abs(emittedPythonGuard)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, command string
		wantAllow     bool
	}{
		{"absent_worktree_gendir_checkout_refused", "git checkout --theirs -- gendir", false},
		{"absent_worktree_gendir_restore_refused", "git restore --ours gendir", false},
		{"untracked_generated_not_in_index_refused", "git checkout --theirs untracked.pb.go", false},
		{"twin_missing_worktree_indexed_gen_allow", "git checkout --theirs -- missing_gen.pb.go", true},
		{"twin_present_indexed_gen_allow", "git checkout --theirs -- gen.pb.go", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertAllThreeConflictGuards(t, interpreter, engineAbs, emittedAbs, root, tc.command, tc.wantAllow)
		})
	}
}
