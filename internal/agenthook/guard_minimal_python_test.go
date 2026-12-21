// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

const hideShlexCLIWrapper = `import runpy, sys
sys.modules["shlex"] = None
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
`

const batchShlexComparisonWrapper = `import io, json, runpy, sys
hide = sys.argv[1] == "hide"
script = sys.argv[2]
payloads = json.loads(sys.stdin.buffer.read().decode("utf-8"))
if hide:
    sys.modules["shlex"] = None

class StreamWrapper:
    def __init__(self, raw):
        self.buffer = raw
    def isatty(self):
        return False
    def write(self, text):
        data = text.encode("utf-8")
        self.buffer.write(data)
        return len(text)
    def flush(self):
        self.buffer.flush()

results = []
orig_in, orig_out, orig_err, orig_argv = sys.stdin, sys.stdout, sys.stderr, sys.argv
try:
    mod = runpy.run_path(script)
    entry = mod["main"]
except BaseException as exc:
    sys.stderr.write("LOAD_ERROR: " + type(exc).__name__ + ": " + str(exc) + "\n")
    sys.exit(91)

for raw_hex in payloads:
    in_buf = io.BytesIO(bytes.fromhex(raw_hex))
    out_buf, err_buf = io.BytesIO(), io.BytesIO()
    sys.stdin = StreamWrapper(in_buf)
    sys.stdout = StreamWrapper(out_buf)
    sys.stderr = StreamWrapper(err_buf)
    sys.argv = [script]
    code = 0
    crashed = ""
    try:
        entry()
    except SystemExit as ex:
        code = ex.code if isinstance(ex.code, int) else (0 if ex.code is None else 1)
    except BaseException as exc:
        code = 92
        crashed = type(exc).__name__ + ": " + str(exc)
    results.append({
        "exit": code,
        "stdout": out_buf.getvalue().decode("utf-8", errors="replace"),
        "stderr": err_buf.getvalue().decode("utf-8", errors="replace"),
        "crash": crashed,
    })
sys.stdin, sys.stdout, sys.stderr, sys.argv = orig_in, orig_out, orig_err, orig_argv
orig_out.write(json.dumps(results))
orig_out.flush()
`

var (
	// allowedGuardModules lists the stdlib modules permitted in engine and emitted block_evasion.py
	// (the exact set imported by main's guard, all present in python3-minimal).
	allowedGuardModules = map[string]bool{
		"sys":        true,
		"os":         true,
		"re":         true,
		"json":       true,
		"pathlib":    true,
		"shutil":     true,
		"subprocess": true,
	}
	pyImportLineRE = regexp.MustCompile(`^import[ \t]+(.+)$`)
	pyFromLineRE   = regexp.MustCompile(`^from[ \t]+([.A-Za-z0-9_]+)[ \t]+import\b`)
)

type batchGuardVerdict struct {
	Exit   int    `json:"exit"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
	Crash  string `json:"crash"`
}

// runGuardWithHiddenShlex invokes script through python3 -I -B -c with sys.modules["shlex"] = None.
func runGuardWithHiddenShlex(
	t *testing.T, interpreter, script, dir string, payload []byte, args, env []string,
) (guardResult, string) {
	t.Helper()
	ctx := testsupport.DeadlineContext(t)
	ctx, err := util.WithCommandEnvironment(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	if ctx, err = util.WithCommandStdin(ctx, payload); err != nil {
		t.Fatal(err)
	}
	cmdArgs := append([]string{"-I", "-B", "-c", hideShlexCLIWrapper, script}, args...)
	res, runErr := util.RunCommandBytes(ctx, dir, interpreter, 1<<16, cmdArgs...)
	out := guardResult{
		marker: bytes.Contains(res.Stdout, []byte(CommandPolicyMarker+"\n")),
		stderr: res.Stderr,
	}
	if runErr == nil {
		return out, string(res.Stdout)
	}
	var exitErr *exec.ExitError
	if !errors.As(runErr, &exitErr) {
		t.Fatalf("python3 -I guard wrapper failed to start: %v", runErr)
	}
	out.exit = exitErr.ExitCode()
	return out, string(res.Stdout)
}

// runFullPythonGuardInDir invokes script directly under full Python in dir for comparison.
func runFullPythonGuardInDir(
	t *testing.T, interpreter, script, dir string, payload []byte, args, env []string,
) (guardResult, string) {
	t.Helper()
	ctx := testsupport.DeadlineContext(t)
	ctx, err := util.WithCommandEnvironment(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	if ctx, err = util.WithCommandStdin(ctx, payload); err != nil {
		t.Fatal(err)
	}
	cmdArgs := append([]string{"-B", script}, args...)
	res, runErr := util.RunCommandBytes(ctx, dir, interpreter, 1<<16, cmdArgs...)
	out := guardResult{
		marker: bytes.Contains(res.Stdout, []byte(CommandPolicyMarker+"\n")),
		stderr: res.Stderr,
	}
	if runErr == nil {
		return out, string(res.Stdout)
	}
	var exitErr *exec.ExitError
	if !errors.As(runErr, &exitErr) {
		t.Fatalf("full python3 guard failed to start: %v", runErr)
	}
	out.exit = exitErr.ExitCode()
	return out, string(res.Stdout)
}

// minimalPythonCLICases returns end-to-end CLI payloads exercising lexer, quoting, errors and environment.
func minimalPythonCLICases(t *testing.T, root string) []struct {
	name    string
	payload []byte
	args    []string
} {
	t.Helper()
	wrap := func(cmd string) []byte {
		return commandPayload(t, map[string]any{"cwd": root, "tool_input": map[string]string{"command": cmd}})
	}
	return []struct {
		name    string
		payload []byte
		args    []string
	}{
		{"benign_status", wrap("git status"), nil},
		{"evasion_no_verify", wrap("git push --no-verify"), nil},
		{"short_skip_commit", wrap("git commit -m 'msg && ok' -n"), nil},
		{"conflict_quoted_strategy", wrap("git merge -s'ours' main"), nil},
		{"conflict_generated_allow", wrap("git checkout --theirs a.pb.go"), nil},
		{"privilege_wrapper_prefix", wrap("flock --co 2 lock sudo true"), nil},
		{"env_split_escaped_space", wrap(`env -Sgit\ checkout\ --theirs\ README.md`), nil},
		{"sh_c_nested", wrap("sh -c 'git merge -s ours main'"), nil},
		{"unclosed_single_quote_merge", wrap("git merge -s ours 'unfinished"), nil},
		{"unclosed_double_quote_sudo", wrap(`sudo "unfinished`), nil},
		{"unclosed_commit_quote", wrap("git commit -m 'unfinished"), nil},
		{"invalid_json", []byte("{not-json"), nil},
	}
}

// collectAllGuardSuitePayloads gathers rawCases, pre-tool cases.json, round-five and boundary scenarios.
func collectAllGuardSuitePayloads(t *testing.T, root string) ([]string, [][]byte) {
	t.Helper()
	var names []string
	var payloads [][]byte
	for _, rc := range rawCases() {
		names = append(names, "raw/"+rc.name)
		payloads = append(payloads, rc.payload)
	}
	for _, fc := range loadCases(t) {
		names = append(names, "corpus/"+fc.Name)
		payloads = append(payloads, fc.Payload)
	}
	allLex := append(append([]lexScenario(nil), roundFiveInputScenarios()...), lexArgvBoundaryScenarios()...)
	for _, sc := range append(allLex, roundNineCodeRabbitScenarios()...) {
		names = append(names, "lex/"+sc.name)
		payloads = append(payloads, commandPayload(t, map[string]any{
			"cwd": root, "tool_input": map[string]string{"command": sc.command},
		}))
	}
	return names, payloads
}

// runBatchSuiteVerdicts evaluates payloads in one python3 -I subprocess with shlex hidden or visible.
func runBatchSuiteVerdicts(
	t *testing.T, interpreter, scriptAbs, dir string, payloads [][]byte, hideShlex bool,
) ([]batchGuardVerdict, error) {
	t.Helper()
	hexPayloads := make([]string, len(payloads))
	for i, p := range payloads {
		hexPayloads[i] = fmt.Sprintf("%x", p)
	}
	encoded, err := json.Marshal(hexPayloads)
	if err != nil {
		t.Fatal(err)
	}
	mode := "full"
	cmdArgs := []string{"-B", "-c", batchShlexComparisonWrapper, mode, scriptAbs}
	if hideShlex {
		mode = "hide"
		cmdArgs = []string{"-I", "-B", "-c", batchShlexComparisonWrapper, mode, scriptAbs}
	}
	ctx, err := util.WithCommandEnvironment(testsupport.DeadlineContext(t), conflictGuardEnv())
	if err != nil {
		t.Fatal(err)
	}
	if ctx, err = util.WithCommandStdin(ctx, encoded); err != nil {
		t.Fatal(err)
	}
	res, runErr := util.RunCommandBytes(ctx, dir, interpreter, 4<<20, cmdArgs...)
	if runErr != nil {
		return nil, fmt.Errorf("%w: %s", runErr, res.Stderr)
	}
	var verdicts []batchGuardVerdict
	if err := json.Unmarshal(res.Stdout, &verdicts); err != nil {
		return nil, fmt.Errorf("unmarshal batch verdicts: %w (%s)", err, res.Stdout)
	}
	return verdicts, nil
}

// TestGuardsRunWithoutShlexOnSuitePayloads verifies engine and emitted guards run with shlex=None
// under python3 -I without tracebacks and match full-Python verdicts on every suite payload.
func TestGuardsRunWithoutShlexOnSuitePayloads(t *testing.T) {
	interpreter := testsupport.PythonInterpreter(t)
	root := conflictSideFixture(t)
	if err := os.WriteFile(filepath.Join(root, "a.pb.go"), []byte("// generated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	guards := map[string]string{"engine": pythonGuard, "emitted": emittedPythonGuard}
	for label, rel := range guards {
		scriptAbs, err := filepath.Abs(rel)
		if err != nil {
			t.Fatal(err)
		}
		t.Run(label+"/cli", func(t *testing.T) {
			verifyCLIWithoutShlex(t, interpreter, scriptAbs, root)
		})
		t.Run(label+"/suite_batch", func(t *testing.T) {
			verifySuiteBatchWithoutShlex(t, interpreter, scriptAbs, root)
		})
	}
}

// verifyCLIWithoutShlex compares end-to-end python3 -I shlex=None runs against full Python runs.
func verifyCLIWithoutShlex(t *testing.T, interpreter, scriptAbs, root string) {
	t.Helper()
	env := conflictGuardEnv()
	for _, tc := range minimalPythonCLICases(t, root) {
		hidden, hiddenOut := runGuardWithHiddenShlex(t, interpreter, scriptAbs, root, tc.payload, tc.args, env)
		full, fullOut := runFullPythonGuardInDir(t, interpreter, scriptAbs, root, tc.payload, tc.args, env)
		if bytes.Contains(hidden.stderr, []byte("Traceback")) || bytes.Contains(hidden.stderr, []byte("ModuleNotFoundError")) {
			t.Fatalf("%s: unexpected traceback with shlex=None:\n%s", tc.name, hidden.stderr)
		}
		if hidden.exit != full.exit || hidden.marker != full.marker || hiddenOut != fullOut || !bytes.Equal(hidden.stderr, full.stderr) {
			t.Errorf("%s: shlex=None (%d, marker=%v, stderr=%q) != full (%d, marker=%v, stderr=%q)",
				tc.name, hidden.exit, hidden.marker, hidden.stderr, full.exit, full.marker, full.stderr)
		}
	}
}

// verifySuiteBatchWithoutShlex compares shlex=None against full Python across the entire suite corpus.
func verifySuiteBatchWithoutShlex(t *testing.T, interpreter, scriptAbs, root string) {
	t.Helper()
	names, payloads := collectAllGuardSuitePayloads(t, root)
	hidden, err := runBatchSuiteVerdicts(t, interpreter, scriptAbs, root, payloads, true)
	if err != nil {
		t.Fatalf("shlex=None batch failed: %v", err)
	}
	full, err := runBatchSuiteVerdicts(t, interpreter, scriptAbs, root, payloads, false)
	if err != nil {
		t.Fatalf("full Python batch failed: %v", err)
	}
	if len(hidden) != len(names) || len(full) != len(names) {
		t.Fatalf("batch count mismatch: got hidden=%d full=%d want=%d", len(hidden), len(full), len(names))
	}
	for i, name := range names {
		h, f := hidden[i], full[i]
		if h.Crash != "" || strings.Contains(h.Stderr, "Traceback") || strings.Contains(h.Stderr, "ModuleNotFoundError") {
			t.Errorf("%s: crash/traceback under shlex=None: crash=%q stderr=%q", name, h.Crash, h.Stderr)
		}
		if h != f {
			t.Errorf("%s: shlex=None %+v != full %+v", name, h, f)
		}
	}
}

// TestGuardsRunWithoutShlex_Negative_PlantedShlexImport proves the shlex=None harness rejects a planted shlex import.
func TestGuardsRunWithoutShlex_Negative_PlantedShlexImport(t *testing.T) {
	interpreter := testsupport.PythonInterpreter(t)
	planted := filepath.Join(t.TempDir(), "planted_shlex_guard.py")
	src := "import shlex\nimport sys\nsys.exit(0)\n"
	if err := os.WriteFile(planted, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	res, _ := runGuardWithHiddenShlex(t, interpreter, planted, t.TempDir(), nil, nil, conflictGuardEnv())
	if res.exit == 0 || !bytes.Contains(res.stderr, []byte("shlex")) {
		t.Fatalf("planted import shlex was not rejected under shlex=None: exit=%d stderr=%q", res.exit, res.stderr)
	}
}

// disallowedGuardImports scans Python guard source lines and reports imports outside allowedGuardModules.
func disallowedGuardImports(name string, src []byte) []string {
	var findings []string
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	for idx, rawLine := range strings.Split(text, "\n") {
		lineNo := idx + 1
		code, _, _ := strings.Cut(rawLine, "#")
		if strings.Contains(code, "__import__") {
			findings = append(findings, fmt.Sprintf("%s:%d: dynamic __import__ prohibited", name, lineNo))
		}
		for _, stmt := range strings.Split(code, ";") {
			findings = appendStmtImportFindings(findings, name, lineNo, strings.TrimSpace(stmt))
		}
	}
	return findings
}

// appendStmtImportFindings inspects one trimmed statement for import or from-import clauses.
func appendStmtImportFindings(findings []string, name string, lineNo int, stmt string) []string {
	if m := pyImportLineRE.FindStringSubmatch(stmt); m != nil {
		for _, item := range strings.Split(m[1], ",") {
			fields := strings.Fields(item)
			if len(fields) == 0 {
				continue
			}
			root, _, _ := strings.Cut(fields[0], ".")
			if !allowedGuardModules[root] {
				findings = append(findings, fmt.Sprintf("%s:%d: disallowed import %q", name, lineNo, root))
			}
		}
		return findings
	}
	if m := pyFromLineRE.FindStringSubmatch(stmt); m != nil {
		root, _, _ := strings.Cut(m[1], ".")
		if strings.HasPrefix(m[1], ".") || !allowedGuardModules[root] {
			findings = append(findings, fmt.Sprintf("%s:%d: disallowed from-import %q", name, lineNo, m[1]))
		}
	}
	return findings
}

// TestGuardSourcesImportAllowList ensures engine and emitted block_evasion.py import only main-guard modules.
func TestGuardSourcesImportAllowList(t *testing.T) {
	currentFixture := filepath.Join("..", "adopt", "testdata", "evasion", "current-rendering.block_evasion.py")
	for _, path := range []string{pythonGuard, emittedPythonGuard, currentFixture} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := disallowedGuardImports(path, raw); len(got) > 0 {
			t.Errorf("%s contains disallowed imports: %v", path, got)
		}
	}
}

// TestGuardSourcesImportAllowList_3D covers positive allowed imports, negative planted imports and boundary inputs.
func TestGuardSourcesImportAllowList_3D(t *testing.T) {
	allowedSrc := []byte(strings.Join([]string{
		"import sys",
		"import os, re, json",
		"from pathlib import Path",
		"import shutil",
		"import subprocess as sp  # comment mentioning import shlex",
	}, "\n"))
	if got := disallowedGuardImports("ok.py", allowedSrc); len(got) != 0 {
		t.Fatalf("positive: allowed main-guard imports flagged: %v", got)
	}
	for label, planted := range map[string]string{
		"bare_shlex":     "import shlex\n",
		"multi_import":   "import os, shlex\n",
		"semicolon":      "import sys; import shlex\n",
		"from_shlex":     "from shlex import split\n",
		"dotted_import":  "import urllib.parse\n",
		"relative_from":  "from .helper import lex\n",
		"dynamic_import": "mod = __import__('shlex')\n",
	} {
		if got := disallowedGuardImports(label+".py", []byte(planted)); len(got) == 0 {
			t.Errorf("negative (%s): planted disallowed import %q went undetected", label, planted)
		}
	}
	if got := disallowedGuardImports("empty.py", nil); len(got) != 0 {
		t.Fatalf("boundary: empty source flagged: %v", got)
	}
}

// TestPosixWordSplitterDirect3D exercises PosixWordSplitter directly under shlex=None on quotes,
// double-quote backslash rules, unquoted escapes, comments, empty quotes and unterminated inputs.
func TestPosixWordSplitterDirect3D(t *testing.T) {
	interpreter := testsupport.PythonInterpreter(t)
	const probe = `import runpy, sys
sys.modules["shlex"] = None
mod = runpy.run_path(sys.argv[1])
cls = mod["PosixWordSplitter"]

def collect(src):
    sp = cls(src, punctuation_chars="();<>|&\n")
    out = []
    for _ in range(len(src) + 2):
        tok, is_op, is_fd, ok = sp.next_token()
        if tok is not None:
            out.append((tok, is_op, is_fd))
        if not ok:
            return out, False
        if tok is None:
            return out, True
    raise AssertionError("unbounded splitter")

assert collect("a 'b c' \"d\\\"e\\\\f\\$g\\nh\" '' \"\"") == (
    [("a", False, False), ("b c", False, False), ('d"e\\f$g\\nh', False, False), ("", False, False), ("", False, False)],
    True,
)
assert collect("x\\ y\\;z foo#bar # comment\n2>&1") == (
    [("x y;z", False, False), ("foo#bar", False, False), ("\n", True, False), ("2", False, True), (">&", True, False), ("1", False, False)],
    True,
)
assert collect("git merge 'unclosed") == ([("git", False, False), ("merge", False, False)], False)
assert collect('git merge "unclosed') == ([("git", False, False), ("merge", False, False)], False)
assert collect("git merge \\") == ([("git", False, False), ("merge", False, False)], False)
assert collect("") == ([], True)
`
	for _, rel := range []string{pythonGuard, emittedPythonGuard} {
		scriptAbs, err := filepath.Abs(rel)
		if err != nil {
			t.Fatal(err)
		}
		res, runErr := util.RunCommandBytes(testsupport.DeadlineContext(t), "", interpreter, 1<<16, "-I", "-B", "-c", probe, scriptAbs)
		if runErr != nil {
			t.Fatalf("%s direct PosixWordSplitter check failed: %v: %s", rel, runErr, res.Stderr)
		}
	}
}
