// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package testsupport

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

func TestPythonTextFoldsOneLineEndingStyle(t *testing.T) {
	for name, stream := range map[string]string{
		"LF":   "refused\nsecond\n",
		"CRLF": "refused\r\nsecond\r\n",
	} {
		got, err := PythonText([]byte(stream))
		if err != nil || string(got) != "refused\nsecond\n" {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
}

func TestPythonTextRejectsMixedEndingsAndLoneCarriageReturns(t *testing.T) {
	for name, stream := range map[string]string{
		"mixed":     "refused\r\nsecond\n",
		"lone CR":   "refused\rsecond\n",
		"CR at end": "refused\r",
	} {
		if got, err := PythonText([]byte(stream)); err == nil {
			t.Errorf("%s: %q passed as %q", name, stream, got)
		}
	}
}

func TestPythonTextBoundaryEmptyAndUnterminated(t *testing.T) {
	for _, stream := range [][]byte{nil, {}, []byte("no newline")} {
		got, err := PythonText(stream)
		if err != nil || !bytes.Equal(got, stream) {
			t.Errorf("%q: got %q, %v", stream, got, err)
		}
	}
}

// runPython runs script under the interpreter with argv and returns stdout and stderr.
func runPython(t *testing.T, interpreter, script string, argv ...string) (stdout, stderr []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	result, err := util.RunCommandBytes(ctx, "", interpreter, 4096, append([]string{"-B", script}, argv...)...)
	if err != nil {
		t.Fatalf("run %s: %v (stderr %q)", script, err, result.Stderr)
	}
	return result.Stdout, result.Stderr
}

// TestWindowsNewlinePythonTranslatesTextStreamsOnly runs one script directly and through the
// launcher, from a directory whose name needs quoting in the launcher's source where the
// filesystem allows one: through the launcher the text streams end lines in CRLF on every
// host, the .buffer bytes and the arguments arrive unchanged, and __name__ is __main__. Read as
// text, the direct and the launched stderr are the same.
func TestWindowsNewlinePythonTranslatesTextStreamsOnly(t *testing.T) {
	interpreter := PythonInterpreter(t)
	dir := filepath.Join(t.TempDir(), `quote " and \ back`)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		dir = t.TempDir() // Windows refuses a quote in a name; its paths carry backslashes anyway.
	}
	script := filepath.Join(dir, "probe.py")
	source := "import sys\nif __name__ == \"__main__\":\n    sys.stderr.write(sys.argv[1] + \"\\n\")\n    sys.stdout.buffer.write(b\"marker\\n\")\n"
	if err := os.WriteFile(script, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr := runPython(t, interpreter, WindowsNewlinePython(t, script), "refused")
	if string(stderr) != "refused\r\n" || string(stdout) != "marker\n" {
		t.Errorf("through the launcher: stderr %q, stdout %q", stderr, stdout)
	}
	if text, err := PythonText(stderr); err != nil || string(text) != "refused\n" {
		t.Errorf("launcher stderr read as %q, %v", text, err)
	}
	_, direct := runPython(t, interpreter, script, "refused")
	if text, err := PythonText(direct); err != nil || string(text) != "refused\n" {
		t.Errorf("direct stderr %q read as %q, %v", direct, text, err)
	}
}

func TestWindowsNewlinePythonFailsForAMissingScript(t *testing.T) {
	interpreter := PythonInterpreter(t)
	launcher := WindowsNewlinePython(t, filepath.Join(t.TempDir(), "absent.py"))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if result, err := util.RunCommandBytes(ctx, "", interpreter, 4096, "-B", launcher); err == nil {
		t.Errorf("a missing script ran through the launcher: stdout %q", result.Stdout)
	}
}

func TestPythonInterpreterSkipsWithoutAnInterpreterOnPath(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	skipped := false
	t.Run("lookup", func(t *testing.T) {
		defer func() { skipped = t.Skipped() }()
		t.Errorf("found %q on an empty PATH", PythonInterpreter(t))
	})
	if !skipped {
		t.Error("an empty PATH did not skip the test")
	}
}

// pythonLauncher stands in for a version manager's python3: it runs the interpreter named by
// PRAETOR_TEST_REAL_PYTHON and fails without that variable, as a launcher does in an
// environment that lacks its settings.
const pythonLauncher = `package main

import (
	"fmt"
	"os"
	"os/exec"
)

func main() {
	real := os.Getenv("PRAETOR_TEST_REAL_PYTHON")
	if real == "" {
		fmt.Fprintln(os.Stderr, "launcher: no interpreter is configured")
		os.Exit(1)
	}
	cmd := exec.Command(real, os.Args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		os.Exit(1)
	}
}
`

// TestPythonInterpreterLooksThroughALauncher puts a launcher first on PATH: the interpreter
// returned is the one the launcher runs, and it still starts once the launcher's variable is
// gone, where the launcher itself fails.
func TestPythonInterpreterLooksThroughALauncher(t *testing.T) {
	interpreter := PythonInterpreter(t)
	dir := t.TempDir()
	launcher := BuildExecutable(t, dir, "python3", pythonLauncher)
	t.Setenv("PRAETOR_TEST_REAL_PYTHON", interpreter)
	t.Setenv("PATH", dir)
	var got string
	t.Run("lookup", func(t *testing.T) { got = PythonInterpreter(t) })
	if got == "" {
		// A skip here would pass as "ok": the interpreter found first needed more than its path.
		t.Fatalf("no interpreter found behind the launcher; %s does not start with a narrowed PATH", interpreter)
	}
	if strings.EqualFold(got, launcher) {
		t.Fatalf("got the launcher %s, want the interpreter it runs", got)
	}
	t.Setenv("PRAETOR_TEST_REAL_PYTHON", "")
	if _, err := PythonExecutable(t.Context(), launcher); err == nil {
		t.Error("the launcher started without its variable, so the case proves nothing")
	}
	if _, err := PythonExecutable(t.Context(), got); err != nil {
		t.Errorf("the interpreter needs the launcher's environment: %v", err)
	}
}

// TestPythonExecutableRefusesAProgramThatNamesNoInterpreter: a program that exits 0 without
// printing an absolute path is not taken for an interpreter.
func TestPythonExecutableRefusesAProgramThatNamesNoInterpreter(t *testing.T) {
	for name, source := range map[string]string{
		"silent":   "package main\n\nfunc main() {}\n",
		"relative": "package main\n\nimport \"os\"\n\nfunc main() { os.Stdout.WriteString(\"python3\") }\n",
	} {
		stub := BuildExecutable(t, t.TempDir(), "python3", source)
		if got, err := PythonExecutable(t.Context(), stub); err == nil {
			t.Errorf("%s: %q passed as an interpreter", name, got)
		}
	}
}
