// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package testsupport

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// pythonProbe writes the running interpreter's own path, once json and re import.
const pythonProbe = `import json, os, re, sys; sys.stdout.buffer.write(os.fsencode(sys.executable))`

// PythonExecutable starts the interpreter command at path and returns the interpreter it runs,
// sys.executable. A version manager's python3 is a launcher that needs its own environment to
// find Python: a test that starts the launcher with a narrowed environment gets the launcher's
// warnings or its failure in place of the program's output, and a program naming its
// interpreter names another file than the one the test started.
func PythonExecutable(ctx context.Context, path string) (string, error) {
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	result, err := util.RunCommandBytes(bounded, "", path, 4096, "-B", "-c", pythonProbe)
	if err != nil {
		return "", fmt.Errorf("probe Python interpreter %s: %w", path, err)
	}
	executable := string(result.Stdout)
	if !filepath.IsAbs(executable) {
		return "", fmt.Errorf("probe Python interpreter %s: it reports %q as its executable, want an absolute path", path, executable)
	}
	return executable, nil
}

// PythonInterpreter returns the interpreter behind the first python3 or python on PATH that
// starts and imports json and re, or skips the test with the reason (HISS-21).
func PythonInterpreter(t testing.TB) string {
	t.Helper()
	for _, name := range []string{"python3", "python"} {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		if executable, err := PythonExecutable(context.Background(), path); err == nil {
			return executable
		}
	}
	t.Skip("no working python3 or python on PATH; Python programs cannot run on this leg")
	return ""
}

// PythonText returns what a Python program wrote to sys.stdout or sys.stderr with LF line
// endings. CPython opens those text streams with newline=None on Windows
// (Python/pylifecycle.c, create_stdio), so each "\n" the program writes arrives as "\r\n"
// there and as "\n" everywhere else. A test comparing Python output with Go output byte for
// byte would compare the host's line ending, not the text. One consistent style is accepted;
// mixed endings or a lone carriage return are an error, never repaired.
func PythonText(stream []byte) ([]byte, error) {
	text, _, err := util.NormalizeLineEndingsStrict(string(stream))
	if err != nil {
		return nil, err
	}
	return []byte(text), nil
}

// windowsNewlineLauncher runs the script named by its first placeholder as __main__ with
// sys.stdout and sys.stderr translating "\n" to "\r\n", as CPython's standard streams do on
// Windows. Bytes written through the streams' .buffer stay untranslated, as they do there.
const windowsNewlineLauncher = `import runpy
import sys

script = %s
sys.stdout.reconfigure(newline="\r\n")
sys.stderr.reconfigure(newline="\r\n")
sys.argv = [script] + sys.argv[1:]
runpy.run_path(script, run_name="__main__")
`

// WindowsNewlinePython writes a launcher that runs script with the Windows newline
// translation of CPython's standard streams and returns the launcher's path. A test passes
// the launcher where it passed the script, with the same arguments, to prove on any host that
// its comparison of the script's output holds on a Windows leg.
func WindowsNewlinePython(t testing.TB, script string) string {
	t.Helper()
	absolute, err := filepath.Abs(script)
	if err != nil {
		t.Fatalf("resolve %s: %v", script, err)
	}
	literal, err := json.Marshal(absolute)
	if err != nil {
		t.Fatalf("quote %s: %v", absolute, err)
	}
	launcher := filepath.Join(t.TempDir(), "windows_newline_launcher.py")
	source := []byte(fmt.Sprintf(windowsNewlineLauncher, literal))
	if err := os.WriteFile(launcher, source, 0o600); err != nil {
		t.Fatalf("write launcher: %v", err)
	}
	return launcher
}
