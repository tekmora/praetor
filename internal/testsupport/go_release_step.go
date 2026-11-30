// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package testsupport

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/util"
)

// GoReleaseProducer finds the preceding step whose go-version output the call consumes.
func GoReleaseProducer(call ghworkflow.Step, preceding []ghworkflow.Step) (ghworkflow.Step, bool) {
	input, ok := call.With["go-version"].(string)
	if !ok || len(preceding) > ghworkflow.MaxStepsPerJob {
		return ghworkflow.Step{}, false
	}
	for _, step := range preceding {
		if step.ID != "" && input == "${{ steps."+step.ID+".outputs.go-version }}" {
			return step, true
		}
	}
	return ghworkflow.Step{}, false
}

// RunGoReleaseStep runs the workflow's bash producer in a fixture module. It returns
// GITHUB_OUTPUT verbatim, the command log and the exit code, including on refusal.
func RunGoReleaseStep(t *testing.T, body, directives string) (string, string, int) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the adoption release producer runs in bash on an Ubuntu runner")
	}
	home := t.TempDir()
	disableGoTelemetry(t, home)
	dir := t.TempDir()
	output := filepath.Join(t.TempDir(), "github_output")
	if err := os.WriteFile(output, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	module := "module example.org/adopter\n\n" + directives + "\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(module), 0o600); err != nil {
		t.Fatal(err)
	}
	goCommand, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("the adoption release producer needs the go command on PATH: %v", err)
	}
	env := []string{
		"PATH=" + filepath.Dir(goCommand) + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + home, "XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
		"GOENV=off", "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off",
		"GITHUB_OUTPUT=" + output, "GITHUB_STEP_SUMMARY=" + filepath.Join(t.TempDir(), "summary"),
	}
	ctx, err := util.WithCommandEnvironment(DeadlineContext(t), env)
	if err != nil {
		t.Fatal(err)
	}
	result, runErr := util.RunCommandBytes(ctx, dir, "bash", util.MaxCommandOutputBytes, "-e", "-o", "pipefail", "-c", body)
	code := 0
	if runErr != nil {
		var exit *exec.ExitError
		if !errors.As(runErr, &exit) || ctx.Err() != nil {
			t.Fatalf("execute release producer: %v", runErr)
		}
		code = exit.ExitCode()
	}
	raw, err := util.ReadFileLimited(output, util.MaxCommandOutputBytes)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw), string(result.Stdout) + string(result.Stderr), code
}

// disableGoTelemetry writes Go's telemetry mode file as off under the user config
// directories of the temporary home (Linux $XDG_CONFIG_HOME, macOS Library/Application
// Support). Go telemetry otherwise writes counter files into the home while the test's
// TempDir cleanup runs, and the cleanup fails with "directory not empty".
func disableGoTelemetry(t *testing.T, home string) {
	t.Helper()
	for _, config := range []string{".config", filepath.Join("Library", "Application Support")} {
		rel := filepath.Join(config, "go", "telemetry")
		if err := util.MkdirConfined(home, rel, util.SecureDirPerm); err != nil {
			t.Fatalf("create the Go telemetry directory %s: %v", rel, err)
		}
		dir := filepath.Join(home, rel)
		if err := os.WriteFile(filepath.Join(dir, "mode"), []byte("off"), 0o600); err != nil {
			t.Fatalf("turn Go telemetry off in %s: %v", dir, err)
		}
	}
}
