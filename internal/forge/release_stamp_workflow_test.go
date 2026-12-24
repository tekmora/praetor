// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// stampStep returns the release job's step that reads the built binaries' stamps, and whether it
// runs after the build and before anything is published.
func stampStep(t *testing.T) string {
	t.Helper()
	workflows, _ := engineWorkflows(t)
	var spec workflowSpec
	if err := yaml.Unmarshal(workflows["release-binaries.yml"], &spec); err != nil {
		t.Fatal(err)
	}
	steps := spec.Jobs["goreleaser"].Steps
	built := false
	for i := 0; i < len(steps) && i < maxStepsPerJob; i++ {
		text := releaseStepText(steps[i])
		built = built || strings.Contains(text, "goreleaser release")
		if strings.Contains(steps[i].Run, "vcs.modified=false") {
			if !built {
				t.Fatal("the stamp check runs before the build")
			}
			return steps[i].Run
		}
		if publishMarker.match(text) {
			break
		}
	}
	t.Fatal("release-binaries.yml has no step refusing a dirty stamp between the build and publication (#2252)")
	return ""
}

// stampRepository is a committed one-command module whose build Go stamps from git.
func stampRepository(t *testing.T) (string, context.Context) {
	t.Helper()
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	t.Cleanup(cancel)
	env := append(testsupport.HermeticGitEnv(t), testsupport.GoCacheEnv()...)
	ctx, err := util.WithCommandEnvironment(ctx, append(env, "GOFLAGS=-p=1", "GOWORK=off", "CGO_ENABLED=0"))
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"go.mod": "module example.com/stamped\n\ngo 1.24\n", "main.go": "package main\n\nfunc main() {}\n", ".gitignore": "/dist/\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"init", "-q", "-b", "main"}, {"add", "-A"},
		{"-c", "user.name=stamp", "-c", "user.email=stamp@example.invalid", "commit", "-q", "-m", "seed"},
	} {
		if out, err := util.RunCommand(ctx, dir, "git", args...); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	return dir, ctx
}

// buildListed builds the module into dist as GoReleaser lays it out and records it.
func buildListed(t *testing.T, ctx context.Context, dir string, artifactType string) {
	t.Helper()
	path := "dist/stamped_linux_amd64_v1/stamped"
	if out, err := util.RunCommand(ctx, dir, "go", "build", "-o", path, "."); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	data, err := json.Marshal([]map[string]string{{"type": artifactType, "path": path}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dist", "artifacts.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Positive, Negative and Boundary (#2252): the release job's own step passes a clean binary,
// refuses one built from a changed checkout, and refuses a run that listed no binary.
func TestReleaseStampCheck_PositiveNegativeBoundary(t *testing.T) {
	step := stampStep(t)
	if runtime.GOOS == "windows" {
		t.Skip("the release job runs on Linux")
	}
	for _, tool := range []string{"bash", "jq", "go", "git"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is required: %v", tool, err)
		}
	}
	dir, ctx := stampRepository(t)
	check := func() (string, error) {
		result, err := util.RunCommandBytes(ctx, dir, "bash", util.MaxCommandOutputBytes, "-e", "-c", step)
		return string(result.Stdout) + string(result.Stderr), err
	}
	buildListed(t, ctx, dir, "Binary")
	if out, err := check(); err != nil {
		t.Fatalf("clean binary refused: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(dir, "planted.txt"), []byte("untracked\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	buildListed(t, ctx, dir, "Binary")
	if out, err := check(); err == nil || !strings.Contains(out, "stamped_linux_amd64_v1/stamped") || !strings.Contains(out, "vcs.modified=true") {
		t.Errorf("dirty binary: %v; want a refusal naming it and its stamp\n%s", err, out)
	}
	buildListed(t, ctx, dir, "Archive")
	if out, err := check(); err == nil || !strings.Contains(out, "no binary") {
		t.Errorf("no listed binary: %v; want a refusal\n%s", err, out)
	}
}
