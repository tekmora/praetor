// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package testsupport

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// shfmtPackage is the shfmt command tools/go/go.mod pins.
const shfmtPackage = "mvdan.cc/sh/v3/cmd/shfmt"

// PinnedShfmt builds the shfmt tools/go/go.mod pins and returns its path. shfmt releases lay
// out the same text differently, so a test of a layout names the release it holds for. A build
// that fails fails the test: the shfmt on PATH, whatever its version, is never used instead.
func PinnedShfmt(t testing.TB) string {
	t.Helper()
	path, err := buildPinnedTool(t.Context(), t.TempDir(), "shfmt", shfmtPackage)
	if err != nil {
		t.Fatalf("pinned shfmt unavailable: %v", err)
	}
	return path
}

// buildPinnedTool builds the Go command pkg at the version tools/go/go.mod pins into dir as
// the executable called name and returns its path.
func buildPinnedTool(ctx context.Context, dir, name, pkg string) (string, error) {
	repoRoot, err := findRepoRoot()
	if err != nil {
		return "", fmt.Errorf("resolve repository root: %w", err)
	}
	output := filepath.Join(dir, ExecutableName(name))
	bounded, cancel := context.WithTimeout(ctx, buildTimeout)
	defer cancel()
	environ := os.Environ()
	if modCache := systemGoModCache(bounded); modCache != "" {
		environ = append(environ, "GOMODCACHE="+modCache)
	}
	buildCtx, err := util.WithCommandEnvironment(bounded, environ)
	if err != nil {
		return "", fmt.Errorf("set %s build environment: %w", name, err)
	}
	res, err := util.RunCommandBytes(buildCtx, repoRoot, "go", util.MaxCommandOutputBytes,
		"build", "-modfile="+filepath.Join(repoRoot, "tools", "go", "go.mod"), "-o", output, pkg)
	if err != nil {
		return "", util.CommandDiagnostic(fmt.Errorf("build pinned %s: %w", name, err), res.Stderr)
	}
	return output, nil
}

// systemGoModCache is the module cache that go itself names, empty when it names none within ten seconds.
func systemGoModCache(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := util.RunCommand(ctx, "", "go", "env", "GOMODCACHE")
	if err == nil {
		return strings.TrimSpace(out)
	}
	return ""
}

// findRepoRoot locates the root of the repository holding tools/go/go.mod.
func findRepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("getwd: %w", err)
	}
	for i := 0; i < 10; i++ {
		target := filepath.Join(dir, "tools", "go", "go.mod")
		if _, statErr := os.Stat(target); statErr == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return filepath.Abs(filepath.Join("..", ".."))
}
