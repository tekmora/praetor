// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package apicompat

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/semver"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	goListExportTimeout = 2 * time.Minute
	minLinkerCheckGo    = "1.27.4"
	linkerInputFragment = "in #cgo LDFLAGS"
)

// skipUnlessGo1274LinkerCheck skips unless CGO is available with a C compiler and the
// installed Go toolchain is at least Go 1.27.4, where the local -L linker-input check runs.
func skipUnlessGo1274LinkerCheck(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("go command absent: %v", err)
	}
	if cgoDisabled(t) {
		t.Skip("go env CGO_ENABLED=0 (the environment or the GOENV file)")
	}
	if cc := os.Getenv("CC"); cc != "" {
		if _, err := exec.LookPath(cc); err != nil {
			t.Skipf("CC=%s not on PATH: %v", cc, err)
		}
	} else if _, err := exec.LookPath("gcc"); err != nil {
		if _, err2 := exec.LookPath("clang"); err2 != nil {
			t.Skipf("no C compiler on PATH (gcc: %v, clang: %v)", err, err2)
		}
	}
	installed, ok := parseGoEnvVersion(t)
	if !ok {
		t.Skip("GOVERSION is not a release toolchain version")
	}
	floor, okFloor := semver.Parse(minLinkerCheckGo)
	if !okFloor || semver.Compare(installed, floor) < 0 {
		t.Skipf("installed Go is below %s for the linker-input check", minLinkerCheckGo)
	}
}

// parseGoEnvVersion reads go env GOVERSION and parses its release triple (before experiment suffix).
// goEnvValue reads one effective go env value, the environment and the GOENV file together; a variable so a test can plant
// the answer.
var goEnvValue = func(ctx context.Context, key string) (string, error) {
	return util.RunCommand(ctx, "", "go", "env", key)
}

// cgoDisabled reports whether the toolchain builds without cgo: go env CGO_ENABLED is 0. The environment alone misses a
// go env -w CGO_ENABLED=0, and the canary's import "C" fixture then lists no package and reads as a pass.
func cgoDisabled(t *testing.T) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	raw, err := goEnvValue(ctx, "CGO_ENABLED")
	if err != nil {
		t.Skipf("go env CGO_ENABLED: %v", err)
	}
	return strings.TrimSpace(raw) == "0"
}

func parseGoEnvVersion(t *testing.T) (semver.Version, bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	raw, err := util.RunCommand(ctx, "", "go", "env", "GOVERSION")
	if err != nil {
		t.Skipf("go env GOVERSION: %v", err)
	}
	release := strings.TrimPrefix(strings.Split(strings.TrimSpace(raw), "-")[0], "go")
	return semver.Parse(release)
}

// linkerCanaryBaseEnv removes inherited temp and module-cache settings so the test can set its own roots.
func linkerCanaryBaseEnv(env []string) []string {
	return util.FilterEnvironment(env, func(name string) bool {
		switch strings.ToUpper(name) {
		case "TMPDIR", "TMP", "TEMP", "GOTMPDIR", "GOMODCACHE":
			return true
		default:
			return false
		}
	})
}

// writeCgoLinkerCanaryModule writes a one-package module whose cgo LDFLAGS pass -L with linkDir. The path has forward
// slashes: go/build refuses a backslash in a #cgo line as a malformed argument, so on Windows the linker-input check
// under test was never reached. That check cleans the path itself.
func writeCgoLinkerCanaryModule(t *testing.T, dir, linkDir string) string {
	t.Helper()
	modDir := filepath.Join(dir, "mod")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission, go_file-permissions_rule-mkdir -- the fixture module tree needs owner traversal to write sibling go.mod and cgo files.
	if err := os.MkdirAll(filepath.Join(modDir, "native"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/apicompat-tmpdir-canary\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cgo := fmt.Sprintf("package native\n\n// #cgo LDFLAGS: -L%q\nimport \"C\"\n\nfunc N() int { return 0 }\n", filepath.ToSlash(linkDir))
	if err := os.WriteFile(filepath.Join(modDir, "native", "lib.go"), []byte(cgo), 0o600); err != nil {
		t.Fatal(err)
	}
	return modDir
}

// plantLinkerTrapArchive drops an invalid _pkg_.a under the private linkDir so the local -L scan fails.
func plantLinkerTrapArchive(t *testing.T, linkDir string) {
	t.Helper()
	buildDir, err := os.MkdirTemp(linkDir, "go-build")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(buildDir); err != nil {
			t.Errorf("remove planted trap %s: %v", buildDir, err)
		}
	})
	if err := os.WriteFile(filepath.Join(buildDir, "_pkg_.a"), []byte("not-an-archive"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// runGoListExport runs go list -export in moduleDir with extra env and returns exit code and output.
func runGoListExport(t *testing.T, moduleDir string, extra []string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), goListExportTimeout)
	defer cancel()
	cmdCtx, err := util.WithCommandEnvironment(ctx, extra)
	if err != nil {
		t.Fatalf("command environment: %v", err)
	}
	res, err := util.RunCommandBytes(cmdCtx, moduleDir, "go", util.MaxCommandOutputBytes, "list", "-export", "./...")
	combined := string(res.Stdout) + string(res.Stderr)
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, combined
	case errors.As(err, &exit):
		return exit.ExitCode(), combined
	default:
		t.Fatalf("go list -export: %v\n%s", err, combined)
		return 0, combined
	}
}

// The same -L directory must be scanned when it is the child's temp root and must not
// be treated as local when the child's temp root is its sibling.
func TestGoListExportTmpdirLinkerCanary(t *testing.T) {
	skipUnlessGo1274LinkerCheck(t)
	linkDir := t.TempDir()
	otherTemp := t.TempDir()
	fixtureDir := t.TempDir()
	moduleDir := writeCgoLinkerCanaryModule(t, fixtureDir, linkDir)
	plantLinkerTrapArchive(t, linkDir)

	// Keep the rest of the harness environment, but keep both temp roots outside GOMODCACHE.
	baseEnv := append(linkerCanaryBaseEnv(os.Environ()), "GOMODCACHE="+filepath.Join(fixtureDir, "modcache"))
	tempEnv := func(dir string) []string {
		// Windows uses TMP and TEMP rather than TMPDIR.
		return slices.Concat(baseEnv, []string{"TMPDIR=" + dir, "TMP=" + dir, "TEMP=" + dir})
	}
	status, out := runGoListExport(t, moduleDir, tempEnv(linkDir))
	if status == 0 {
		t.Fatalf("TMPDIR=linkDir: status 0, want failure with %q:\n%s", linkerInputFragment, out)
	}
	if !strings.Contains(out, linkerInputFragment) {
		t.Fatalf("TMPDIR=linkDir: output lacks %q:\n%s", linkerInputFragment, out)
	}
	if status, out := runGoListExport(t, moduleDir, tempEnv(otherTemp)); status != 0 {
		t.Fatalf("TMPDIR=otherTemp: status %d, want 0:\n%s", status, out)
	}
}

// Negative: an effective CGO_ENABLED=0, set by go env -w, skips the canary although the environment holds none.
// Positive: an effective 1 keeps the guard open. Boundary: a go env that cannot answer skips by name.
func TestCgoDisabledReadsTheEffectiveSetting(t *testing.T) {
	t.Setenv("CGO_ENABLED", "")
	saved := goEnvValue
	t.Cleanup(func() { goEnvValue = saved })
	answer := func(out string, err error) func(context.Context, string) (string, error) {
		return func(_ context.Context, key string) (string, error) {
			if key != "CGO_ENABLED" {
				t.Errorf("go env %s asked, want CGO_ENABLED", key)
			}
			return out, err
		}
	}
	goEnvValue = answer("0\n", nil)
	if !cgoDisabled(t) {
		t.Error("go env CGO_ENABLED=0 with an empty environment must read as disabled")
	}
	goEnvValue = answer("1\n", nil)
	if cgoDisabled(t) {
		t.Error("go env CGO_ENABLED=1 must keep the canary enabled")
	}
	goEnvValue = answer("", errors.New("planted go env failure"))
	var skipped bool
	t.Run("unanswered", func(sub *testing.T) {
		defer func() { skipped = sub.Skipped() }()
		cgoDisabled(sub)
	})
	if !skipped {
		t.Error("a go env that cannot answer must skip by name")
	}
	var asked []string
	goEnvValue = func(_ context.Context, key string) (string, error) {
		asked = append(asked, key)
		return "0\n", nil
	}
	skipped = false
	t.Run("guard", func(sub *testing.T) {
		defer func() { skipped = sub.Skipped() }()
		skipUnlessGo1274LinkerCheck(sub)
	})
	if !skipped || !slices.Contains(asked, "CGO_ENABLED") {
		t.Errorf("the canary guard must ask go env CGO_ENABLED and skip on 0: skipped %v, asked %v", skipped, asked)
	}
}
