// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package flavor_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/flavor"
	"github.com/cordanaLLM/praetor/internal/semver"
	"github.com/cordanaLLM/praetor/internal/toolpins"
	"github.com/cordanaLLM/praetor/internal/util"
)

// runIn runs one command in dir with its own GOBIN, outside any module or workspace.
func runIn(ctx context.Context, t *testing.T, dir, gobin, name string, args ...string) (string, error) {
	t.Helper()
	env, err := util.WithCommandEnvironment(ctx, append(os.Environ(), "GOBIN="+gobin, "GOWORK=off", "GOFLAGS=-p=1"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := util.RunCommandBytes(env, dir, name, util.MaxCommandOutputBytes, args...)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "", ctx.Err()
	}
	return string(result.Stdout) + string(result.Stderr), err
}

// builtVersions reads the module versions go recorded in binary.
func builtVersions(ctx context.Context, t *testing.T, binary string) map[string]string {
	t.Helper()
	out, err := runIn(ctx, t, filepath.Dir(binary), filepath.Dir(binary), "go", "version", "-m", binary)
	if err != nil {
		t.Fatalf("go version -m %s: %v\n%s", binary, err, out)
	}
	versions := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if fields := strings.Fields(line); len(fields) >= 3 && (fields[0] == "mod" || fields[0] == "dep") {
			versions[fields[1]] = fields[2]
		}
	}
	return versions
}

// Positive (#1039): each Go scanner install hint, pasted into a shell in an empty folder outside
// any checkout, installs the version Praetor pins, gosec with a golang.org/x/tools that reads
// current export data.
func TestScannerInstallHints_Positive_RunInAnEmptyFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the hint is run through sh")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("Go toolchain absent: %v", err)
	}
	pins := map[string]struct{ module, version string }{
		"govulncheck": {"golang.org/x/vuln", toolpins.GovulnVersion},
		"gosec":       {"github.com/securego/gosec/v2", toolpins.GosecVersion},
	}
	for _, item := range (&flavor.GoLibraryFlavor{}).RequiredToolchains() {
		pin, scanner := pins[item.Binary]
		if !scanner {
			continue
		}
		t.Run(item.Binary, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
			defer cancel()
			empty, gobin := t.TempDir(), t.TempDir()
			out, err := runIn(ctx, t, empty, gobin, "sh", "-c", item.InstallGuide)
			if err != nil && isNetworkFailure(out) {
				t.Skipf("module proxy unreachable: %v\n%s", err, out)
			}
			if err != nil {
				t.Fatalf("hint %q fails in an empty folder: %v\n%s", item.InstallGuide, err, out)
			}
			versions := builtVersions(ctx, t, filepath.Join(gobin, item.Binary))
			if versions[pin.module] != pin.version {
				t.Errorf("hint %q installed %s %s, want the pin %s", item.InstallGuide, pin.module, versions[pin.module], pin.version)
			}
			assertExportDataFloor(t, versions["golang.org/x/tools"])
		})
	}
}

// assertExportDataFloor checks the golang.org/x/tools a scanner was built with.
func assertExportDataFloor(t *testing.T, version string) {
	t.Helper()
	got, okGot := semver.Parse(version)
	floor, okFloor := semver.Parse(toolpins.XToolsFloor)
	if !okGot || !okFloor || semver.Compare(got, floor) < 0 {
		t.Errorf("built with golang.org/x/tools %q, below the floor %s", version, toolpins.XToolsFloor)
	}
}
