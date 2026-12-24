// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package govuln

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// helperToolchainVariable carries the fake toolchain's version to the helper process.
const helperToolchainVariable = "PRAETOR_TEST_GOVULN_TOOLCHAIN"

// govulncheckTag is the pattern govulncheck matches a Go version against before it gives the
// standard library a version: tagRegexp in internal/semver/semver.go of golang.org/x/vuln
// v1.10.0. A version that does not match leaves the standard library without one, so no
// standard library advisory applies.
var govulncheckTag = regexp.MustCompile(`^go(\d+\.\d+)(\.\d+|)((beta|rc|-pre)(\d+))?$`)

// stdlibStream is a symbol scan under goVersion as govulncheck prints it: its configuration,
// and one called standard library symbol when it reads a release in goVersion.
func stdlibStream(goVersion string) string {
	quoted, err := json.Marshal(goVersion)
	if err != nil {
		return ""
	}
	stream := `{"config": {"protocol_version": "v1.0.0", "scanner_name": "govulncheck", ` +
		`"scanner_version": "v1.10.0", "go_version": ` + string(quoted) +
		`, "scan_level": "symbol", "scan_mode": "source"}}`
	if fields := strings.Fields(goVersion); len(fields) > 0 && govulncheckTag.MatchString(fields[0]) {
		stream += `{"finding": {"osv": "GO-2026-0001", "fixed_version": "v1.99.0", "trace": [` +
			`{"module": "stdlib", "version": "v1.27.1", "package": "net/http", "function": "Get"}]}}`
	}
	return stream
}

// TestHelperGovulncheck is not a test: run as a child process it stands in for govulncheck,
// which scans under GOVERSION from its environment and otherwise under the toolchain's version
// (prepareConfig in internal/scan/run.go of golang.org/x/vuln v1.10.0).
func TestHelperGovulncheck(t *testing.T) {
	toolchain, helper := os.LookupEnv(helperToolchainVariable)
	if !helper {
		return
	}
	if set := os.Getenv("GOVERSION"); set != "" {
		toolchain = set
	}
	fmt.Print(stdlibStream(toolchain))
	os.Exit(0)
}

// fakeToolchain answers what the gate runs under a Go toolchain whose version is version:
// `go env GOVERSION`, and the scanner, started as a real child process so that the environment
// the gate sets for it reaches it as it reaches govulncheck.
func fakeToolchain(version string) Runner {
	return func(ctx context.Context, dir, name string, args ...string) (string, error) {
		if versionProbe(name, args) {
			return version, nil
		}
		childCtx, err := util.WithCommandEnvironmentEntry(ctx, helperToolchainVariable, version)
		if err != nil {
			return "", err
		}
		return util.RunCommand(childCtx, dir, os.Args[0], "-test.run=^TestHelperGovulncheck$")
	}
}

// checkUnder runs the gate over an empty module under the fake toolchain version.
func checkUnder(t *testing.T, version string) (*Report, error) {
	t.Helper()
	return Check(t.Context(), Options{Dir: module(t, ""), Run: fakeToolchain(version),
		Now: func() time.Time { return testNow }})
}

// mustScanRelease fails unless the gate under version failed the standard library advisory and
// named release as what it scanned against.
func mustScanRelease(t *testing.T, version, release string) {
	t.Helper()
	report, err := checkUnder(t, version)
	mustFail(t, report, err, "GO-2026-0001: net/http.Get is called")
	if !strings.Contains(report.Summary(), "standard library "+release) {
		t.Errorf("summary under %q does not name release %s: %q", version, release, report.Summary())
	}
}

// Negative (planted defect, #1038): a toolchain version with a GOEXPERIMENT suffix left the
// standard library without a version, and the gate passed with its advisories dropped.
func TestCheck_Negative_SuffixedToolchainStillFailsStdlibAdvisory(t *testing.T) {
	mustScanRelease(t, "go1.27.1-X:nodwarf5", "go1.27.1")
}

// Positive: a release toolchain is scanned against itself.
func TestCheck_Positive_ReleaseToolchainScansItself(t *testing.T) {
	mustScanRelease(t, "go1.27.1", "go1.27.1")
}

// Boundary: every suffix form Go itself strips from a toolchain name (FromToolchain,
// cmd/go/internal/gover) is scanned against the release before it, pre-releases included.
func TestCheck_Boundary_SuffixFormsScanTheRelease(t *testing.T) {
	for version, release := range map[string]string{
		"go1.27rc1-X:nodwarf5":    "go1.27rc1",
		"go1.27.1 X:boringcrypto": "go1.27.1",
		"go1.27.1-bigcorp":        "go1.27.1",
		"go1.27-X:nodwarf5":       "go1.27",
		"go1.21-pre3":             "go1.21-pre3",
	} {
		t.Run(version, func(t *testing.T) { mustScanRelease(t, version, release) })
	}
}

// Negative: a version that names no released Go is no verdict, never a pass, and the error
// names the toolchain.
func TestCheck_Negative_UnknownReleaseIsNoVerdict(t *testing.T) {
	for _, version := range []string{
		"devel go1.28-4f1c2a9 Tue Dec 1 10:00:00 2026 +0000",
		"go1.28-devel_4f1c2a9 Tue Dec 1 10:00:00 2026 +0000",
		"go1.27.1+custom", "go1.27.1.9", "go1.0", "go1.0-X:nodwarf5", "gotip", "",
	} {
		report, err := checkUnder(t, version)
		if !errors.Is(err, ErrScanIncomplete) || report != nil {
			t.Errorf("%q: report %v, err %v; want ErrScanIncomplete and no report", version, report, err)
			continue
		}
		if !strings.Contains(err.Error(), fmt.Sprintf("%q", version)) {
			t.Errorf("%q: the error does not name the toolchain: %v", version, err)
		}
	}
}

// Negative: a scanner that reports another Go version than the release the gate gave it, as one
// the environment did not reach does (a container), is no verdict; so is one that reports none.
func TestCheck_Negative_ScannerUnderAnotherVersionIsNoVerdict(t *testing.T) {
	for name, reported := range map[string]string{
		"suffixed": "go1.27.1-X:nodwarf5", "older release": "go1.26.0", "none": "",
	} {
		run := func(_ context.Context, _, command string, args ...string) (string, error) {
			if versionProbe(command, args) {
				return "go1.27.1", nil
			}
			return stdlibStream(reported), nil
		}
		report, err := Check(t.Context(), Options{Dir: module(t, ""), Run: run})
		if !errors.Is(err, ErrScanIncomplete) || report != nil {
			t.Errorf("%s: report %v, err %v; want ErrScanIncomplete and no report", name, report, err)
		}
	}
}
