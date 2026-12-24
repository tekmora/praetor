// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package govuln

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// goVersionVariable is the environment variable govulncheck reads before it asks
	// `go env GOVERSION` which standard library to match (prepareConfig in internal/scan/run.go
	// of golang.org/x/vuln v1.9.0 to v1.11.0; no flag sets it).
	goVersionVariable = "GOVERSION"
	// versionTimeout bounds `go env GOVERSION` (HISS-02). Under GOTOOLCHAIN=auto the first go
	// command in a module may download the toolchain the module names.
	versionTimeout = 5 * time.Minute
)

// releasePattern matches a released Go version and, after it, an optional suffix. The release is
// written as govulncheck reads it (tagRegexp in internal/semver/semver.go of golang.org/x/vuln
// v1.10.0); a suffix introduced by -, space or tab is what Go itself removes to read the version
// of a toolchain name (FromToolchain in cmd/go/internal/gover/toolchain.go), such as the
// GOEXPERIMENT suffix of go1.27.1-X:nodwarf5.
var releasePattern = regexp.MustCompile(`^(go\d+\.\d+(?:\.\d+)?(?:(?:beta|rc|-pre)\d+)?)(?:[- \t].*)?$`)

// goRelease is the Go toolchain one scan ran under and the release it matched standard library
// advisories against.
type goRelease struct {
	toolchain, release string
}

// releaseOf returns the release a toolchain version was built from, or "" when it names none. A
// development build is no release: its standard library is past the version it names. Neither is
// go1.0, to which govulncheck gives no version (GoTagToSemver).
func releaseOf(version string) string {
	match := releasePattern.FindStringSubmatch(version)
	if match == nil || match[1] == "go1.0" || strings.Contains(version, "devel") {
		return ""
	}
	return match[1]
}

// scannerRelease returns the release govulncheck reads in version, or "" when it reads none.
// govulncheck matches the first field alone (GoTagToSemver); when that does not match, the
// standard library gets no version and none of its advisories applies, with no error (#1038).
func scannerRelease(version string) string {
	fields := strings.Fields(version)
	if len(fields) == 0 || releaseOf(fields[0]) != fields[0] {
		return ""
	}
	return fields[0]
}

// toolchainRelease reads the version of the Go toolchain that loads dir's packages and the
// release it was built from.
func toolchainRelease(ctx context.Context, dir string, run Runner) (goRelease, error) {
	versionCtx, cancel := context.WithTimeout(ctx, versionTimeout)
	defer cancel()
	out, err := run(versionCtx, dir, "go", "env", goVersionVariable)
	if err != nil {
		return goRelease{}, fmt.Errorf("%w: go env %s in %s failed, so the Go release to scan against is unknown: %w",
			ErrScanIncomplete, goVersionVariable, dir, err)
	}
	toolchain := strings.TrimSpace(out)
	release := releaseOf(toolchain)
	if release == "" {
		return goRelease{}, fmt.Errorf("%w: go env %s in %s reports %q, which names no released Go version, so no standard "+
			"library advisory could be matched; run the gate under a released toolchain (GOTOOLCHAIN=go1.x.y)",
			ErrScanIncomplete, goVersionVariable, dir, toolchain)
	}
	return goRelease{toolchain: toolchain, release: release}, nil
}

// scanRelease scans dir against the standard library of the release its toolchain was built
// from. It sets GOVERSION for the scanner to that release, over any value inherited, and takes
// the verdict only when the scanner reports that it matched it: a scanner the environment did
// not reach, such as one in a container, is no verdict under another version.
func scanRelease(ctx context.Context, dir string, scanner []string, run Runner) (*scanResult, goRelease, error) {
	version, err := toolchainRelease(ctx, dir, run)
	if err != nil {
		return nil, goRelease{}, err
	}
	scanCtx, err := util.WithCommandEnvironmentEntry(ctx, goVersionVariable, version.release)
	if err != nil {
		return nil, goRelease{}, fmt.Errorf("govuln: set %s for the scanner: %w", goVersionVariable, err)
	}
	scan, err := runScan(scanCtx, dir, scanner, run)
	if err != nil {
		return nil, goRelease{}, err
	}
	if scannerRelease(scan.goVersion) != version.release {
		return nil, goRelease{}, fmt.Errorf("%w: the scanner reports Go version %q for toolchain %q, not release %s, so the "+
			"standard library advisories of %s were not matched", ErrScanIncomplete, scan.goVersion, version.toolchain,
			version.release, version.release)
	}
	return scan, version, nil
}
