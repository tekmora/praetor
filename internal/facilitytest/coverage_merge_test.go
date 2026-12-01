// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package facilitytest

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// TestMergeCoverageChecksNativeCounters checks that mergeCoverage succeeds in pass mode and
// fails in the missing-count and diagnostic modes.
func TestMergeCoverageChecksNativeCounters(t *testing.T) {
	for _, mode := range []string{"pass", "missing-count", "diagnostic"} {
		t.Run(mode, func(t *testing.T) {
			runMergeCoverageMode(t, mode)
		})
	}
}

// runMergeCoverageMode runs mergeCoverage with a fake go tool in the given mode, expecting
// success only for pass, and then checks the resulting profile.
func runMergeCoverageMode(t *testing.T, mode string) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("COV_TEST_MODE", mode)
	goTool := writeMergeCoverageTool(t, root)
	dirs := writeMergeCoverageShards(t, root)
	profile := filepath.Join(root, "profile")
	if err := os.WriteFile(profile, []byte("previous"), 0600); err != nil {
		t.Fatal(err)
	}
	err := mergeCoverage(t.Context(), goTool, profile, dirs, io.Discard)
	if (err == nil) != (mode == "pass") {
		t.Fatalf("merge returned %v", err)
	}
	assertMergeCoverageProfile(t, profile, mode)
}

// writeMergeCoverageTool writes the fake go tool script used by the merge coverage test and
// returns its path.
func writeMergeCoverageTool(t *testing.T, root string) string {
	t.Helper()
	goTool := filepath.Join(root, "go")
	if err := util.WriteFileExclusive(goTool, []byte(coverageToolFixture), 0o700); err != nil {
		t.Fatal(err)
	}
	return goTool
}

// writeMergeCoverageShards creates ordinary and guest shard directories containing metadata
// and counter files and returns their paths.
func writeMergeCoverageShards(t *testing.T, root string) []string {
	t.Helper()
	var dirs []string
	for _, name := range []string{"ordinary", "guest"} {
		dir := filepath.Join(root, name)
		if err := os.Mkdir(dir, util.SecureDirPerm); err != nil {
			t.Fatal(err)
		}
		writeBoundaryShard(t, dir, map[string]string{boundaryMeta: "metadata", boundaryCounters: "counters"})
		dirs = append(dirs, dir)
	}
	return dirs
}

// assertMergeCoverageProfile asserts the profile holds the merged coverage in pass mode and
// the previous contents in the failure modes.
func assertMergeCoverageProfile(t *testing.T, profile, mode string) {
	t.Helper()
	got, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	want := "previous"
	if mode == "pass" {
		want = "mode: atomic\nexample.org/pkg/file.go:1.1,2.2 1 5\n"
	}
	if string(got) != want {
		t.Fatalf("profile = %q, want %q", got, want)
	}
}

const coverageToolFixture = `#!/bin/sh
set -eu
test "$1" = tool && test "$2" = covdata
verb=$3
input=${4#-i=}
output=${5#-o=}
case "$verb" in
merge)
	if [ "$COV_TEST_MODE" = diagnostic ]; then echo 'missing metadata' >&2; fi;;
textfmt)
	case "${input##*/}" in
	ordinary) count=2;; guest) count=3;;
	native) count=5; if [ "$COV_TEST_MODE" = missing-count ]; then count=4; fi;;
	*) exit 14;;
	esac
	printf 'mode: atomic\nexample.org/pkg/file.go:1.1,2.2 1 %s\n' "$count" >"$output";;
*) exit 15;;
esac
`
