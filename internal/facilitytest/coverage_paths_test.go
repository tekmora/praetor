// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package facilitytest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateCoveragePathsControls(t *testing.T) {
	root := t.TempDir()
	if strings.Contains(root, ",") {
		t.Skip("test root contains a comma")
	}
	comma, file := makeCoveragePathFixtures(t, root)
	for _, tc := range []struct {
		name, tmp, dir, profile, want string
	}{
		{"valid", root, "", filepath.Join(root, "coverage.out"), ""},
		{"comma destination", root, "", filepath.Join(comma, "coverage.out"), "destination directory contains a comma"},
		{"relative comma destination", root, comma, "coverage.out", "destination directory contains a comma"},
		{"comma temp", comma, "", filepath.Join(root, "coverage.out"), "work directory contains a comma"},
		{"missing destination", root, "", filepath.Join(root, "missing", "coverage.out"), "coverage destination"},
		{"file destination", root, "", filepath.Join(file, "coverage.out"), "is not a directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TMPDIR", tc.tmp)
			if tc.dir != "" {
				t.Chdir(tc.dir)
			}
			assertCoveragePathsResult(t, tc.profile, tc.want)
		})
	}
}

func makeCoveragePathFixtures(t *testing.T, root string) (comma, file string) {
	t.Helper()
	comma = filepath.Join(root, "a,b")
	if err := os.Mkdir(comma, 0700); err != nil {
		t.Fatal(err)
	}
	file = filepath.Join(root, "file")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	return comma, file
}

func assertCoveragePathsResult(t *testing.T, profile, want string) {
	t.Helper()
	err := validateCoveragePaths(profile)
	if want == "" {
		if err != nil {
			t.Fatalf("validateCoveragePaths(%q) = %v, want nil", profile, err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("validateCoveragePaths(%q) = %v, want error containing %q", profile, err, want)
	}
}
