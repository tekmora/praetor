// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build windows

package decisions

import (
	"maps"
	"path/filepath"
	"strings"
	"testing"
)

// TestExtendedPath_3D: a short path stays, a long one gets the prefix of its kind, and a prefixed one stays.
func TestExtendedPath_3D(t *testing.T) {
	long := strings.Repeat("a", 250)
	for path, want := range map[string]string{
		`C:\short`:         `C:\short`,
		`C:\` + long:       `\\?\C:\` + long,
		`\\host\` + long:   `\\?\UNC\host\` + long,
		`\\?\C:\` + long:   `\\?\C:\` + long,
		`C:\` + long[:244]: `C:\` + long[:244],
		`C:\` + long[:245]: `\\?\C:\` + long[:245],
	} {
		if got := extendedPath(path); got != want {
			t.Errorf("extendedPath of %d bytes = %q, want %q", len(path), got, want)
		}
	}
}

// TestExport_Boundary_OutputDirectoryLongerThanMaxPath: the lock file of a deep output directory opens as the records do.
func TestExport_Boundary_OutputDirectoryLongerThanMaxPath(t *testing.T) {
	repo := t.TempDir()
	sources(t, repo, map[string]string{"0001.md": "one\n"})
	out := filepath.Join(t.TempDir(), strings.Repeat(`deep-output-folder\`, 16))
	if _, err := Export(t.Context(), repo, out); err != nil {
		t.Fatal(err)
	}
	if got := corpusAt(t, out)["adr-0001.md"]; got != "one\n" {
		t.Errorf("the export holds %q", got)
	}
}

// TestExport_Boundary_ClaimOfAKilledExportBlocksNothing: an export that was ended by its client leaves no lock that stops the next one.
func TestExport_Boundary_ClaimOfAKilledExportBlocksNothing(t *testing.T) {
	repo := t.TempDir()
	records := sources(t, repo, map[string]string{"0001.md": "one\n"})
	mustExport(t, repo)
	mustWriteDecision(t, filepath.Join(corpusRoot(repo, ""), ".praetor-write.lock"), "999999\n")
	mustWriteDecision(t, filepath.Join(records, "0001.md"), "one, changed\n")
	mustExport(t, repo)
	want := map[string]string{"adr-0001.md": "one, changed\n"}
	if got := corpusAt(t, corpusRoot(repo, "")); !maps.Equal(got, want) {
		t.Errorf("the corpus holds %q, want %q", got, want)
	}
}
