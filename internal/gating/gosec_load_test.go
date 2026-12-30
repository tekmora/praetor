// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package gating

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/flavor"
)

// exportDataReport is what gosec v2.29.0 wrote for a package importing fmt under Go 1.27.5
// (2026-12-29), with the build-cache path shortened; issues is its "Issues" list.
func exportDataReport(issues string) string {
	return `{
	"Golang errors": {"main.go": [{"line": 3, "column": 8, "error": "could not import fmt (cannot decode \"fmt\", export data version 5 is greater than maximum supported version 4)"}]},
	"Issues": [` + issues + `],
	"Stats": {"files": 1, "lines": 5, "nosec": 0, "found": 0}
}`
}

// Negative: a report naming a file gosec could not load is a scanner error. With no finding it
// was called a security infraction; with a finding the unread file was not mentioned at all.
func TestGosecOutput_Negative_UnloadedPackageIsAScannerError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	finding := `{"rule_id": "G204", "file": "main.go", "line": "3", "details": "planted"}`
	for name, issues := range map[string]string{"no finding": "", "one finding": finding} {
		cfg := &stageConfig{repoDir: dir}
		message, err := handleGosecModuleOutput(cfg, dir, exportDataReport(issues), errors.New("exit status 1"))
		if err == nil {
			t.Errorf("%s: an incomplete scan passed: %q", name, message)
			continue
		}
		for _, want := range []string{stageSecurity, "main.go:3:8", "export data version 5", "not a finding", flavor.GosecInstallGuide} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %q does not name %q", name, err, want)
			}
		}
		if strings.Contains(err.Error(), "infraction") {
			t.Errorf("%s: a scanner error is called an infraction: %q", name, err)
		}
	}
}

// Boundary: a load error of another kind gives no install advice, and a file listed with no
// error is no load error.
func TestGosecOutput_Boundary_LoadErrorKinds(t *testing.T) {
	dir := t.TempDir()
	_, err := parseGosecOutput(dir, dir, gosecScanner, `{"Golang errors": {"b.go": [{"line": 1, "column": 1, "error": "expected 'package'"}]}, "Issues": []}`)
	if err == nil || !strings.Contains(err.Error(), "expected 'package'") || strings.Contains(err.Error(), "go install") {
		t.Errorf("syntax error: got %v; want the error without install advice", err)
	}
	if got, err := parseGosecOutput(dir, dir, gosecScanner, `{"Golang errors": {"b.go": []}, "Issues": []}`); err != nil || len(got) != 0 {
		t.Errorf("empty list: got %v, %v", got, err)
	}
}

// Negative: gosec failing with neither a finding nor a load error is not called an infraction.
func TestGosecOutput_Negative_FailureWithoutFindings(t *testing.T) {
	dir := t.TempDir()
	_, err := handleGosecModuleOutput(&stageConfig{repoDir: dir}, dir, `{"Golang errors": {}, "Issues": []}`, errors.New("exit status 1"))
	if err == nil || !strings.Contains(err.Error(), "exit status 1") || strings.Contains(err.Error(), "infraction") {
		t.Errorf("got %v; want the exit status without the word infraction", err)
	}
}
