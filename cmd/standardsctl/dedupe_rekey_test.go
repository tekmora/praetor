package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/dedupe"
)

// rekeyFixture writes a manifest naming one prior fingerprint and returns its folder and a report holding the group.
func rekeyFixture(t *testing.T) (string, *dedupe.DedupeReport) {
	t.Helper()
	dir := t.TempDir()
	manifest := "exceptions:\n  - rule: \"HISS-19\"\n    fingerprint: \"111100000000\"\n"
	if err := os.WriteFile(filepath.Join(dir, ".standards.yaml"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	group := dedupe.DuplicateGroup{Hash: strings.Repeat("a", 64), PriorHash: "1111" + strings.Repeat("0", 60)}
	return dir, &dedupe.DedupeReport{ForeignDuplicates: []dedupe.DuplicateGroup{group}}
}

// readManifest returns the fixture manifest text.
func readManifest(t *testing.T, dir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, ".standards.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestRekeyManifestDryRunAndWrite lists moves without writing, then writes them with write set.
func TestRekeyManifestDryRunAndWrite(t *testing.T) {
	dir, report := rekeyFixture(t)
	if err := rekeyManifest(dir, report, false); err != nil {
		t.Fatal(err)
	}
	if got := readManifest(t, dir); !strings.Contains(got, `"111100000000"`) {
		t.Errorf("dry run changed the manifest:\n%s", got)
	}
	if err := rekeyManifest(dir, report, true); err != nil {
		t.Fatal(err)
	}
	if got := readManifest(t, dir); !strings.Contains(got, `"aaaaaaaaaaaa"`) || strings.Contains(got, "1111") {
		t.Errorf("write left the manifest:\n%s", got)
	}
}

// TestRekeyManifestRefusals refuses a skipped foreign scan and a missing manifest.
func TestRekeyManifestRefusals(t *testing.T) {
	dir, report := rekeyFixture(t)
	report.ForeignSkipped = "jscpd not installed"
	if err := rekeyManifest(dir, report, true); err == nil || !strings.Contains(err.Error(), "foreign scan skipped") {
		t.Errorf("skipped scan error = %v, want refusal", err)
	}
	if got := readManifest(t, dir); !strings.Contains(got, `"111100000000"`) {
		t.Errorf("refused rekey changed the manifest:\n%s", got)
	}
	report.ForeignSkipped = ""
	if err := rekeyManifest(t.TempDir(), report, true); err == nil {
		t.Error("missing manifest must be refused")
	}
}
