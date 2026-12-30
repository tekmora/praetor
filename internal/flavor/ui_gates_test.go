// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package flavor_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/flavor"
	"github.com/cordanaLLM/praetor/templates"
)

const (
	validUIMakefileFixture = ".PHONY: verify-all ui-gates\n" +
		"verify-all: ui-gates\n\n" +
		"ui-gates:\n" +
		"\t@$$($(PRAETORCTL) ui env) && npx playwright test tests/a11y.spec.ts tests/responsiveness.spec.ts\n"
	validUISourceFixture = "cordanaLLM/Aegis-OS@7828da5640001111222233334444555566667777:evidence/latency.json"
)

func renderUISpecFixture(t *testing.T, dir string) {
	t.Helper()
	ctx := templates.Context{RepoName: "ui-fixture", Owner: "acme", UIRoutes: templates.Routes("/")}
	a11y, err := templates.RenderFile(flavor.UIA11ySpecTemplate, ctx)
	if err != nil {
		t.Fatalf("render a11y spec: %v", err)
	}
	resp, err := templates.RenderFile(flavor.UIResponsivenessSpecTemplate, ctx)
	if err != nil {
		t.Fatalf("render responsiveness spec: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "tests"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, flavor.UIA11ySpecPath), []byte(a11y), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, flavor.UIResponsivenessSpecPath), []byte(resp), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeBaseSvelteDir(t *testing.T, pkgJSON string) string {
	t.Helper()
	uiDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(uiDir, "package.json"), []byte(pkgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(uiDir, "svelte.config.js"), []byte("export default {};\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(uiDir, "Makefile"), []byte(validUIMakefileFixture), 0o600); err != nil {
		t.Fatal(err)
	}
	return uiDir
}

func TestAuditUIGates_Boundary_NonUISkips(t *testing.T) {
	nonUI := t.TempDir()
	line, err := flavor.AuditUIGates(nonUI, &config.Manifest{})
	if err != nil || !strings.HasPrefix(line, "[SKIP] UI gates:") {
		t.Fatalf("non-UI AuditUIGates = (%q, %v), want [SKIP]", line, err)
	}
}

// TestAuditUIGates_PositiveAndMissingSpecs checks required specs and literal Make prerequisites.
func TestAuditUIGates_PositiveAndMissingSpecs(t *testing.T) {
	uiDir := writeBaseSvelteDir(t, `{"name":"ui","devDependencies":{"@axe-core/playwright":"4.11.1"}}`)
	withThreshold := &config.Manifest{UI: &config.UIPolicy{
		InputLatencyMs:     100,
		InputLatencySource: validUISourceFixture,
		Routes:             []string{"/"},
		ScreenMatrix:       "screen-matrix.json",
	}}
	if _, err := flavor.AuditUIGates(uiDir, withThreshold); err == nil ||
		!strings.Contains(err.Error(), flavor.UIA11ySpecPath) ||
		!strings.Contains(err.Error(), flavor.UIResponsivenessSpecPath) {
		t.Fatalf("missing specs AuditUIGates err = %v, want missing spec paths", err)
	}

	renderUISpecFixture(t, uiDir)
	writeMatrixFixture(t, uiDir, "{}", true)
	passLine, err := flavor.AuditUIGates(uiDir, withThreshold)
	if err != nil || !strings.Contains(passLine, "[PASS] UI gates:") {
		t.Fatalf("valid UI AuditUIGates = (%q, %v), want [PASS]", passLine, err)
	}
	escaped := strings.Replace(validUIMakefileFixture, "verify-all:", `aux\:tag verify-all:`, 1)
	if err := os.WriteFile(filepath.Join(uiDir, "Makefile"), []byte(escaped), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := flavor.AuditUIGates(uiDir, withThreshold); err != nil {
		t.Fatalf("escaped colon before verify-all: %v", err)
	}
}

func TestAuditUIGates_Negative_ThresholdAndDependencyPin(t *testing.T) {
	uiDir := writeBaseSvelteDir(t, `{"name":"ui","devDependencies":{"@axe-core/playwright":"4.11.1"}}`)
	renderUISpecFixture(t, uiDir)
	if _, err := flavor.AuditUIGates(uiDir, &config.Manifest{}); err == nil || !strings.Contains(err.Error(), "ui.input_latency_ms") {
		t.Fatalf("absent threshold err = %v, want ui.input_latency_ms", err)
	}

	withThreshold := &config.Manifest{UI: &config.UIPolicy{
		InputLatencyMs:     100,
		InputLatencySource: validUISourceFixture,
		Routes:             []string{"/"},
		ScreenMatrix:       "screen-matrix.json",
	}}
	if err := os.WriteFile(filepath.Join(uiDir, "package.json"), []byte(`{"name":"ui","devDependencies":{"@axe-core/playwright":"^4.11.1"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := flavor.AuditUIGates(uiDir, withThreshold); err == nil || !strings.Contains(err.Error(), flavor.AxePlaywrightPackage) {
		t.Fatalf("unpinned axe err = %v, want %s", err, flavor.AxePlaywrightPackage)
	}
}

// A pin that names a pnpm catalog counts as exact only when the lockfile gives it one version. The
// lockfile lacks the entry of the peer, which pnpm allows and the gate does not read.
func TestAuditUIGates_CatalogPin(t *testing.T) {
	uiDir := writeBaseSvelteDir(t, `{"name":"ui","devDependencies":{"@axe-core/playwright":"catalog:shared"},"peerDependencies":{"vite":"catalog:shared"}}`)
	renderUISpecFixture(t, uiDir)
	writeMatrixFixture(t, uiDir, "{}", true)
	manifest := &config.Manifest{UI: &config.UIPolicy{
		InputLatencyMs:     100,
		InputLatencySource: validUISourceFixture,
		Routes:             []string{"/"},
		ScreenMatrix:       "screen-matrix.json",
	}}
	if _, err := flavor.AuditUIGates(uiDir, manifest); err == nil || !strings.Contains(err.Error(), "there is no pnpm-lock.yaml") {
		t.Fatalf("catalog pin without a lock err = %v, want the missing lock named", err)
	}
	for specifier, exact := range map[string]bool{"4.14.1": true, "^4.14.1": false} {
		// Longer than a setting file may be: a lockfile has a bound of its own.
		lock := "catalogs:\n  shared:\n    '@axe-core/playwright': {specifier: " + specifier + ", version: 4.14.1}\n" + strings.Repeat("#", 1<<20)
		if err := os.WriteFile(filepath.Join(uiDir, "pnpm-lock.yaml"), []byte(lock), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := flavor.AuditUIGates(uiDir, manifest)
		if exact && err != nil || !exact && (err == nil || !strings.Contains(err.Error(), "must be pinned to an exact version")) {
			t.Fatalf("specifier %s: err = %v, want accepted %v", specifier, err, exact)
		}
	}
}

func TestValidateUISpecTexts_Negative(t *testing.T) {
	if err := flavor.ValidateUIA11ySpecText("import AxeBuilder from '@axe-core/playwright';\nconst tags = ['wcag2a'];\n"); err == nil || !strings.Contains(err.Error(), "wcag22aa") {
		t.Fatalf("ValidateUIA11ySpecText missing tags err = %v, want wcag22aa", err)
	}
	if err := flavor.ValidateUIResponsivenessSpecText("const x = 1;\n"); err == nil || !strings.Contains(err.Error(), config.UIInputLatencyEnv) {
		t.Fatalf("ValidateUIResponsivenessSpecText missing env err = %v, want %s", err, config.UIInputLatencyEnv)
	}
	literalSpec := "const x = process.env.PRAETOR_UI_INPUT_LATENCY_MS;\nnew PerformanceObserver(() => {}).observe({ durationThreshold: 16 });\nexpect(maxDurationMs).toBeLessThanOrEqual(100);\n// 5000 503\n"
	if err := flavor.ValidateUIResponsivenessSpecText(literalSpec); err == nil || !strings.Contains(err.Error(), "numeric latency literal") {
		t.Fatalf("ValidateUIResponsivenessSpecText numeric literal err = %v, want numeric latency literal", err)
	}
}

func TestAuditUIGates_MissingVerifyAllTargetFails(t *testing.T) {
	uiDir := writeBaseSvelteDir(t, `{"name":"ui","devDependencies":{"@axe-core/playwright":"4.11.1"}}`)
	renderUISpecFixture(t, uiDir)
	if err := os.WriteFile(filepath.Join(uiDir, "Makefile"), []byte("verify-all:\n\t@echo ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	withThreshold := &config.Manifest{UI: &config.UIPolicy{
		InputLatencyMs:     100,
		InputLatencySource: validUISourceFixture,
		Routes:             []string{"/"},
		ScreenMatrix:       "screen-matrix.json",
	}}
	if _, err := flavor.AuditUIGates(uiDir, withThreshold); err == nil || !strings.Contains(err.Error(), "ui-gates") {
		t.Fatalf("missing verify-all ui-gates AuditUIGates err = %v, want ui-gates target failure", err)
	}
}

func TestAuditUIGates_ScreenMatrixMissingKey(t *testing.T) {
	dir := writeBaseSvelteDir(t, `{"name":"ui","devDependencies":{"@axe-core/playwright":"4.11.1"}}`)
	renderUISpecFixture(t, dir)
	manifest := &config.Manifest{UI: &config.UIPolicy{
		InputLatencyMs:     100,
		InputLatencySource: validUISourceFixture,
	}}
	if _, err := flavor.AuditUIGates(dir, manifest); err == nil || !strings.Contains(err.Error(), "missing required ui.screen_matrix") {
		t.Fatalf("missing matrix key must fail naming ui.screen_matrix: %v", err)
	}
}

// TestAuditUIGatesLogicalRule requires the prerequisite to belong to a confirmed verify-all rule.
func TestAuditUIGatesLogicalRule(t *testing.T) {
	dir := writeBaseSvelteDir(t, `{"name":"ui","devDependencies":{"@axe-core/playwright":"4.11.1"}}`)
	renderUISpecFixture(t, dir)
	writeMatrixFixture(t, dir, "{}", true)
	manifest := &config.Manifest{UI: &config.UIPolicy{
		InputLatencyMs:     100,
		InputLatencySource: validUISourceFixture,
		Routes:             []string{"/"},
		ScreenMatrix:       "screen-matrix.json",
	}}
	for _, tc := range [...]struct {
		rules string
		want  bool
	}{
		{"verify-all:\n$(UNKNOWN) \\\nverify-all: ui-gates", false},
		{"NAME := aux\n$(NAME) verify-all: ui-gates", true},
		{"$(UNKNOWN) verify-all: ui-gates", false},
		{"verify-all: # ui-gates", false},
		{"verify-all: ; @$(MAKE) ui-gates", true},
		{"verify-all: \\\n ui-gates", true},
	} {
		file := strings.Replace(validUIMakefileFixture, "verify-all: ui-gates", tc.rules, 1)
		if err := os.WriteFile(filepath.Join(dir, "Makefile"), []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := flavor.AuditUIGates(dir, manifest)
		if (err == nil) != tc.want || (err != nil && !strings.Contains(err.Error(), "does not include target ui-gates")) {
			t.Errorf("rules %q: audit error = %v, want pass = %v", tc.rules, err, tc.want)
		}
	}
}
