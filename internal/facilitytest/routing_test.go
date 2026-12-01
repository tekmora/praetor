// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package facilitytest

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// TestRoutingSplitExactExclusions checks that routingSplit removes exact facility package
// selectors and counts them while keeping child and extended package paths.
func TestRoutingSplitExactExclusions(t *testing.T) {
	want := []string{routingModule, dispatchRepairPkg + "/child", dispatchSandboxPkg + "extra"}
	input := []string{want[0], dispatchSandboxPkg, want[1], dispatchRepairPkg, want[2], dispatchRepairPkg}
	got, targets := routingSplit(input)
	if targets != 3 || !reflect.DeepEqual(got, want) {
		t.Fatalf("routingSplit = (%q, %d), want (%q, 3)", got, targets, want)
	}
}

// TestRoutingExactOrdinary checks through a table of cases when routingExactOrdinary treats
// selectors as exact ordinary module import paths.
func TestRoutingExactOrdinary(t *testing.T) {
	pkg := routingModule + "/ordinary"
	for _, tc := range []struct {
		selectors []string
		want      bool
	}{
		{[]string{pkg}, true},
		{[]string{"./ordinary"}, false},
		{[]string{routingModule + "/..."}, false},
		{[]string{pkg, pkg}, false},
		{[]string{dispatchSandboxPkg}, false},
		{[]string{"example.org/ordinary"}, false},
		{nil, false},
		{[]string{""}, false},
		{[]string{routingModule}, true},
		{[]string{pkg, routingModule + "/other"}, true},
		{[]string{pkg + "/"}, false},
		{[]string{routingModule + "/a/../ordinary"}, false},
		{[]string{routingModule + "//ordinary"}, false},
		{[]string{routingModule + "/./ordinary"}, false},
		{[]string{routingModule + "/"}, false},
		{[]string{pkg, pkg + "/"}, false},
		{[]string{pkg, routingModule + "/a/../other"}, false},
	} {
		if got := routingExactOrdinary(tc.selectors); got != tc.want {
			t.Errorf("routingExactOrdinary(%q) = %t, want %t", tc.selectors, got, tc.want)
		}
	}
}

// TestRoutingFixtureAliases checks that planPackages treats aliased selectors for a single
// facility package as a partial selection error and accepts the paired aliases.
func TestRoutingFixtureAliases(t *testing.T) {
	goExe, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOFLAGS", "")
	t.Setenv("GOENV", "off")
	t.Setenv("GOWORK", "off")
	selectors := []string{dispatchRepairPkg + "/", routingModule + "/internal/gating/../repairrun", routingModule + "/internal//sandbox"}
	for _, selector := range selectors {
		_, _, err := planPackages(t.Context(), goExe, []string{selector}, false, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "selection must include both facility packages") {
			t.Errorf("planPackages(%q) = %v, want partial selection error", selector, err)
		}
	}
	_, selected, err := planPackages(t.Context(), goExe, []string{selectors[0], selectors[2]}, false, io.Discard)
	if err != nil || !selected {
		t.Errorf("paired aliases: selected=%t, error=%v", selected, err)
	}
}

// writeRoutingFixtureModule creates a synthetic module in a temporary directory, configures
// hermetic Go environment defaults, changes into the module root, and returns its path and go path.
func writeRoutingFixtureModule(t *testing.T, files map[string]string) (string, string) {
	t.Helper()
	goExe, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "mod")
	if err := util.MkdirSecure(root, util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	modFile := filepath.Join(root, "go.mod")
	if err := os.WriteFile(modFile, []byte("module "+routingModule+"\n\ngo 1.23\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for rel, body := range files {
		dst := filepath.Join(root, filepath.FromSlash(rel))
		if err := util.MkdirSecure(filepath.Dir(dst), util.SecureDirPerm); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range map[string]string{
		"GOENV": "off", "GOWORK": "off", "GOTOOLCHAIN": "local",
		"GOPROXY": "off", "GOSUMDB": "off", "GOVCS": "*:off", "GOFLAGS": "",
	} {
		t.Setenv(k, v)
	}
	t.Chdir(root)
	return root, goExe
}

// TestRoutingOrdinaryRelativeBuildTags checks that ordinary relative directory, wildcard, and
// current-directory selectors requiring ambient build tags do not fail clean target discovery.
func TestRoutingOrdinaryRelativeBuildTags(t *testing.T) {
	files := map[string]string{
		"internal/repairrun/repair.go": "package repairrun\n",
		"internal/sandbox/sandbox.go":  "package sandbox\n",
		"ordinary/tagged.go":           "//go:build customtag\n\npackage ordinary\n",
		"ordinary/tagged_test.go":      "//go:build customtag\n\npackage ordinary\n\nimport \"testing\"\n\nfunc TestTagged(t *testing.T) {}\n",
		"sub/onlytagged/tagged.go":     "//go:build customtag\n\npackage onlytagged\n",
	}
	t.Run("relative_dir_and_wildcard_goflags", func(t *testing.T) {
		_, goExe := writeRoutingFixtureModule(t, files)
		t.Setenv("GOFLAGS", "-tags=customtag")
		assertOrdinaryRelativePlan(t, goExe, "./ordinary", routingModule+"/ordinary")
		assertOrdinaryRelativePlan(t, goExe, "./sub/...", routingModule+"/sub/onlytagged")
	})
	t.Run("dot_selector_goenv", func(t *testing.T) {
		root, goExe := writeRoutingFixtureModule(t, files)
		envFile := filepath.Join(t.TempDir(), "go.env")
		if err := os.WriteFile(envFile, []byte("GOFLAGS=-tags=customtag\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOENV", envFile)
		t.Chdir(filepath.Join(root, "ordinary"))
		assertOrdinaryRelativePlan(t, goExe, ".", routingModule+"/ordinary")
	})
}

// assertOrdinaryRelativePlan asserts both planPackages and RunIfSelected treat selector as an
// unhandled ordinary selection resolving to wantPkg with no stderr output.
func assertOrdinaryRelativePlan(t *testing.T, goExe, selector, wantPkg string) {
	t.Helper()
	var stderr bytes.Buffer
	got, selected, err := planPackages(t.Context(), goExe, []string{selector}, false, &stderr)
	if err != nil || selected || !reflect.DeepEqual(got, []string{wantPkg}) {
		t.Fatalf("planPackages(%q) = (%q, %t, %v), want ([%q], false, nil); stderr=%q", selector, got, selected, err, wantPkg, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("planPackages(%q) wrote unexpected stderr %q", selector, stderr.String())
	}
	handled, err := RunIfSelected(t.Context(), "", goExe, "", false, []string{"-v", "-race", "-timeout", "30m", selector}, io.Discard, &stderr)
	if err != nil || handled {
		t.Fatalf("RunIfSelected(%q) = (%t, %v), want (false, nil)", selector, handled, err)
	}
}

// TestRoutingAmbientGoListOptions checks that ambient go list output and mode flags in GOFLAGS
// or GOENV do not alter package resolution for ordinary relative selections.
func TestRoutingAmbientGoListOptions(t *testing.T) {
	_, goExe := writeRoutingFixtureModule(t, map[string]string{
		"internal/repairrun/repair.go": "package repairrun\n",
		"internal/sandbox/sandbox.go":  "package sandbox\n\nfunc Helper() int { return 1 }\n",
		"ordinary/ordinary.go":         "package ordinary\n\nimport \"" + dispatchSandboxPkg + "\"\n\nfunc Value() int { return sandbox.Helper() }\n",
		"ordinary/ordinary_test.go":    "package ordinary\n\nimport \"testing\"\n\nfunc TestOrdinary(t *testing.T) {}\n",
	})
	want := []string{routingModule + "/ordinary"}
	for _, goflags := range []string{
		"-json", "-json=ImportPath,Name", "-f={{.Name}}", "-f={{.Dir}}",
		"-deps", "-test", "-m", "-e", "-find", "-compiled", "-export",
	} {
		t.Run("GOFLAGS="+goflags, func(t *testing.T) {
			t.Setenv("GOFLAGS", goflags)
			got, selected, err := planPackages(t.Context(), goExe, []string{"./ordinary"}, false, io.Discard)
			if err != nil || selected || !reflect.DeepEqual(got, want) {
				t.Fatalf("GOFLAGS=%q: planPackages = (%q, %t, %v), want (%q, false, nil)", goflags, got, selected, err, want)
			}
		})
	}
	t.Run("GOENV_json", func(t *testing.T) {
		envFile := filepath.Join(t.TempDir(), "go.env")
		if err := os.WriteFile(envFile, []byte("GOFLAGS=-json\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOENV", envFile)
		got, selected, err := planPackages(t.Context(), goExe, []string{"./ordinary"}, false, io.Discard)
		if err != nil || selected || !reflect.DeepEqual(got, want) {
			t.Fatalf("GOENV=-json: planPackages = (%q, %t, %v), want (%q, false, nil)", got, selected, err, want)
		}
	})
}

// TestRoutingRejectsMaskedOrSuppressedFixtures checks planted negative cases where ambient
// format or build-tag flags attempt to mask or suppress facility packages.
func TestRoutingRejectsMaskedOrSuppressedFixtures(t *testing.T) {
	t.Run("format_flag_cannot_mask_tag_enabled_fixtures", func(t *testing.T) {
		_, goExe := writeRoutingFixtureModule(t, map[string]string{
			"internal/repairrun/repair.go": "//go:build enablefixture\n\npackage repairrun\n",
			"internal/sandbox/sandbox.go":  "//go:build enablefixture\n\npackage sandbox\n",
			"ordinary/ordinary.go":         "package ordinary\n",
		})
		t.Setenv("GOFLAGS", "-tags=enablefixture -f={{.Name}}")
		_, _, err := planPackages(t.Context(), goExe, []string{"./..."}, false, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "ambient Go settings change fixture package membership") {
			t.Fatalf("masked fixture selection err = %v, want membership mismatch error", err)
		}
	})
	t.Run("tag_cannot_suppress_clean_fixtures", func(t *testing.T) {
		_, goExe := writeRoutingFixtureModule(t, map[string]string{
			"internal/repairrun/repair.go": "//go:build !suppressfixture\n\npackage repairrun\n",
			"internal/sandbox/sandbox.go":  "package sandbox\n",
			"ordinary/ordinary.go":         "package ordinary\n",
		})
		t.Setenv("GOFLAGS", "-tags=suppressfixture")
		_, _, err := planPackages(t.Context(), goExe, []string{"./..."}, false, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "GOFLAGS") {
			t.Fatalf("suppressed fixture selection err = %v, want GOFLAGS rejection", err)
		}
	})
	t.Run("ambient_error_flag_cannot_mask_missing_package", func(t *testing.T) {
		_, goExe := writeRoutingFixtureModule(t, map[string]string{
			"ordinary/ordinary.go": "package ordinary\n",
		})
		t.Setenv("GOFLAGS", "-e")
		if _, _, err := planPackages(t.Context(), goExe, []string{"./missing"}, false, io.Discard); err == nil {
			t.Fatal("planPackages accepted missing package under GOFLAGS=-e")
		}
	})
}
