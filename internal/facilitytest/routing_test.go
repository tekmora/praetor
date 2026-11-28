// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package facilitytest

import (
	"io"
	"os/exec"
	"reflect"
	"strings"
	"testing"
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
// the selectors and listed packages as an exact ordinary selection.
func TestRoutingExactOrdinary(t *testing.T) {
	pkg := routingModule + "/ordinary"
	for _, tc := range []struct {
		selectors, listed []string
		want              bool
	}{
		{[]string{pkg}, []string{pkg}, true},
		{[]string{"./ordinary"}, []string{pkg}, false},
		{[]string{routingModule + "/..."}, []string{pkg}, false},
		{[]string{pkg}, []string{pkg, pkg + "/other"}, false},
		{[]string{dispatchSandboxPkg}, []string{dispatchSandboxPkg}, false},
		{[]string{"example.org/ordinary"}, []string{"example.org/ordinary"}, false},
		{nil, nil, false},
		{[]string{routingModule}, []string{routingModule}, true},
		{[]string{pkg, routingModule + "/other"}, []string{routingModule + "/other", pkg}, true},
		{[]string{pkg + "/"}, []string{pkg + "/"}, false},
		{[]string{routingModule + "/a/../ordinary"}, []string{routingModule + "/a/../ordinary"}, false},
		{[]string{routingModule + "//ordinary"}, []string{routingModule + "//ordinary"}, false},
		{[]string{routingModule + "/./ordinary"}, []string{routingModule + "/./ordinary"}, false},
		{[]string{routingModule + "/"}, []string{routingModule + "/"}, false},
		{[]string{pkg, pkg + "/"}, []string{pkg, pkg + "/"}, false},
		{[]string{pkg, routingModule + "/a/../other"}, []string{pkg, routingModule + "/a/../other"}, false},
	} {
		if got := routingExactOrdinary(tc.selectors, tc.listed); got != tc.want {
			t.Errorf("routingExactOrdinary(%q, %q) = %t, want %t", tc.selectors, tc.listed, got, tc.want)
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
