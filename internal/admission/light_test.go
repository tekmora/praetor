// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"strings"
	"testing"
)

// TestLightLane_NameIsReserved proves that no inventory can name an executor like the lane, whose steps would then be counted as light commits.
func TestLightLane_NameIsReserved(t *testing.T) {
	if !validExecutorName(lightExecutor) {
		t.Fatal("the lane has no lease folder")
	}
	for _, name := range []string{lightExecutor, localExecutor} {
		if err := (Executor{Name: name}).validateDestination(); err == nil || !strings.Contains(err.Error(), "reserved executor name") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestCheckLightLimit takes a closed lane and the bound of the lease folder, and refuses what lies outside.
func TestCheckLightLimit(t *testing.T) {
	for limit, want := range map[int]bool{-1: false, 0: true, 1: true, maxExecutorLeaseFiles: true, maxExecutorLeaseFiles + 1: false} {
		if got := CheckLightLimit(limit) == nil; got != want {
			t.Errorf("%d: %v", limit, got)
		}
	}
	if err := LightLimits().Check(); err != nil {
		t.Error(err)
	}
}
