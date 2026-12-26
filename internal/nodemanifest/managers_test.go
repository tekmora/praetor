// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package nodemanifest

import (
	"slices"
	"testing"
)

// TestManagers_3D: every Manager a packageManager value can name is listed, npm first, nothing else is, and the list is the caller's own.
func TestManagers_3D(t *testing.T) {
	managers := Managers()
	want := []Manager{ManagerNpm, ManagerPnpm, ManagerYarn, ManagerBun}
	if !slices.Equal(managers, want) {
		t.Fatalf("Managers() = %q, want %q", managers, want)
	}
	for _, manager := range managers {
		if named, _, ok := DeclaredManager(string(manager) + "@1.0.0"); !ok || named != manager || len(manager.Lockfiles()) == 0 {
			t.Errorf("%q: declared %q ok=%v lockfiles %q", manager, named, ok, manager.Lockfiles())
		}
	}
	if slices.Contains(managers, Manager("")) || slices.Contains(managers, Manager("deno")) {
		t.Errorf("Managers() = %q lists a manager no packageManager value names", managers)
	}
	managers[0] = "changed"
	if again := Managers(); again[0] != ManagerNpm {
		t.Errorf("a caller's change reached the table: %q", again)
	}
}
