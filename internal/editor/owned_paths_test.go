// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package editor

import (
	"slices"
	"testing"
)

// Positive: every file a synthesis of all editors writes is either owned or developer-owned, so
// a new generator file cannot be left out of the formatter inventory. Negative: no
// developer-owned file is listed as owned.
func TestOwnedPathsCoverEveryGeneratedFile(t *testing.T) {
	set, err := Synthesize(Options{WorkspaceRoot: t.TempDir(), Editors: supportedEditorIDs, Archetype: "framework"})
	if err != nil {
		t.Fatal(err)
	}
	owned := OwnedPaths()
	preserved := 0
	for _, file := range set.Files {
		switch {
		case IsPreservedEditorFile(file.Path):
			preserved++
		case !slices.Contains(owned, file.Path):
			t.Errorf("%s is generated and neither owned nor developer-owned", file.Path)
		}
	}
	for _, path := range owned {
		if IsPreservedEditorFile(path) {
			t.Errorf("developer-owned %s is listed as owned", path)
		}
	}
	// Boundary: every generated file is accounted for by exactly one of the two.
	if len(set.Files) != len(owned)+preserved {
		t.Errorf("%d generated files, %d owned and %d developer-owned", len(set.Files), len(owned), preserved)
	}
}
