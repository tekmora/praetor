// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestSplitCSV_Positive(t *testing.T) {
	if got, err := SplitCSV(" go , test,docs "); err != nil || !slices.Equal(got, []string{"go", "test", "docs"}) {
		t.Fatalf("SplitCSV = %q, %v", got, err)
	}
}

func TestSplitCSV_Negative(t *testing.T) {
	for _, raw := range []string{"", "   ", "\t"} {
		if got, err := SplitCSV(raw); err != nil || got != nil {
			t.Errorf("SplitCSV(%q) = %q, %v, want nil", raw, got, err)
		}
	}
	if got, err := SplitCSV(" , ,"); err != nil || len(got) != 0 {
		t.Errorf("blank fields must be dropped: %q, %v", got, err)
	}
}

func TestSplitCSV_Boundary(t *testing.T) {
	// Blank fields count for nothing against the bound.
	if got, err := SplitCSV(strings.Repeat("a,,", MaxCSVFields-1) + "a"); err != nil || len(got) != MaxCSVFields {
		t.Fatalf("a list of %d fields must be read whole: %d, %v", MaxCSVFields, len(got), err)
	}
	got, err := SplitCSV(strings.Repeat("a,", MaxCSVFields) + "a")
	want := fmt.Sprintf("holds %d names, more than the bound of %d", MaxCSVFields+1, MaxCSVFields)
	if err == nil || got != nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("a list past %d fields must be refused: %d fields, %v", MaxCSVFields, len(got), err)
	}
}
