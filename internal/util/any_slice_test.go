// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import "testing"

// TestAnySlice_Positive_ReturnsSliceElements verifies AnySlice returns the underlying []any slice unchanged.
func TestAnySlice_Positive_ReturnsSliceElements(t *testing.T) {
	in := []any{"alpha", 2, true}
	got := AnySlice(any(in))
	if len(got) != 3 || got[0] != "alpha" || got[1] != 2 || got[2] != true {
		t.Fatalf("AnySlice(%v) = %v, want %v", in, got, in)
	}
}

// TestAnySlice_Negative_NonSliceValuesReturnNil verifies AnySlice returns nil for scalars, maps, and typed slices.
func TestAnySlice_Negative_NonSliceValuesReturnNil(t *testing.T) {
	for _, bad := range []any{"text", 42, false, map[string]any{"k": "v"}, []string{"a", "b"}} {
		if got := AnySlice(bad); got != nil {
			t.Fatalf("AnySlice(%T) = %v, want nil", bad, got)
		}
	}
}

// TestAnySlice_Boundary_NilAndEmptySlice verifies AnySlice returns nil for nil interfaces and preserves non-nil empty []any slices.
func TestAnySlice_Boundary_NilAndEmptySlice(t *testing.T) {
	if got := AnySlice(nil); got != nil {
		t.Fatalf("AnySlice(nil) = %#v, want nil", got)
	}
	var typedNil []any
	if got := AnySlice(any(typedNil)); got != nil {
		t.Fatalf("AnySlice(typed nil []any) = %#v, want nil", got)
	}
	empty := []any{}
	if got := AnySlice(any(empty)); got == nil || len(got) != 0 {
		t.Fatalf("AnySlice([]any{}) = %#v, want non-nil empty slice", got)
	}
}
