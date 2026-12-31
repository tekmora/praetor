// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util

import "testing"

// assertTailWrite writes input and checks the count and what the buffer holds then.
func assertTailWrite(t *testing.T, w *TailBuffer, input []byte, wantN int, wantStr string) {
	t.Helper()
	n, err := w.Write(input)
	if err != nil {
		t.Fatalf("Write(%q) err = %v", input, err)
	}
	if n != wantN {
		t.Fatalf("Write(%q) n = %d, want %d", input, n, wantN)
	}
	if got := w.String(); got != wantStr {
		t.Fatalf("Write(%q) String() = %q, want %q", input, got, wantStr)
	}
}

// TestTailBuffer_KeepsTheEnd: writes below, at and over the limit, one longer than the limit, and a limit of zero.
func TestTailBuffer_KeepsTheEnd(t *testing.T) {
	w := &TailBuffer{Limit: 10}
	assertTailWrite(t, w, []byte("hello"), 5, "hello")
	assertTailWrite(t, w, []byte("12345"), 5, "hello12345")
	assertTailWrite(t, w, []byte("XYZ"), 3, "lo12345XYZ")
	assertTailWrite(t, w, []byte("0123456789ABCDEF"), 16, "6789ABCDEF")

	wZero := &TailBuffer{Limit: 0}
	assertTailWrite(t, wZero, []byte("test"), 4, "")
}
