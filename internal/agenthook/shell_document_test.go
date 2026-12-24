// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import "testing"

// TestShellSpansDecideDocumentPresenceOnce: knownStart runs at every index and array, so it reads the answer taken when the walk
// started. A search of the whole command at each of them made the walk quadratic. The command is exchanged behind the start, which
// only a new search would see; no time is measured.
func TestShellSpansDecideDocumentPresenceOnce(t *testing.T) {
	for _, tc := range []struct {
		name, start, later string
		opener             byte
		known              bool
	}{
		{"index beside a document", "a[x] <<EOF", "a[x]", '[', false},
		{"index without one", "a[x]", "a[x] <<EOF", '[', true},
		{"array beside a document", "a(x) <<EOF", "a(x)", '(', false},
		{"array without one", "a(x)", "a(x) <<EOF", '(', true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spans := newShellSpans(tc.start)
			spans.command, spans.position = tc.later, 1
			if got := spans.knownStart(tc.opener); got != tc.known {
				t.Errorf("known start %v, want %v", got, tc.known)
			}
		})
	}
}
