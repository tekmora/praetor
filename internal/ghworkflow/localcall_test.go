// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package ghworkflow

import "testing"

func TestLocalCall(t *testing.T) {
	for _, tc := range []struct {
		uses, file string
		local      bool
	}{
		{"./.github/workflows/a.yml", "a.yml", true},
		{"$/.github/workflows/a.yml", "a.yml", true},
		{" $/.github/workflows/a.yml ", "a.yml", true},
		{".github/workflows/a.yml", "", false},
		{"$./.github/workflows/a.yml", "", false},
		{"$/.github/actions/a", "", false},
		{"./../.github/workflows/a.yml", "", false},
		{"acme/widgets/.github/workflows/a.yml@v1", "", false},
		{"", "", false},
	} {
		if file, local := LocalCall(tc.uses); file != tc.file || local != tc.local {
			t.Errorf("%q: %q, %t; want %q, %t", tc.uses, file, local, tc.file, tc.local)
		}
	}
}
