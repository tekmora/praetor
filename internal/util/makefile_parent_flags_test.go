// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package util_test

import (
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// TestMakefileGNUReplayIgnoresParentMakeState plants the second half of issue 2131: a replay run
// under a parent make gives the row's answer, since clearMakeEnvironment empties that state before
// make runs. The parent passes -j4 (as a remote admission step does) and a command-line NAME=build,
// which GNU Make hands to child makes through MAKEFLAGS and which would override the rows' NAME.
func TestMakefileGNUReplayIgnoresParentMakeState(t *testing.T) {
	makePath := testsupport.GNUMake(t)
	t.Setenv("MAKEFLAGS", "-j4 -- NAME=build")
	t.Setenv("MFLAGS", "-j4")
	t.Setenv("MAKELEVEL", "1")
	clearMakeEnvironment(t)
	for _, name := range []string{"flags-define-variable", "undefined-by-undefine"} {
		tc, ok := makefileComputedRows[name]
		if !ok {
			t.Fatalf("row %s is gone from makefileComputedRows", name)
		}
		declared, out := makeDeclaresVerifyAll(t, makePath, tc.makefile)
		if declared != tc.makeTarget {
			t.Fatalf("%s under a parent make: GNU Make declares verify-all = %v, the row says %v: %s", name, declared, tc.makeTarget, out)
		}
	}
}
