// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/admission"
)

// TestParseAdmit_Landing: the flag, the words and the variable of an enclosing landing step each mark a landing step.
func TestParseAdmit_Landing(t *testing.T) {
	for _, tc := range []struct {
		env, args string
		want      bool
	}{
		{"", "-- git push", true}, {"", "--landing -- bash ship.sh", true}, {"1", "-- go test ./...", true},
		{"", "-- go test ./...", false}, {"0", "-- bash ship.sh", false}, {"", "--label push -- bash ship.sh", false},
	} {
		t.Setenv(admission.PushLabelEnv, "")
		t.Setenv(admission.LandingEnv, tc.env)
		opts, err := parseAdmit(strings.Fields(tc.args))
		if err != nil || opts.policy.Landing != tc.want {
			t.Errorf("%s=%q %s: landing %v, %v", admission.LandingEnv, tc.env, tc.args, opts.policy.Landing, err)
		}
	}
}
