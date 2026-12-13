// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"strings"
	"testing"
)

// TestAdmission_PythonSelftestShape plants order engine-guard-selftest-admit-20261213: a Python script's selftest verb
// started outside praetorctl admit is refused, directly, after cd, and through wrappers; the same run under admit
// passes, as do other verbs of the same scripts and inline python -c code.
func TestAdmission_PythonSelftestShape(t *testing.T) {
	policy := admissionPolicy(t)
	for _, command := range []string{
		"python3 -B tools/planning/gh_call.py selftest",
		"cd tools/planning && timeout 600 python3 -B keyring_probe_cases.py selftest",
		"python3 renovate-intake.py selftest worktree-busy",
		"python tools/lanes/lander_lease.py selftest",
		"env PLANNING_DATA=/tmp/x python3.14 -I -B review_lessons.py --selftest",
		"systemd-run --user --scope -q -p MemoryHigh=8G -- python3 -B external_comm.py selftest",
	} {
		v := policy.Command(command)
		if v.Outcome != Deny || !strings.Contains(v.Reason, "heavy step needs host admission") ||
			!strings.Contains(v.Reason, "praetorctl admit --local --label ") {
			t.Errorf("%q: outcome %v, reason %q; want a refusal naming the admitted form", command, v.Outcome, v.Reason)
		}
	}
	for _, command := range []string{
		"praetorctl admit --local --label keyring-cases -- python3 -B keyring_probe_cases.py selftest",
		"cd tools/planning && praetorctl admit --local --label gh-call -- python3 -B gh_call.py selftest",
		"python3 -B tools/planning/gh_call.py check",
		"python3 -B tools/planning/selftest_index.py host-checks /w origin/controller",
		"python3 -B -c 'import gh_call; print(gh_call.KEYRING_RECHECK_CMD)'",
		"python3 selftest.py list",
		`git commit -m "python3 x.py selftest passes"`,
	} {
		if v := policy.Command(command); v.Outcome != Allow {
			t.Errorf("%q refused: %s", command, v.Reason)
		}
	}
}
