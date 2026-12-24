// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/admission"
)

// TestAdmitLanding_TellsTheStep: the step of a push knows that it lands, a build does not, and a step admitted inside
// a push hands it on.
func TestAdmitLanding_TellsTheStep(t *testing.T) {
	t.Setenv(admission.LandingEnv, "1") // as an admitted push hands them to the tests of its gate
	t.Setenv(admission.PushLabelEnv, "git-push")
	localBuilderFixture(t, "1")
	t.Setenv(admission.LandingEnv, "")
	t.Setenv(admission.PushLabelEnv, "")
	const say = `echo "landing=${PRAETOR_ADMIT_LANDING:-no}"`
	plain := localBuilderArgs("3s", "/bin/sh", "-ec", say)
	nested := append([]string{"--landing"}, localBuilderArgs("3s", localBuilderCLI(t, localBuilderArgs("3s", "/bin/sh", "-ec", say))...)...)
	for want, args := range map[string][]string{"landing=no": plain, "landing=1": append([]string{"--landing"}, plain...)} {
		if out, log, code := runAdmitCaptured(t, args...); code != 0 || !strings.Contains(out, want) {
			t.Errorf("want %s: exit %d, %q, %q", want, code, out, log)
		}
	}
	if out, log, code := runAdmitCaptured(t, nested...); code != 0 || !strings.Contains(out, "landing=1") {
		t.Errorf("nested: exit %d, %q, %q", code, out, log)
	}
}

// TestAdmitLanding_TellsTheRemoteStep: a step on an executor knows that it lands as well, and a build there does not.
func TestAdmitLanding_TellsTheRemoteStep(t *testing.T) {
	f := newAdmitFixture(t)
	t.Setenv(admission.LandingEnv, "")
	t.Setenv(admission.PushLabelEnv, "")
	f.inventory(t, "best")
	for want, flags := range map[string][]string{"landing=no\n": {"--remote"}, "landing=1\n": {"--remote", "--landing"}} {
		out, log, code := runAdmitCaptured(t, append(flags, "--", "sh", "-c", `echo "landing=${PRAETOR_ADMIT_LANDING:-no}"`)...)
		if code != 0 || out != want || !strings.Contains(log, " on best: ") {
			t.Errorf("want %q: exit %d, %q, %q", want, code, out, log)
		}
	}
	// Sent without --remote as well, since the step is on the list.
	if out, log, code := f.automatic(t, `echo "landing=${PRAETOR_ADMIT_LANDING:-no}"`, "--landing"); code != 0 || out != "landing=1\n" || !strings.Contains(log, " on best: ") {
		t.Errorf("a listed step: exit %d, %q, %q", code, out, log)
	}
	bin := t.TempDir()
	writeAdmitExecutable(t, bin, "a=b", "#!/bin/sh\necho \"ran $1 $PRAETOR_ADMIT_LANDING\"\nexit 7\n")
	if out, log, code := runAdmitCaptured(t, "--remote", "--landing", "--", filepath.Join(bin, "a=b"), "x y"); code != 7 || out != "ran x y 1\n" {
		t.Errorf("a program with an equals sign in its path: exit %d, %q, %q", code, out, log)
	}
	f.assertClean(t)
}
