// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
)

// TestGeneratedDeclaredLinterLifecycleNamesRemovalAndPreservesHandWritten takes out what adoption wrote, in this release or an earlier one,
// and leaves an entry written by hand to the audit.
func TestGeneratedDeclaredLinterLifecycleNamesRemovalAndPreservesHandWritten(t *testing.T) {
	today := time.Date(2026, time.October, 10, 12, 0, 0, 0, time.UTC)
	linter := config.DeclaredLinter{Name: "govet", Source: "profile framework"}
	generated := newDeclaredLinterException(linter, today)
	if want := "adoption scaffolds no CI job for govet declared by profile framework; run it in a workflow, or remove this entry"; generated.Reason != want {
		t.Fatalf("reason %q, but every release so far wrote %q", generated.Reason, want)
	}
	got, changed := reconcileLintersExceptionsList([]config.Exception{generated}, nil, today)
	if !changed || len(got) != 0 {
		t.Fatalf("generated resolved entry = %+v, changed=%t; want removed", got, changed)
	}
	removed := removedGeneratedDeclaredLinterExceptions([]config.Exception{generated}, got)
	if len(removed) != 1 || removed[0].Reason != generated.Reason {
		t.Fatalf("removed generated entries = %+v, want %q", removed, generated.Reason)
	}
}

// TestHandWrittenDeclaredLinterEntryStays leaves an entry written by hand, and one with a note behind the text of adoption, to the operator.
func TestHandWrittenDeclaredLinterEntryStays(t *testing.T) {
	today := time.Date(2026, time.October, 10, 12, 0, 0, 0, time.UTC)
	hand := newDeclaredLinterException(config.DeclaredLinter{Name: "govet", Source: "profile framework"}, today)
	noted := hand
	noted.Reason += "; the release job runs it"
	hand.Reason = "operator schedules govet separately"
	for _, entry := range []config.Exception{hand, noted} {
		got, changed := reconcileLintersExceptionsList([]config.Exception{entry}, nil, today)
		if changed || len(got) != 1 || !reflect.DeepEqual(got[0], entry) {
			t.Fatalf("resolved entry = %+v, changed=%t; want preserved", got, changed)
		}
		line := staleDeclaredLinterEntries(got, "the linter is run")
		for _, want := range []string{"rule declared-linters", "govet", "because the linter is run;", entry.Reason, "; remove this entry by hand."} {
			if !strings.Contains(line, want) {
				t.Fatalf("stale line %q missing %q", line, want)
			}
		}
	}
}

// TestBuildWarningsNamesGeneratedGovetEntry names the entry beside the missing step, so that one repair clears both.
func TestBuildWarningsNamesGeneratedGovetEntry(t *testing.T) {
	entry := newDeclaredLinterException(config.DeclaredLinter{Name: "govet", Source: "profile framework"}, buildWarningsToday)
	out, err := AuditBuildWarnings(context.Background(), BuildWarningsOptions{
		Root: supplyChainRepo(t, map[string]string{
			".github/workflows/ci.yml": ciSteps("      - run: go build ./...\n"),
		}),
		Exceptions: []config.Exception{entry},
		Today:      buildWarningsToday,
	})
	if err == nil {
		t.Fatalf("AuditBuildWarnings passed:\n%s", out)
	}
	for _, want := range []string{"rule declared-linters, govet", entry.Reason, "praetorctl adopt"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("failure %q missing %q", err, want)
		}
	}
}

// Planted: both texts told a repository that declines working-dir-and-flavor to run the adoption, which skips the step that takes the entry out.
// Negative: an entry a person wrote is removed by hand alone.
func TestStaleEntryRemedies_NameTheWayByHand(t *testing.T) {
	own := config.Exception{Rule: config.ExceptionRuleDeclaredLinters, Tool: "govet", Reason: adoptionLinterReason + "govet " + adoptionLinterRemedy}
	for name, text := range map[string]string{
		"stale entry":   staleDeclaredLinterEntries([]config.Exception{own}, "the linter is run"),
		"build warning": generatedVetExceptionNote(buildLaneJudgement{declaredLinterEntries: []config.Exception{own}}),
	} {
		if !strings.Contains(text, "praetorctl adopt, or by hand where adoption.decline names working-dir-and-flavor.") {
			t.Errorf("%s: %s", name, text)
		}
	}
	written := own
	written.Reason = "no runner yet"
	if text := staleDeclaredLinterEntries([]config.Exception{written}, "the linter is run"); strings.Contains(text, "praetorctl adopt") {
		t.Errorf("an entry of a person: %s", text)
	}
}
