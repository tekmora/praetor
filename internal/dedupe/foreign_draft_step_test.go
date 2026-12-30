// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package dedupe_test

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/dedupe"
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
)

// gateWorkflow is a workflow of one gate job, named by n, with the draft step and what stands behind it.
func gateWorkflow(n int, draft, rest string) string {
	return fmt.Sprintf("name: W%d\non: push\njobs:\n  j%d:\n    runs-on: image-%d\n    steps:\n%s%s", n, n, n, draft, rest)
}

// ownSteps are steps of the repository's own, long enough for a finding when two files hold them.
func ownSteps() string {
	var steps strings.Builder
	for n := range 9 {
		fmt.Fprintf(&steps, "      - name: Own step %d\n        run: make target-%d VALUE=%d\n", n, n, n*7)
	}
	return steps.String()
}

// The draft step that adoption writes into every gate job is no finding, in as many copies as there are gates and with the line ends of
// Windows too. A duplicate of the repository beside it is still one, and so is a copy of the step that somebody changed.
func TestForeignScan_GeneratedDraftStep(t *testing.T) {
	if os.Getenv("PRAETOR_JSCPD_BIN") == "" {
		t.Skip("skipping: PRAETOR_JSCPD_BIN not set")
	}
	const step = ghworkflow.HostedGateDraftStep
	single := func(n int) string { return fmt.Sprintf("      - run: echo only %d\n", n) }
	windows := func(text string) string { return strings.ReplaceAll(text, "\n", "\r\n") }
	changed := strings.Replace(step, "Gate not run on a draft", "Draft", 1)
	if changed == step {
		t.Fatal("the step has no title to change")
	}
	for _, tc := range []struct {
		name  string
		files []string
		want  int
	}{
		{"generated step", []string{gateWorkflow(1, step, single(1)), gateWorkflow(2, step, single(2)), gateWorkflow(3, step, single(3))}, 0},
		{"line ends of Windows", []string{windows(gateWorkflow(1, step, single(1))), windows(gateWorkflow(2, step, single(2)))}, 0},
		{"own steps beside it", []string{gateWorkflow(1, step, ownSteps()), gateWorkflow(2, step, ownSteps())}, 1},
		{"own steps without it", []string{gateWorkflow(1, "", ownSteps()), gateWorkflow(2, "", ownSteps())}, 1},
		{"changed step", []string{gateWorkflow(1, changed, single(1)), gateWorkflow(2, changed, single(2))}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for n, text := range tc.files {
				writeFile(t, root, fmt.Sprintf(".github/workflows/w%d.yml", n+1), text)
			}
			report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{RepoPath: root})
			if err != nil || report.ForeignScanner == "" {
				t.Fatalf("no scan: %v, %s", err, report.ForeignSkipped)
			}
			if len(report.ForeignDuplicates) != tc.want {
				t.Errorf("%d groups, want %d: %+v", len(report.ForeignDuplicates), tc.want, report.ForeignDuplicates)
			}
		})
	}
}

// A stale entry is named by its fingerprint, since one workflow can have a dozen of them.
func TestScan_StaleEntryNamesItsFingerprint(t *testing.T) {
	if os.Getenv("PRAETOR_JSCPD_BIN") == "" {
		t.Skip("skipping: PRAETOR_JSCPD_BIN not set")
	}
	root := t.TempDir()
	writeFile(t, root, ".github/workflows/w1.yml", gateWorkflow(1, ghworkflow.HostedGateDraftStep, "      - run: echo one\n"))
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{RepoPath: root, Today: time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC),
		Exceptions: []config.Exception{{Rule: config.ExceptionRuleDedupe, Path: ".github/workflows/w1.yml", Fingerprint: "0123456789ab", Category: "D",
			Reason: "a clone group that held the draft step", Entered: "2026-12-25", Expires: "2027-03-22"}}})
	if err != nil || len(report.StaleExceptions) != 1 || !strings.Contains(report.StaleExceptions[0], ".github/workflows/w1.yml with fingerprint 0123456789ab (HISS-19)") {
		t.Errorf("%v: %q", err, report.StaleExceptions)
	}
}
