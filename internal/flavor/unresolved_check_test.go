// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package flavor_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/flavor"
	"github.com/cordanaLLM/praetor/internal/forge"
)

// Positive (#2250): flavor apply writes the ruleset over a job only a run can name and notes
// that job once, with its workflow. Negative: where the file shows every name, the ruleset
// carries no such note.
func TestApplyFlavor_PositiveNegative_UnresolvableJobNameIsNoted(t *testing.T) {
	const left = `.github/workflows/wheels.yml: job "wheels" is not a required status check`
	for name, want := range map[string]int{"Build ${{ github.ref }}": 1, "Build wheels": 0} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			workflows := filepath.Join(dir, ".github", "workflows")
			// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
			if err := os.MkdirAll(workflows, 0o700); err != nil {
				t.Fatal(err)
			}
			mustWriteFile(t, filepath.Join(workflows, "wheels.yml"), "on: pull_request\njobs:\n  wheels:\n    name: "+name+"\n")
			report, err := flavor.ApplyFlavor(t.Context(), dir, "native-gpu-systems", false)
			if err != nil {
				t.Fatalf("apply: %+v, %v", report, err)
			}
			got := settingOutcome(t, report, forge.RepositoryRulesetPath)
			if got.Action != flavor.SettingCreated || strings.Count(got.Note, left) != want {
				t.Errorf("ruleset outcome = %+v, want the job noted %d time(s)", got, want)
			}
		})
	}
}
