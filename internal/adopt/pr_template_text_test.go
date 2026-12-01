// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/forge"
)

// Order: engine-fr-rule-checks-20261027. Old bytes remain replayable and refresh safely.
func TestForgeText_PriorTemplate(t *testing.T) {
	assertPriorDigestsReproduced(t, "testdata/pr-template", priorPRTemplateDigests)
	for _, file := range []string{"wrapped.md.prior", "standardsctl-cli.md.prior"} {
		assertPriorTemplateRefresh(t, file)
	}
	if got := forge.BodyHardWrapFindings(buildPullRequestTemplate()); len(got) != 0 {
		t.Fatal(got)
	}
}

// Order: fae-engine-pr-template-cli-name-20261201. The checklist names the praetorctl command that
// the generated hooks and Makefile use, not the legacy standardsctl alias.
func TestPullRequestTemplate_NamesPraetorctl(t *testing.T) {
	text := buildPullRequestTemplate()
	if !strings.Contains(text, "`praetorctl compile-context --verify`") || strings.Contains(text, "standardsctl") {
		t.Fatalf("checklist must name `praetorctl compile-context --verify`: %q", text)
	}
}

// assertPriorTemplateRefresh replays one prior rendering under testdata/pr-template: unedited
// (LF or CRLF) it refreshes to the current template, edited it stays as the adopter left it.
func assertPriorTemplateRefresh(t *testing.T, file string) {
	t.Helper()
	prior := mustRead(t, filepath.Join("testdata", "pr-template", file))
	for _, tc := range []struct {
		name, text string
		refresh    bool
	}{
		{"prior", prior, true},
		{"crlf", strings.ReplaceAll(prior, "\n", "\r\n"), true},
		{"edited", prior + "Custom paragraph.\n", false},
	} {
		t.Run(file+"/"+tc.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, prTemplateFile)
			mustWrite(t, path, tc.text)
			s := &adoptSession{repoPath: root, report: &AdoptReport{}}
			if err := reconcilePullRequestTemplate(t.Context(), s); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			want := priorTemplateExpected(tc.text, tc.name, tc.refresh)
			if string(got) != want {
				t.Fatalf("template refresh=%v: got %q", tc.refresh, got)
			}
		})
	}
}

func priorTemplateExpected(prior, name string, refresh bool) string {
	if !refresh {
		return prior
	}
	text := buildPullRequestTemplate()
	if name == "crlf" {
		return strings.ReplaceAll(text, "\n", "\r\n")
	}
	return text
}
