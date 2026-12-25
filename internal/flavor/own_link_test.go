// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package flavor_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/flavor"

	"github.com/cordanaLLM/praetor/internal/util"
)

// ownLinkProject meets the requirement of every template refreshed from earlier texts.
var ownLinkProject = map[string]string{
	"go.mod":            "module example.com/svc\n\ngo 1.26\n",
	"cmd/svc/main.go":   "package main\n",
	"pyproject.toml":    "[project]\nname = \"p\"\nversion = \"0\"\ndependencies = [\"torch\"]\n",
	"Cargo.toml":        "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
	"package.json":      `{"name":"p","version":"1.0.0","scripts":{"test":"node --test"}}`,
	"package-lock.json": `{"name":"p","lockfileVersion":3,"packages":{}}`,
	"pom.xml":           "<project/>\n",
	"pubspec.yaml":      "name: p\n",
}

// ownContent is a file of the repository's own that the validator of the template at rel accepts.
func ownContent(rel string) string {
	if strings.HasSuffix(rel, ".toml") {
		return "line-length = 88\n"
	}
	return fixtureWorkflow
}

// linkOwn puts at rel of repo a link to a file of the repository's own, inside it or outside,
// and returns that file.
func linkOwn(t *testing.T, repo, rel, where string) string {
	t.Helper()
	own := filepath.Join(t.TempDir(), "own")
	if where == "inside" {
		own = filepath.Join(repo, "config", "own")
	}
	link := filepath.Join(repo, filepath.FromSlash(rel))
	for _, dir := range []string{filepath.Dir(own), filepath.Dir(link)} {
		if err := util.MkdirSecure(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(own, []byte(ownContent(rel)), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, own, link)
	return own
}

// assertLinkKept fails unless rel is still a link to own, holding what the repository wrote.
func assertLinkKept(t *testing.T, repo, rel, own string) {
	t.Helper()
	info, err := os.Lstat(filepath.Join(repo, filepath.FromSlash(rel)))
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("%s is no longer the repository's link: %v", rel, err)
	}
	if got, err := os.ReadFile(own); err != nil || string(got) != ownContent(rel) {
		t.Errorf("%s: the linked file changed: %q, %v", rel, got, err)
	}
}

// refreshedTemplates lists every template of the catalog that is refreshed from earlier texts.
func refreshedTemplates() map[string][]string {
	found := map[string][]string{}
	for _, flv := range flavor.List() {
		for _, tmpl := range flv.RequiredTemplates() {
			if len(tmpl.Prior) > 0 {
				found[flv.Name()] = append(found[flv.Name()], tmpl.Path)
			}
		}
	}
	return found
}

// Boundary: #1205. A link at the path of a template refreshed from earlier texts is the
// repository's own file: apply without --force skips it before any read, which refuses a link
// and failed the whole run, wherever the link resolves. A linked workflow still fails the
// branch ruleset, which derives its checks from every workflow and refuses a link there.
func TestApplyFlavor_Boundary_OwnLinkAtARefreshedTemplate(t *testing.T) {
	cases := 0
	for name, paths := range refreshedTemplates() {
		for _, rel := range paths {
			for _, where := range []string{"inside", "outside"} {
				cases++
				repo := repoWithFiles(t, ownLinkProject)
				own := linkOwn(t, repo, rel, where)
				report, err := flavor.ApplyFlavor(t.Context(), repo, name, false)
				if report == nil || !slices.Contains(report.SkippedTemplates, rel) {
					t.Fatalf("%s %s %s: not skipped: %v", name, rel, where, err)
				}
				assertOnlyRulesetRefused(t, name+" "+rel+" "+where, rel, report)
				assertLinkKept(t, repo, rel, own)
			}
		}
	}
	if cases < 20 {
		t.Errorf("only %d cases: the catalog lists no templates to hold", cases)
	}
}

// assertOnlyRulesetRefused fails for any error of an apply over an own link at rel, but the
// refusal of a linked workflow by the branch ruleset.
func assertOnlyRulesetRefused(t *testing.T, name, rel string, report *flavor.ApplyReport) {
	t.Helper()
	for _, failure := range report.Errors {
		if !strings.HasPrefix(rel, ".github/workflows/") || !strings.Contains(failure, "read the workflow checks") {
			t.Errorf("%s: %s", name, failure)
		}
	}
}

// Negative: --force never writes through a link: the apply reports the failure, as for every
// other template.
func TestApplyFlavor_Negative_ForceRefusesAnOwnLink(t *testing.T) {
	const rel = "ruff.toml"
	repo := repoWithFiles(t, ownLinkProject)
	own := linkOwn(t, repo, rel, "inside")
	_, err := flavor.ApplyFlavor(t.Context(), repo, "python-ml", true)
	if !errors.Is(err, flavor.ErrApplyIncomplete) {
		t.Errorf("force over a link: %v", err)
	}
	assertLinkKept(t, repo, rel, own)
}

// Boundary: the workflow plan adoption reads names no workflow apply leaves to a link, and fails
// nothing.
func TestPlannedWorkflows_Boundary_OwnLink(t *testing.T) {
	const rel = ".github/workflows/ci.yml"
	for _, where := range []string{"inside", "outside"} {
		repo := repoWithFiles(t, map[string]string{"go.mod": "module example.com/svc\n", "cmd/svc/main.go": "package main\n"})
		linkOwn(t, repo, rel, where)
		planned, err := flavor.PlannedWorkflows(t.Context(), repo, "framework")
		if err != nil || slices.ContainsFunc(planned, func(p flavor.PlannedTemplate) bool { return p.Path == rel }) {
			t.Errorf("%s: planned %d, err %v", where, len(planned), err)
		}
	}
}
