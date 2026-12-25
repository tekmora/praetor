// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package flavor_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/flavor"
	"github.com/cordanaLLM/praetor/internal/util"
)

// pythonProject returns a python-ml repository: a pyproject.toml declaring torch, the given
// extra lines under [project], and the given further files.
func pythonProject(t *testing.T, project string, files map[string]string) string {
	t.Helper()
	all := map[string]string{
		"pyproject.toml": "[project]\nname = \"p\"\nversion = \"0\"\ndependencies = [\"torch\"]\n" + project,
	}
	for name, body := range files {
		all[name] = body
	}
	return repoWithFiles(t, all)
}

// applyPythonML applies python-ml without --force and fails the test on any error.
func applyPythonML(t *testing.T, repo string, force bool) *flavor.ApplyReport {
	t.Helper()
	report, err := flavor.ApplyFlavor(t.Context(), repo, "python-ml", force)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	return report
}

// scaffoldedRuff decodes the ruff.toml at the root of repo.
func scaffoldedRuff(t *testing.T, repo string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repo, "ruff.toml"))
	if err != nil {
		t.Fatalf("read ruff.toml: %v", err)
	}
	var document map[string]any
	if err := util.DecodeTOML("ruff.toml", data, &document); err != nil {
		t.Fatal(err)
	}
	return document
}

// Positive: #1205. ruff reads the target from requires-python of the pyproject.toml beside a
// ruff.toml that sets none, so the scaffold sets none: a fixed target overrules what the project
// supports, and at py314 ruff format writes "except A, B:", which Python 3.12 cannot parse.
func TestApplyFlavor_Positive_PythonMLLeavesTheTargetToRequiresPython(t *testing.T) {
	for _, requires := range []string{"requires-python = \">=3.12\"\n", "requires-python = \">=3.14\"\n", ""} {
		repo := pythonProject(t, requires, nil)
		applyPythonML(t, repo, false)
		if target, set := scaffoldedRuff(t, repo)["target-version"]; set {
			t.Errorf("%q: the scaffolded ruff.toml sets target-version %v", requires, target)
		}
	}
}

// Negative: a ruff.toml beside pyproject.toml takes precedence over [tool.ruff] there, so a
// project that configures ruff in pyproject.toml gets none, --force included.
func TestApplyFlavor_Negative_PythonMLKeepsTheProjectsOwnRuffTable(t *testing.T) {
	for _, force := range []bool{false, true} {
		repo := pythonProject(t, "requires-python = \">=3.12\"\n\n[tool.ruff.lint]\nselect = [\"E\"]\n", nil)
		applyPythonML(t, repo, force)
		if _, err := os.Stat(filepath.Join(repo, "ruff.toml")); !os.IsNotExist(err) {
			t.Errorf("force=%v: ruff.toml was written over [tool.ruff]: %v", force, err)
		}
		if audit := auditPythonML(t, repo); strings.Contains(strings.Join(missingPaths(audit), " "), "ruff.toml") {
			t.Errorf("force=%v: the audit reports ruff.toml missing although pyproject.toml configures ruff", force)
		}
	}
}

// ruffPriorFixtures holds each ruff.toml an earlier release scaffolded.
const ruffPriorFixtures = "testdata/ruff-prior"

// ruffTemplate returns python-ml's ruff.toml template.
func ruffTemplate(t *testing.T) flavor.TemplateItem {
	t.Helper()
	f, err := flavor.Get("python-ml")
	if err != nil {
		t.Fatalf("python-ml is not registered: %v", err)
	}
	return f.RequiredTemplates()[0]
}

// Every recorded earlier text has a fixture and every fixture is recorded.
func TestRuffPriorTextsAreRecorded(t *testing.T) {
	assertPriorFixturesRecorded(t, ruffTemplate(t).Prior, readPriorFixtures(t, ruffPriorFixtures), ruffPriorFixtures)
}

// Positive: an unedited earlier scaffold, which set a fixed target, is refreshed without --force
// in its own line-ending style, so a plain re-adoption repairs it. One beside [tool.ruff], which
// it overrules, is refreshed too and the report says to delete it.
func TestApplyFlavor_Positive_PythonMLRefreshesAnEarlierTarget(t *testing.T) {
	for name, text := range readPriorFixtures(t, ruffPriorFixtures) {
		for _, table := range []string{"", "\n[tool.ruff]\nline-length = 90\n"} {
			for _, crlf := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s table=%t crlf=%t", name, table != "", crlf), func(t *testing.T) {
					assertEarlierRuffRefreshed(t, util.RestoreLineEndings(text, crlf), table)
				})
			}
		}
	}
}

// assertEarlierRuffRefreshed applies python-ml over the earlier scaffold text beside a project
// with the [tool.ruff] table, "" for none.
func assertEarlierRuffRefreshed(t *testing.T, text, table string) {
	t.Helper()
	repo := pythonProject(t, "requires-python = \">=3.12\"\n"+table, map[string]string{"ruff.toml": text})
	report := applyPythonML(t, repo, false)
	if _, set := scaffoldedRuff(t, repo)["target-version"]; set {
		t.Errorf("the earlier target stays")
	}
	if !slices.Equal(report.RefreshedTemplates, []string{"ruff.toml"}) {
		t.Errorf("refreshed %v", report.RefreshedTemplates)
	}
	if said := strings.Contains(strings.Join(report.Notes, "\n"), "takes precedence over [tool.ruff]"); said != (table != "") {
		t.Errorf("notes %v", report.Notes)
	}
}

// Negative: an edited earlier scaffold is the repository's and is kept, target and all.
func TestApplyFlavor_Negative_PythonMLKeepsAnEditedRuffConfig(t *testing.T) {
	edited := readPriorFixtures(t, ruffPriorFixtures)["py314.ruff.toml"] + "# ours\n"
	repo := pythonProject(t, "", map[string]string{"ruff.toml": edited})
	report := applyPythonML(t, repo, false)
	got, err := os.ReadFile(filepath.Join(repo, "ruff.toml"))
	if err != nil || string(got) != edited {
		t.Fatalf("an edited ruff.toml changed: %q, %v", got, err)
	}
	if len(report.RefreshedTemplates) != 0 || len(report.Notes) != 0 || !slices.Contains(report.SkippedTemplates, "ruff.toml") {
		t.Errorf("refreshed %v notes %v skipped %v", report.RefreshedTemplates, report.Notes, report.SkippedTemplates)
	}
}

// Boundary: the report states a project that declares no requires-python, with and without a
// pyproject.toml, and says nothing about one that declares it.
func TestApplyFlavor_Boundary_PythonMLStatesAnUndeclaredPython(t *testing.T) {
	undeclared := map[string]string{
		"no requires-python": pythonProject(t, "", nil),
		"no pyproject.toml":  repoWithFiles(t, map[string]string{"requirements.txt": "torch\n"}),
	}
	for name, repo := range undeclared {
		report := applyPythonML(t, repo, false)
		if len(report.Notes) != 1 || !strings.Contains(report.Notes[0], "declares no requires-python") {
			t.Errorf("%s: notes %v", name, report.Notes)
		}
	}
	declared := applyPythonML(t, pythonProject(t, "requires-python = \">=3.9\"\n", nil), false)
	if len(declared.Notes) != 0 {
		t.Errorf("a declared requires-python raised notes: %v", declared.Notes)
	}
}

// Boundary: ruff takes .ruff.toml over ruff.toml, and pyproject.toml only where it has a
// [tool.ruff] table, an empty one included.
func TestApplyFlavor_Boundary_PythonMLNamesTheRuffConfigInUse(t *testing.T) {
	inUse := map[string]string{
		".ruff.toml":     pythonProject(t, "", map[string]string{".ruff.toml": "line-length = 90\n"}),
		"pyproject.toml": pythonProject(t, "\n[tool.ruff]\n", nil),
	}
	for name, repo := range inUse {
		report := applyPythonML(t, repo, false)
		want := []flavor.CoveredTemplate{{Path: "ruff.toml", InUse: name}}
		if !slices.Equal(report.CoveredTemplates, want) || len(report.CreatedTemplates) != 0 {
			t.Errorf("%s: covered %+v created %v", name, report.CoveredTemplates, report.CreatedTemplates)
		}
	}
	other := pythonProject(t, "\n[tool.black]\nline-length = 90\n", nil)
	if report := applyPythonML(t, other, false); !slices.Equal(report.CreatedTemplates, []string{"ruff.toml"}) {
		t.Errorf("another tool's table: created %v covered %+v", report.CreatedTemplates, report.CoveredTemplates)
	}
}

// Boundary: an empty [tool.ruff] table of pyproject.toml is the project's configuration for the audit
// as well, with nothing else in the file. In ruff's own files that table is an unknown field, and a
// file that holds only comments sets nothing: the audit reports both.
func TestAuditFlavor_Boundary_PythonMLAcceptsAnEmptyRuffTable(t *testing.T) {
	for _, tc := range []struct {
		name, file, text string
		covered, missing bool
	}{
		{"empty table alone", "pyproject.toml", "[tool.ruff]\n", true, false},
		{"empty table behind a byte-order mark", "pyproject.toml", "\ufeff[tool.ruff]\n", true, false},
		{"empty table with a comment", "pyproject.toml", "[tool.ruff]\n# line-length = 90\n", true, false},
		{"commented table", "pyproject.toml", "# [tool.ruff]\n", false, false},
		{"another empty table", "pyproject.toml", "[tool.black]\n", false, false},
		{"comment-only ruff.toml", "ruff.toml", "# line-length = 90\n", false, true},
		{"empty other table in ruff.toml", "ruff.toml", "[lint]\n", false, true},
		{"project table in ruff.toml", "ruff.toml", "[tool.ruff]\n", false, true},
		{"filled project table in ruff.toml", "ruff.toml", "[tool.ruff]\nline-length = 90\n", false, true},
		{"project table in .ruff.toml", ".ruff.toml", "\ufeff[tool.ruff.lint]\nselect = [\"E\"]\n", true, true},
		{"setting in ruff.toml", "ruff.toml", "line-length = 90\n", false, false},
		{"bare tool header behind a setting", "ruff.toml", "line-length = 90\n[tool]\n", false, true},
		{"another tool in ruff.toml", "ruff.toml", "line-length = 90\n[tool.black]\n", false, true},
		{"other case in pyproject.toml", "pyproject.toml", "[Tool.ruff]\nline-length = 90\n", false, false},
		{"tables of the project and an empty one", "pyproject.toml", "[project]\nname = \"p\"\n[tool.ruff]\n", true, false},
	} {
		repo := repoWithFiles(t, map[string]string{"requirements.txt": "torch\n", tc.file: tc.text})
		report := applyPythonML(t, repo, false)
		if covered := len(report.CoveredTemplates) == 1; covered != tc.covered {
			t.Errorf("%s: covered %+v created %v", tc.name, report.CoveredTemplates, report.CreatedTemplates)
		}
		if missing := slices.Contains(missingPaths(auditPythonML(t, repo)), "ruff.toml"); missing != tc.missing {
			t.Errorf("%s: the audit reports ruff.toml missing = %v, want %v", tc.name, missing, tc.missing)
		}
	}
}

// Negative and Positive: where apply keeps a file the audit then refuses, its report says so, with --force
// as well, since ruff would never read a ruff.toml beside a .ruff.toml. A file that sets something draws no note.
func TestApplyFlavor_PythonMLNamesAKeptFileTheAuditRefuses(t *testing.T) {
	for _, tc := range []struct {
		file, text     string
		force, refused bool
	}{
		{".ruff.toml", "", false, true}, {".ruff.toml", "# ruff's defaults\n", true, true}, {"ruff.toml", "# line-length = 90\n", false, true},
		{".ruff.toml", "line-length = 90\n", false, false}, {"ruff.toml", "line-length = 90\n", false, false}, {"pyproject.toml", "[tool.ruff]\n", true, false},
	} {
		repo := repoWithFiles(t, map[string]string{"requirements.txt": "torch\n", tc.file: tc.text})
		notes := applyPythonML(t, repo, tc.force).Notes
		named := slices.ContainsFunc(notes, func(note string) bool {
			return strings.HasPrefix(note, tc.file+" is kept, but the flavor audit does not accept it for ruff.toml")
		})
		if missing := slices.Contains(missingPaths(auditPythonML(t, repo)), "ruff.toml"); named != tc.refused || missing != tc.refused {
			t.Errorf("%s %q, force %v: named %v, missing for the audit %v, want both %v: %v", tc.file, tc.text, tc.force, named, missing, tc.refused, notes)
		}
	}
}

// Negative: a template applied outside its flavor draws no note, since the audit of that repository does not read it.
func TestApplyTemplates_Negative_NoNoteWithoutAnAudit(t *testing.T) {
	repo := repoWithFiles(t, map[string]string{"go.mod": "module example.test/m\n", ".gosec.json": "{}\n"})
	report, err := flavor.ApplyTemplates(t.Context(), repo, "go", []flavor.TemplateItem{flavor.GosecTemplate()}, flavor.ApplyOptions{})
	if err != nil || !slices.Equal(report.SkippedTemplates, []string{".gosec.json"}) || len(report.Notes) != 0 {
		t.Fatalf("skipped %v, notes %v, %v", report.SkippedTemplates, report.Notes, err)
	}
	whole, err := flavor.ApplyFlavor(t.Context(), repo, "go-service", false)
	if err != nil || !slices.Contains(whole.Notes, ".gosec.json is kept, but the flavor audit does not accept it for .gosec.json") {
		t.Fatalf("an apply of the whole flavor: notes %v, %v", whole.Notes, err)
	}
}

// Boundary: a table the project adds behind apply's back is not lost in silence: the audit names pyproject.toml as
// ignored beside the ruff.toml in use.
func TestAuditFlavor_Boundary_PythonMLNamesAnIgnoredProjectTable(t *testing.T) {
	repo := repoWithFiles(t, map[string]string{"requirements.txt": "torch\n"})
	if created := applyPythonML(t, repo, false).CreatedTemplates; !slices.Contains(created, "ruff.toml") {
		t.Fatalf("created %v", created)
	}
	if err := os.WriteFile(filepath.Join(repo, "pyproject.toml"), []byte("[tool.ruff]\nline-length = 90\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	shadowed := auditPythonML(t, repo).ShadowedTemplates
	if len(shadowed) != 1 || shadowed[0].InUse != "ruff.toml" || !slices.Equal(shadowed[0].Ignored, []string{"pyproject.toml"}) {
		t.Errorf("shadowed %+v", shadowed)
	}
}

// Negative: a pyproject.toml that cannot be parsed may configure ruff, so nothing is written
// beside it and the report says why.
func TestApplyFlavor_Negative_PythonMLWithholdsBesideAnUnreadableProject(t *testing.T) {
	for name, text := range map[string]string{
		"tool as an array of tables": "[[tool]]\nline-length = 90\n", "tool as an array": "tool = [{line-length = 90}]\n", "tool as a value": "tool = 1\n",
		"ruff as a value": "[tool]\nruff = false\n", "ruff as an array of tables": "[[tool.ruff]]\n", "ruff as an array beside settings": "[tool.ruff.lint]\nselect = [\"E\"]\n[[tool.ruff.extra]]\n[project]\nrequires-python = 3\n",
		"project as a value": "project = \"x\"\n[tool.ruff]\n", "requires-python as a number": "[project]\nrequires-python = 3\n[tool.ruff]\n",
	} {
		repo := repoWithFiles(t, map[string]string{"requirements.txt": "torch\n", "pyproject.toml": text})
		if report := applyPythonML(t, repo, false); len(report.CreatedTemplates) != 0 || len(report.CoveredTemplates) != 0 {
			t.Errorf("%s: created %v, covered %v", name, report.CreatedTemplates, report.CoveredTemplates)
		}
		if missing := missingPaths(auditPythonML(t, repo)); !slices.Contains(missing, "ruff.toml") {
			t.Errorf("%s: the audit reports %v", name, missing)
		}
	}
	repo := repoWithFiles(t, map[string]string{"pyproject.toml": "[project\ndependencies = [\"torch\"]\n"})
	report := applyPythonML(t, repo, false)
	if _, err := os.Stat(filepath.Join(repo, "ruff.toml")); !os.IsNotExist(err) {
		t.Errorf("ruff.toml was written: %v", err)
	}
	if len(report.UnmetTemplates) != 1 || !strings.Contains(report.UnmetTemplates[0], "cannot be read") {
		t.Errorf("unmet %v", report.UnmetTemplates)
	}
}

// auditPythonML audits repo as python-ml.
func auditPythonML(t *testing.T, repo string) *flavor.FlavorAuditReport {
	t.Helper()
	report, err := flavor.AuditFlavor(repo, "python-ml")
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	return report
}

// Boundary: ruff reads a pyproject.toml that starts with a byte-order mark, so apply reads it
// too: its table counts, and a project without one gets the scaffold.
func TestApplyFlavor_Boundary_PythonMLReadsAProjectWithAByteOrderMark(t *testing.T) {
	const project = "\ufeff[project]\nname = \"p\"\nversion = \"0\"\ndependencies = [\"torch\"]\n"
	for table, created := range map[string]bool{"": true, "\n[tool.ruff]\nline-length = 90\n": false} {
		repo := repoWithFiles(t, map[string]string{"pyproject.toml": project + table})
		report := applyPythonML(t, repo, false)
		if slices.Contains(report.CreatedTemplates, "ruff.toml") != created || len(report.UnmetTemplates) != 0 {
			t.Errorf("table %q: created %v unmet %v", table, report.CreatedTemplates, report.UnmetTemplates)
		}
		if missing := missingPaths(auditPythonML(t, repo)); slices.Contains(missing, "ruff.toml") {
			t.Errorf("table %q: the audit reports ruff.toml missing", table)
		}
	}
}
