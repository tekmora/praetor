// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package flavor_test

// #817: the CI workflow templates moved to the hosted gate shape. A plain apply refreshes an
// unedited copy of any text they rendered before, in its own line-ending style, and keeps an
// edited copy until --force.

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/flavor"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

// ciWorkflowPath is where every flavor scaffolds its CI workflow.
const ciWorkflowPath = ".github/workflows/ci.yml"

// ciPriorFixtures holds every CI workflow text earlier releases scaffolded, one directory per
// template directory under templates/ and one file per text.
const ciPriorFixtures = "testdata/ci-prior"

// TestCIWorkflowPriorFixturesUseDataExtension keeps historical texts out of workflow analysis.
func TestCIWorkflowPriorFixturesUseDataExtension(t *testing.T) {
	root := openFixtureRoot(t, ciPriorFixtures)
	remaining := 1024
	err := fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("walk CI prior fixture %s: %w", name, walkErr)
		}
		if remaining == 0 {
			return fmt.Errorf("CI prior fixture walk exceeds 1024 entries")
		}
		remaining--
		if !entry.IsDir() {
			if ext := path.Ext(name); ext != flavor.CIWorkflowPriorExtension {
				t.Errorf("CI prior fixture %s has extension %s, want %s", name, ext, flavor.CIWorkflowPriorExtension)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("inspect CI prior fixtures: %v", err)
	}
}

// TestCIWorkflowPriorFixturesHaveNoCodacyExclusions keeps historical texts in analysis scope.
func TestCIWorkflowPriorFixturesHaveNoCodacyExclusions(t *testing.T) {
	body, err := openFixtureRoot(t, "../..").ReadFile(".codacy.yml")
	if err != nil {
		t.Fatalf("read Codacy configuration: %v", err)
	}
	var config struct {
		ExcludePaths []string `yaml:"exclude_paths"`
	}
	if err := yaml.Unmarshal(body, &config); err != nil {
		t.Fatalf("parse Codacy configuration: %v", err)
	}
	if len(config.ExcludePaths) > 1024 {
		t.Fatal("Codacy exclusions exceed 1024 entries")
	}
	for i := 0; i < len(config.ExcludePaths) && i < 1024; i++ {
		if excluded := config.ExcludePaths[i]; strings.Contains(excluded, "internal/flavor/"+ciPriorFixtures) {
			t.Errorf("CI prior fixtures excluded from Codacy: %s", excluded)
		}
	}
}

// ciWorkflowFlavors maps each flavor that scaffolds a CI workflow to its template's directory
// under templates/, which names its fixtures under ciPriorFixtures.
var ciWorkflowFlavors = map[string]string{
	"go-service": "go", "go-library": "go", "rust-library": "rust", "rust-systems": "rust", "typescript-node": "node",
	"jvm-service": "jvm", "mobile-flutter": "flutter",
}

// ciWorkflowTemplate is the CI workflow template a flavor scaffolds, and whether it has one.
func ciWorkflowTemplate(flv flavor.Flavor) (flavor.TemplateItem, bool) {
	for _, tmpl := range flv.RequiredTemplates() {
		if tmpl.Path == ciWorkflowPath && strings.Contains(tmpl.Source, "/ci-") {
			return tmpl, true
		}
	}
	return flavor.TemplateItem{}, false
}

// wroteText reports whether flavor name wrote the frozen CI text. The two Rust flavors share a fixture directory,
// and only the rust-library body runs cargo semver-checks, so that call tells their texts apart.
func wroteText(name, text string) bool {
	return ciWorkflowFlavors[name] != "rust" || strings.Contains(text, "cargo semver-checks") == (name == "rust-library")
}

// ciPriors returns the CI template a flavor scaffolds and the earlier texts that flavor wrote, by fixture
// name, in LF.
func ciPriors(t *testing.T, name string) (flavor.TemplateItem, map[string]string) {
	t.Helper()
	flv, err := flavor.Get(name)
	if err != nil {
		t.Fatal(err)
	}
	tmpl, ok := ciWorkflowTemplate(flv)
	if !ok {
		t.Fatalf("%s scaffolds no CI workflow", name)
	}
	fixtures := readPriorFixtures(t, path.Join(ciPriorFixtures, ciWorkflowFlavors[name]))
	maps.DeleteFunc(fixtures, func(_, text string) bool { return !wroteText(name, text) })
	return tmpl, fixtures
}

// applyOver applies flavor name, without --force unless force, to a repository holding its
// prerequisites and ci.yml holding before, and returns the report and the ci.yml it leaves.
func applyOver(t *testing.T, name, before string, force bool) (*flavor.ApplyReport, string) {
	t.Helper()
	repo := flavorRepo(t, name)
	workflow := filepath.Join(repo, filepath.FromSlash(ciWorkflowPath))
	if err := os.MkdirAll(filepath.Dir(workflow), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(workflow, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := flavor.ApplyFlavor(testsupport.DeadlineContext(t), repo, name, force)
	if err != nil {
		t.Fatalf("apply %s: %v", name, err)
	}
	after, err := os.ReadFile(workflow)
	if err != nil {
		t.Fatal(err)
	}
	return report, string(after)
}

// Every flavor that scaffolds a CI workflow template records its earlier texts, the fixtures and
// the recorded digests are one set, and boundary: the current rendering is not among them, so a
// recorded text is always one a refresh changes.
func TestCIWorkflowPriorTextsAreRecorded(t *testing.T) {
	for _, flv := range flavor.List() {
		if _, ok := ciWorkflowTemplate(flv); ok && ciWorkflowFlavors[flv.Name()] == "" {
			t.Errorf("%s scaffolds a CI workflow template this test does not read", flv.Name())
		}
	}
	for _, name := range slices.Sorted(maps.Keys(ciWorkflowFlavors)) {
		tmpl, fixtures := ciPriors(t, name)
		if dir := ciWorkflowFlavors[name]; path.Dir(tmpl.Source) != dir {
			t.Fatalf("%s renders %s, not a template under templates/%s", name, tmpl.Source, dir)
		}
		assertPriorFixturesRecorded(t, tmpl.Prior, fixtures, path.Join(ciPriorFixtures, ciWorkflowFlavors[name]))
		if sibling := tmpl.Sibling.Flavor; sibling != "" {
			_, theirs := ciPriors(t, sibling)
			assertPriorFixturesRecorded(t, tmpl.Sibling.Prior, theirs, path.Join(ciPriorFixtures, ciWorkflowFlavors[sibling]))
		}
		current := scaffoldInto(t, name, ciWorkflowPath)[ciWorkflowPath]
		if _, known, _ := util.LookupCanonicalText([]byte(current), tmpl.Prior); known {
			t.Errorf("%s records its current CI workflow rendering as an earlier text", name)
		}
	}
}

// Positive: an unedited copy of every earlier CI workflow text is refreshed to the current
// rendering without --force, in its own line-ending style, and reported refreshed. A Node text
// of another package manager is Praetor output too, and takes the job of the manager the
// repository uses.
func TestCIWorkflowApply_Positive_RefreshesAnEarlierText(t *testing.T) {
	for _, name := range slices.Sorted(maps.Keys(ciWorkflowFlavors)) {
		_, fixtures := ciPriors(t, name)
		current := scaffoldInto(t, name, ciWorkflowPath)[ciWorkflowPath]
		for _, fixture := range slices.Sorted(maps.Keys(fixtures)) {
			for _, crlf := range []bool{false, true} {
				report, got := applyOver(t, name, util.RestoreLineEndings(fixtures[fixture], crlf), false)
				if want := util.RestoreLineEndings(current, crlf); got != want {
					t.Errorf("%s over %s (crlf %v): ci.yml was not refreshed to the current rendering:\n%s", name, fixture, crlf, got)
				}
				if !slices.Contains(report.RefreshedTemplates, ciWorkflowPath) || slices.Contains(report.SkippedTemplates, ciWorkflowPath) {
					t.Errorf("%s over %s (crlf %v): refreshed %v, skipped %v", name, fixture, crlf, report.RefreshedTemplates, report.SkippedTemplates)
				}
			}
		}
	}
}

// Negative: an edited copy of an earlier text, and boundary: one whose line endings are mixed,
// are kept without --force and reported skipped; --force replaces the edited one.
func TestCIWorkflowApply_Negative_KeepsAnEditedCopy(t *testing.T) {
	for _, name := range slices.Sorted(maps.Keys(ciWorkflowFlavors)) {
		_, fixtures := ciPriors(t, name)
		earlier := fixtures[slices.Sorted(maps.Keys(fixtures))[0]]
		edited := earlier + "# tuned by the repository\n"
		mixed := strings.Replace(earlier, "\n", "\r\n", 1)
		for label, before := range map[string]string{"edited": edited, "mixed line endings": mixed} {
			report, got := applyOver(t, name, before, false)
			if got != before || slices.Contains(report.RefreshedTemplates, ciWorkflowPath) || !slices.Contains(report.SkippedTemplates, ciWorkflowPath) {
				t.Errorf("%s over an %s copy: kept %v, refreshed %v, skipped %v", name, label, got == before, report.RefreshedTemplates, report.SkippedTemplates)
			}
		}
		report, got := applyOver(t, name, edited, true)
		if want := scaffoldInto(t, name, ciWorkflowPath)[ciWorkflowPath]; got != want || !slices.Contains(report.CreatedTemplates, ciWorkflowPath) {
			t.Errorf("%s --force over an edited copy: replaced %v, created %v", name, got == want, report.CreatedTemplates)
		}
	}
}

// rustFlavorChanges are the changes of flavor, from and to, between two CI bodies that check different things.
var rustFlavorChanges = [][2]string{{"rust-library", "rust-systems"}, {"rust-systems", "rust-library"}}

// Negative: every earlier CI text of one Rust flavor survives an apply of the other without --force, byte for byte
// in either line-ending style, and the report names the flavor that wrote it and --force.
func TestCIWorkflowApply_Negative_KeepsTheOtherRustFlavorsText(t *testing.T) {
	for _, change := range rustFlavorChanges {
		_, fixtures := ciPriors(t, change[0])
		for _, fixture := range slices.Sorted(maps.Keys(fixtures)) {
			for _, crlf := range []bool{false, true} {
				label := fmt.Sprintf("%s %s (crlf %v)", change[0], fixture, crlf)
				assertSiblingTextKept(t, change, label, util.RestoreLineEndings(fixtures[fixture], crlf))
			}
		}
	}
}

// assertSiblingTextKept applies the target flavor of change over before, a text its source flavor wrote.
func assertSiblingTextKept(t *testing.T, change [2]string, label, before string) {
	t.Helper()
	from, to := change[0], change[1]
	report, got := applyOver(t, to, before, false)
	if got != before || slices.Contains(report.RefreshedTemplates, ciWorkflowPath) || !slices.Contains(report.SkippedTemplates, ciWorkflowPath) {
		t.Errorf("%s over %s: kept %v, refreshed %v, skipped %v", to, label, got == before, report.RefreshedTemplates, report.SkippedTemplates)
	}
	notes := strings.Join(report.Notes, "\n")
	for _, want := range []string{ciWorkflowPath + " is kept", "--flavor=" + from, "--flavor=" + to + " --force"} {
		if !strings.Contains(notes, want) {
			t.Errorf("%s over %s: no note says %q: %q", to, label, want, notes)
		}
	}
}

// Positive: --force replaces the other flavor's earlier text. Boundary: that flavor's current rendering is kept as
// before, and an edited copy of its earlier text is kept without a note, since it is no longer that text.
func TestCIWorkflowApply_Boundary_ChangeOfRustFlavor(t *testing.T) {
	for _, change := range rustFlavorChanges {
		from, to := change[0], change[1]
		_, fixtures := ciPriors(t, from)
		earlier := fixtures[slices.Sorted(maps.Keys(fixtures))[0]]
		wanted := scaffoldInto(t, to, ciWorkflowPath)[ciWorkflowPath]
		if report, got := applyOver(t, to, earlier, true); got != wanted || !slices.Contains(report.CreatedTemplates, ciWorkflowPath) {
			t.Errorf("%s --force over a %s text: replaced %v, created %v", to, from, got == wanted, report.CreatedTemplates)
		}
		current := scaffoldInto(t, from, ciWorkflowPath)[ciWorkflowPath]
		for label, before := range map[string]string{"current": current, "edited earlier": earlier + "# tuned by the repository\n"} {
			report, got := applyOver(t, to, before, false)
			if notes := strings.Join(report.Notes, "\n"); got != before || strings.Contains(notes, ciWorkflowPath+" is kept: it holds") {
				t.Errorf("%s over the %s %s text: kept %v, notes %q", to, label, from, got == before, notes)
			}
		}
	}
}

// Two templates that render different bodies at one path record different earlier texts, across every registered
// flavor, so no change of flavor replaces the other's file without --force.
func TestFlavorsWithDifferentBodiesShareNoEarlierText(t *testing.T) {
	sources := map[string]string{}
	for _, flv := range flavor.List() {
		for _, tmpl := range flv.RequiredTemplates() {
			for digest := range tmpl.Prior {
				key := tmpl.Path + " " + digest
				if other, ok := sources[key]; ok && other != tmpl.Source {
					t.Errorf("%s and %s both record the earlier text %s of %s", other, tmpl.Source, digest, tmpl.Path)
				}
				sources[key] = tmpl.Source
			}
		}
	}
}
