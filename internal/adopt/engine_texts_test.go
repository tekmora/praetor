// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/flavor"
	"github.com/cordanaLLM/praetor/internal/managedasset"
)

// TestEngineTexts_3D adopts a repository and asks, for the managed assets, the hosted workflows and the hook scripts, whether each holds the
// engine's text: as written, as a CRLF checkout, with one byte changed, and with mixed line endings. A file of the repository is never the
// engine's.
func TestEngineTexts_3D(t *testing.T) {
	repo := newTestRepo(t, "engine-texts")
	trackGoModule(t, repo, "go.mod")
	mustWrite(t, filepath.Join(repo, ".standards.yaml"), "version: 1\nrepository:\n  owner: acme\n  name: engine-texts\nprofiles: [framework]\nfacets: [\"docs:seo-portal\", \"api:public-contract\"]\n")
	if _, err := Adopt(context.Background(), AdoptOptions{LockSourceRoot: newAdoptLockSource(t), Path: repo}); err != nil {
		t.Fatalf("Adopt: %v", err)
	}
	check, err := EngineTexts(t.Context(), repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{
		engineLauncherFile, evasionHookFile, evasionWordsFile, messageScriptRel,
		"tools/markdownlint/verify.mjs", "tools/markdownlint/no-private-scratch-links.mjs",
		".github/workflows/praetor-docs.yml", ".github/workflows/praetor-api.yml",
	} {
		data, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("adoption did not write %s: %v", rel, err)
		}
		assertEngineText(t, check, rel, string(data))
	}
	// Adoption writes the checkpoint bundle only where it is selected; the check knows its shipped text everywhere.
	for _, rel := range []string{checkpointScript, checkpointCommon, checkpointLauncher} {
		assertEngineText(t, check, rel, shippedCheckpointText(t, rel))
	}
	if engineText(t, check, "go.mod", "module example.test\n") {
		t.Error("a file of the repository counts as the engine's")
	}
}

// engineText asks the check about one text at one path.
func engineText(t *testing.T, check func(string, []byte) (bool, string, error), rel, text string) bool {
	t.Helper()
	managed, _, err := check(rel, []byte(text))
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return managed
}

// assertEngineText holds one file that adoption wrote to the rule: the text itself and its CRLF checkout are the engine's, an edited copy, a
// mix of line endings and the same text elsewhere are not.
func assertEngineText(t *testing.T, check func(string, []byte) (bool, string, error), rel, text string) {
	t.Helper()
	for _, tc := range []struct {
		name, rel, text string
		want            bool
	}{
		{"as written", rel, text, true},
		{"CRLF checkout", rel, strings.ReplaceAll(text, "\n", "\r\n"), true},
		{"a sign added", rel, text + "#", false},
		{"a letter changed", rel, strings.Replace(text, "e", "E", 1), false},
		{"mixed line endings", rel, strings.Replace(text, "\n", "\r\n", 1), false},
		{"another path", "own/" + rel, text, false},
	} {
		if got := engineText(t, check, tc.rel, tc.text); got != tc.want {
			t.Errorf("%s, %s: engine text %v, want %v", rel, tc.name, got, tc.want)
		}
	}
}

// TestEngineTexts_FlavorScaffolds_3D: the flavor scaffolds of the adopter's profile are the engine's text as long as nobody edited them,
// and without the manifest that names the profile none of them is.
func TestEngineTexts_FlavorScaffolds_3D(t *testing.T) {
	for _, tc := range []struct {
		profile   string
		sources   map[string]string
		scaffolds []string
	}{
		{
			profile:   "app-service",
			sources:   map[string]string{"go.mod": "module example.test/gosvc\n\ngo 1.27\n", "cmd/gosvc/main.go": "package main\n\nfunc main() {}\n"},
			scaffolds: []string{".github/workflows/ci.yml", ".github/workflows/security.yml"},
		},
		{
			profile: "library-client",
			sources: map[string]string{
				"Cargo.toml": "[package]\nname = \"r\"\nversion = \"0.1.0\"\nedition = \"2021\"\n", "src/lib.rs": "pub fn f() {}\n",
			},
			scaffolds: []string{".github/workflows/ci.yml"},
		},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			repo := newTestRepo(t, "engine-texts-"+tc.profile)
			for rel, text := range tc.sources {
				mustWrite(t, filepath.Join(repo, filepath.FromSlash(rel)), text)
				stageAdoptPaths(t, repo, rel)
			}
			catalog := newCatalogLockSource(t, &config.Manifest{Version: 1, Profiles: []string{tc.profile},
				Facets: []string{"security:high", "api:public-contract", "docs:seo-portal", "agent:sandboxed"}}, nil)
			if _, err := Adopt(context.Background(), AdoptOptions{LockSourceRoot: catalog, Path: repo, Profile: tc.profile}); err != nil {
				t.Fatalf("Adopt: %v", err)
			}
			assertScaffoldTexts(t, repo, tc.scaffolds)
		})
	}
}

// assertScaffoldTexts holds each scaffold adoption wrote into repo to the engine-text rule, and then takes the manifest away.
func assertScaffoldTexts(t *testing.T, repo string, scaffolds []string) {
	t.Helper()
	check, err := EngineTexts(t.Context(), repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range scaffolds {
		assertEngineText(t, check, rel, mustRead(t, filepath.Join(repo, filepath.FromSlash(rel))))
	}
	if err := os.Remove(filepath.Join(repo, manifestFile)); err != nil {
		t.Fatal(err)
	}
	if check, err = EngineTexts(t.Context(), repo); err != nil {
		t.Fatal(err)
	}
	for _, rel := range scaffolds {
		if engineText(t, check, rel, mustRead(t, filepath.Join(repo, filepath.FromSlash(rel)))) {
			t.Errorf("%s counts as the engine's without a manifest", rel)
		}
	}
}

// scannerToolsModule declares the three scanners in a tools module, as docs/guides/onboarding.md tells an adopter to.
const scannerToolsModule = "module example.test/tools\n\ngo 1.27\n\nrequire (\n\tgithub.com/securego/gosec/v2 v2.22.0\n" +
	"\tgithub.com/zricethezav/gitleaks/v8 v8.24.0\n\tgolang.org/x/vuln v1.1.4\n)\n\ntool (\n\tgithub.com/securego/gosec/v2/cmd/gosec\n" +
	"\tgithub.com/zricethezav/gitleaks/v8\n\tgolang.org/x/vuln/cmd/govulncheck\n)\n"

// factChange is an adopter whose facts change after adoption: the files it is adopted with, the ones written afterwards, the ones removed
// afterwards, and the scaffold rendered from the changed fact.
type factChange struct {
	name, profile, scaffold string
	sources, written        map[string]string
	removed                 []string
}

// factChanges lists the changes of one fact behind a scaffold, in both directions for the Security Scan.
func factChanges() []factChange {
	const security, ci = ".github/workflows/security.yml", ".github/workflows/ci.yml"
	service := map[string]string{"go.mod": "module example.test/svc\n\ngo 1.27\n", "cmd/svc/main.go": "package main\n\nfunc main() {}\n"}
	declared := map[string]string{"go.mod": service["go.mod"], "cmd/svc/main.go": service["cmd/svc/main.go"], "tools/go/go.mod": scannerToolsModule}
	npm := map[string]string{
		"package.json":      `{"name":"n","version":"1.0.0","private":true,"scripts":{"test":"node --test"}}`,
		"package-lock.json": `{"name":"n","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"n","version":"1.0.0"}}}`,
	}
	pnpm := map[string]string{"pnpm-lock.yaml": "lockfileVersion: '9.0'\n"}
	pnpmProject := map[string]string{"package.json": npm["package.json"], "pnpm-lock.yaml": pnpm["pnpm-lock.yaml"]}
	return []factChange{
		{"scanners declared after adoption", "framework", security, service, map[string]string{"tools/go/go.mod": scannerToolsModule}, nil},
		{"scanners dropped after adoption", "framework", security, declared, nil, []string{"tools/go/go.mod"}},
		{"npm replaced by pnpm", "app-service", ci, npm, pnpm, []string{"package-lock.json"}},
		{"lockfile dropped", "app-service", ci, pnpmProject, nil, []string{"pnpm-lock.yaml"}},
		// Adoption writes a Dockerfile, which keeps go-service matching: a repository turns library by losing both.
		{"service turned library", "framework", security, service, map[string]string{"internal/lib.go": "package lib\n"}, []string{"cmd/svc/main.go", "Dockerfile"}},
	}
}

// TestEngineTexts_ChangedFacts_3D: a scaffold nobody edited stays the engine's text when the fact it was rendered from changes after
// adoption, and an edited copy of it stays the repository's own.
func TestEngineTexts_ChangedFacts_3D(t *testing.T) {
	for index, tc := range factChanges() {
		t.Run(tc.name, func(t *testing.T) {
			repo := newTestRepo(t, "engine-texts-facts-"+string(rune('a'+index)))
			writeStaged(t, repo, tc.sources)
			catalog := newCatalogLockSource(t, &config.Manifest{Version: 1, Profiles: []string{tc.profile},
				Facets: []string{"security:high", "api:public-contract", "docs:seo-portal", "agent:sandboxed"}}, nil)
			if _, err := Adopt(context.Background(), AdoptOptions{LockSourceRoot: catalog, Path: repo, Profile: tc.profile}); err != nil {
				t.Fatalf("Adopt: %v", err)
			}
			scaffold := mustRead(t, filepath.Join(repo, filepath.FromSlash(tc.scaffold)))
			writeStaged(t, repo, tc.written)
			removeFiles(t, repo, tc.removed)
			assertPresentRenderingDiffers(t, repo, tc.profile, tc.scaffold)
			check, err := EngineTexts(t.Context(), repo)
			if err != nil {
				t.Fatal(err)
			}
			assertEngineText(t, check, tc.scaffold, scaffold)
		})
	}
}

// removeFiles removes each of files from repo, and the directory a removal leaves empty.
func removeFiles(t *testing.T, repo string, files []string) {
	t.Helper()
	for _, rel := range files {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.Remove(full); err != nil {
			t.Fatal(err)
		}
		for dir := filepath.Dir(rel); dir != "."; dir = filepath.Dir(dir) {
			if err := os.Remove(filepath.Join(repo, dir)); err != nil {
				break
			}
		}
	}
}

// writeStaged writes files into repo and stages them.
func writeStaged(t *testing.T, repo string, files map[string]string) {
	t.Helper()
	for rel, text := range files {
		mustWrite(t, filepath.Join(repo, filepath.FromSlash(rel)), text)
		stageAdoptPaths(t, repo, rel)
	}
}

// assertPresentRenderingDiffers holds a fact change to having moved the workflow apply would write now away from the file at rel; a case
// whose change leaves it equal proves nothing.
func assertPresentRenderingDiffers(t *testing.T, repo, profile, rel string) {
	t.Helper()
	planned, err := flavor.PlannedWorkflows(t.Context(), repo, profile)
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(planned, func(p flavor.PlannedTemplate) bool { return p.Path == rel }) {
		t.Fatalf("%s: the changed repository still renders the file adoption wrote", rel)
	}
}

// TestEngineTexts_Positive_RendersForTheRepository: a hosted workflow is compared as rendered for this repository's default branch, not as
// the family ships it.
func TestEngineTexts_Positive_RendersForTheRepository(t *testing.T) {
	repo := newTestRepo(t, "engine-texts-branch")
	trackGoModule(t, repo, "go.mod")
	mustWrite(t, filepath.Join(repo, manifestFile), "version: 1\nrepository:\n  owner: acme\n  name: engine-texts-branch\n  default_branch: develop\n"+
		"profiles: [framework]\nfacets: [\"docs:seo-portal\", \"api:public-contract\"]\n")
	if _, err := Adopt(context.Background(), AdoptOptions{LockSourceRoot: newAdoptLockSource(t), Path: repo}); err != nil {
		t.Fatalf("Adopt: %v", err)
	}
	check, err := EngineTexts(t.Context(), repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{".github/workflows/praetor-docs.yml", ".github/workflows/praetor-api.yml"} {
		text := mustRead(t, filepath.Join(repo, filepath.FromSlash(rel)))
		if !strings.Contains(text, "develop") {
			t.Fatalf("%s does not name the default branch, so it proves nothing", rel)
		}
		assertEngineText(t, check, rel, text)
	}
}

// TestEngineTexts_Boundary_WithoutManifest: without a manifest no family is enabled, not even for its exact shipped text, and the hook
// scripts are still known.
func TestEngineTexts_Boundary_WithoutManifest(t *testing.T) {
	repo := newTestRepo(t, "engine-texts-plain")
	check, err := EngineTexts(t.Context(), repo)
	if err != nil {
		t.Fatal(err)
	}
	if managed, _, err := check(engineLauncherFile, []byte(engineLauncherScript)); err != nil || !managed {
		t.Errorf("the launcher: managed=%v err=%v", managed, err)
	}
	families := managedasset.Families()
	if len(families) == 0 {
		t.Fatal("no managed family registered")
	}
	for _, family := range families {
		for _, name := range family.Names() {
			data, err := family.Read(name)
			if err != nil {
				t.Fatal(err)
			}
			if engineText(t, check, family.AssetPath(name), string(data)) {
				t.Errorf("%s: an asset of a family that is not enabled counts as the engine's", family.AssetPath(name))
			}
		}
		if family.WorkflowFile != "" && engineText(t, check, family.WorkflowFile, family.Workflow) {
			t.Errorf("%s: the workflow of a family that is not enabled counts as the engine's", family.WorkflowFile)
		}
	}
}
