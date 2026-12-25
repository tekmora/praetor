// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/dedupe"
	"github.com/cordanaLLM/praetor/internal/flavor"
)

// writtenFacets is every facet of the catalog, so an adoption writes everything a facet adds.
var writtenFacets = []string{
	"security:high", "api:public-contract", "docs:seo-portal", "agent:sandboxed", "backlog:bounded", "perf:hotpath", "tooling:vscode-extension",
}

// flavorFolders holds, per registered flavor, the files that make an otherwise empty folder match it. agentic-autonomous matches nothing
// and is pinned instead.
var flavorFolders = map[string]map[string]string{
	"go-service":         {"go.mod": "module example.test/w\n\ngo 1.27\n", "cmd/w/main.go": "package main\n\nfunc main() {}\n"},
	"go-library":         {"go.mod": "module example.test/w\n\ngo 1.27\n", "internal/x/x.go": "package x\n"},
	"native-gpu-systems": {"CMakeLists.txt": "project(w)\n", "src/a.cpp": "int main(){return 0;}\n"},
	"frontend-svelte":    {"package.json": `{"name":"n","version":"1.0.0","private":true}`, "svelte.config.js": "export default {};\n"},
	"python-ml":          {"pyproject.toml": "[project]\nname=\"w\"\nversion=\"0.1.0\"\ndependencies=[\"torch\"]\n"},
	"os-image":           {"mkosi.conf": "[Distribution]\nDistribution=arch\n"},
	"infra-k8s":          {"Chart.yaml": "apiVersion: v2\nname: w\nversion: 0.1.0\n"},
	"agentic-autonomous": {
		".standards.yaml": "version: 1\nrepository:\n  owner: acme\n  name: w\nprofiles: [framework]\nflavors:\n  - name: agentic-autonomous\n",
	},
	"rust-library": {"Cargo.toml": "[package]\nname=\"w\"\nversion=\"0.1.0\"\nedition=\"2021\"\n", "src/lib.rs": "pub fn f() {}\n"},
	"rust-systems": {"Cargo.toml": "[package]\nname=\"w\"\nversion=\"0.1.0\"\nedition=\"2021\"\n", "src/main.rs": "fn main() {}\n"},
	"typescript-node": {
		"package.json":      `{"name":"n","version":"1.0.0","private":true,"scripts":{"test":"node --test"}}`,
		"package-lock.json": `{"name":"n","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"n","version":"1.0.0"}}}`,
	},
	"jvm-service":    {"pom.xml": "<project/>\n"},
	"mobile-flutter": {"pubspec.yaml": "name: w\ndev_dependencies:\n  flutter_lints: ^4.0.0\n"},
}

// writtenOutsideEngineTexts names every file adoption writes that EngineTexts does not know, by why it need not: the duplicate scan reads
// none of them (dedupe.ScansSource), which the test asserts. A name ending in "/" covers the files below it. A file adoption writes that is
// neither known nor named here fails TestEngineTexts_EveryWrittenFile.
var writtenOutsideEngineTexts = []struct {
	reason string
	names  []string
}{
	{"prose and agent instructions", []string{
		".agents/", ".claude/", ".codex/", ".cursor/", ".gemini/", ".github/agents/", ".paperclip/", "docs/adr/", "AGENTS.md",
		"AGENTS.readonly.md", "CLAUDE.md", "CONTRIBUTING.md", "SECURITY.md", ".windsurfrules", ".github/copilot-instructions.md",
		".github/pull_request_template.md",
	}},
	{"editor settings, data", []string{
		".fleet/", ".helix/", ".idea/", ".vscode/", ".zed/", ".dir-locals.el", ".editorconfig", ".clang-tidy", "standards.sublime-project",
	}},
	{"the repository's policy, pins and local ledger", []string{
		".config/archetypes/", ".workingdir/", ".standards.yaml", ".standards.lock", ".config/agent/checkpoint.json",
		"tools/figures/player.lock.json",
	}},
	{"build and forge configuration, data", []string{
		"Makefile", ".config/praetor/engine.mk", "lefthook.yml", ".gitignore", ".gitattributes", ".node-version", ".coderabbit.yaml",
		".devcontainer/devcontainer.json", ".github/rulesets/main.json", ".github/actionlint.yaml", ".config/labels.yaml",
		".config/reuse/requirements.txt",
	}},
}

// namedOutside reports whether rel is named in writtenOutsideEngineTexts.
func namedOutside(rel string) bool {
	return slices.ContainsFunc(writtenOutsideEngineTexts, func(row struct {
		reason string
		names  []string
	}) bool {
		return slices.ContainsFunc(row.names, func(name string) bool {
			return rel == name || (strings.HasSuffix(name, "/") && strings.HasPrefix(rel, name))
		})
	})
}

// TestEngineTexts_EveryWrittenFile adopts every registered flavor with every facet into a folder that holds only what makes the flavor
// match, plus a REUSE declaration, and asks about every file the adoption wrote: each is a current engine text, or named in
// writtenOutsideEngineTexts and not read by the duplicate scan.
func TestEngineTexts_EveryWrittenFile(t *testing.T) {
	for _, flv := range flavor.List() {
		t.Run(flv.Name(), func(t *testing.T) {
			sources, ok := flavorFolders[flv.Name()]
			if !ok {
				t.Fatalf("flavor %s has no folder in flavorFolders", flv.Name())
			}
			assertWrittenFiles(t, flv, sources)
		})
	}
}

// assertWrittenFiles adopts one flavor folder and holds every file the adoption added to the rule.
func assertWrittenFiles(t *testing.T, flv flavor.Flavor, sources map[string]string) {
	t.Helper()
	repo, before := adoptFlavorFolder(t, flv, sources)
	check := engineTextsOf(t, repo)
	written := 0
	for _, rel := range treeFiles(t, repo) {
		if !slices.Contains(before, rel) {
			assertWrittenFile(t, check, repo, rel)
			written++
		}
	}
	if written < 40 {
		t.Errorf("adoption wrote %d files; the test would prove little", written)
	}
}

// adoptFlavorFolder adopts a folder holding sources under flv's profile with every facet, and returns it with the files it held before.
func adoptFlavorFolder(t *testing.T, flv flavor.Flavor, sources map[string]string) (string, []string) {
	t.Helper()
	repo := newTestRepo(t, "written-"+flv.Name())
	writeStaged(t, repo, sources)
	writeStaged(t, repo, map[string]string{"REUSE.toml": "version = 1\n", "LICENSES/EUPL-1.2.txt": "licence\n"})
	before := treeFiles(t, repo)
	source := newCatalogLockSource(t, &config.Manifest{Version: 1, Profiles: []string{flv.HISSProfile()}, Facets: writtenFacets}, nil)
	for _, rel := range checkpointBundle {
		mustWrite(t, filepath.Join(source, filepath.FromSlash(rel)), shippedCheckpointText(t, rel))
	}
	opts := AdoptOptions{LockSourceRoot: source, Path: repo, Profile: flv.HISSProfile(), Facets: writtenFacets, SetFacets: true}
	if _, err := Adopt(context.Background(), opts); err != nil {
		t.Fatalf("Adopt: %v", err)
	}
	return repo, before
}

// assertWrittenFile holds one file adoption wrote to the rule of TestEngineTexts_EveryWrittenFile.
func assertWrittenFile(t *testing.T, check func(string, []byte) (bool, string, error), repo, rel string) {
	t.Helper()
	engine, note, err := check(rel, []byte(mustRead(t, filepath.Join(repo, filepath.FromSlash(rel)))))
	switch {
	case err != nil:
		t.Errorf("%s: %v", rel, err)
	case engine && note != "":
		t.Errorf("%s: a file just written carries the note %q", rel, note)
	case !engine && !namedOutside(rel):
		t.Errorf("%s: adoption writes it, EngineTexts does not know it, and writtenOutsideEngineTexts does not name it", rel)
	case !engine && dedupe.ScansSource(rel):
		t.Errorf("%s: named outside the engine texts, but the duplicate scan reads it", rel)
	}
}

// treeFiles lists the files below repo, .git left out, in slash form.
func treeFiles(t *testing.T, repo string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(repo, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(repo, path)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return files
}
