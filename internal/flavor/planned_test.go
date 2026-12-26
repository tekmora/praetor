// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package flavor_test

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/flavor"
)

// plannedPaths returns the paths PlannedWorkflows lists for repo adopted under profile.
func plannedPaths(t *testing.T, repo, profile string) []string {
	t.Helper()
	planned, err := flavor.PlannedWorkflows(t.Context(), repo, profile)
	if err != nil {
		t.Fatalf("PlannedWorkflows: %v", err)
	}
	paths := make([]string, 0, len(planned))
	for _, p := range planned {
		paths = append(paths, p.Path)
	}
	return paths
}

// TestPlannedWorkflows_Positive: a go-service repository without workflows gets both of its
// flavor's workflows, with the body apply then writes byte for byte.
func TestPlannedWorkflows_Positive(t *testing.T) {
	repo := repoWithFiles(t, map[string]string{"go.mod": "module example.com/svc\n", "cmd/svc/main.go": "package main\n"})
	planned, err := flavor.PlannedWorkflows(t.Context(), repo, "framework")
	if err != nil {
		t.Fatal(err)
	}
	if len(planned) != 2 || planned[0].Path != ".github/workflows/ci.yml" || planned[1].Path != ".github/workflows/security.yml" {
		t.Fatalf("planned workflows = %+v", planned)
	}
	if _, err := flavor.ApplyFlavor(t.Context(), repo, "go-service", false); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(filepath.Join(repo, ".github", "workflows", "ci.yml"))
	if err != nil || string(written) != planned[0].Content {
		t.Fatalf("apply wrote a different ci.yml than planned (%v)", err)
	}
}

// TestPlannedWorkflows_Positive_RendersTheResolvedPackageManager: the planned Node job is the
// one apply writes for the repository's package manager, so adoption names what CI runs there,
// and the job an earlier apply wrote stays the flavor's own.
func TestPlannedWorkflows_Positive_RendersTheResolvedPackageManager(t *testing.T) {
	repo := gitRepoWithFiles(t, map[string]string{"package.json": withTest, "pnpm-lock.yaml": pnpmLock})
	planned, err := flavor.PlannedWorkflows(t.Context(), repo, "app-service")
	if err != nil {
		t.Fatal(err)
	}
	if len(planned) != 1 || planned[0].Path != nodeCIPath {
		t.Fatalf("planned workflows = %+v", planned)
	}
	assertJobRuns(t, planned[0].Content, []string{"pnpm install --frozen-lockfile", "pnpm run test"}, []string{"npm ci", "npm test"})
	if _, err := flavor.ApplyFlavor(t.Context(), repo, "typescript-node", false); err != nil {
		t.Fatal(err)
	}
	written, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(nodeCIPath)))
	if err != nil || string(written) != planned[0].Content {
		t.Fatalf("apply wrote a different %s than planned (%v)", nodeCIPath, err)
	}
	if got := plannedPaths(t, repo, "app-service"); !slices.Equal(got, []string{nodeCIPath}) {
		t.Errorf("earlier apply's pnpm job not listed: %q", got)
	}
}

// TestPlannedWorkflows_Negative: no flavor, a nil context, and a workflow the repository owns
// (present, different from the rendering) are never listed.
func TestPlannedWorkflows_Negative(t *testing.T) {
	if got := plannedPaths(t, repoWithFiles(t, map[string]string{"README.md": "# none\n"}), "framework"); len(got) != 0 {
		t.Errorf("repository no flavor matches lists %q", got)
	}
	var nilContext context.Context
	if _, err := flavor.PlannedWorkflows(nilContext, t.TempDir(), "framework"); err == nil {
		t.Error("nil context must be an error")
	}
	repo := repoWithFiles(t, map[string]string{
		"go.mod": "module example.com/lib\n", "internal/lib.go": "package lib\n",
		".github/workflows/ci.yml": "name: Own CI\non: push\njobs:\n  own:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make ci\n",
	})
	if got := plannedPaths(t, repo, "framework"); len(got) != 0 {
		t.Errorf("repository-owned ci.yml listed as the flavor's: %q", got)
	}
}

// TestPlannedWorkflows_Boundary: a workflow an earlier apply wrote stays listed, and one whose
// requirement the repository does not meet (typescript-node without an npm lockfile) is not.
func TestPlannedWorkflows_Boundary(t *testing.T) {
	repo := repoWithFiles(t, map[string]string{"go.mod": "module example.com/lib\n", "internal/lib.go": "package lib\n"})
	if _, err := flavor.ApplyFlavor(t.Context(), repo, "go-library", false); err != nil {
		t.Fatal(err)
	}
	if got := plannedPaths(t, repo, "framework"); !slices.Equal(got, []string{".github/workflows/ci.yml"}) {
		t.Errorf("earlier apply's ci.yml not listed: %q", got)
	}
	node := repoWithFiles(t, map[string]string{"package.json": `{"name":"x","scripts":{"test":"vitest"}}`})
	if got := plannedPaths(t, node, "app-service"); len(got) != 0 {
		t.Errorf("unmet node workflow listed: %q", got)
	}
}

// TestPlannedWorkflows_Positive_TheProfileDecidesTheFlavor: the flavor planned is the one of the
// profile adoption records, as its flavor step applies it, not the one the markers alone would
// pick. A repository carrying a Go service and an npm package plans go-service's workflows under
// framework and typescript-node's npm job under app-service, and nothing under an empty profile
// or one without a flavor.
func TestPlannedWorkflows_Positive_TheProfileDecidesTheFlavor(t *testing.T) {
	repo := gitRepoWithFiles(t, map[string]string{
		"go.mod": "module example.com/svc\n", "cmd/svc/main.go": "package main\n",
		"package.json": withTest, "package-lock.json": npmLock,
	})
	if got := plannedPaths(t, repo, "framework"); !slices.Equal(got, []string{".github/workflows/ci.yml", ".github/workflows/security.yml"}) {
		t.Errorf("framework planned %q, want go-service's workflows", got)
	}
	planned, err := flavor.PlannedWorkflows(t.Context(), repo, "app-service")
	if err != nil || len(planned) != 1 || planned[0].Path != nodeCIPath {
		t.Fatalf("app-service planned %+v, %v; want typescript-node's job", planned, err)
	}
	assertJobRuns(t, planned[0].Content, []string{"npm ci", "npm test"}, []string{"go test"})
	for _, profile := range []string{"", "no-such-profile"} {
		if got := plannedPaths(t, repo, profile); len(got) != 0 {
			t.Errorf("profile %q planned %q", profile, got)
		}
	}
}

// renderedTexts returns what RenderedTemplates lists for repo adopted under profile, the distinct renderings of each path.
func renderedTexts(t *testing.T, repo, profile string) map[string][]string {
	t.Helper()
	rendered, err := flavor.RenderedTemplates(t.Context(), repo, profile)
	if err != nil {
		t.Fatalf("RenderedTemplates: %v", err)
	}
	texts := make(map[string][]string, len(rendered))
	for _, template := range rendered {
		if slices.Contains(texts[template.Path], template.Content) {
			t.Errorf("%s: one rendering is listed twice", template.Path)
		}
		texts[template.Path] = append(texts[template.Path], template.Content)
	}
	return texts
}

// TestRenderedTemplates_Positive: every template an apply creates is listed with the bytes apply writes, workflow or not, also when the file
// there differs.
func TestRenderedTemplates_Positive(t *testing.T) {
	repo := repoWithFiles(t, map[string]string{"go.mod": "module example.com/svc\n", "cmd/svc/main.go": "package main\n"})
	report, err := flavor.ApplyFlavor(t.Context(), repo, "go-service", false)
	if err != nil {
		t.Fatal(err)
	}
	texts := renderedTexts(t, repo, "framework")
	if len(report.CreatedTemplates) < 3 {
		t.Fatalf("apply created %q", report.CreatedTemplates)
	}
	for _, rel := range report.CreatedTemplates {
		written, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(rel)))
		if err != nil || !slices.Contains(texts[rel], string(written)) {
			t.Errorf("%s: apply wrote bytes that are not rendered (%v)", rel, err)
		}
		if err := os.WriteFile(filepath.Join(repo, filepath.FromSlash(rel)), []byte("own\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if again := renderedTexts(t, repo, "framework"); !maps.EqualFunc(again, texts, slices.Equal[[]string]) {
		t.Errorf("edited files changed the rendering list: %d paths, want %d", len(again), len(texts))
	}
}

// earlierFacts is one template rendered from facts a repository had before and no longer has.
type earlierFacts struct {
	name, flavor, profile, path string
	before, after               map[string]string
}

// earlierFactCases changes one fact behind each body that branches on the repository.
func earlierFactCases() []earlierFacts {
	const security, ci = ".github/workflows/security.yml", ".github/workflows/ci.yml"
	const goMod, main = "module example.com/svc\n", "package main\n"
	tools := "module example.com/tools\n\ntool (\n\tgithub.com/securego/gosec/v2/cmd/gosec\n\tgithub.com/zricethezav/gitleaks/v8\n" +
		"\tgolang.org/x/vuln/cmd/govulncheck\n)\n"
	service := map[string]string{"go.mod": goMod, "cmd/svc/main.go": main}
	declared := map[string]string{"go.mod": goMod, "cmd/svc/main.go": main, "tools/go/go.mod": tools}
	npm := map[string]string{"package.json": `{"name":"x","scripts":{"test":"vitest"}}`, "package-lock.json": npmLock}
	pnpm := map[string]string{"package.json": npm["package.json"], "pnpm-lock.yaml": "lockfileVersion: '9.0'\n"}
	yarn := map[string]string{"package.json": npm["package.json"], "yarn.lock": "# yarn lockfile v1\n"}
	yarnLint := map[string]string{"package.json": `{"name":"x","scripts":{"test":"vitest","lint":"eslint ."}}`, "yarn.lock": yarn["yarn.lock"]}
	linted := map[string]string{"pubspec.yaml": "name: app\ndev_dependencies:\n  flutter_lints: ^6.0.0\n"}
	crate := func(edition string) map[string]string {
		return map[string]string{"Cargo.toml": "[package]\nname = \"w\"\nversion = \"0.1.0\"\n" + edition, "src/main.rs": "fn main() {}\n"}
	}
	return []earlierFacts{
		{"scanners declared", "go-service", "framework", security, service, declared},
		{"scanners dropped", "go-service", "framework", security, declared, service},
		{"service turned library", "go-service", "framework", security, service, map[string]string{"go.mod": goMod, "internal/lib.go": "package lib\n"}},
		{"service no flavor matches any more", "go-service", "app-service", security, service, map[string]string{"go.mod": goMod}},
		{"npm to pnpm", "typescript-node", "app-service", ci, npm, pnpm},
		{"lockfile dropped", "typescript-node", "app-service", ci, npm, map[string]string{"package.json": npm["package.json"]}},
		{"yarn gains a lint script", "typescript-node", "app-service", ci, yarn, yarnLint},
		{"lint package dropped", "mobile-flutter", "app-service", "analysis_options.yaml", linted, map[string]string{"pubspec.yaml": "name: app\n"}},
		{"edition raised", "rust-systems", "native-gpu-systems", "rustfmt.toml", crate("edition = \"2021\"\n"), crate("edition = \"2024\"\n")},
		{"edition dropped", "rust-systems", "native-gpu-systems", "rustfmt.toml", crate("edition = \"2018\"\n"), crate("")},
	}
}

// TestRenderedTemplates_Positive_KnowsEarlierFacts: what an apply wrote before a fact changed is still listed for the changed repository.
func TestRenderedTemplates_Positive_KnowsEarlierFacts(t *testing.T) {
	for _, tc := range earlierFactCases() {
		t.Run(tc.name, func(t *testing.T) {
			before := gitRepoWithFiles(t, tc.before)
			if _, err := flavor.ApplyFlavor(t.Context(), before, tc.flavor, false); err != nil {
				t.Fatal(err)
			}
			written, err := os.ReadFile(filepath.Join(before, filepath.FromSlash(tc.path)))
			if err != nil {
				t.Fatalf("apply wrote no %s: %v", tc.path, err)
			}
			texts := renderedTexts(t, gitRepoWithFiles(t, tc.after), tc.profile)
			if !slices.Contains(texts[tc.path], string(written)) {
				t.Errorf("%s: the earlier rendering is not among the %d listed", tc.path, len(texts[tc.path]))
			}
			if slices.Contains(texts[tc.path], string(written)+"# own line\n") {
				t.Errorf("%s: an edited copy is listed", tc.path)
			}
		})
	}
}

// TestRenderedTemplates_Negative: a profile no flavor implements lists nothing, and a nil context is an error.
func TestRenderedTemplates_Negative(t *testing.T) {
	service := repoWithFiles(t, map[string]string{"go.mod": "module example.com/svc\n", "cmd/svc/main.go": "package main\n"})
	for _, profile := range []string{"", "web-package", "no-such-profile"} {
		if got := renderedTexts(t, service, profile); len(got) != 0 {
			t.Errorf("profile %q renders %d templates", profile, len(got))
		}
	}
	var nilContext context.Context
	if _, err := flavor.RenderedTemplates(nilContext, t.TempDir(), "framework"); err == nil {
		t.Error("nil context must be an error")
	}
}

// TestRenderedTemplates_Boundary: a repository no flavor matches any more still lists its profile's scaffolds, a template another command
// produces is left out, and a withheld body that branches on the repository is listed in every variant.
func TestRenderedTemplates_Boundary(t *testing.T) {
	bare := renderedTexts(t, repoWithFiles(t, map[string]string{"README.md": "# none\n"}), "framework")
	if _, ok := bare[".standards.yaml"]; ok || len(bare[".github/workflows/security.yml"]) != 2 {
		t.Errorf("no flavor matching renders %d paths, want both security scans and no manifest", len(bare))
	}
	node := renderedTexts(t, repoWithFiles(t, map[string]string{"package.json": `{"name":"x","scripts":{"test":"vitest"}}`}), "app-service")
	jobs := 0
	for _, body := range node[nodeCIPath] {
		if strings.Contains(body, "Check for package.json") {
			jobs++
		}
	}
	if jobs != 11 || len(node["tsconfig.json"]) != 1 {
		t.Errorf("node without a lockfile lists %d Node jobs and %d tsconfig.json, want 11 and 1", jobs, len(node["tsconfig.json"]))
	}
}

// TestRenderedTemplates_Boundary_PinAndIdentity: a pinned flavor outside the profile is read too, and where no flavor of the profile matches the
// bodies still render the repository's own owner and name.
func TestRenderedTemplates_Boundary_PinAndIdentity(t *testing.T) {
	const scaffold = ".gitleaks.toml"
	pinned := repoWithFiles(t, map[string]string{".standards.yaml": manifestWithPins("library-client", "flavors:\n  - name: native-gpu-systems\n")})
	if got := renderedTexts(t, pinned, "library-client"); len(got[scaffold]) != 1 {
		t.Errorf("pinned flavor outside the profile: %d renderings of %s, want 1", len(got[scaffold]), scaffold)
	}
	bare := gitRepoWithFiles(t, map[string]string{"README.md": "# none\n"})
	runFixtureGit(t, bare, "remote", "add", "origin", "https://github.com/acme/widget.git")
	got := renderedTexts(t, bare, "native-gpu-systems")[scaffold]
	if len(got) != 1 || !strings.Contains(got[0], "acme/widget") {
		t.Errorf("no flavor matching: %s does not name the remote's owner and name: %d renderings", scaffold, len(got))
	}
}
