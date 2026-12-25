// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/adopt"
	"github.com/cordanaLLM/praetor/internal/editor"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// formatterFixture is one repository the formatter tests adopt for real, from this checkout as
// the lock source. The fixtures do not make adoption write every file it can: not renovate.json
// (merged into an existing Renovate configuration only), not .readme-baseline.json (only when
// README debt moves out of the debt baseline), not the project MCP files such as .mcp.json (only
// with ADR records), and not the plugin copies under .agents/plugins/ (plugin repository only).
type formatterFixture struct {
	name  string
	args  []string
	files map[string]string
	// unconfigured leaves out the .prettierrc the fixture otherwise gets, and plant changes the
	// tree before its first commit.
	unconfigured bool
	plant        func(t *testing.T, root string)
}

var formatterFixtures = []formatterFixture{
	{name: "go-service", args: []string{"--profile", "framework"}, files: map[string]string{
		"go.mod":          "module example.org/app\n\ngo 1.27\n",
		"cmd/app/main.go": "package main\n\nfunc main() {}\n",
		"Dockerfile":      "FROM scratch\n",
		"REUSE.toml":      "version = 1\n",
	}},
	{name: "typescript-node", files: map[string]string{
		"package.json": "{\n  \"name\": \"app\",\n  \"version\": \"1.0.0\",\n  \"scripts\": {\n" +
			"    \"test\": \"node --test\"\n  }\n}\n",
		"tsconfig.json": "{ \"compilerOptions\": { \"strict\": true } }\n",
		"src/index.ts":  "export const value = 1;\n",
	}},
	{name: "python-ml", files: map[string]string{
		"pyproject.toml": "[project]\nname = \"app\"\nversion = \"0.1.0\"\nrequires-python = \">=3.12\"\n" +
			"dependencies = [\"torch\"]\n",
		"app/__init__.py": "VALUE = 1\n",
	}},
}

// leftToAdopter is every file adoption writes that the formatter's ignore block leaves out, and
// why. An entry ending in a slash covers its directory. A writer whose output is neither in the
// block nor here fails TestAdoptedFormatterInventory_ClassifiesEveryOutput, and a file listed
// here that a verifier compares byte for byte fails the rewrite run of the same test.
var leftToAdopter = map[string]string{
	".prettierignore":   "the ignore file itself",
	".standards.yaml":   "the repository's declaration: every gate reads it as YAML",
	"README.md":         "the repository's file: the governance block guards itself with a range ignore",
	"CONTRIBUTING.md":   "scaffolded once, the repository's afterwards",
	"SECURITY.md":       "scaffolded once, the repository's afterwards",
	"docs/adr/":         "scaffolded once, the repository adds its records",
	".coderabbit.yaml":  "merged into the repository's settings",
	".node-version":     "a version pin, kept once present",
	".golangci.yml":     "flavor template, the repository's afterwards",
	".gosec.json":       "flavor template, the repository's afterwards",
	"ruff.toml":         "flavor template, the repository's afterwards",
	"eslint.config.mjs": "flavor template, the repository's afterwards",

	".github/actionlint.yaml":          "merged into the repository's settings",
	".github/pull_request_template.md": "scaffolded once, the repository's afterwards",
	".github/workflows/ci.yml":         "flavor template, the repository's afterwards",
	".github/workflows/security.yml":   "flavor template, the repository's afterwards",
	".claude/settings.json":            "client settings: handlers are merged in and read as JSON",
	".codex/hooks.json":                "client settings: handlers are merged in and read as JSON",
	".gemini/settings.json":            "client settings: handlers are merged in and read as JSON",
}

// issue371Outputs are the files issue #371 and its comment report as rewritten by a formatter.
var issue371Outputs = []string{
	"CLAUDE.md", ".codex/rules.md", ".cursor/rules/hiss-invariants.mdc", ".github/copilot-instructions.md",
	".windsurfrules", ".gemini/GEMINI.md", "AGENTS.md", "AGENTS.readonly.md",
	".config/archetypes/framework.yaml", ".config/archetypes/facets/security-high.yaml",
	".devcontainer/Dockerfile.praetor", ".devcontainer/praetor-source.000.b64",
	".vscode/settings.json", ".config/lefthook/scripts/checkpoint.py", ".config/agent/checkpoint.json",
	".paperclip/rules.md", ".claude/agents/repo-auditor.md", ".agents/skills/social-text/SKILL.md",
	".claude/skills/adhd-format/SKILL.md", ".claude/skills/caveman/SKILL.md",
	".claude/skills/social-text/SKILL.md", ".github/workflows/reuse.yml",
}

// adoptedFormatterRepo is a fixture adopted by the real CLI, with the files adoption wrote.
type adoptedFormatterRepo struct {
	root    string
	env     []string
	adopt   []string
	outputs []string
}

// adoptFormatterFixture adopts fixture and records every file the adoption wrote or changed.
func adoptFormatterFixture(t *testing.T, fixture formatterFixture) adoptedFormatterRepo {
	t.Helper()
	repo := newFormatterRepo(t, fixture)
	repo.run(t, repo.adopt...)
	repo.git(t, "add", "-A")
	repo.outputs = strings.Fields(repo.git(t, "diff", "--cached", "--name-only"))
	return repo
}

// newFormatterRepo commits fixture as a repository not yet adopted.
func newFormatterRepo(t *testing.T, fixture formatterFixture) adoptedFormatterRepo {
	t.Helper()
	source, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	repo := adoptedFormatterRepo{root: t.TempDir(), env: testsupport.HermeticGitEnv(t),
		adopt: append([]string{"adopt", "--path", ".", "--lock-source-root", source}, fixture.args...)}
	if !fixture.unconfigured {
		writeFixtureFile(t, repo.root, ".prettierrc", "{}\n")
	}
	writeFixtureFile(t, repo.root, "README.md", "# App\n\nSample.\n")
	for rel, content := range fixture.files {
		writeFixtureFile(t, repo.root, rel, content)
	}
	if fixture.plant != nil {
		fixture.plant(t, repo.root)
	}
	repo.git(t, "init", "-q", "-b", "main")
	repo.git(t, "remote", "add", "origin", "https://github.com/example-org/"+fixture.name+".git")
	repo.git(t, "add", "-A")
	repo.git(t, "commit", "-q", "-m", "fixture")
	return repo
}

// git runs a git command in the repository and fails the test when it fails.
func (r adoptedFormatterRepo) git(t *testing.T, args ...string) string {
	t.Helper()
	out, err := runFixtureGit(t, r.root, r.env, args...)
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return out
}

// praetorctlIn runs praetorctl with arguments in the repository and returns its exit code.
func (r adoptedFormatterRepo) praetorctlIn(t *testing.T, arguments ...string) (int, string) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(adoptProcessArgs, strings.Join(arguments, "\n"))
	return runProcess(t, r.root, binary, adoptProcessRun)
}

// run runs praetorctl in the repository and fails the test on any exit code but 0.
func (r adoptedFormatterRepo) run(t *testing.T, arguments ...string) {
	t.Helper()
	if code, out := r.praetorctlIn(t, arguments...); code != 0 {
		t.Fatalf("praetorctl %v: exit %d\n%s", arguments, code, out)
	}
}

// ignoredByBlock returns the paths among rels the repository's .prettierignore matches. Prettier
// reads the file with gitignore rules, so git itself judges it, in an empty repository.
func ignoredByBlock(t *testing.T, repo adoptedFormatterRepo, rels []string) map[string]bool {
	t.Helper()
	judge := adoptedFormatterRepo{root: t.TempDir(), env: repo.env}
	judge.git(t, "init", "-q", "-b", "main")
	writeFixtureFile(t, judge.root, ".gitignore", readFixtureFile(t, repo.root, ".prettierignore"))
	// check-ignore exits 1 when it matches nothing, which the empty output says as well.
	out, err := runFixtureGit(t, judge.root, judge.env,
		append([]string{"-c", "core.excludesFile=" + os.DevNull, "check-ignore", "--no-index", "--"}, rels...)...)
	if err != nil && strings.TrimSpace(out) != "" {
		t.Fatalf("git check-ignore: %v\n%s", err, out)
	}
	ignored := map[string]bool{}
	for _, rel := range strings.Fields(out) {
		ignored[rel] = true
	}
	return ignored
}

// unclassifiedOutputs returns the outputs that are neither ignored by the block nor left to the
// adopter.
func unclassifiedOutputs(outputs []string, ignored map[string]bool) []string {
	var unclassified []string
	for _, rel := range outputs {
		if !ignored[rel] && !leftToTheAdopter(rel) {
			unclassified = append(unclassified, rel)
		}
	}
	return unclassified
}

// leftToTheAdopter reports whether rel is listed in leftToAdopter or is an editor file a
// developer owns once it exists (editor.IsPreservedEditorFile).
func leftToTheAdopter(rel string) bool {
	if _, listed := leftToAdopter[rel]; listed || editor.IsPreservedEditorFile(rel) {
		return true
	}
	for entry := range leftToAdopter {
		if strings.HasSuffix(entry, "/") && strings.HasPrefix(rel, entry) {
			return true
		}
	}
	return false
}

// reformatted rewrites content the way a formatter may where no verifier compares bytes: an
// empty line after the first line and, in Markdown, the empty lines Prettier puts inside an
// unguarded marked block. It leaves the lines of a prettier-ignore range as they are.
func reformatted(rel, content string) string {
	lines := strings.Split(content, "\n")
	out := make([]string, 0, len(lines)+4)
	markdown := strings.HasSuffix(rel, ".md")
	for index, line := range lines {
		if markdown && closesUnguardedBlock(lines, index) {
			out = append(out, "")
		}
		out = append(out, line)
		if index == 0 || (markdown && opensUnguardedBlock(lines, index)) {
			out = append(out, "")
		}
	}
	return strings.Join(out, "\n")
}

// closesUnguardedBlock reports whether the line at index ends a marked block whose text, not a
// comment, comes directly before it.
func closesUnguardedBlock(lines []string, index int) bool {
	return index > 0 && isBlockMarker(lines[index], ":end -->") && !strings.HasPrefix(lines[index-1], "<!--")
}

// opensUnguardedBlock reports whether the line at index starts a marked block whose text, not a
// comment, comes directly after it.
func opensUnguardedBlock(lines []string, index int) bool {
	return index+1 < len(lines) && isBlockMarker(lines[index], ":start -->") && !strings.HasPrefix(lines[index+1], "<!--")
}

// isBlockMarker reports a marker line of a managed README block that ends in suffix.
func isBlockMarker(line, suffix string) bool {
	return strings.HasPrefix(line, "<!-- praetor:") && strings.HasSuffix(line, suffix)
}

// rewriteFixtureFile writes rel back the way a formatter would; an empty file stays.
func rewriteFixtureFile(t *testing.T, root, rel string) {
	t.Helper()
	content := readFixtureFile(t, root, rel)
	if content != "" {
		writeFixtureFile(t, root, rel, reformatted(rel, content))
	}
}

// Positive (#371): every file the issue names, and every other file a real adoption writes, is
// protected or left to the adopter for a stated reason; a formatter that rewrites everything
// left out keeps audit, compile-context --verify and a second adopt green.
func TestAdoptedFormatterInventory_ClassifiesEveryOutput(t *testing.T) {
	for _, fixture := range formatterFixtures {
		t.Run(fixture.name, func(t *testing.T) {
			repo := adoptFormatterFixture(t, fixture)
			repo.run(t, "audit", "--offline")
			ignored := ignoredByBlock(t, repo, repo.outputs)
			if unclassified := unclassifiedOutputs(repo.outputs, ignored); len(unclassified) > 0 {
				t.Errorf("adoption writes files .prettierignore does not protect and no reason leaves to the adopter:\n%s",
					strings.Join(unclassified, "\n"))
			}
			if fixture.name == "go-service" {
				assertIssueOutputsProtected(t, repo, ignored)
			}
			for _, rel := range repo.outputs {
				if !ignored[rel] && rel != ".prettierignore" {
					rewriteFixtureFile(t, repo.root, rel)
				}
			}
			repo.git(t, "add", "-A")
			repo.run(t, "audit", "--offline")
			repo.run(t, "compile-context", "--verify")
			repo.run(t, repo.adopt...)
			repo.git(t, "add", "-A")
			repo.run(t, "audit", "--offline")
		})
	}
}

// assertIssueOutputsProtected fails for a file issue 371 names that adoption no longer writes or
// that a formatter may still touch.
func assertIssueOutputsProtected(t *testing.T, repo adoptedFormatterRepo, ignored map[string]bool) {
	t.Helper()
	for _, rel := range issue371Outputs {
		if !slices.Contains(repo.outputs, rel) {
			t.Errorf("fixture no longer makes adoption write %s, which issue 371 names", rel)
		} else if !ignored[rel] {
			t.Errorf("issue 371: %s is not protected from the formatter", rel)
		}
	}
}

// Negative: the checks above can fail. An output no writer declared is reported, a rewrite of a
// protected projection is refused by compile-context --verify, and an adopter's own file named
// like a managed one in a sub-directory stays formatted.
func TestAdoptedFormatterInventory_Planted(t *testing.T) {
	repo := adoptFormatterFixture(t, formatterFixtures[0])
	planted := []string{".config/praetor/new-writer.json", "packages/x/AGENTS.md", "packages/x/lefthook.yml"}
	outputs := append(slices.Clone(repo.outputs), planted...)
	got := unclassifiedOutputs(outputs, ignoredByBlock(t, repo, outputs))
	if !slices.Equal(got, planted) {
		t.Fatalf("unclassified outputs = %v, want exactly the planted %v", got, planted)
	}
	rewriteFixtureFile(t, repo.root, ".codex/rules.md")
	if code, out := repo.praetorctlIn(t, "compile-context", "--verify"); code == 0 || !strings.Contains(out, ".codex/rules.md") {
		t.Fatalf("a rewritten projection verified: exit %d\n%s", code, out)
	}
}

// Boundary: a .prettierignore block of the earlier release still passes audit, and a plain
// adopt replaces it with the current one.
func TestAdoptedFormatterInventory_EarlierBlockRefreshed(t *testing.T) {
	repo := adoptFormatterFixture(t, formatterFixtures[0])
	current := readFixtureFile(t, repo.root, adopt.FormatterIgnoreFile)
	earlier := earlierFormatterBlock(current)
	writeFixtureFile(t, repo.root, adopt.FormatterIgnoreFile, earlier)
	repo.git(t, "add", "-A")
	repo.run(t, "audit", "--offline")
	repo.run(t, repo.adopt...)
	if got := readFixtureFile(t, repo.root, adopt.FormatterIgnoreFile); got != current {
		t.Fatalf("plain adopt did not refresh the earlier block:\n%s", got)
	}
}

// earlierFormatterBlock renders the block the earlier release wrote into the repository whose
// current block is given, one that enables every managed family: the same markers and comment
// over its unanchored fixed list and family paths.
func earlierFormatterBlock(current string) string {
	paths := []string{
		".agents/agents/repo-auditor.md", ".agents/agents/repo-gatekeeper.md", ".config/agent/hooks/block_evasion.py",
		".config/labels.yaml", ".devcontainer/devcontainer.json", ".github/rulesets/main.json", ".paperclip/harness.json",
		".standards-baseline.json", ".standards.lock", ".standards.yaml", "AGENTS.md", "lefthook.yml",
	}
	for _, family := range append(adopt.DocumentationFamilies(), adopt.APICompatibilityFamilies()...) {
		paths = append(paths, family.ManagedPaths()...)
	}
	slices.Sort(paths)
	var header []string
	for _, line := range strings.Split(current, "\n") {
		if strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "# END") {
			header = append(header, line)
		}
	}
	lines := append(append(header, paths...), "# END praetor-managed artifacts")
	return strings.Join(lines, "\n") + "\n"
}
