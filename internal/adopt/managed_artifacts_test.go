// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Positive (#371): the inventory is composed from the writers' own paths, every entry anchored
// at the repository root and a directory where the set of files varies. The exhaustive proof over
// a real adoption is TestAdoptedFormatterInventory_ClassifiesEveryOutput in cmd/standardsctl.
func TestManagedArtifactsAreAnchoredAndComposedFromTheWriters(t *testing.T) {
	paths := managedArtifacts(DocumentationFamilies(), nil)
	for _, required := range []string{
		"/AGENTS.md", "/AGENTS.readonly.md", "/CLAUDE.md", "/.codex/rules.md", "/.cursor/rules/hiss-invariants.mdc",
		"/.config/archetypes/", "/.devcontainer/Dockerfile.praetor", "/.devcontainer/praetor-source.*.b64",
		"/.agents/agents/", "/.claude/agents/", "/.agents/skills/", "/.claude/skills/social-text/",
		"/.config/agent/checkpoint.json", "/.config/lefthook/scripts/checkpoint.py", "/.vscode/settings.json",
		"/.paperclip/rules.md", "/.github/workflows/reuse.yml", "/tools/secrets/gate/main.go",
		"/" + DocumentationWorkflowFile, "/tools/markdownlint/package.json", "/tools/figures/player.lock.json",
	} {
		if !slices.Contains(paths, required) {
			t.Errorf("the formatter inventory lacks %q", required)
		}
	}
	for _, path := range paths {
		if !strings.HasPrefix(path, "/") {
			t.Errorf("unanchored entry %q matches that name in every directory", path)
		}
	}
	for _, own := range []string{"/.claude/skills/", "/.clang-tidy", "/.editorconfig", "/README.md", "/package.json", "/.standards.yaml"} {
		if slices.Contains(paths, own) {
			t.Errorf("the formatter inventory claims %q, which holds the repository's own text", own)
		}
	}
}

// Boundary: the set is deterministic, so the emitted block does not churn between runs, and a
// disabled documentation facet lists none of its files.
func TestManagedArtifactsAreSortedAndUnique(t *testing.T) {
	paths := managedArtifacts(DocumentationFamilies(), []string{"social-text"})
	if !slices.IsSorted(paths) || len(slices.Compact(slices.Clone(paths))) != len(paths) {
		t.Fatalf("managed artifacts must be sorted and unique: %v", paths)
	}
	for _, path := range managedArtifacts(nil, nil) {
		if strings.HasPrefix(path, "/tools/figures/") || strings.HasPrefix(path, "/tools/markdownlint/") {
			t.Errorf("%q is listed without the documentation facet", path)
		}
	}
}

// Positive: an upstream skill the manifest pins gets its client copy listed. Negative: without
// the pin the copy is the repository's own skill, and a manifest that does not parse is an error
// rather than an inventory without the pins. Boundary: no manifest pins nothing.
func TestPinnedSkillNames(t *testing.T) {
	root := t.TempDir()
	if names, err := pinnedSkillNames(t.Context(), root); err != nil || names != nil {
		t.Fatalf("without a manifest: %v, %v", names, err)
	}
	mustWrite(t, filepath.Join(root, manifestFile), "version: 1\nskills:\n  upstream:\n"+
		"    - repo: https://example.org/skills.git\n      tag: v1.0.0\n"+
		"      commit: "+strings.Repeat("a1", 20)+"\n      skills: [house-style]\n")
	names, err := pinnedSkillNames(t.Context(), root)
	if err != nil || !slices.Equal(names, []string{"house-style"}) {
		t.Fatalf("pinned skills = %v, %v", names, err)
	}
	const copyPattern = "/.claude/skills/house-style/"
	if !slices.Contains(managedArtifacts(nil, names), copyPattern) || slices.Contains(managedArtifacts(nil, nil), copyPattern) {
		t.Fatalf("%s must be listed exactly when the manifest pins it", copyPattern)
	}
	mustWrite(t, filepath.Join(root, manifestFile), "version: [\n")
	if _, err := pinnedSkillNames(t.Context(), root); err == nil {
		t.Fatal("an unparsable manifest yielded an inventory")
	}
}

// Positive: the block of the earlier release passes, and merging refreshes it. Negative: that
// block without one of its paths is stale.
func TestVerifyManagedFormatterIgnoreAcceptsTheEarlierBlock(t *testing.T) {
	families := DocumentationFamilies()
	earlier := "operator-output/\n\n" + renderFormatterIgnoreBlock(managedFormatterHeader, earlierManagedArtifacts(families))
	if err := VerifyManagedFormatterIgnore(earlier, families); err != nil {
		t.Fatalf("the earlier block was rejected: %v", err)
	}
	merged, err := mergeManagedIgnore(earlier, families)
	if err != nil {
		t.Fatal(err)
	}
	if merged == earlier || VerifyManagedFormatterIgnore(merged, families) != nil {
		t.Fatalf("adoption did not refresh the earlier block:\n%s", merged)
	}
	short := strings.Replace(earlier, "\n"+lockFile+"\n", "\n", 1)
	if err := VerifyManagedFormatterIgnore(short, families); err == nil {
		t.Fatal("an earlier block without a managed path passed")
	}
}

func TestManagedArtifactsDocumentationFacetConverges(t *testing.T) {
	enabled, err := mergeManagedIgnore("operator-output/\n", DocumentationFamilies())
	if err != nil {
		t.Fatal(err)
	}
	disabled, err := mergeManagedIgnore(enabled, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(disabled, "operator-output/") {
		t.Fatal("formatter reconciliation removed operator content")
	}
	for _, path := range DocumentationAssetPaths() {
		if strings.Contains(disabled, path) {
			t.Fatalf("disabled formatter inventory retained %s:\n%s", path, disabled)
		}
	}
	reenabled, err := mergeManagedIgnore(disabled, DocumentationFamilies())
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range DocumentationAssetPaths() {
		if !strings.Contains(reenabled, path) {
			t.Fatalf("re-enabled formatter inventory lacks %s:\n%s", path, reenabled)
		}
	}
}

// Positive: an empty file gets the block and nothing else.
func TestMergeManagedIgnoreCreatesTheBlock(t *testing.T) {
	merged, err := mergeManagedIgnore("", DocumentationFamilies())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(merged, managedIgnoreBegin) || !strings.Contains(merged, managedIgnoreEnd) {
		t.Fatalf("the block must be delimited, got:\n%s", merged)
	}
	for _, path := range managedArtifacts(DocumentationFamilies(), nil) {
		if !strings.Contains(merged, path) {
			t.Errorf("merged content must name %q", path)
		}
	}
}

// Positive: the adopter's own entries survive, which is the whole reason for the markers.
func TestMergeManagedIgnorePreservesAdopterEntries(t *testing.T) {
	existing := "node_modules/\ndist/\n# my own note\ncoverage/\n"
	merged, err := mergeManagedIgnore(existing, DocumentationFamilies())
	if err != nil {
		t.Fatal(err)
	}
	for _, own := range []string{"node_modules/", "dist/", "# my own note", "coverage/"} {
		if !strings.Contains(merged, own) {
			t.Errorf("adopter entry %q must be preserved", own)
		}
	}
}

func TestMergeManagedIgnorePreservesCRLF(t *testing.T) {
	merged, err := mergeManagedIgnore("node_modules/\r\ndist/\r\n", DocumentationFamilies())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(merged, "\n") != strings.Count(merged, "\r\n") {
		t.Fatalf("formatter ignore gained mixed line endings: %q", merged)
	}
	second, err := mergeManagedIgnore(merged, DocumentationFamilies())
	if err != nil {
		t.Fatal(err)
	}
	if second != merged {
		t.Fatal("CRLF formatter ignore did not converge")
	}
}

func TestMergeManagedIgnoreRejectsInconsistentLineEndings(t *testing.T) {
	for name, input := range map[string]string{
		"mixed":   "operator/\r\ncache/\n",
		"lone CR": "operator/\rcache/",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := mergeManagedIgnore(input, DocumentationFamilies()); err == nil {
				t.Fatal("inconsistent .prettierignore line endings accepted")
			}
		})
	}
}

// The property that matters: re-running must converge, not append. A second block would grow the
// file on every adoption and leave the adopter unable to tell which one is authoritative.
func TestMergeManagedIgnoreIsIdempotent(t *testing.T) {
	first, err := mergeManagedIgnore("node_modules/\n", DocumentationFamilies())
	if err != nil {
		t.Fatal(err)
	}
	second, err := mergeManagedIgnore(first, DocumentationFamilies())
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Errorf("a re-run must converge:\nfirst:\n%s\nsecond:\n%s", first, second)
	}
	if strings.Count(second, managedIgnoreBegin) != 1 {
		t.Errorf("exactly one managed block must exist, found %d", strings.Count(second, managedIgnoreBegin))
	}
}

// Boundary: a stale block is replaced rather than left beside the new one, so a path removed
// from the managed set stops being ignored.
func TestMergeManagedIgnoreReplacesAStaleBlock(t *testing.T) {
	stale := "keep-me/\n" + managedIgnoreBegin + "\nold/removed/artifact.json\n" + managedIgnoreEnd + "\n"
	merged, err := mergeManagedIgnore(stale, DocumentationFamilies())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(merged, "old/removed/artifact.json") {
		t.Error("a path no longer managed must not survive in the block")
	}
	if !strings.Contains(merged, "keep-me/") {
		t.Error("adopter entries outside the block must survive")
	}
}

// Boundary: an adopter who appends entries *after* the managed block must keep them. If the
// closing marker were not recognised, everything past the block would be swallowed -- and that
// stays invisible as long as the block is the last thing in the file, which is why this case
// puts content on both sides of it.
func TestMergeManagedIgnorePreservesEntriesOnBothSidesOfTheBlock(t *testing.T) {
	existing := "before/\n" + managedIgnoreBegin + "\n.standards.lock\n" + managedIgnoreEnd + "\nafter/\nalso-after/\n"
	merged, err := mergeManagedIgnore(existing, DocumentationFamilies())
	if err != nil {
		t.Fatal(err)
	}
	for _, own := range []string{"before/", "after/", "also-after/"} {
		if !strings.Contains(merged, own) {
			t.Errorf("adopter entry %q must survive on either side of the managed block, got:\n%s", own, merged)
		}
	}
	if strings.Count(merged, managedIgnoreBegin) != 1 {
		t.Errorf("exactly one managed block must remain, got:\n%s", merged)
	}
}

// Negative: a block left unterminated by a truncation or a hand edit is ambiguous. Rewriting it
// would silently discard everything after the opening marker, including possible operator
// content, so adoption must refuse the file unchanged.
func TestMergeManagedIgnoreRejectsAnUnterminatedBlock(t *testing.T) {
	broken := "mine/\n" + managedIgnoreBegin + "\n.standards.lock\n"
	if _, err := mergeManagedIgnore(broken, DocumentationFamilies()); err == nil {
		t.Fatal("an unterminated managed block must be rejected")
	}
}

func TestMergeManagedIgnoreRejectsAmbiguousMarkers(t *testing.T) {
	tests := map[string]string{
		"unmatched end": managedIgnoreEnd + "\noperator/\n",
		"nested begin":  managedIgnoreBegin + "\n" + managedIgnoreBegin + "\n" + managedIgnoreEnd + "\n",
		"duplicate blocks": managedIgnoreBegin + "\n" + managedIgnoreEnd + "\noperator/\n" +
			managedIgnoreBegin + "\n" + managedIgnoreEnd + "\n",
		"indented begin": " " + managedIgnoreBegin + "\n" + managedIgnoreEnd + "\n",
		"indented end":   managedIgnoreBegin + "\n " + managedIgnoreEnd + "\n",
	}
	for name, existing := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := mergeManagedIgnore(existing, DocumentationFamilies()); err == nil {
				t.Fatalf("ambiguous formatter markers must be rejected:\n%s", existing)
			}
		})
	}
}

// Negative: an unbounded ignore file is refused rather than read entirely (HISS-02).
func TestMergeManagedIgnoreRefusesAnOversizedFile(t *testing.T) {
	flood := strings.Repeat("entry/\n", maxIgnoreLines+10)
	if _, err := mergeManagedIgnore(flood, DocumentationFamilies()); err == nil {
		t.Error("an ignore file beyond the bound must be refused")
	}
}

// historicalFormatterBlock reproduces, byte for byte, the block adoption wrote before the
// documentation facet joined the inventory: the same markers and unanchored paths under the old
// comment.
func historicalFormatterBlock() string {
	return managedIgnoreBegin + "\n" +
		"# praetorctl audit compares these byte for byte. A formatter that rewrites\n" +
		"# them fails the gate with an error that reads like a hand edit.\n" +
		strings.Join(earlierManagedArtifacts(nil), "\n") + "\n" + managedIgnoreEnd + "\n"
}

// Positive: an earlier adopter's .prettierignore differs from the current rendering only in the
// explanatory comment, so audit accepts it as current instead of failing every such repository.
func TestVerifyManagedFormatterIgnoreAcceptsHistoricalHeader(t *testing.T) {
	for name, existing := range map[string]string{
		"block only":          historicalFormatterBlock(),
		"operator rules kept": "node_modules/\ndist/\n\n" + historicalFormatterBlock(),
	} {
		t.Run(name, func(t *testing.T) {
			if err := VerifyManagedFormatterIgnore(existing, nil); err != nil {
				t.Fatalf("historical formatter inventory rejected as stale: %v", err)
			}
			merged, err := mergeManagedIgnore(existing, nil)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(merged, "compares these byte for byte") || VerifyManagedFormatterIgnore(merged, nil) != nil {
				t.Fatalf("adoption did not converge the historical header to the current one:\n%s", merged)
			}
		})
	}
}

// Negative: the historical comment excuses nothing else. A missing path, and the documentation
// facet whose paths the historical inventory never named, stay stale.
func TestVerifyManagedFormatterIgnoreHistoricalHeaderKeepsInventoryStrict(t *testing.T) {
	if err := VerifyManagedFormatterIgnore(historicalFormatterBlock(), DocumentationFamilies()); err == nil {
		t.Fatal("historical inventory without documentation paths passed an enabled facet")
	}
	missing := strings.Replace(historicalFormatterBlock(), manifestFile+"\n", "", 1)
	if err := VerifyManagedFormatterIgnore(missing, nil); err == nil {
		t.Fatal("historical header excused a missing managed path")
	}
}

// Boundary: only the exact historical comment is recognised; an edited or partial one is stale.
func TestVerifyManagedFormatterIgnoreHistoricalHeaderBoundary(t *testing.T) {
	for name, existing := range map[string]string{
		"edited word":   strings.Replace(historicalFormatterBlock(), "byte for byte", "byte-for-byte", 1),
		"dropped line":  strings.Replace(historicalFormatterBlock(), "# them fails the gate with an error that reads like a hand edit.\n", "", 1),
		"trailing text": strings.Replace(historicalFormatterBlock(), "hand edit.\n", "hand edit. \n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if err := VerifyManagedFormatterIgnore(existing, nil); err == nil {
				t.Fatalf("non-historical header accepted:\n%s", existing)
			}
		})
	}
}
