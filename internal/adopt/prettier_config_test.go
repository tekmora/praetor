// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// documentedPrettierConfigFiles are the configuration files of
// https://prettier.io/docs/configuration as read 2026-12-24, spelled out here so that a name
// dropped from the engine's list fails.
var documentedPrettierConfigFiles = []string{
	".prettierrc",
	".prettierrc.json", ".prettierrc.yml", ".prettierrc.yaml", ".prettierrc.json5",
	".prettierrc.js", "prettier.config.js", ".prettierrc.ts", "prettier.config.ts",
	".prettierrc.mjs", "prettier.config.mjs", ".prettierrc.mts", "prettier.config.mts",
	".prettierrc.cjs", "prettier.config.cjs", ".prettierrc.cts", "prettier.config.cts",
	".prettierrc.toml",
}

// Positive: each documented file name configures Prettier on its own.
func TestPrettierConfiguredByEveryDocumentedFile(t *testing.T) {
	for _, name := range documentedPrettierConfigFiles {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			mustWrite(t, filepath.Join(root, name), "{}\n")
			if runs, _, err := prettierRuns(t.Context(), root); err != nil || !runs {
				t.Fatalf("%s: prettierRuns = %v, %v", name, runs, err)
			}
		})
	}
}

// Positive: a "prettier" key of a package manifest configures Prettier. Negative: a manifest
// that only depends on it, does not parse, or sets the key to null configures nothing. Boundary: a key with a shared
// configuration's name counts, and so does a manifest behind a link inside the repository.
func TestPrettierConfiguredByPackageManifest(t *testing.T) {
	for name, tc := range map[string]struct {
		file, content string
		want          bool
	}{
		"package.json key":        {"package.json", `{"prettier": {"semi": false}}`, true},
		"package.json shared":     {"package.json", `{"prettier": "@acme/prettier-config"}`, true},
		"package.yaml key":        {"package.yaml", "prettier:\n  semi: false\n", true},
		"package.json dependency": {"package.json", `{"devDependencies": {"prettier": "3.6.2"}}`, false},
		"package.yaml dependency": {"package.yaml", "devDependencies:\n  prettier: 3.6.2\n", false},
		"package.json unparsable": {"package.json", `{"prettier": `, false},
		"package.yaml unparsable": {"package.yaml", "prettier: [\n", false},
		"package.json null key":   {"package.json", `{"prettier": null}`, false},
		"package.yaml null key":   {"package.yaml", "prettier:\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			mustWrite(t, filepath.Join(root, tc.file), tc.content)
			if runs, _, err := prettierRuns(t.Context(), root); err != nil || runs != tc.want {
				t.Fatalf("prettierRuns = %v, %v; want %v", runs, err, tc.want)
			}
		})
	}
	t.Run("linked package.json", func(t *testing.T) {
		root := t.TempDir()
		mustWrite(t, filepath.Join(root, "config", "package.json"), `{"prettier": {}}`)
		if err := os.Symlink(filepath.Join("config", "package.json"), filepath.Join(root, "package.json")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if runs, _, err := prettierRuns(t.Context(), root); err != nil || !runs {
			t.Fatalf("prettierRuns = %v, %v", runs, err)
		}
	})
}

// linkedPrettierConfig is a repository whose .prettierrc is a link, which adoption refuses to
// read, with the named steps declined.
func linkedPrettierConfig(t *testing.T, decline string) string {
	t.Helper()
	root := newTestRepo(t, "linked-prettierrc")
	mustWrite(t, filepath.Join(root, readmeFile), "# Demo\n")
	mustWrite(t, filepath.Join(root, "config", "prettierrc"), "{}\n")
	if decline != "" {
		mustWrite(t, filepath.Join(root, manifestFile), "version: 1\nadoption:\n  decline: ["+decline+"]\n")
	}
	if err := os.Symlink(filepath.Join("config", "prettierrc"), filepath.Join(root, ".prettierrc")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	return root
}

// Positive: with formatter-ignore declined, a Prettier file adoption cannot read does not fail
// the run; the README step says so and writes the block. Negative: without the decline the run
// fails on it, as the formatter step always has.
func TestAdoptLinkedPrettierConfigFollowsTheDecline(t *testing.T) {
	declined := linkedPrettierConfig(t, formatterIgnoreStep)
	report, err := Adopt(t.Context(), goldenAdoptOptions(t, declined))
	if err != nil {
		t.Fatalf("adopt with formatter-ignore declined: %v", err)
	}
	if !strings.Contains(mustRead(t, filepath.Join(declined, readmeFile)), "praetor:readme-governance:start") {
		t.Fatal("the README block was not written")
	}
	if !slices.ContainsFunc(report.Warnings, func(w string) bool { return strings.Contains(w, "whether Prettier runs") }) {
		t.Fatalf("the unreadable configuration was not reported: %v", report.Warnings)
	}
	kept := linkedPrettierConfig(t, "")
	if _, err := Adopt(t.Context(), goldenAdoptOptions(t, kept)); err == nil || !strings.Contains(err.Error(), "source must be regular") {
		t.Fatalf("adopt without the decline = %v", err)
	}
}

// Positive: adoption lists the client copy of a skill the manifest pins, and verification wants
// it there. Negative: the block without that copy is stale.
func TestFormatterBlockCarriesPinnedSkills(t *testing.T) {
	root := newTestRepo(t, "pinned-skill-block")
	mustWrite(t, filepath.Join(root, ".prettierrc"), "{}\n")
	mustWrite(t, filepath.Join(root, manifestFile), "version: 1\nskills:\n  upstream:\n"+
		"    - repo: https://example.org/skills.git\n      tag: v1.0.0\n"+
		"      commit: "+strings.Repeat("a1", 20)+"\n      skills: [house-style]\n")
	if _, err := Adopt(t.Context(), goldenAdoptOptions(t, root)); err != nil {
		t.Fatal(err)
	}
	block := mustRead(t, filepath.Join(root, prettierIgnoreFile))
	const copyLine = "\n/.claude/skills/house-style/\n"
	if !strings.Contains(block, copyLine) {
		t.Fatalf("adoption left the pinned skill's copy out:\n%s", block)
	}
	if _, err := VerifyFormatterIgnore(t.Context(), root, nil); err != nil {
		t.Fatalf("the block adoption wrote does not verify: %v", err)
	}
	mustWrite(t, filepath.Join(root, prettierIgnoreFile), strings.Replace(block, copyLine, "\n", 1))
	if _, err := VerifyFormatterIgnore(t.Context(), root, nil); err == nil {
		t.Fatal("a block without the pinned skill's copy verified")
	}
}

// unreadableManifests plant a package manifest adoption cannot read at root/file.
var unreadableManifests = map[string]func(t *testing.T, root, file string){
	"over 1 MiB": func(t *testing.T, root, file string) {
		mustWrite(t, filepath.Join(root, file), `{"prettier": "`+strings.Repeat("a", 1<<20)+`"}`)
	},
	"folder": func(t *testing.T, root, file string) { mustWrite(t, filepath.Join(root, file, "keep"), "x\n") },
	"linked out": func(t *testing.T, root, file string) {
		outside := filepath.Join(t.TempDir(), file)
		mustWrite(t, outside, `{"prettier": {}}`)
		if err := os.Symlink(outside, filepath.Join(root, file)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	},
}

// Boundary: every step that asks about Prettier goes on past a manifest it cannot read, and the
// report names that file and the reason once.
func TestUnreadablePackageManifestDeclaresNoPrettier(t *testing.T) {
	for name, plant := range unreadableManifests {
		for _, file := range []string{"package.json", "package.yaml"} {
			t.Run(file+" "+name, func(t *testing.T) {
				root := t.TempDir()
				plant(t, root, file)
				assertStepsWarnOnce(t, root, file)
			})
		}
	}
}

// assertStepsWarnOnce runs the two steps that ask about Prettier over root and fails unless both
// go on without it and the report warns once about file.
func assertStepsWarnOnce(t *testing.T, root, file string) {
	t.Helper()
	s := &adoptSession{repoPath: root, report: &AdoptReport{}}
	if err := reconcileFormatterIgnore(t.Context(), s); err != nil {
		t.Fatalf("formatter-ignore step: %v", err)
	}
	if ranged, err := s.readmeRangeIgnore(t.Context(), ""); err != nil || ranged {
		t.Fatalf("README range ignore = %v, %v", ranged, err)
	}
	want := file + " cannot be read, so it declares no Prettier: "
	if len(s.report.Warnings) != 1 || !strings.HasPrefix(s.report.Warnings[0], want) {
		t.Fatalf("warnings = %v", s.report.Warnings)
	}
}

// Negative: with formatter-ignore declined, a linked .prettierignore still fails adoption where
// the documentation facet is off, since the step that removes that gate reads the file.
// Positive: with the facet on the same tree adopts.
func TestAdoptLinkedPrettierIgnoreWithTheStepDeclined(t *testing.T) {
	for name, tc := range map[string]struct {
		facets string
		fails  bool
	}{"documentation facet off": {"[]", true}, "documentation facet on": {"[docs:seo-portal]", false}} {
		t.Run(name, func(t *testing.T) {
			root := newTestRepo(t, "linked-prettierignore")
			mustWrite(t, filepath.Join(root, "config", "prettierignore"), "dist/\n")
			mustWrite(t, filepath.Join(root, manifestFile), "version: 1\nrepository:\n  owner: acme\n  name: linked-prettierignore\n"+
				"facets: "+tc.facets+"\nadoption:\n  decline: ["+formatterIgnoreStep+"]\n")
			if err := os.Symlink(filepath.Join("config", "prettierignore"), filepath.Join(root, prettierIgnoreFile)); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			_, err := Adopt(t.Context(), goldenAdoptOptions(t, root))
			if failed := err != nil; failed != tc.fails {
				t.Fatalf("adopt = %v, want failure %v", err, tc.fails)
			}
		})
	}
}
