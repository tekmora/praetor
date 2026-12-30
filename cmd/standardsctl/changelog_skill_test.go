// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/compiler"
)

// skillChangelogCall is a changelog command of the skill, and skillPlaceholder what its reader fills in.
var (
	skillChangelogCall = regexp.MustCompile("`praetorctl (changelog [^`]+)`")
	skillPlaceholder   = strings.NewReplacer(`"<sentence>"`, "Name the file that cannot be read", "<x.y.z>", "1.2.3")
)

// skillArguments are the arguments of a changelog command of the skill with its placeholders filled in. The title is one argument.
func skillArguments(call string) []string {
	flags, title, titled := strings.Cut(call, " --title=")
	words := strings.Fields(skillPlaceholder.Replace(flags))
	if titled {
		words = append(words, "--title="+skillPlaceholder.Replace(title))
	}
	return words[1:]
}

// The changelog commands of the social-text skill run as they stand there, in its order: a fragment under the name the tool picks, a check,
// and a release that takes the fragment into CHANGELOG.md and leaves no file. Before, the skill had a form of file name that the tool does
// not make, and no command.
func TestSocialTextSkill_ChangelogCommandsRun(t *testing.T) {
	skill, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(compiler.CanonicalSkillRel("social-text"))))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(skill), "\r\n", "\n")
	calls := skillChangelogCall.FindAllStringSubmatch(text, -1)
	if len(calls) != 3 || strings.Contains(text, "<date>-<slug>") {
		t.Fatalf("the skill has the changelog commands %q, want new, verify and render, and no file name of its own", calls)
	}
	t.Chdir(t.TempDir())
	for i, pending := range []int{1, 1, 0} {
		if err := runChangelog(skillArguments(calls[i][1])); err != nil {
			t.Fatalf("%s: %v", calls[i][1], err)
		}
		if left, err := filepath.Glob(filepath.Join("changelog.d", "*.yaml")); err != nil || len(left) != pending {
			t.Fatalf("%d fragments after %s, want %d (%v)", len(left), calls[i][1], pending, err)
		}
	}
	released, err := os.ReadFile("CHANGELOG.md")
	if err != nil || !strings.Contains(string(released), "1.2.3") || !strings.Contains(string(released), "Name the file that cannot be read") {
		t.Fatalf("CHANGELOG.md %q holds no release 1.2.3 with the entry (%v)", released, err)
	}
}
