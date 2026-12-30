// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package docstrings_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/docstrings"
)

// TestCheck_Negative_DeclinedFileIsNamed: a changed file that its scanner declines refuses nothing and counts nothing, and the report
// names it. A file that holds no function is read, and not named.
func TestCheck_Negative_DeclinedFileIsNamed(t *testing.T) {
	kept := map[string]string{"keep.txt": "x\n"}
	dir := newDocstringTestRepo(t, kept)
	base := snapshot(t, dir, "base", kept)
	head := snapshot(t, dir, "head", map[string]string{
		"keep.txt":  "x\n",
		"broken.ts": "function f() {\n  return 1;\n}\nif (x) {\n",
		"min.js":    "function f(){" + strings.Repeat("a();", 300) + "}\n",
		"other.sh":  "#!/usr/bin/env zsh\nf() {\n  :\n}\n",
		"none.ts":   "const x = 1;\n",
		"empty.ts":  "",
		"own.go":    goFile("func Own() {}\n"),
	}, base)
	rep, err := docstrings.Check(t.Context(), docstrings.Options{RepoDir: dir, BaseRef: base, HeadRef: head})
	assertDocstringReport(t, "declined files", rep, err, false, 1, 0)
	if want := []string{"broken.ts", "min.js", "other.sh"}; !slices.Equal(rep.Declined, want) {
		t.Errorf("declined = %q, want %q", rep.Declined, want)
	}
}
