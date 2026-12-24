// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package hiss

import (
	"errors"
	"strings"
	"testing"
)

// TestExtractFileFunctions_Negative_DeclinedIsNotEmpty: every scanner that declines a file has it reported as declined, never as a file
// without functions.
func TestExtractFileFunctions_Negative_DeclinedIsNotEmpty(t *testing.T) {
	for rel, src := range map[string]string{
		"open.ts":                  "function f() {\n",
		"stray.js":                 "function f() {}\n}\n",
		"min.js":                   "function f(){" + strings.Repeat("a();", 300) + "}\n",
		"c.svelte":                 "<script>\nfunction f() {\n</script>\n",
		"other.sh":                 "#!/usr/bin/env zsh\nf() {\n  :\n}\n",
		"nul.sh":                   "#!/bin/sh\nf() {\n  echo \x00\n}\n",
		"quote.bash":               "f() {\n  echo \"\n}\n",
		"run":                      "#!/bin/sh\nf() {\n",
		".github/workflows/ci.yml": "jobs: [",
	} {
		got, err := ExtractFileFunctions(rel, []byte(src))
		if got != nil || !errors.Is(err, ErrScanDeclined) || !strings.Contains(err.Error(), rel) {
			t.Errorf("%s: got %+v, %v, want no list and ErrScanDeclined naming the file", rel, got, err)
		}
	}
}

// TestExtractFileFunctions_Boundary_NothingDeclined: an empty file, a file without a function and a file that no scanner reads are not
// declined, and neither is a broken file of a language whose scanner declines nothing. A Go file that cannot be parsed is its own error.
func TestExtractFileFunctions_Boundary_NothingDeclined(t *testing.T) {
	for rel, src := range map[string]string{
		"empty.ts": "", "comment.ts": "// nothing\n", "const.js": "const x = 1;\n",
		"empty.sh": "", "echo.sh": "#!/bin/sh\necho ok\n", "decl.c": "int x;\n", "const.py": "X = 1\n",
		"const.rs": "const X: u8 = 1;\n", "C.java": "class C {}\n", "README.md": "# {\n", "f.zsh": "f() {\n",
	} {
		if got, err := ExtractFileFunctions(rel, []byte(src)); got != nil || err != nil {
			t.Errorf("%s: got %+v, %v, want nil, nil", rel, got, err)
		}
	}
	for rel, src := range map[string]string{
		"open.c": "int f(void) {\n", "open.py": "def f(:\n", "open.rs": "fn f() {\n", "Open.java": "class C {\n",
		"open.kt": "fun f() {\n", "open.swift": "func f() {\n",
	} {
		if _, err := ExtractFileFunctions(rel, []byte(src)); err != nil {
			t.Errorf("%s: %v, want no error", rel, err)
		}
	}
	if _, err := ExtractFileFunctions("a.go", []byte("package p\nfunc (")); err == nil || errors.Is(err, ErrScanDeclined) {
		t.Errorf("a.go: %v, want a parse error of its own", err)
	}
}
