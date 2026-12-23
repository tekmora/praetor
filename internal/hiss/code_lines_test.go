// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package hiss

import (
	"strings"
	"testing"
)

// TestCodeLines_3D removes literals and comments by the rules of the file's language and keeps every line in its place.
func TestCodeLines_3D(t *testing.T) {
	source := []string{"int a(char b = ')', /* ( */", "      int c) { // {", "}", ""}
	code := CodeLines("a.c", source)
	if len(code) != len(source) {
		t.Fatalf("%d lines became %d", len(source), len(code))
	}
	if joined := strings.Join(code, "\n"); strings.Count(joined, "(") != 1 || strings.Count(joined, ")") != 1 || strings.Count(joined, "{") != 1 {
		t.Fatalf("literals or comments left delimiters behind: %q", joined)
	}
	if script := CodeLines("a.ts", []string{"const a = `(`", "f(1)"}); strings.Contains(script[0], "(") || !strings.Contains(script[1], "f(1)") {
		t.Fatalf("template literal read as code: %q", script)
	}
	if got := CodeLines("a.c", nil); len(got) != 0 {
		t.Fatalf("no lines became %q", got)
	}
}

// TestCodeLines_TextBlocks: a text block holds no code, and code goes on behind it.
func TestCodeLines_TextBlocks(t *testing.T) {
	for _, file := range []string{"a.kt", "a.swift", "A.java"} {
		block := CodeLines(file, []string{`val q = sql("""`, "  SELECT ( 1", `""") {`})
		if strings.Contains(block[1], "(") || strings.Count(strings.Join(block, ""), "(") != 1 || !strings.Contains(block[2], ") {") {
			t.Fatalf("%s: text block read as code: %q", file, block)
		}
	}
}
