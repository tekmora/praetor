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
	code, _ := CodeLines("a.c", source)
	if len(code) != len(source) {
		t.Fatalf("%d lines became %d", len(source), len(code))
	}
	if joined := strings.Join(code, "\n"); strings.Count(joined, "(") != 1 || strings.Count(joined, ")") != 1 || strings.Count(joined, "{") != 1 {
		t.Fatalf("literals or comments left delimiters behind: %q", joined)
	}
	if script, _ := CodeLines("a.ts", []string{"const a = `(`", "f(1)"}); strings.Contains(script[0], "(") || !strings.Contains(script[1], "f(1)") {
		t.Fatalf("template literal read as code: %q", script)
	}
	if got, literal := CodeLines("a.c", nil); len(got) != 0 || len(literal) != 0 {
		t.Fatalf("no lines became %q, %v", got, literal)
	}
}

// TestCodeLines_TextBlocks: a text block holds no code, and code goes on behind it.
func TestCodeLines_TextBlocks(t *testing.T) {
	for _, file := range []string{"a.kt", "a.swift", "A.java"} {
		block, _ := CodeLines(file, []string{`val q = sql("""`, "  SELECT ( 1", `""") {`})
		if strings.Contains(block[1], "(") || strings.Count(strings.Join(block, ""), "(") != 1 || !strings.Contains(block[2], ") {") {
			t.Fatalf("%s: text block read as code: %q", file, block)
		}
	}
}

// TestCodeLines_Python: in Python '...' and triple quotes are strings, # starts a comment and // divides.
func TestCodeLines_Python(t *testing.T) {
	code, _ := CodeLines("a.py", []string{`a('(', "#(")  # (`, `b = (c // 2)`, `d = '''`, `)'''`})
	if joined := strings.Join(code, "\n"); strings.Count(joined, "(") != 2 || strings.Count(joined, ")") != 2 {
		t.Fatalf("literals or comments left delimiters behind, or a division took one: %q", joined)
	}
}

// TestCodeLines_EndsOnLiteral: the second result names the lines at whose end a literal closes, also one that started above. A
// comment behind it changes nothing, and a literal inside a comment is none. Lines of the code in a ${...} are judged alike.
func TestCodeLines_EndsOnLiteral(t *testing.T) {
	for _, tc := range []struct{ rel, line, want string }{
		{"a.ts", "a = 'b'", "1"}, {"a.ts", "a = 'b' // c", "1"}, {"a.ts", "a = /* b */ 'c' /* d */", "1"}, {"a.ts", "a = /b/", "1"}, {"a.ts", "a = `b${c}`", "1"},
		{"a.ts", "a = `b\n\nc` + d\n`e\n${f}`  ", "00001"}, {"a.ts", "a = `${b\n+ c}`", "01"}, {"a.py", "a = \"\"\"b\nc\"\"\"", "01"}, {"a.c", "a = 'b'", "1"},
		{"a.ts", "a = `b", "0"}, {"a.ts", "a = 'b' /* c", "1"}, {"a.ts", "", "0"}, {"a.ts", "a =", "0"}, {"a.ts", "a = 'b' + c", "0"}, {"a.ts", "a = // 'b'", "0"}, {"a.ts", "a = /* 'b'\n'c' */ d =", "00"},
		{"a.ts", "'a' in b &&\n// 'c'", "00"}, {"a.py", "a = 1  # 'b'", "0"}, {"a.rs", "fn a<'b>", "0"},
		{"a.ts", "a = `${(() => {\nb = 'c'\nd = 1\ne = `f`\n})()}`", "01011"}, {"a.ts", "a = `${\n'b'}\nc`", "001"}, {"a.ts", "a = `${b ? 'c' :\n`d`}`", "01"},
	} {
		_, literal := CodeLines(tc.rel, strings.Split(tc.line, "\n"))
		got := ""
		for _, last := range literal {
			got += map[bool]string{true: "1", false: "0"}[last]
		}
		if got != tc.want {
			t.Errorf("%s: %q ends on a literal: %s, want %s", tc.rel, tc.line, got, tc.want)
		}
	}
}
