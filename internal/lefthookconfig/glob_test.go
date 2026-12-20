// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package lefthookconfig

import (
	"strings"
	"testing"
)

// TestLefthookGlob_Positive_GobwasAndDoublestarParity verifies Lefthook v2.2.2 gobwas and doublestar glob matching semantics.
func TestLefthookGlob_Positive_GobwasAndDoublestarParity(t *testing.T) {
	cases := []struct {
		mode     string
		pattern  string
		foldCase bool
		path     string
		want     bool
	}{
		{"", "*.{go,rs}", true, "alpha.go", true},
		{"", "*.{go,rs}", true, "pkg/sub/lib.RS", true},
		{"", "*.{go,rs}", true, "alpha.py", false},
		{"gobwas", "**/*.rb", true, "folder/subfolder/0.rb", true},
		{"gobwas", "**/*.rb", true, "0.rb", false},
		{"gobwas", "{**/,}*.{go,rs}", true, "root.go", true},
		{"gobwas", "{**/,}*.{go,rs}", true, "pkg/sub/mod.rs", true},
		{"gobwas", "file_[!a-c]?.go", false, "file_dx.go", true},
		{"gobwas", "file_[!a-c]?.go", false, "file_bx.go", false},
		{"gobwas", `f/\{a,b\}/\*.go`, false, "f/{a,b}/*.go", true},
		{"doublestar", "**/*.{go,rs}", true, "alpha.go", true},
		{"doublestar", "**/*.{go,rs}", true, "pkg/sub/lib.rs", true},
		{"doublestar", "a/**/d", false, "a/d", true},
		{"doublestar", "a/**/d", false, "a/b/c/d", true},
		{"doublestar", "**/c", false, "abcd", false},
		{"doublestar", "**/c", false, "a/abc", false},
		{"doublestar", "a/**", false, "a", true},
		{"doublestar", "a/**/", false, "a", true},
		{"doublestar", "a/**", false, "a/b/c", true},
		{"doublestar", "abc**", false, "abc/b", false},
		{"doublestar", "{a/{b,c},abc}", false, "a/c", true},
		{"doublestar", "{[}],a}", false, "}", true},
		{"doublestar", "ab[^b-d]", false, "abe", true},
		{"doublestar", "ab[!b-d]", false, "abc", false},
		{"doublestar", "[x-][a-b-d][-y]", false, "--y", true},
	}
	for i := 0; i < len(cases); i++ {
		tc := cases[i]
		g, err := CompileGlob(tc.pattern, tc.mode, tc.foldCase)
		if err != nil {
			t.Fatalf("CompileGlob(%q, %q) failed: %v", tc.pattern, tc.mode, err)
		}
		got, err := g.Match(tc.path, tc.foldCase)
		if err != nil || got != tc.want {
			t.Errorf("Match(%q, mode=%q, path=%q) = (%v, %v), want (%v, nil)", tc.pattern, tc.mode, tc.path, got, err, tc.want)
		}
	}
}

// TestLefthookGlob_NegativeAndBoundary_RefusesMalformedAndOversized verifies fail-closed refusal of invalid globs, matchers, and bounds.
func TestLefthookGlob_NegativeAndBoundary_RefusesMalformedAndOversized(t *testing.T) {
	if _, err := NormalizeGlobMatcher("regex"); err == nil {
		t.Fatal("expected unknown glob_matcher to fail")
	}
	if _, err := NormalizeGlobMatcher(42); err == nil {
		t.Fatal("expected non-string glob_matcher to fail")
	}
	badPatterns := []string{
		"*.{go,rs",
		"*.go,rs}",
		"*.[go",
		"[]a]",
		"[!]",
		"[z-a]",
		`trailing\`,
		`[unclosed\`,
		strings.Repeat("{a,b}", 7),
		strings.Repeat("a", MaxGlobRunes+1),
		"bad\xffutf8",
	}
	for i := 0; i < len(badPatterns); i++ {
		if _, err := CompileGlob(badPatterns[i], GlobMatcherDoublestar, false); err == nil {
			t.Errorf("CompileGlob(%q) expected error, got nil", badPatterns[i])
		}
	}
	atCap := strings.Repeat("a", MaxGlobRunes)
	g, err := CompileGlob(atCap, GlobMatcherGobwas, false)
	if err != nil {
		t.Fatalf("CompileGlob at MaxGlobRunes failed: %v", err)
	}
	if ok, err := g.Match(atCap, false); err != nil || !ok {
		t.Fatalf("Match at MaxGlobRunes = (%v, %v), want (true, nil)", ok, err)
	}
	if _, err := g.Match(atCap+"a", false); err == nil {
		t.Fatal("expected path exceeding MaxGlobRunes to fail closed")
	}
}
