// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2

package compiler

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// priorHeaderLine and currentHeaderLine are the disable lines before and after the MD041 change.
const (
	priorHeaderLine   = "<!-- markdownlint-disable MD013 -->"
	currentHeaderLine = "<!-- markdownlint-disable MD013 MD041 -->"
)

// priorHeaderFixtureDir holds compiled targets frozen as an adopter kept them: generated before
// the MD041 header change. Verify must accept them until the next compile-context rewrites them,
// so a later change to the generator output that breaks them fails this package first.
var priorHeaderFixtureDir = filepath.Join("testdata", "prior-header-projections")

// stageCurrentProjections compiles the legacy fixture AGENTS.md into a temporary repository and
// returns the root, the source path and the vendor targets compile-context wrote.
func stageCurrentProjections(t *testing.T) (string, string, []string) {
	t.Helper()
	root, source := stageLegacyProjectionFixture(t)
	var out bytes.Buffer
	if err := CompileContextProjections(t.Context(), &out, NewTranspiler(), source, root); err != nil {
		t.Fatalf("compile-context write: %v\n%s", err, out.String())
	}
	var rels []string
	for _, item := range legacyProjectionFixtures {
		body := readFixtureText(t, filepath.Join(root, filepath.FromSlash(item.rel)))
		if !strings.Contains(body, currentHeaderLine) {
			t.Fatalf("%s lacks the current header line:\n%s", item.rel, body)
		}
		rels = append(rels, item.rel)
	}
	return root, source, rels
}

// rewriteHeader replaces the first current header line of rel below root with header.
func rewriteHeader(t *testing.T, root, rel, header string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	body := readFixtureText(t, path)
	writeOutputFixture(t, path, strings.Replace(body, currentHeaderLine, header, 1))
}

// TestVerifyCompiledContext_PriorHeader_AcceptedWithWarning accepts every vendor target that
// carries the byte-exact pre-MD041 header and warns once per target.
func TestVerifyCompiledContext_PriorHeader_AcceptedWithWarning(t *testing.T) {
	root, source, rels := stageCurrentProjections(t)
	for _, rel := range rels {
		rewriteHeader(t, root, rel, priorHeaderLine)
	}
	var out bytes.Buffer
	if err := VerifyCompiledContext(t.Context(), &out, NewTranspiler(), source, root); err != nil {
		t.Fatalf("verify rejected prior-header targets: %v\n%s", err, out.String())
	}
	for _, rel := range rels {
		if got := strings.Count(out.String(), PriorHeaderWarning(rel)); got != 1 {
			t.Errorf("%s: prior header warning count = %d, want 1 in:\n%s", rel, got, out.String())
		}
	}
}

// TestVerifyCompiledContext_PriorHeader_Negative_OtherHeaderOrBodyFails keeps a third header and
// a prior-header target with an edited body out of sync.
func TestVerifyCompiledContext_PriorHeader_Negative_OtherHeaderOrBodyFails(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, root string)
	}{
		{"third header", func(t *testing.T, root string) {
			rewriteHeader(t, root, "CLAUDE.md", "<!-- markdownlint-disable MD013 MD033 -->")
		}},
		{"prior header with edited body", func(t *testing.T, root string) {
			rewriteHeader(t, root, "CLAUDE.md", priorHeaderLine)
			path := filepath.Join(root, "CLAUDE.md")
			writeOutputFixture(t, path, readFixtureText(t, path)+"- Hand-edited rule.\n")
		}},
		{"prior header after a leading newline", func(t *testing.T, root string) {
			rewriteHeader(t, root, "CLAUDE.md", priorHeaderLine)
			path := filepath.Join(root, "CLAUDE.md")
			writeOutputFixture(t, path, "\n"+readFixtureText(t, path))
		}},
		{"prior header with trailing blank line", func(t *testing.T, root string) {
			rewriteHeader(t, root, "CLAUDE.md", priorHeaderLine)
			path := filepath.Join(root, "CLAUDE.md")
			writeOutputFixture(t, path, readFixtureText(t, path)+"\n")
		}},
		{"prior header without notice", func(t *testing.T, root string) {
			path := filepath.Join(root, "CLAUDE.md")
			body := strings.Replace(readFixtureText(t, path), currentHeaderLine+"\n", priorHeaderLine+"\n", 1)
			body = strings.Replace(body, "<!-- Compiled automatically by praetorctl compile-context from AGENTS.md. DO NOT EDIT DIRECTLY. -->\n", "", 1)
			writeOutputFixture(t, path, body)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root, source, _ := stageCurrentProjections(t)
			tc.mutate(t, root)
			var out bytes.Buffer
			err := VerifyCompiledContext(t.Context(), &out, NewTranspiler(), source, root)
			if err == nil || !strings.Contains(err.Error(), "target CLAUDE.md is out of sync") {
				t.Fatalf("got %v, want CLAUDE.md out of sync\n%s", err, out.String())
			}
		})
	}
}

// TestVerifyCompiledContext_PriorHeader_FrozenAdopterFixture verifies the targets an adopter
// compiled before the MD041 header change, frozen in testdata. A generator change that alters
// any byte of them other than the accepted header fails here before it reaches adopters.
func TestVerifyCompiledContext_PriorHeader_FrozenAdopterFixture(t *testing.T) {
	root, source := stageLegacyProjectionFixture(t)
	for _, item := range legacyProjectionFixtures {
		body := readFixtureText(t, filepath.Join(priorHeaderFixtureDir, item.fixture))
		if !strings.Contains(body, priorHeaderLine) {
			t.Fatalf("fixture %s lacks the prior header", item.fixture)
		}
		writeOutputFixture(t, filepath.Join(root, filepath.FromSlash(item.rel)), body)
	}
	var out bytes.Buffer
	if err := VerifyCompiledContext(t.Context(), &out, NewTranspiler(), source, root); err != nil {
		t.Fatalf("verify rejected the frozen prior-header adopter fixture: %v\n%s", err, out.String())
	}
}

// TestPriorHeaderFixture_Write refreshes the frozen fixture only on request; it never runs in CI.
func TestPriorHeaderFixture_Write(t *testing.T) {
	if os.Getenv("PRAETOR_WRITE_PRIOR_HEADER_FIXTURE") != "1" {
		t.Skip("set PRAETOR_WRITE_PRIOR_HEADER_FIXTURE=1 to rewrite the frozen prior-header fixture")
	}
	root, _, _ := stageCurrentProjections(t)
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(priorHeaderFixtureDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, item := range legacyProjectionFixtures {
		body := readFixtureText(t, filepath.Join(root, filepath.FromSlash(item.rel)))
		body = strings.Replace(body, currentHeaderLine, priorHeaderLine, 1)
		if err := os.WriteFile(filepath.Join(priorHeaderFixtureDir, item.fixture), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestVerifyCompiledContext_PriorHeader_CopilotBodyDrift keeps a long prior-header target with an
// edited body out of sync, so a comparison of a prefix alone cannot pass.
func TestVerifyCompiledContext_PriorHeader_CopilotBodyDrift(t *testing.T) {
	root, source, _ := stageCurrentProjections(t)
	rel := ".github/copilot-instructions.md"
	rewriteHeader(t, root, rel, priorHeaderLine)
	path := filepath.Join(root, filepath.FromSlash(rel))
	writeOutputFixture(t, path, readFixtureText(t, path)+"- Hand-edited rule.\n")
	var out bytes.Buffer
	err := VerifyCompiledContext(t.Context(), &out, NewTranspiler(), source, root)
	if err == nil || !strings.Contains(err.Error(), "target "+rel+" is out of sync") {
		t.Fatalf("got %v, want %s out of sync\n%s", err, rel, out.String())
	}
}

// TestVerifyCompiledContext_PriorHeader_CRLFCheckoutAccepted keeps a uniformly CRLF checkout of a
// prior-header target in sync, as the current-header path does.
func TestVerifyCompiledContext_PriorHeader_CRLFCheckoutAccepted(t *testing.T) {
	root, source, _ := stageCurrentProjections(t)
	rewriteHeader(t, root, "CLAUDE.md", priorHeaderLine)
	path := filepath.Join(root, "CLAUDE.md")
	writeOutputFixture(t, path, strings.ReplaceAll(readFixtureText(t, path), "\n", "\r\n"))
	var out bytes.Buffer
	if err := VerifyCompiledContext(t.Context(), &out, NewTranspiler(), source, root); err != nil {
		t.Fatalf("verify rejected a CRLF checkout of a prior-header target: %v\n%s", err, out.String())
	}
}

// TestVerifyCompiledContext_CurrentHeader_NoPriorWarning prints no prior-header warning for a
// repository whose targets carry the current header.
func TestVerifyCompiledContext_CurrentHeader_NoPriorWarning(t *testing.T) {
	root, source, _ := stageCurrentProjections(t)
	var out bytes.Buffer
	if err := VerifyCompiledContext(t.Context(), &out, NewTranspiler(), source, root); err != nil {
		t.Fatalf("verify rejected current targets: %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "carries the header of an earlier compile-context") {
		t.Fatalf("current-header targets printed a prior header warning:\n%s", out.String())
	}
}
