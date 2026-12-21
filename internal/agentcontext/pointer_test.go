// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package agentcontext

import (
	"strings"
	"testing"
)

// TestProjectionLoadingContract pins policy delivery per client independently of registry flags.
func TestProjectionLoadingContract(t *testing.T) {
	const policy = "- Planted shared instruction."
	result, err := NewTranspiler().CompileContent("# Harness\n" + policy + "\n")
	if err != nil {
		t.Fatal(err)
	}
	for i, target := range vendorTargets {
		if got, want := strings.Contains(result.Files[i].Content, policy), target.client == "copilot"; got != want {
			t.Errorf("%s: shared instruction present=%v, want %v", target.client, got, want)
		}
	}
}

// TestCopilotLoadedLineBudget counts its emitted policy once, without loading AGENTS.md again.
func TestCopilotLoadedLineBudget(t *testing.T) {
	tr := NewTranspiler()
	tr.Clients = []string{"copilot"}
	source := "# Harness\n- Shared.\n\n## GitHub Copilot\n- Copilot only.\n\n## Claude Code\n- Other client.\n"
	result, err := tr.CompileContent(source)
	if err != nil {
		t.Fatal(err)
	}
	file := result.Files[0]
	if !strings.Contains(file.Content, "- Shared.") || !strings.Contains(file.Content, "- Copilot only.") || strings.Contains(file.Content, "Other client") {
		t.Fatalf("Copilot policy selection: %q", file.Content)
	}
	tr.MaxLines = file.LineCount
	if _, err := tr.CompileContent(source); err != nil {
		t.Fatalf("exact emitted line cap: %v", err)
	}
	tr.MaxLines--
	_, err = tr.CompileContent(source)
	assertImportError(t, err, ".github/copilot-instructions.md", "max line budget")
}

// TestPointerProjections keeps shared policy exclusively in the canonical file.
func TestPointerProjections(t *testing.T) {
	source := "# Harness\n- Shared policy must stay canonical.\n"
	for _, target := range vendorTargets {
		source += "\n## " + target.section + "\n- Only " + target.section + ".\n"
	}
	result, err := NewTranspiler().CompileContent(source)
	if err != nil {
		t.Fatal(err)
	}
	for i, file := range result.Files {
		want := testFrontmatterFor(file.RelativePath) + testHeader
		if vendorTargets[i].fullContent {
			want += "# Harness\n- Shared policy must stay canonical.\n\n"
		}
		switch file.RelativePath {
		case "CLAUDE.md":
			want += "@AGENTS.md\n\n"
		case ".gemini/GEMINI.md":
			want += "@../AGENTS.md\n\n"
		}
		want += "## " + vendorTargets[i].section + "\n- Only " + vendorTargets[i].section + ".\n"
		if file.Content != want {
			t.Errorf("%s: got %q, want %q", file.RelativePath, file.Content, want)
		}
		if strings.Contains(file.Content, "Shared policy") != vendorTargets[i].fullContent {
			t.Errorf("%s repeats canonical policy", file.RelativePath)
		}
	}
}

// TestProjectionFrameExcludesGeneratedImportsFromAdoption pins the complete generated frame.
func TestProjectionFrameExcludesGeneratedImportsFromAdoption(t *testing.T) {
	for _, target := range vendorTargets {
		frame := ProjectionFrame(target.path)
		ref := testReferenceFor(target.path)
		if ref != "" && !strings.Contains(frame, ref) {
			t.Errorf("%s: adoption frame omits canonical reference %q", target.path, ref)
		}
		if strings.Contains(frame, "## "+target.section) {
			t.Errorf("%s: adoption frame would drop client-only text", target.path)
		}
	}
}

// testReferenceFor pins the externally visible import syntax independently of the renderer.
func testReferenceFor(path string) string {
	switch path {
	case "CLAUDE.md":
		return "@AGENTS.md\n"
	case ".gemini/GEMINI.md":
		return "@../AGENTS.md\n"
	}
	return ""
}

// vendorSections puts body in each client's own section for projection-specific fixtures.
func vendorSections(body string) string {
	var text strings.Builder
	for _, target := range vendorTargets {
		text.WriteString("## " + target.section + "\n" + body + "\n")
	}
	return text.String()
}

// TestUnknownClientPointer uses the sentence fallback when no loading mechanism is documented.
func TestUnknownClientPointer(t *testing.T) {
	tr := NewTranspiler().withCanonical("policy\n")
	target := vendorTarget{path: "UNKNOWN.md", section: "Unknown"}
	files, err := tr.renderTargets([]vendorTarget{target}, func(vendorTarget) string { return "" })
	want := generatedHeader + "Read AGENTS.md for canonical agent instructions.\n"
	if err != nil || len(files) != 1 || files[0].Content != want {
		t.Fatalf("fallback: files=%v error=%v", files, err)
	}
}

// TestProjectionFrameReadersAcceptPriorAndCurrentHeaders_3D verifies frame readers across both header forms.
func TestProjectionFrameReadersAcceptPriorAndCurrentHeaders_3D(t *testing.T) {
	res, err := NewTranspiler().CompileContent("# Harness\n- Shared rule.\n")
	if err != nil {
		t.Fatal(err)
	}
	for i, f := range res.Files {
		assertTargetProjectionHeaders(t, vendorTargets[i], f.Content)
		assertPriorHeaderRefusesVariants(t, vendorTargets[i], f.Content)
	}
	assertProjectionFrameReaderNegatives(t)
}

// assertTargetProjectionHeaders verifies positive and EOF-boundary header rewriting for target.
func assertTargetProjectionHeaders(t *testing.T, target vendorTarget, content string) {
	t.Helper()
	prior, ok := WithPriorProjectionHeader(target.path, content)
	if !ok || strings.Contains(prior, "MD041") || !strings.Contains(prior, priorGeneratedDisable+"\n") {
		t.Fatalf("%s: WithPriorProjectionHeader = (%q, %v)", target.path, prior, ok)
	}
	if !IsCompiledProjection(content) || !IsCompiledProjection(prior) {
		t.Errorf("%s: IsCompiledProjection rejected current or prior header", target.path)
	}
	if !strings.HasPrefix(ProjectionFrame(target.path), target.prefix+generatedDisable+"\n") {
		t.Errorf("%s: ProjectionFrame lacks MD013 MD041 disable", target.path)
	}
	if !strings.HasPrefix(PriorProjectionFrame(target.path), target.prefix+priorGeneratedDisable+"\n") {
		t.Errorf("%s: PriorProjectionFrame lacks MD013-only disable", target.path)
	}
}

// assertPriorHeaderRefusesVariants verifies hand-edited disable variants and tampered notices fail closed.
func assertPriorHeaderRefusesVariants(t *testing.T, target vendorTarget, compiled string) {
	t.Helper()
	eofHeader := target.prefix + generatedDisable + "\n" + generatedNotice
	wantEOF := target.prefix + priorGeneratedDisable + "\n" + generatedNotice
	if gotEOF, okEOF := WithPriorProjectionHeader(target.path, eofHeader); !okEOF || gotEOF != wantEOF {
		t.Fatalf("%s: EOF header WithPriorProjectionHeader = (%q, %v), want (%q, true)", target.path, gotEOF, okEOF, wantEOF)
	}
	cases := []struct {
		name string
		text string
	}{
		{"md013-md041-md033", strings.Replace(compiled, generatedDisable, "<!-- markdownlint-disable MD013 MD041 MD033 -->", 1)},
		{"swapped-md041-md013", strings.Replace(compiled, generatedDisable, "<!-- markdownlint-disable MD041 MD013 -->", 1)},
		{"md041-only", strings.Replace(compiled, generatedDisable, "<!-- markdownlint-disable MD041 -->", 1)},
		{"bare-disable", strings.Replace(compiled, generatedDisable, "<!-- markdownlint-disable -->", 1)},
		{"prior-md013-only", strings.Replace(compiled, generatedDisable, priorGeneratedDisable, 1)},
		{"extra-comment-above-header", "<!-- local comment -->\n" + compiled},
		{"extra-comment-above-disable", strings.Replace(compiled, generatedDisable, "<!-- local comment -->\n"+generatedDisable, 1)},
		{"tampered-notice-line", strings.Replace(compiled, generatedNotice, generatedNotice+" trailing", 1)},
		{"tampered-notice-eof", eofHeader + " trailing"},
	}
	for _, tc := range cases {
		t.Run(target.client+"/"+tc.name, func(t *testing.T) {
			if tc.text == compiled {
				t.Fatalf("mutation produced unchanged projection")
			}
			if got, ok := WithPriorProjectionHeader(target.path, tc.text); ok || got != "" {
				t.Fatalf("WithPriorProjectionHeader accepted variant: (%q, %v)", got, ok)
			}
		})
	}
}

// assertProjectionFrameReaderNegatives checks authored text and unknown target paths.
func assertProjectionFrameReaderNegatives(t *testing.T) {
	t.Helper()
	const authored = "# Team instructions\n\n- Run tests.\n"
	if IsCompiledProjection(authored) {
		t.Fatal("authored file treated as compiled projection")
	}
	if got, ok := WithPriorProjectionHeader("CLAUDE.md", authored); ok || got != "" {
		t.Fatalf("authored file accepted by WithPriorProjectionHeader: %q, %v", got, ok)
	}
	if ProjectionFrame("UNKNOWN.md") != generatedHeader || PriorProjectionFrame("UNKNOWN.md") != priorGeneratedHeader {
		t.Fatal("unknown path did not fall back to bare headers")
	}
}
