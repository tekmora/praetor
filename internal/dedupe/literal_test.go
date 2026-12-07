package dedupe_test

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/dedupe"
)

type literalCloneCase struct {
	name          string
	sources       map[string]string
	wantPassed    bool
	wantKind      string
	wantLOC       int
	wantLocations []dedupe.FileLocation
}

// TestScanRepo_CompositeLiteralClones_3D covers long short bodies, embedded composite literals,
// floor boundaries, nested literals, canonical local/import normalization and distinct values.
func TestScanRepo_CompositeLiteralClones_3D(t *testing.T) {
	var cases []literalCloneCase
	cases = append(cases, literalShortBodyCases()...)
	cases = append(cases, literalEmbeddedAndNestedCases()...)
	cases = append(cases, literalBoundaryCases()...)
	cases = append(cases, literalNormalizationCases()...)
	for i := 0; i < len(cases); i++ {
		tc := cases[i]
		t.Run(tc.name, func(t *testing.T) {
			sources := map[string]string{"go.mod": "module example.com/planted\n\ngo 1.24\n"}
			maps.Copy(sources, tc.sources)
			report := scanSources(t, sources)
			assertLiteralCloneCase(t, report, tc)
		})
	}
}

// assertLiteralCloneCase asserts that report matches tc's expected pass verdict, duplicate count, LOC, and locations.
func assertLiteralCloneCase(t *testing.T, report *dedupe.DedupeReport, tc literalCloneCase) {
	t.Helper()
	if report.Passed != tc.wantPassed {
		t.Fatalf("Passed = %v, want %v (duplicates=%+v)", report.Passed, tc.wantPassed, report.Duplicates)
	}
	if len(tc.wantLocations) == 0 {
		if len(report.Duplicates) != 0 {
			t.Fatalf("Duplicates = %+v, want none", report.Duplicates)
		}
		return
	}
	if len(report.Duplicates) != 1 {
		t.Fatalf("len(Duplicates) = %d, want 1: %+v", len(report.Duplicates), report.Duplicates)
	}
	got := report.Duplicates[0]
	if got.Kind != tc.wantKind || got.LOC != tc.wantLOC || !slices.Equal(got.Locations, tc.wantLocations) {
		t.Fatalf("group = (Kind=%q, LOC=%d, Locations=%+v), want (Kind=%q, LOC=%d, Locations=%+v)",
			got.Kind, got.LOC, got.Locations, tc.wantKind, tc.wantLOC, tc.wantLocations)
	}
}

// literalShortBodyCases plants positive clone cases for function bodies under three statements that span at least 12 lines.
func literalShortBodyCases() []literalCloneCase {
	return []literalCloneCase{
		{
			name: "a_single_return_39_line_literals",
			sources: map[string]string{
				"a.go": singleReturnConfigFile(true, "DefaultA", 37, "val"),
				"b.go": singleReturnConfigFile(false, "DefaultB", 37, "val"),
			},
			wantPassed: false,
			wantKind:   dedupe.CloneKindFunction,
			wantLOC:    41,
			wantLocations: []dedupe.FileLocation{
				{Path: "a.go", Line: 43, EndLine: 83, FuncName: "DefaultA"},
				{Path: "b.go", Line: 3, EndLine: 43, FuncName: "DefaultB"},
			},
		},
		{
			name: "a_single_statement_12_line_switch_body",
			sources: map[string]string{
				"a.go": switchTwelveLineFile("ClassifyA"),
				"b.go": switchTwelveLineFile("ClassifyB"),
			},
			wantPassed: false,
			wantKind:   dedupe.CloneKindFunction,
			wantLOC:    12,
			wantLocations: []dedupe.FileLocation{
				{Path: "a.go", Line: 3, EndLine: 14, FuncName: "ClassifyA"},
				{Path: "b.go", Line: 3, EndLine: 14, FuncName: "ClassifyB"},
			},
		},
	}
}

// literalEmbeddedAndNestedCases plants clone cases for composite literals inside divergent functions and nested literals.
func literalEmbeddedAndNestedCases() []literalCloneCase {
	return []literalCloneCase{
		{
			name: "b_literal_in_longer_different_functions",
			sources: map[string]string{
				"a.go": longerAlphaConfigFile(37, "val"),
				"b.go": longerBetaConfigFile(37, "val"),
			},
			wantPassed: false,
			wantKind:   dedupe.CloneKindLiteral,
			wantLOC:    39,
			wantLocations: []dedupe.FileLocation{
				{Path: "a.go", Line: 45, EndLine: 83, FuncName: "BuildAlpha"},
				{Path: "b.go", Line: 6, EndLine: 44, FuncName: "BuildBeta"},
			},
		},
		{
			name: "d_nested_20_line_outer_with_12_line_inner",
			sources: map[string]string{
				"a.go": nestedLiteralAlphaFile(),
				"b.go": nestedLiteralBetaFile(),
			},
			wantPassed: false,
			wantKind:   dedupe.CloneKindLiteral,
			wantLOC:    20,
			wantLocations: []dedupe.FileLocation{
				{Path: "a.go", Line: 28, EndLine: 47, FuncName: "WrapAlpha"},
				{Path: "b.go", Line: 6, EndLine: 25, FuncName: "WrapBeta"},
			},
		},
	}
}

// literalBoundaryCases plants floor-boundary cases for 11-line and 12-line literals and short function bodies below 12 lines.
func literalBoundaryCases() []literalCloneCase {
	return []literalCloneCase{
		{
			name: "c_11_line_literal_below_floor",
			sources: map[string]string{
				"a.go": longerAlphaConfigFile(9, "val"),
				"b.go": longerBetaConfigFile(9, "val"),
			},
			wantPassed: true,
		},
		{
			name: "c_12_line_literal_at_floor",
			sources: map[string]string{
				"a.go": longerAlphaConfigFile(10, "val"),
				"b.go": longerBetaConfigFile(10, "val"),
			},
			wantPassed: false,
			wantKind:   dedupe.CloneKindLiteral,
			wantLOC:    12,
			wantLocations: []dedupe.FileLocation{
				{Path: "a.go", Line: 18, EndLine: 29, FuncName: "BuildAlpha"},
				{Path: "b.go", Line: 6, EndLine: 17, FuncName: "BuildBeta"},
			},
		},
		{
			name: "c_two_statement_4_line_accessor_below_floor",
			sources: map[string]string{
				"a.go": "package sample\n\nfunc GetAlpha(x int) int {\n\ty := x + 1\n\treturn y\n}\n",
				"b.go": "package sample\n\nfunc GetBeta(v int) int {\n\tw := v + 1\n\treturn w\n}\n",
			},
			wantPassed: true,
		},
		{
			name: "c_two_statement_11_line_body_below_floor",
			sources: map[string]string{
				"a.go": switchElevenLineFile("ShortA"),
				"b.go": switchElevenLineFile("ShortB"),
			},
			wantPassed: true,
		},
	}
}

// literalNormalizationCases plants cases for renamed locals with aliased imports and for distinct literal field values.
func literalNormalizationCases() []literalCloneCase {
	return []literalCloneCase{
		{
			name: "e_renamed_locals_and_import_alias_group",
			sources: map[string]string{
				"a.go": renamedLocalLiteralFileA(),
				"b.go": renamedLocalLiteralFileB(),
			},
			wantPassed: false,
			wantKind:   dedupe.CloneKindLiteral,
			wantLOC:    12,
			wantLocations: []dedupe.FileLocation{
				{Path: "a.go", Line: 20, EndLine: 31, FuncName: "BuildFromInputs"},
				{Path: "b.go", Line: 11, EndLine: 22, FuncName: "MakeConfig"},
			},
		},
		{
			name: "e_different_field_values_no_group",
			sources: map[string]string{
				"a.go": longerAlphaConfigFile(10, "alpha"),
				"b.go": longerBetaConfigFile(10, "beta"),
			},
			wantPassed: true,
		},
	}
}

// TestScanRepo_MultipleLiteralsInSameFunctionCountOnce verifies FindingFunctions counts each
// enclosing function once even when two distinct composite-literal groups appear inside it.
func TestScanRepo_MultipleLiteralsInSameFunctionCountOnce(t *testing.T) {
	decl := configStructDecl(10)
	litOne := configLiteral(10, "\t", "first")
	litTwo := configLiteral(10, "\t", "second")
	report := scanSources(t, map[string]string{
		"go.mod": "module example.com/planted\n\ngo 1.24\n",
		"a.go":   "package sample\n\n" + decl + "\nfunc PairA(tag string) (Config, Config, string) {\n\ta := " + litOne + "\n\tb := " + litTwo + "\n\treturn a, b, tag\n}\n",
		"b.go":   "package sample\n\nfunc PairB(n int) (Config, Config) {\n\tn++\n\tx := " + litOne + "\n\ty := " + litTwo + "\n\treturn x, y\n}\n",
	})
	if len(report.Duplicates) != 2 || report.TotalFuncsScanned != 2 || report.FindingFunctions != 2 {
		t.Fatalf("groups=%d funcs=%d participants=%d, want 2, 2, 2",
			len(report.Duplicates), report.TotalFuncsScanned, report.FindingFunctions)
	}
}

// configStructDecl plants a Config struct declaration with the requested number of string fields.
func configStructDecl(fields int) string {
	var b strings.Builder
	b.WriteString("type Config struct {\n")
	for i := 1; i <= fields; i++ {
		fmt.Fprintf(&b, "\tF%02d string\n", i)
	}
	b.WriteString("}\n")
	return b.String()
}

// configLiteral plants a multi-line Config composite literal with the given field count, indentation, and value prefix.
func configLiteral(fields int, indent, prefix string) string {
	var b strings.Builder
	b.WriteString("Config{\n")
	for i := 1; i <= fields; i++ {
		fmt.Fprintf(&b, "%s\tF%02d: %q,\n", indent, i, fmt.Sprintf("%s-%02d", prefix, i))
	}
	b.WriteString(indent + "}")
	return b.String()
}

// singleReturnConfigFile plants a Go source file whose function fnName returns a single Config literal, optionally declaring Config.
func singleReturnConfigFile(withType bool, fnName string, fields int, prefix string) string {
	header := "package sample\n\n"
	if withType {
		header += configStructDecl(fields) + "\n"
	}
	return header + "func " + fnName + "() Config {\n\treturn " + configLiteral(fields, "\t", prefix) + "\n}\n"
}

// longerAlphaConfigFile plants a Go source file declaring Config and BuildAlpha with an embedded Config literal and string-label steps.
func longerAlphaConfigFile(fields int, prefix string) string {
	return "package sample\n\n" + configStructDecl(fields) + "\n" +
		"func BuildAlpha(tag string) (Config, string) {\n" +
		"\tlabel := \"alpha:\" + tag\n" +
		"\tcfg := " + configLiteral(fields, "\t", prefix) + "\n" +
		"\tlabel += \":done\"\n" +
		"\treturn cfg, label\n" +
		"}\n"
}

// longerBetaConfigFile plants a Go source file whose BuildBeta function embeds a Config literal amid arithmetic and guard statements.
func longerBetaConfigFile(fields int, prefix string) string {
	return "package sample\n\n" +
		"func BuildBeta(count int) Config {\n" +
		"\ttotal := count * 2\n" +
		"\ttotal++\n" +
		"\tcfg := " + configLiteral(fields, "\t", prefix) + "\n" +
		"\tif total < 0 {\n" +
		"\t\tcfg.F01 = \"neg\"\n" +
		"\t}\n" +
		"\treturn cfg\n" +
		"}\n"
}

// switchTwelveLineFile plants a Go source file whose function fnName has a single-statement, 12-line switch body.
func switchTwelveLineFile(fnName string) string {
	return "package sample\n\nfunc " + fnName + "(code int) string {\n" +
		"\tswitch code {\n" +
		"\tcase 1:\n\t\treturn \"one\"\n" +
		"\tcase 2:\n\t\treturn \"two\"\n" +
		"\tcase 3:\n\t\treturn \"three\"\n" +
		"\tdefault:\n\t\treturn \"other\"\n" +
		"\t}\n}\n"
}

// switchElevenLineFile plants a Go source file whose function fnName has a two-statement, 11-line body below the floor.
func switchElevenLineFile(fnName string) string {
	return "package sample\n\nfunc " + fnName + "(code int) string {\n" +
		"\tswitch code {\n" +
		"\tcase 1:\n\t\treturn \"one\"\n" +
		"\tcase 2:\n\t\treturn \"two\"\n" +
		"\tcase 3:\n\t\treturn \"three\"\n" +
		"\t}\n\treturn \"other\"\n}\n"
}

// nestedOuterBody plants a 20-line Outer composite literal containing a nested 12-line Inner composite literal.
func nestedOuterBody(indent string) string {
	var b strings.Builder
	b.WriteString("Outer{\n")
	for i := 1; i <= 6; i++ {
		fmt.Fprintf(&b, "%s\tO%02d: %q,\n", indent, i, fmt.Sprintf("outer-%02d", i))
	}
	b.WriteString(indent + "\tSub: Inner{\n")
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&b, "%s\t\tI%02d: %q,\n", indent, i, fmt.Sprintf("inner-%02d", i))
	}
	b.WriteString(indent + "\t},\n")
	b.WriteString(indent + "}")
	return b.String()
}

// nestedTypesDecl plants Go struct declarations for Inner and Outer used by nested literal test files.
func nestedTypesDecl() string {
	var b strings.Builder
	b.WriteString("type Inner struct {\n")
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&b, "\tI%02d string\n", i)
	}
	b.WriteString("}\n\ntype Outer struct {\n")
	for i := 1; i <= 6; i++ {
		fmt.Fprintf(&b, "\tO%02d string\n", i)
	}
	b.WriteString("\tSub Inner\n}\n")
	return b.String()
}

// nestedLiteralAlphaFile plants a Go source file declaring Inner, Outer, and WrapAlpha around a nested Outer literal.
func nestedLiteralAlphaFile() string {
	return "package sample\n\n" + nestedTypesDecl() + "\n" +
		"func WrapAlpha(tag string) (Outer, string) {\n" +
		"\tlabel := \"alpha:\" + tag\n" +
		"\tout := " + nestedOuterBody("\t") + "\n" +
		"\tlabel += \":ok\"\n" +
		"\treturn out, label\n" +
		"}\n"
}

// nestedLiteralBetaFile plants a Go source file whose WrapBeta function embeds the nested Outer literal in distinct surrounding code.
func nestedLiteralBetaFile() string {
	return "package sample\n\n" +
		"func WrapBeta(n int) Outer {\n" +
		"\tstep := n + 1\n" +
		"\tstep *= 3\n" +
		"\tout := " + nestedOuterBody("\t") + "\n" +
		"\tif step < 0 {\n" +
		"\t\tout.O01 = \"neg\"\n" +
		"\t}\n" +
		"\treturn out\n" +
		"}\n"
}

// renamedLocalLiteralFileA plants a Go source file building a 12-line Config literal from rawHost, portText, and unaliased strings.
func renamedLocalLiteralFileA() string {
	var b strings.Builder
	b.WriteString("package sample\n\nimport \"strings\"\n\n")
	b.WriteString(configStructDecl(10))
	b.WriteString("\nfunc BuildFromInputs(rawHost, portText string) (Config, string) {\n")
	b.WriteString("\tseen := rawHost + \":\" + portText\n")
	b.WriteString("\tcfg := Config{\n")
	b.WriteString("\t\tF01: strings.TrimSpace(rawHost),\n")
	b.WriteString("\t\tF02: portText,\n")
	for i := 3; i <= 10; i++ {
		fmt.Fprintf(&b, "\t\tF%02d: %q,\n", i, fmt.Sprintf("const-%02d", i))
	}
	b.WriteString("\t}\n")
	b.WriteString("\treturn cfg, seen\n}\n")
	return b.String()
}

// renamedLocalLiteralFileB plants a Go source file building the matching Config literal with renamed parameters and an aliased strings import.
func renamedLocalLiteralFileB() string {
	var b strings.Builder
	b.WriteString("package sample\n\nimport str \"strings\"\n\ntype Builder struct{}\n\n")
	b.WriteString("func (b Builder) MakeConfig(endpoint, listen string, retries int) Config {\n")
	b.WriteString("\tif retries < 0 {\n\t\tretries = 0\n\t}\n")
	b.WriteString("\tcfg := Config{\n")
	b.WriteString("\t\tF01: str.TrimSpace(endpoint),\n")
	b.WriteString("\t\tF02: listen,\n")
	for i := 3; i <= 10; i++ {
		fmt.Fprintf(&b, "\t\tF%02d: %q,\n", i, fmt.Sprintf("const-%02d", i))
	}
	b.WriteString("\t}\n")
	b.WriteString("\t_ = retries\n\treturn cfg\n}\n")
	return b.String()
}

// scanPlantedRepo writes an adopter go.mod and sources into a temp directory and returns the scan result and error.
func scanPlantedRepo(t *testing.T, sources map[string]string) (*dedupe.DedupeReport, error) {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, dir, "go.mod", "module example.com/planted\n\ngo 1.24\n")
	for name, src := range sources {
		writeFile(t, dir, name, src)
	}
	return dedupe.ScanRepoContext(t.Context(), dir)
}

// assertScanErrContains fails t unless report is nil and err contains substr.
func assertScanErrContains(t *testing.T, report *dedupe.DedupeReport, err error, substr string) {
	t.Helper()
	if err == nil || report != nil || !strings.Contains(err.Error(), substr) {
		t.Fatalf("expected nil report and error containing %q, got report=%+v err=%v", substr, report, err)
	}
}

// assertSingleDuplicateKind fails t unless report failed with exactly one duplicate group of wantKind.
func assertSingleDuplicateKind(t *testing.T, report *dedupe.DedupeReport, wantKind string) dedupe.DuplicateGroup {
	t.Helper()
	if report.Passed || len(report.Duplicates) != 1 || report.Duplicates[0].Kind != wantKind {
		t.Fatalf("expected 1 %q duplicate group, got passed=%v duplicates=%+v", wantKind, report.Passed, report.Duplicates)
	}
	return report.Duplicates[0]
}

// assertCleanScan fails t unless report passed with zero duplicate groups.
func assertCleanScan(t *testing.T, report *dedupe.DedupeReport) {
	t.Helper()
	if !report.Passed || len(report.Duplicates) != 0 {
		t.Fatalf("expected clean passing report, got passed=%v duplicates=%+v", report.Passed, report.Duplicates)
	}
}

// configTailFields formats Config fields F<start>..F<end> with indent and prefix.
func configTailFields(start, end int, indent, prefix string) string {
	var b strings.Builder
	for i := start; i <= end && i <= 64; i++ {
		fmt.Fprintf(&b, "%sF%02d: %q,\n", indent, i, fmt.Sprintf("%s-%02d", prefix, i))
	}
	return b.String()
}

// deepNestedLiteralFile plants a Go file wrapping a 12-line Config literal in parens nested parentheses.
func deepNestedLiteralFile(withType bool, fnName string, parens int, prefix string, extraStmt bool) string {
	var b strings.Builder
	b.WriteString("package sample\n\n")
	if withType {
		b.WriteString(configStructDecl(10) + "\n")
	}
	b.WriteString("func " + fnName + "(seed int) Config {\n")
	b.WriteString("\tstep := seed + 1\n")
	if extraStmt {
		b.WriteString("\tstep *= 3\n")
	}
	b.WriteString("\tcfg := " + strings.Repeat("(", parens) + configLiteral(10, "\t", prefix) + strings.Repeat(")", parens) + "\n")
	b.WriteString("\t_ = step\n\treturn cfg\n}\n")
	return b.String()
}

// TestScanRepo_LiteralWalkDepthLimit_3D covers literals below maxLiteralWalkDepth (failing closed),
// the exact 1023 vs 1024 depth boundary, and distinct literals within the depth limit.
func TestScanRepo_LiteralWalkDepthLimit_3D(t *testing.T) {
	t.Run("negative_literal_below_depth_limit_fails_scan", func(t *testing.T) {
		report, err := scanPlantedRepo(t, map[string]string{
			"a.go": deepNestedLiteralFile(true, "DeepAlpha", 1030, "deep", false),
			"b.go": deepNestedLiteralFile(false, "DeepBeta", 1030, "deep", true),
		})
		assertScanErrContains(t, report, err, "literal walk depth exceeds")
	})
	t.Run("boundary_at_limit_detects_clone_and_one_deeper_fails", func(t *testing.T) {
		atLimit, err := scanPlantedRepo(t, map[string]string{
			"a.go": deepNestedLiteralFile(true, "EdgeAlpha", 1021, "edge", false),
			"b.go": deepNestedLiteralFile(false, "EdgeBeta", 1021, "edge", true),
		})
		if err != nil {
			t.Fatalf("at depth 1023 unexpected error: %v", err)
		}
		assertSingleDuplicateKind(t, atLimit, dedupe.CloneKindLiteral)
		overLimit, overErr := scanPlantedRepo(t, map[string]string{
			"a.go": deepNestedLiteralFile(true, "OverAlpha", 1022, "edge", false),
			"b.go": deepNestedLiteralFile(false, "OverBeta", 1022, "edge", true),
		})
		assertScanErrContains(t, overLimit, overErr, "literal walk depth exceeds")
	})
	t.Run("positive_distinct_literals_within_depth_pass", func(t *testing.T) {
		clean, err := scanPlantedRepo(t, map[string]string{
			"a.go": deepNestedLiteralFile(true, "CleanAlpha", 1021, "alpha", false),
			"b.go": deepNestedLiteralFile(false, "CleanBeta", 1021, "beta", true),
		})
		if err != nil {
			t.Fatalf("within-depth clean scan unexpected error: %v", err)
		}
		assertCleanScan(t, clean)
	})
}

// pkgVarAlphaFile plants a file declaring Config and a multi-value package-level var initializer at Values[1].
func pkgVarAlphaFile(fields int, prefix string) string {
	return "package sample\n\n" + configStructDecl(fields) + "\n" +
		"var _, DefaultAlpha = 0, " + configLiteral(fields, "", prefix) + "\n"
}

// pkgVarBetaFile plants a grouped var block whose second spec initializes DefaultBeta with a Config literal.
func pkgVarBetaFile(fields int, prefix string) string {
	return "package sample\n\nvar (\n\tCount = 1\n\tDefaultBeta = " +
		configLiteral(fields, "\t", prefix) + "\n)\n"
}

// TestScanRepo_PackageLevelLiteralClones_3D covers package-level var initializers, cross-site
// package-vs-function literal clones, the 11-line floor boundary, and distinct package vars.
func TestScanRepo_PackageLevelLiteralClones_3D(t *testing.T) {
	t.Run("positive_package_var_initializers_form_literal_group", func(t *testing.T) {
		report := scanSources(t, map[string]string{
			"go.mod": "module example.com/planted\n\ngo 1.24\n",
			"a.go":   pkgVarAlphaFile(10, "pkg"),
			"b.go":   pkgVarBetaFile(10, "pkg"),
		})
		got := assertSingleDuplicateKind(t, report, dedupe.CloneKindLiteral)
		want := []dedupe.FileLocation{
			{Path: "a.go", Line: 16, EndLine: 27},
			{Path: "b.go", Line: 5, EndLine: 16},
		}
		if got.LOC != 12 || !slices.Equal(got.Locations, want) {
			t.Fatalf("unexpected package-level literal group: %+v", got)
		}
	})
	t.Run("boundary_package_var_matches_function_literal_and_11_line_skips", func(t *testing.T) {
		cross := scanSources(t, map[string]string{
			"go.mod": "module example.com/planted\n\ngo 1.24\n",
			"a.go":   pkgVarAlphaFile(10, "shared"),
			"b.go":   longerBetaConfigFile(10, "shared"),
		})
		got := assertSingleDuplicateKind(t, cross, dedupe.CloneKindLiteral)
		if got.Locations[0].FuncName != "" || got.Locations[1].FuncName != "BuildBeta" {
			t.Fatalf("expected package-to-function literal match, got %+v", got)
		}
		assertCleanScan(t, scanSources(t, map[string]string{
			"go.mod": "module example.com/planted\n\ngo 1.24\n",
			"a.go":   pkgVarAlphaFile(9, "short"),
			"b.go":   pkgVarBetaFile(9, "short"),
		}))
	})
	t.Run("negative_distinct_package_vars_pass", func(t *testing.T) {
		assertCleanScan(t, scanSources(t, map[string]string{
			"go.mod": "module example.com/planted\n\ngo 1.24\n",
			"a.go":   pkgVarAlphaFile(10, "one"),
			"b.go":   pkgVarBetaFile(10, "two"),
		}))
	})
}

// manyVarDeclsFile plants a Go file with totalDecls top-level declarations, optionally ending in a Config literal.
func manyVarDeclsFile(totalDecls int, trailingLiteral bool) string {
	var b strings.Builder
	b.WriteString("package sample\n\n")
	plainCount := totalDecls
	if trailingLiteral {
		plainCount--
	}
	for i := 1; i <= plainCount && i <= 5000; i++ {
		fmt.Fprintf(&b, "var V%04d = %d\n", i, i)
	}
	if trailingLiteral {
		b.WriteString("var TailCfg = " + configLiteral(10, "", "cap") + "\n")
	}
	return b.String()
}

// TestScanRepo_DeclarationCapAdopterMode_3D verifies adopter-mode scans reject files above 4096
// declarations and scan all 4096 declarations at the exact boundary.
func TestScanRepo_DeclarationCapAdopterMode_3D(t *testing.T) {
	t.Run("negative_adopter_file_over_4096_decls_fails", func(t *testing.T) {
		report, err := scanPlantedRepo(t, map[string]string{
			"over.go": manyVarDeclsFile(4097, false),
		})
		assertScanErrContains(t, report, err, "too many declarations in over.go")
	})
	t.Run("boundary_4096_decls_scans_last_declaration", func(t *testing.T) {
		report, err := scanPlantedRepo(t, map[string]string{
			"a.go": manyVarDeclsFile(4096, true),
			"b.go": pkgVarAlphaFile(10, "cap"),
		})
		if err != nil {
			t.Fatalf("4096 declarations unexpected error: %v", err)
		}
		assertSingleDuplicateKind(t, report, dedupe.CloneKindLiteral)
	})
	t.Run("positive_4096_clean_decls_pass", func(t *testing.T) {
		report, err := scanPlantedRepo(t, map[string]string{
			"clean.go": manyVarDeclsFile(4096, false),
		})
		if err != nil {
			t.Fatalf("4096 clean declarations unexpected error: %v", err)
		}
		assertCleanScan(t, report)
	})
}

// scopedLiteralBaseFile plants a baseline function referencing imported strings and package-level DefaultMode.
func scopedLiteralBaseFile() string {
	return "package sample\n\nimport \"strings\"\n\nconst DefaultMode = \"strict\"\n\n" +
		configStructDecl(10) + "\n" +
		"func ScopedBase(raw string) (Config, string) {\n" +
		"\ttag := \"base:\" + raw\n" +
		"\tcfg := Config{\n\t\tF01: strings.TrimSpace(raw),\n\t\tF02: DefaultMode,\n" +
		configTailFields(3, 10, "\t\t", "scope") +
		"\t}\n\treturn cfg, tag\n}\n"
}

// scopedLiteralOutOfScopeFile plants a sibling-block and post-literal local named strings and DefaultMode.
func scopedLiteralOutOfScopeFile() string {
	return "package sample\n\nimport \"strings\"\n\n" +
		"func ScopedSiblingAndAfter(input string, branch bool) Config {\n" +
		"\tif branch {\n\t\tstrings := \"inner\"\n\t\tDefaultMode := \"loose\"\n\t\t_, _ = strings, DefaultMode\n\t}\n" +
		"\tcfg := Config{\n\t\tF01: strings.TrimSpace(input),\n\t\tF02: DefaultMode,\n" +
		configTailFields(3, 10, "\t\t", "scope") +
		"\t}\n\tstrings := \"after\"\n\tDefaultMode := \"after\"\n\t_, _ = strings, DefaultMode\n\treturn cfg\n}\n"
}

// scopedLiteralShortDeclRHSFile plants DefaultMode := Config{...} whose RHS still reads package-level DefaultMode.
func scopedLiteralShortDeclRHSFile() string {
	return "package sample\n\nimport \"strings\"\n\n" +
		"func ScopedShortDeclRHS(input string, count int) Config {\n" +
		"\tcount++\n" +
		"\tDefaultMode := Config{\n\t\tF01: strings.TrimSpace(input),\n\t\tF02: DefaultMode,\n" +
		configTailFields(3, 10, "\t\t", "scope") +
		"\t}\n\t_ = count\n\treturn DefaultMode\n}\n"
}

// scopedLiteralInScopeShadowFile plants an enclosing-block local DefaultMode shadowing the package-level constant.
func scopedLiteralInScopeShadowFile() string {
	return "package sample\n\nimport \"strings\"\n\n" +
		"func ScopedInScopeShadow(input string, n int) Config {\n" +
		"\tDefaultMode := \"override\"\n\tn += 2\n" +
		"\tcfg := Config{\n\t\tF01: strings.TrimSpace(input),\n\t\tF02: DefaultMode,\n" +
		configTailFields(3, 10, "\t\t", "scope") +
		"\t}\n\t_ = n\n\treturn cfg\n}\n"
}

// TestScanRepo_LexicalScopeShadowing_3D verifies out-of-scope and LHS-same-statement declarations do
// not shadow imports or package names inside a literal, while enclosing-block declarations do.
func TestScanRepo_LexicalScopeShadowing_3D(t *testing.T) {
	t.Run("positive_out_of_scope_locals_do_not_shadow_literal", func(t *testing.T) {
		assertSingleDuplicateKind(t, scanSources(t, map[string]string{
			"go.mod": "module example.com/planted\n\ngo 1.24\n",
			"a.go":   scopedLiteralBaseFile(),
			"b.go":   scopedLiteralOutOfScopeFile(),
		}), dedupe.CloneKindLiteral)
	})
	t.Run("boundary_short_decl_rhs_resolves_before_lhs_binds", func(t *testing.T) {
		assertSingleDuplicateKind(t, scanSources(t, map[string]string{
			"go.mod": "module example.com/planted\n\ngo 1.24\n",
			"a.go":   scopedLiteralBaseFile(),
			"b.go":   scopedLiteralShortDeclRHSFile(),
		}), dedupe.CloneKindLiteral)
	})
	t.Run("negative_enclosing_scope_shadow_stays_distinct", func(t *testing.T) {
		assertCleanScan(t, scanSources(t, map[string]string{
			"go.mod": "module example.com/planted\n\ngo 1.24\n",
			"a.go":   scopedLiteralBaseFile(),
			"b.go":   scopedLiteralInScopeShadowFile(),
		}))
	})
}

// mapLiteralFuncFile plants a function constructing a 12-line map literal of typeExpr with two dynamic key expressions.
func mapLiteralFuncFile(header, fnName, params, preStmt, typeExpr, k1, k2 string) string {
	var b strings.Builder
	b.WriteString("package sample\n\n" + header)
	b.WriteString("func " + fnName + "(" + params + ") " + typeExpr + " {\n")
	b.WriteString("\t" + preStmt + "\n")
	b.WriteString("\tm := " + typeExpr + "{\n")
	fmt.Fprintf(&b, "\t\t%s: \"v01\",\n\t\t%s: \"v02\",\n", k1, k2)
	for i := 3; i <= 10; i++ {
		fmt.Fprintf(&b, "\t\t%q: %q,\n", fmt.Sprintf("k%02d", i), fmt.Sprintf("v%02d", i))
	}
	b.WriteString("\t}\n\treturn m\n}\n")
	return b.String()
}

// structFieldMatchesLocalFile plants a struct literal whose single varied field name matches a local variable name.
func structFieldMatchesLocalFile(withTypes bool, fnName, fieldName string) string {
	header := "package sample\n\n"
	if withTypes {
		header += "type PairStruct struct {\n\tF01 string\n\tG01 string\n"
		for i := 3; i <= 11; i++ {
			header += fmt.Sprintf("\tS%02d string\n", i)
		}
		header += "}\n\n"
	}
	var tail strings.Builder
	for i := 3; i <= 11; i++ {
		fmt.Fprintf(&tail, "\t\tS%02d: %q,\n", i, fmt.Sprintf("sv-%02d", i))
	}
	return header + "func " + fnName + "(seed string) PairStruct {\n\t" + fieldName + " := seed + \"!\"\n\t_ = seed\n" +
		"\treturn PairStruct{\n\t\t" + fieldName + ": " + fieldName + ",\n" + tail.String() + "\t}\n}\n"
}

// TestScanRepo_MapLiteralLocalKeys_3D verifies map literal local keys are renamed canonically across
// explicit and named map types while struct field keys and package-constant map keys are preserved.
func TestScanRepo_MapLiteralLocalKeys_3D(t *testing.T) {
	t.Run("positive_map_literals_with_renamed_local_keys_match", func(t *testing.T) {
		assertSingleDuplicateKind(t, scanSources(t, map[string]string{
			"go.mod": "module example.com/planted\n\ngo 1.24\n",
			"a.go":   mapLiteralFuncFile("", "MapAlpha", "hostKey, portKey string", "tag := hostKey; _ = tag", "map[string]string", "hostKey", "portKey"),
			"b.go":   mapLiteralFuncFile("", "MapBeta", "k1, k2 string, n int", "n++; _ = n", "map[string]string", "k1", "k2"),
		}), dedupe.CloneKindLiteral)
	})
	t.Run("boundary_named_map_type_matches_and_struct_field_keys_stay_distinct", func(t *testing.T) {
		assertSingleDuplicateKind(t, scanSources(t, map[string]string{
			"go.mod": "module example.com/planted\n\ngo 1.24\n",
			"a.go":   mapLiteralFuncFile("type Table map[string]string\n\n", "TableAlpha", "aKey, bKey string", "s := aKey; _ = s", "Table", "aKey", "bKey"),
			"b.go":   mapLiteralFuncFile("", "TableBeta", "xKey, yKey string, c int", "c += 2; _ = c", "Table", "xKey", "yKey"),
		}), dedupe.CloneKindLiteral)
		assertCleanScan(t, scanSources(t, map[string]string{
			"go.mod": "module example.com/planted\n\ngo 1.24\n",
			"a.go":   structFieldMatchesLocalFile(true, "StructF", "F01"),
			"b.go":   structFieldMatchesLocalFile(false, "StructG", "G01"),
		}))
	})
	t.Run("negative_package_const_key_does_not_match_local_key", func(t *testing.T) {
		assertCleanScan(t, scanSources(t, map[string]string{
			"go.mod": "module example.com/planted\n\ngo 1.24\n",
			"a.go":   mapLiteralFuncFile("const FixedKey = \"host\"\n\n", "ConstMap", "portKey string", "s := portKey; _ = s", "map[string]string", "FixedKey", "portKey"),
			"b.go":   mapLiteralFuncFile("", "LocalMap", "hostKey, portKey string, n int", "n++; _ = n", "map[string]string", "hostKey", "portKey"),
		}))
	})
}

// pairStructDeclFile plants a Go source file declaring PairStruct in pkgName.
func pairStructDeclFile(pkgName string) string {
	var b strings.Builder
	b.WriteString("package " + pkgName + "\n\ntype PairStruct struct {\n\tF01 string\n\tG01 string\n")
	for i := 3; i <= 11; i++ {
		fmt.Fprintf(&b, "\tS%02d string\n", i)
	}
	b.WriteString("}\n")
	return b.String()
}

// crossFileStructFuncFile plants a function constructing a 12-line typeExpr{fieldName: localName, S03..S11} literal.
func crossFileStructFuncFile(imports, fnName, params, preStmt, typeExpr, fieldName, localName string) string {
	var b strings.Builder
	b.WriteString("package sample\n\n")
	if imports != "" {
		b.WriteString(imports + "\n\n")
	}
	b.WriteString("func " + fnName + "(" + params + ") " + typeExpr + " {\n")
	b.WriteString("\t" + localName + " := seed + \"!\"\n\t" + preStmt + "\n")
	b.WriteString("\tv := " + typeExpr + "{\n\t\t" + fieldName + ": " + localName + ",\n")
	for i := 3; i <= 11; i++ {
		fmt.Fprintf(&b, "\t\tS%02d: %q,\n", i, fmt.Sprintf("sv-%02d", i))
	}
	b.WriteString("\t}\n\treturn v\n}\n")
	return b.String()
}

// paddedStructTypesFile plants count empty struct type declarations numbered from start in package sample.
func paddedStructTypesFile(start, count int) string {
	var b strings.Builder
	b.WriteString("package sample\n\n")
	for i := 0; i < count && i < 3000; i++ {
		fmt.Fprintf(&b, "type Pad%04d struct{}\n", start+i)
	}
	return b.String()
}

// assertCrossPackageIsolationCases verifies unseen cross-package types, sibling directories, and
// distinct package clauses in the same directory keep struct-key behavior.
func assertCrossPackageIsolationCases(t *testing.T) {
	t.Helper()
	assertCleanScan(t, scanSources(t, map[string]string{
		"go.mod":       "module example.com/planted\n\ngo 1.24\n",
		"ext/types.go": "package ext\n\ntype Table map[string]string\n",
		"a.go":         crossFileStructFuncFile(`import "example.com/planted/ext"`, "ExtA", "seed string", "s := seed; _ = s", "ext.Table", "F01", "F01"),
		"b.go":         crossFileStructFuncFile(`import "example.com/planted/ext"`, "ExtB", "seed string, n int", "n += 2; _ = n", "ext.Table", "G01", "G01"),
	}))
	assertCleanScan(t, scanSources(t, map[string]string{
		"go.mod":       "module example.com/planted\n\ngo 1.24\n",
		"sub/types.go": "package sample\n\ntype PairStruct map[string]string\n",
		"types.go":     pairStructDeclFile("sample"),
		"a.go":         crossFileStructFuncFile("", "DirA", "seed string", "s := seed; _ = s", "PairStruct", "F01", "F01"),
		"b.go":         crossFileStructFuncFile("", "DirB", "seed string, n int", "n += 2; _ = n", "PairStruct", "G01", "G01"),
	}))
	assertCleanScan(t, scanSources(t, map[string]string{
		"go.mod":   "module example.com/planted\n\ngo 1.24\n",
		"alt.go":   "//go:build ignore\n\npackage other\n\ntype PairStruct map[string]string\n",
		"types.go": pairStructDeclFile("sample"),
		"a.go":     crossFileStructFuncFile("", "PkgA", "seed string", "s := seed; _ = s", "PairStruct", "F01", "F01"),
		"b.go":     crossFileStructFuncFile("", "PkgB", "seed string, n int", "n += 2; _ = n", "PairStruct", "G01", "G01"),
	}))
}

// TestScanRepo_CrossFilePackageNamedTypes_3D verifies package-level named map and struct types
// resolve across files sharing directory and package clause up to the 4096 type-spec cap.
func TestScanRepo_CrossFilePackageNamedTypes_3D(t *testing.T) {
	t.Run("boundary_named_map_type_and_literals_in_three_files_and_cap_edge", func(t *testing.T) {
		assertSingleDuplicateKind(t, scanSources(t, map[string]string{
			"go.mod":   "module example.com/planted\n\ngo 1.24\n",
			"types.go": "package sample\n\ntype Table map[string]string\n",
			"a.go":     mapLiteralFuncFile("", "ThreeA", "aKey, bKey string", "s := aKey; _ = s", "Table", "aKey", "bKey"),
			"b.go":     mapLiteralFuncFile("", "ThreeB", "xKey, yKey string, c int", "c += 2; _ = c", "Table", "xKey", "yKey"),
		}), dedupe.CloneKindLiteral)
		assertSingleDuplicateKind(t, scanSources(t, map[string]string{
			"go.mod":   "module example.com/planted\n\ngo 1.24\n",
			"pad1.go":  paddedStructTypesFile(1, 2048),
			"pad2.go":  paddedStructTypesFile(2049, 2047),
			"types.go": "package sample\n\ntype Table map[string]string\n",
			"a.go":     mapLiteralFuncFile("", "CapAtA", "aKey, bKey string", "s := aKey; _ = s", "Table", "aKey", "bKey"),
			"b.go":     mapLiteralFuncFile("", "CapAtB", "xKey, yKey string, c int", "c += 2; _ = c", "Table", "xKey", "yKey"),
		}), dedupe.CloneKindLiteral)
		assertCleanScan(t, scanSources(t, map[string]string{
			"go.mod":   "module example.com/planted\n\ngo 1.24\n",
			"pad1.go":  paddedStructTypesFile(1, 2048),
			"pad2.go":  paddedStructTypesFile(2049, 2048),
			"types.go": "package sample\n\ntype Table map[string]string\n",
			"a.go":     mapLiteralFuncFile("", "CapOverA", "aKey, bKey string", "s := aKey; _ = s", "Table", "aKey", "bKey"),
			"b.go":     mapLiteralFuncFile("", "CapOverB", "xKey, yKey string, c int", "c += 2; _ = c", "Table", "xKey", "yKey"),
		}))
	})
	t.Run("positive_named_map_alias_and_same_struct_field_across_files_match", func(t *testing.T) {
		assertSingleDuplicateKind(t, scanSources(t, map[string]string{
			"go.mod":    "module example.com/planted\n\ngo 1.24\n",
			"z_base.go": "package sample\n\ntype BaseTable map[string]string\n",
			"m_sub.go":  "package sample\n\ntype Table BaseTable\n",
			"a.go":      mapLiteralFuncFile("", "AliasA", "aKey, bKey string", "s := aKey; _ = s", "Table", "aKey", "bKey"),
			"b.go":      mapLiteralFuncFile("", "AliasB", "xKey, yKey string, c int", "c += 2; _ = c", "Table", "xKey", "yKey"),
		}), dedupe.CloneKindLiteral)
		assertSingleDuplicateKind(t, scanSources(t, map[string]string{
			"go.mod":   "module example.com/planted\n\ngo 1.24\n",
			"types.go": pairStructDeclFile("sample"),
			"a.go":     crossFileStructFuncFile("", "SameFieldA", "seed string", "s := seed; _ = s", "PairStruct", "F01", "F01"),
			"b.go":     crossFileStructFuncFile("", "SameFieldB", "seed string, n int", "n += 2; _ = n", "PairStruct", "F01", "val"),
		}), dedupe.CloneKindLiteral)
	})
	t.Run("negative_named_struct_distinct_fields_and_other_packages_stay_distinct", func(t *testing.T) {
		assertCleanScan(t, scanSources(t, map[string]string{
			"go.mod":   "module example.com/planted\n\ngo 1.24\n",
			"types.go": pairStructDeclFile("sample"),
			"a.go":     crossFileStructFuncFile("", "DiffFieldA", "seed string", "s := seed; _ = s", "PairStruct", "F01", "F01"),
			"b.go":     crossFileStructFuncFile("", "DiffFieldB", "seed string, n int", "n += 2; _ = n", "PairStruct", "G01", "G01"),
		}))
		assertCrossPackageIsolationCases(t)
	})
}

// aliasedImportWithLocalFiles plants an unaliased strings file and an aliased str "strings" file that also declares a local named strings.
func aliasedImportWithLocalFiles() (string, string) {
	tail := configTailFields(3, 10, "\t\t", "alias")
	fileA := "package sample\n\nimport \"strings\"\n\n" + configStructDecl(10) + "\n" +
		"func AliasAlpha(host string) (Config, string) {\n" +
		"\tnote := \"p:\" + host\n" +
		"\tcfg := Config{\n\t\tF01: note,\n\t\tF02: strings.TrimSpace(host),\n" + tail +
		"\t}\n\treturn cfg, note\n}\n"
	fileB := "package sample\n\nimport str \"strings\"\n\n" +
		"func AliasBeta(endpoint string, retries int) Config {\n" +
		"\tstrings := \"p:\" + endpoint\n\tretries++\n" +
		"\tcfg := Config{\n\t\tF01: strings,\n\t\tF02: str.TrimSpace(endpoint),\n" + tail +
		"\t}\n\t_ = retries\n\treturn cfg\n}\n"
	return fileA, fileB
}

// localMethodAndShadowedAliasFiles plants a local-method receiver file and a file whose parameter shadows alias str.
func localMethodAndShadowedAliasFiles() (string, string) {
	tail := configTailFields(3, 10, "\t\t", "alias")
	localMethod := "package sample\n\ntype trimmer struct{}\n\nfunc (trimmer) TrimSpace(s string) string { return s }\n\n" +
		"func LocalReceiver(endpoint string) Config {\n" +
		"\tvar h trimmer\n\tnote := \"p:\" + endpoint\n" +
		"\treturn Config{\n\t\tF01: note,\n\t\tF02: h.TrimSpace(endpoint),\n" + tail + "\t}\n}\n"
	shadowedAlias := "package sample\n\nimport str \"strings\"\n\ntype customTrimmer struct{}\n\n" +
		"func (customTrimmer) TrimSpace(s string) string { return s }\n\n" +
		"func ShadowedAlias(str customTrimmer, endpoint string) Config {\n" +
		"\tnote := \"p:\" + endpoint\n\t_ = note\n" +
		"\treturn Config{\n\t\tF01: note,\n\t\tF02: str.TrimSpace(endpoint),\n" + tail + "\t}\n}\n"
	return localMethod, shadowedAlias
}

// TestScanRepo_AliasedImportWithSameNamedLocal_3D verifies normalized import selectors are excluded
// from local renaming when a local variable shares the imported package's name.
func TestScanRepo_AliasedImportWithSameNamedLocal_3D(t *testing.T) {
	fileA, fileB := aliasedImportWithLocalFiles()
	localMethod, shadowedAlias := localMethodAndShadowedAliasFiles()
	t.Run("positive_aliased_import_with_local_strings_matches_unaliased", func(t *testing.T) {
		assertSingleDuplicateKind(t, scanSources(t, map[string]string{
			"go.mod": "module example.com/planted\n\ngo 1.24\n",
			"a.go":   fileA,
			"b.go":   fileB,
		}), dedupe.CloneKindLiteral)
	})
	t.Run("negative_local_receiver_method_stays_distinct", func(t *testing.T) {
		assertCleanScan(t, scanSources(t, map[string]string{
			"go.mod": "module example.com/planted\n\ngo 1.24\n",
			"a.go":   fileA,
			"b.go":   localMethod,
		}))
	})
	t.Run("boundary_shadowed_import_alias_parameter_stays_distinct", func(t *testing.T) {
		assertCleanScan(t, scanSources(t, map[string]string{
			"go.mod": "module example.com/planted\n\ngo 1.24\n",
			"a.go":   fileA,
			"b.go":   shadowedAlias,
		}))
	})
}

// repeatedLiteralBodyFile plants a function whose body constructs the same 12-line Config literal twice.
func repeatedLiteralBodyFile(withType bool, fnName, flagName, firstVar, secondVar string) string {
	header := "package sample\n\n"
	if withType {
		header += configStructDecl(10) + "\n"
	}
	lit := configLiteral(10, "\t", "twice")
	return header + "func " + fnName + "(" + flagName + " bool) (Config, Config) {\n" +
		"\t" + firstVar + " := " + lit + "\n" +
		"\t" + secondVar + " := " + lit + "\n" +
		"\tif " + flagName + " {\n\t\treturn " + secondVar + ", " + firstVar + "\n\t}\n" +
		"\treturn " + firstVar + ", " + secondVar + "\n}\n"
}

// TestScanRepo_RepeatedLiteralInClonedBodiesSubsumed_3D verifies a literal repeated inside cloned
// bodies is subsumed into the single function-body group unless an unenclosed copy also exists.
func TestScanRepo_RepeatedLiteralInClonedBodiesSubsumed_3D(t *testing.T) {
	t.Run("positive_repeated_literal_in_cloned_bodies_reported_once", func(t *testing.T) {
		got := assertSingleDuplicateKind(t, scanSources(t, map[string]string{
			"go.mod": "module example.com/planted\n\ngo 1.24\n",
			"a.go":   repeatedLiteralBodyFile(true, "RepeatAlpha", "swap", "primary", "backup"),
			"b.go":   repeatedLiteralBodyFile(false, "RepeatBeta", "flip", "first", "second"),
		}), dedupe.CloneKindFunction)
		if len(got.Locations) != 2 {
			t.Fatalf("expected 2 body locations, got %+v", got.Locations)
		}
	})
	t.Run("negative_extra_copy_outside_cloned_bodies_keeps_literal_group", func(t *testing.T) {
		report := scanSources(t, map[string]string{
			"go.mod": "module example.com/planted\n\ngo 1.24\n",
			"a.go":   repeatedLiteralBodyFile(true, "RepeatAlpha", "swap", "primary", "backup"),
			"b.go":   repeatedLiteralBodyFile(false, "RepeatBeta", "flip", "first", "second"),
			"c.go":   longerBetaConfigFile(10, "twice"),
		})
		if report.Passed || len(report.Duplicates) != 2 {
			t.Fatalf("expected both function and literal groups when c.go adds unenclosed copy, got %+v", report.Duplicates)
		}
	})
	t.Run("boundary_repeated_literal_in_single_uncloned_body_reported", func(t *testing.T) {
		got := assertSingleDuplicateKind(t, scanSources(t, map[string]string{
			"go.mod": "module example.com/planted\n\ngo 1.24\n",
			"a.go":   repeatedLiteralBodyFile(true, "SoloRepeat", "swap", "primary", "backup"),
		}), dedupe.CloneKindLiteral)
		if len(got.Locations) != 2 {
			t.Fatalf("expected 2 literal locations in single function, got %+v", got.Locations)
		}
	})
}

// TestScanRepo_CloneGroupKind_3D verifies DuplicateGroup.Kind distinguishes function and literal
// clone groups in both Duplicates and Excepted slices.
func TestScanRepo_CloneGroupKind_3D(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "go.mod", "module example.com/planted\n\ngo 1.24\n")
	writeFile(t, dir, "lit_a.go", pkgVarAlphaFile(10, "kind"))
	writeFile(t, dir, "lit_b.go", pkgVarBetaFile(10, "kind"))
	writeFile(t, dir, "fn_a.go", switchTwelveLineFile("FnKindA"))
	writeFile(t, dir, "fn_b.go", switchTwelveLineFile("FnKindB"))

	mixed, err := dedupe.ScanRepoContext(t.Context(), dir)
	if err != nil || len(mixed.Duplicates) != 2 {
		t.Fatalf("mixed scan: err=%v groups=%+v", err, mixed.Duplicates)
	}
	kinds := []string{mixed.Duplicates[0].Kind, mixed.Duplicates[1].Kind}
	slices.Sort(kinds)
	if !slices.Equal(kinds, []string{dedupe.CloneKindFunction, dedupe.CloneKindLiteral}) {
		t.Fatalf("kinds = %v, want [%s %s]", kinds, dedupe.CloneKindFunction, dedupe.CloneKindLiteral)
	}

	today := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	excepted, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
		RepoPath: dir,
		Today:    today,
		Exceptions: []config.Exception{
			{Rule: config.ExceptionRuleDedupe, Path: "lit_a.go", Reason: "Category D: fixture", Expires: "2026-12-20"},
			{Rule: config.ExceptionRuleDedupe, Path: "lit_b.go", Reason: "Category D: fixture", Expires: "2026-12-20"},
		},
	})
	if err != nil {
		t.Fatalf("excepted scan error: %v", err)
	}
	assertSingleDuplicateKind(t, excepted, dedupe.CloneKindFunction)
	if len(excepted.Excepted) != 1 || excepted.Excepted[0].Kind != dedupe.CloneKindLiteral {
		t.Fatalf("expected 1 excepted literal group, got %+v", excepted.Excepted)
	}
}
